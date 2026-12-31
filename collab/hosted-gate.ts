import { validateBranchName } from './dispatch.ts'

type Read = (path: string) => Promise<any>
const oid = (s: unknown): s is string => typeof s === 'string' && /^[a-f0-9]{40}$/.test(s) && !/^0+$/.test(s)
const checkName = (s: unknown): s is string => typeof s === 'string' && s.length > 0 && s === s.trim() && s.length <= 200 && !s.includes('\0')
const positive = (n: number) => Number.isSafeInteger(n) && n > 0
const login = (s: unknown): s is string => typeof s === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$/.test(s)

async function commit(read: Read, sha: string) {
  if (!oid(sha)) throw Error('HOSTED_COMMIT_MISMATCH')
  const value = await read('/git/commits/' + sha)
  if (value?.sha !== sha || !oid(value.tree?.sha) || !Array.isArray(value.parents) ||
      !value.parents.every((p:any) => oid(p?.sha))) throw Error('HOSTED_COMMIT_MISMATCH')
  return { tree:value.tree.sha as string, parents:value.parents.map((p:any) => p.sha) as string[] }
}

// Recursive Git trees contain object IDs, modes and paths. Never request files,
// blobs, or any URL returned inside an API response.
async function files(read: Read, sha: string) {
  const value = await read('/git/trees/' + sha + '?recursive=1')
  if (value?.sha !== sha || value.truncated !== false || !Array.isArray(value.tree)) throw Error('INCOMPLETE_TREE')
  const entries = new Map<string,string>()
  const directories = new Set<string>()
  for (const item of value.tree) {
    const { path, sha, mode, type } = item ?? {}
    if (typeof path !== 'string' || /[\\\x00-\x1f\ufffd]/.test(path) ||
        path.split('/').some(part => !part || part === '.' || part === '..') ||
        entries.has(path) || directories.has(path) || !oid(sha)) throw Error('INCOMPLETE_TREE')
    if (type === 'tree' && mode === '040000') directories.add(path)
    else if ((type === 'blob' && ['100644','100755','120000'].includes(mode)) ||
             (type === 'commit' && mode === '160000')) entries.set(path, mode + ':' + sha)
    else throw Error('INCOMPLETE_TREE')
  }
  for (const path of [...entries.keys(), ...directories]) {
    const i = path.lastIndexOf('/')
    if (i >= 0 && !directories.has(path.slice(0, i))) throw Error('INCOMPLETE_TREE')
  }
  return entries
}

export type PathGate = { prefixes?: string[], extensions?: string[], check: string, appId?: number }

export type HostedPolicy = {
  repoId: number, checks: { name: string, appId: number }[], base: string,
  requireBranchProtection?: boolean, allowDisjointBase?: boolean, pathGates?: PathGate[], apiBase?: string
}
type HostedTask = { sha: string, pr: number, branch?: string, number: number }
export type HostedEvidenceCandidate = {
  ready: boolean, merged: boolean, checks: string[], reason?: string
}

export function serviceBase(value: string): string {
  if (typeof value !== 'string' || !/^https?:\/\/[^/?#]+/i.test(value) ||
      /[\s\x00-\x1f\x7f\\?#]/.test(value) || value.split('/')[2].includes('@') || !URL.canParse(value))
    throw Error('INVALID_SERVICE_URL')
  const url = new URL(value)
  if (url.username || url.password || (url.protocol !== 'https:' &&
      !/^http:\/\/(127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(value))) throw Error('INVALID_SERVICE_URL')
  return url.href.replace(/\/+$/, '')
}

export function validateHostedPolicy(policy: unknown): void {
  const p = policy as any
  const object = (v: any) => v !== null && typeof v === 'object' && !Array.isArray(v)
  const validText = (v: any) => typeof v === 'string' && !!v.trim() && !/[\x00-\x1f]/.test(v)
  const prefix = (v: any) => validText(v) && !v.includes('\\') && !v.startsWith('/') &&
    v.replace(/\/$/, '').split('/').every((part: string) => part && part !== '.' && part !== '..')
  if (!object(p) || !Object.keys(p).every(k => ['repoId','base','requireBranchProtection','allowDisjointBase','checks','pathGates','apiBase'].includes(k)) ||
      !positive(p.repoId) || !validateBranchName(p.base) || p.base.toLowerCase() === 'head' ||
      (p.requireBranchProtection !== undefined && typeof p.requireBranchProtection !== 'boolean') ||
      (p.allowDisjointBase !== undefined && typeof p.allowDisjointBase !== 'boolean') ||
      !Array.isArray(p.checks) || !p.checks.length || !p.checks.every((c: any) => object(c) &&
        Object.keys(c).every(k => ['name','appId'].includes(k)) && checkName(c.name) && positive(c.appId)) || new Set(p.checks.map((c: any) => c.name)).size !== p.checks.length ||
      (!Array.isArray(p.pathGates) || new Set(p.pathGates.map((g: any) => g?.check)).size !== p.pathGates.length || !p.pathGates.every((g: any) =>
        object(g) && Object.keys(g).every(k => ['check','prefixes','extensions','appId'].includes(k)) && checkName(g.check) &&
        (g.appId === undefined || positive(g.appId)) &&
        (g.prefixes !== undefined || g.extensions !== undefined) &&
        (g.prefixes === undefined || (Array.isArray(g.prefixes) && g.prefixes.length > 0 && g.prefixes.every(prefix))) &&
        (g.extensions === undefined || (Array.isArray(g.extensions) && g.extensions.length > 0 && g.extensions.every((x: any) => typeof x === 'string' && /^\.[a-zA-Z0-9_-]+$/.test(x)))))))
    throw Error('INVALID_HOSTED_GATE')
  if (p.pathGates.some((g: any) => g.appId !== undefined &&
      p.checks.some((c: any) => c.name === g.check && c.appId !== g.appId))) throw Error('INVALID_HOSTED_GATE')
  if (p.apiBase !== undefined) {
    try { serviceBase(p.apiBase) } catch { throw Error('INVALID_HOSTED_GATE') }
  }
}

function matchesPathGate(path: string, gate: PathGate): boolean {
  const normalized = path.replaceAll('\\', '/').toLowerCase()
  return !!(gate.prefixes?.some(prefix => normalized.startsWith(prefix.replaceAll('\\', '/').toLowerCase())) ||
    gate.extensions?.some(ext => normalized.endsWith(ext.toLowerCase())))
}

async function verifyChanges(read: Read, sha: string, mergeSha: string, base: string | undefined, pathGates: PathGate[]) {
  // GitHub supplies the test merge before merge and the actual commit after.
  // Require a normal two-parent merge with exactly the reviewed result tree.
  const [head, merge] = await Promise.all([commit(read, sha), commit(read, mergeSha)])
  if (merge.parents.length !== 2 || merge.parents[1] !== sha || merge.parents[0] === sha ||
      (base && merge.parents[0] !== base) || merge.tree !== head.tree) throw Error('HOSTED_MERGE_MISMATCH')
  const before = await commit(read, merge.parents[0])
  const [oldFiles, newFiles] = await Promise.all([files(read, before.tree), files(read, head.tree)])
  const triggered = new Set<string>()
  let changed = false
  for (const path of new Set([...oldFiles.keys(), ...newFiles.keys()])) {
    if (oldFiles.get(path) === newFiles.get(path)) continue
    changed = true
    for (const gate of pathGates) if (matchesPathGate(path, gate)) triggered.add(gate.check)
  }
  if (!changed) throw Error('INCOMPLETE_TREE')
  return [...triggered]
}

// Opt-in through hosted.allowDisjointBase. The base may move on, but only in files
// the PR leaves alone. GitHub refreshes neither pull.base.sha nor the test merge when
// the base moves, so derive the result from the three trees instead of either value.
async function verifyDisjointChanges(read: Read, sha: string, tip: string, mergeSha: string | undefined,
  pathGates: PathGate[], activeChecks: readonly string[]) {
  let merged: string | undefined
  if (mergeSha !== undefined) {
    const merge = await commit(read, mergeSha)
    if (merge.parents.length !== 2 || merge.parents[1] !== sha || merge.parents[0] === sha) throw Error('HOSTED_MERGE_MISMATCH')
    tip = merge.parents[0]
    merged = merge.tree
  }
  // Only the first page of a comparison lists files and patches. Read just the ancestor.
  const ancestor = (await read('/compare/' + tip + '...' + sha + '?per_page=100&page=100'))?.merge_base_commit?.sha
  const [before, base, head] = await Promise.all([ancestor, tip, sha].map(async id => files(read, (await commit(read, id)).tree)))
  const result = new Map(base)
  const triggered = new Set<string>()
  let changed = false
  for (const path of new Set([...before.keys(), ...head.keys()])) {
    const entry = head.get(path)
    if (before.get(path) === entry) continue
    changed = true
    for (const gate of pathGates) if (matchesPathGate(path, gate)) triggered.add(gate.check)
    // Both sides touched this file, so nobody reviewed the merged content.
    if (before.get(path) !== base.get(path)) throw Error('HOSTED_MERGE_MISMATCH')
    if (entry === undefined) result.delete(path)
    else result.set(path, entry)
  }
  if (!changed) throw Error('INCOMPLETE_TREE')
  // Git directory rename detection conflicts when one side removes/moves a directory
  // while the other side adds a file inside it, even without path intersection.
  const dirSet = (entries: Map<string, string>) => {
    const dirs = new Set<string>()
    for (const path of entries.keys()) {
      for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1))
        dirs.add(path.slice(0, i))
    }
    return dirs
  }
  const [beforeDirs, baseDirs, headDirs] = [before, base, head].map(dirSet)
  const addedIntoVanishedDir = (added: Map<string, string>, otherDirs: Set<string>) => {
    for (const path of added.keys()) {
      if (before.has(path)) continue
      for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1)) {
        const dir = path.slice(0, i)
        if (beforeDirs.has(dir) && !otherDirs.has(dir)) return true
      }
    }
    return false
  }
  if (addedIntoVanishedDir(head, baseDirs) || addedIntoVanishedDir(base, headDirs))
    throw Error('HOSTED_MERGE_MISMATCH')
  for (const path of result.keys()) {
    for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1))
      if (result.has(path.slice(0, i))) throw Error('HOSTED_MERGE_MISMATCH')
  }
  if (merged) {
    const actual = await files(read, merged)
    if (actual.size !== result.size || [...result].some(([path, entry]) => actual.get(path) !== entry))
      throw Error('HOSTED_MERGE_MISMATCH')
  } else {
    // Checks on the reviewed head cannot cover newer gated files on the base.
    const gatedChecks = new Set([...triggered, ...activeChecks])
    const active = pathGates.filter(gate => gatedChecks.has(gate.check))
    for (const path of new Set([...before.keys(), ...base.keys()]))
      if (before.get(path) !== base.get(path) && active.some(gate => matchesPathGate(path, gate)))
        throw Error('HOSTED_BRANCH_UNPROTECTED_OR_STALE')
  }
  return [...triggered]
}

async function verifyReview(read: Read, pr: number, sha: string, reviewer: string) {
  const reviews = await read('/pulls/' + pr + '/reviews?per_page=100')
  if (!Array.isArray(reviews) || reviews.length >= 100) throw Error('INCOMPLETE_REVIEWS')
  // GitHub lists reviews chronologically. Comments do not supersede decisions.
  const latest = new Map<string, any>()
  const seen = new Set<number>()
  for (const review of reviews) {
    if (!positive(review?.id) || seen.has(review.id) || typeof review.user?.login !== 'string' ||
        !['APPROVED','DISMISSED','CHANGES_REQUESTED','COMMENTED','PENDING'].includes(review.state))
      throw Error('INCOMPLETE_REVIEWS')
    seen.add(review.id)
    if (!['COMMENTED','PENDING'].includes(review.state)) latest.set(review.user.login.toLowerCase(), review)
  }
  const approval = latest.get(reviewer.toLowerCase())
  if (approval?.state !== 'APPROVED' || approval.user.type !== 'User' || approval.commit_id !== sha ||
      [...latest.values()].some(r => r.state === 'CHANGES_REQUESTED')) throw Error('HOSTED_REVIEW_REQUIRED')
}

// Only validated repository paths can receive the runtime credential.
function reader(repo: string, policy: HostedPolicy, task: HostedTask, reviewer: string,
                request: typeof fetch, githubToken?: string): Read {
  validateHostedPolicy(policy)
  if (!/^[\w-]+\/[\w-][\w.-]*$/.test(repo) || !oid(task.sha) ||
      !positive(task.pr) || !positive(task.number) || !login(reviewer)) throw Error('INVALID_HOSTED_GATE')
  const api = serviceBase(policy.apiBase ?? 'https://api.github.com') + '/repos/' + repo
  const signal = AbortSignal.timeout(30_000)
  return async path => {
    try {
      const res = await request(api + path, { method:'GET', redirect:'error', signal,
        headers:{accept:'application/vnd.github+json', ...(githubToken ? {Authorization:'Bearer ' + githubToken} : {})} })
      if (!res.ok || /rel\s*=\s*"?next\b/i.test(res.headers.get('link') ?? '')) throw Error()
      return await res.json()
    } catch { throw Error('HOSTED_GATE_UNAVAILABLE') }
  }
}

function snapshotOf(pr: any, policy: HostedPolicy, task: HostedTask, merged: boolean, reviewer: string) {
  const ref = pr?.head?.ref
  if (pr?.number !== task.pr || pr.base?.repo?.id !== policy.repoId || pr.base?.ref !== policy.base ||
      pr.head?.repo?.id !== policy.repoId || pr.head?.sha !== task.sha || pr.draft !== false ||
      typeof ref !== 'string' || /^task\/([1-9]\d*)-[a-zA-Z0-9_.-]+$/.exec(ref)?.[1] !== String(task.number) ||
      (task.branch !== undefined && ref !== task.branch) || !login(pr.user?.login) ||
      pr.user.login.toLowerCase() === reviewer.toLowerCase() ||
      !oid(pr.merge_commit_sha) || (!merged && (!oid(pr.base.sha) || pr.mergeable !== true)) ||
      pr.merged !== merged || pr.state !== (merged ? 'closed':'open')) throw Error('HOSTED_PR_MISMATCH')
  return { base: merged ? undefined : pr.base.sha, merge:pr.merge_commit_sha, ref, author:pr.user.login, updated:pr.updated_at }
}

// Revocation must remain possible for an unmerged PR even if it has conflicts
// or failing checks. A merged response must identify the exact reviewed head.
export async function hostedPrMerged(repo: string, policy: HostedPolicy, task: HostedTask & { reviewer: string },
  request = fetch): Promise<boolean> {
  const read = reader(repo, policy, task, task.reviewer, request)
  const pr = await read('/pulls/' + task.pr)
  if (pr?.number !== task.pr || pr.base?.repo?.id !== policy.repoId || typeof pr.merged !== 'boolean')
    throw Error('HOSTED_PR_MISMATCH')
  if (pr.merged) snapshotOf(pr, policy, task, true, task.reviewer)
  return pr.merged
}

function trustedAppIdsFor(policy: HostedPolicy, checkName: string): Set<number> {
  const appId = policy.checks.find(c => c.name === checkName)?.appId ??
    policy.pathGates?.find(g => g.check === checkName)?.appId
  return new Set(appId === undefined ? policy.checks.map(c => c.appId) : [appId])
}

async function passedChecks(read: Read, sha: string, policy: HostedPolicy, names: readonly string[]) {
  const runs = await read('/commits/' + sha + '/check-runs?filter=latest&per_page=100')
  if (!Array.isArray(runs?.check_runs) || runs.truncated || runs.total_count !== runs.check_runs.length ||
      runs.total_count > 100) throw Error('INCOMPLETE_CHECKS')
  const passed = new Set<string>()
  for (const name of new Set([...policy.checks.map(c => c.name), ...names])) {
    const same = runs.check_runs.filter((r:any) => r?.name === name)
    const run = same[0]
    if (same.length === 1 && run.head_sha === sha && run.status === 'completed' && run.conclusion === 'success' &&
        trustedAppIdsFor(policy, name).has(run.app?.id)) passed.add(name)
  }
  return passed
}

async function branchSnapshot(read: Read, policy: HostedPolicy) {
  const branch = await read('/branches/' + encodeURIComponent(policy.base))
  if (branch?.name !== policy.base || !oid(branch.commit?.sha) || typeof branch.protected !== 'boolean')
    throw Error('HOSTED_BRANCH_UNPROTECTED_OR_STALE')
  return {sha:branch.commit.sha as string, protected:branch.protected as boolean}
}

async function checkedChanges(read: Read, policy: HostedPolicy, sha: string, merged: boolean,
  snapshot: ReturnType<typeof snapshotOf>, activeChecks: readonly string[], expected?: Awaited<ReturnType<typeof branchSnapshot>>) {
  const branch = await branchSnapshot(read, policy)
  if (expected && (expected.sha !== branch.sha || expected.protected !== branch.protected)) throw Error('RECHECK_REQUIRED')
  if ((!branch.protected && policy.requireBranchProtection !== false) ||
      (!merged && !policy.allowDisjointBase && branch.sha !== snapshot.base))
    throw Error('HOSTED_BRANCH_UNPROTECTED_OR_STALE')
  const triggered = policy.allowDisjointBase === true
    ? await verifyDisjointChanges(read, sha, branch.sha, merged ? snapshot.merge : undefined, policy.pathGates ?? [], activeChecks)
    : await verifyChanges(read, sha, snapshot.merge, snapshot.base, policy.pathGates ?? [])
  return {branch, triggered}
}

export async function verifyHostedGate(repo: string, policy: HostedPolicy, task: HostedTask,
  merged: boolean, request = fetch, attestation?: { reviewerLogin: string, checks: readonly string[] },
  options?: { githubToken?: string, requiredChecks?: readonly string[], evidenceActor?: string,
    expectedBranch?: Awaited<ReturnType<typeof branchSnapshot>> }) {
  if (typeof merged !== 'boolean' || !attestation || !Array.isArray(attestation.checks) ||
      !attestation.checks.every(c => typeof c === 'string' && c)) throw Error('INVALID_HOSTED_GATE')
  const read = reader(repo, policy, task, attestation.reviewerLogin, request, options?.githubToken)
  const head = async () => snapshotOf(await read('/pulls/' + task.pr), policy, task, merged, attestation.reviewerLogin)
  const snapshot = await head()
  if (options?.evidenceActor?.toLowerCase() === snapshot.author.toLowerCase()) throw Error('EVIDENCE_ROLE_SEPARATION')
  const required = new Set([...policy.checks.map(c => c.name), ...(options?.requiredChecks ?? [])])
  const {branch, triggered} = await checkedChanges(read, policy, task.sha, merged, snapshot, [...required, ...attestation.checks], options?.expectedBranch)
  if (triggered.some(name => !attestation.checks.includes(name))) throw Error('PATH_GATE_REQUIRED')
  for (const name of triggered) required.add(name)
  const names = [...required, ...attestation.checks]
  const passed = await passedChecks(read, task.sha, policy, names)
  if (!names.every(name => passed.has(name))) throw Error('HOSTED_CHECK_FAILED')
  await verifyReview(read, task.pr, task.sha, attestation.reviewerLogin)
  if (JSON.stringify(snapshot) !== JSON.stringify(await head())) throw Error('HOSTED_PR_MISMATCH')
  const latestBranch = await branchSnapshot(read, policy)
  if (latestBranch.sha !== branch.sha || latestBranch.protected !== branch.protected) throw Error('RECHECK_REQUIRED')
}

export async function discoverHostedEvidence(repo: string, policy: HostedPolicy, task: HostedTask & {
  reviewer: string, extraChecks?: readonly string[], approvedBy?: string | null,
  evidence?: { sha?: string, pr?: number, merged?: boolean, checks?: readonly string[] } | null
}, request = fetch, options?: { requiredChecks?: readonly string[], githubToken?: string, evidenceActor?: string }): Promise<HostedEvidenceCandidate> {
  const read = reader(repo, policy, task, task.reviewer, request, options?.githubToken)
  const pr = await read('/pulls/' + task.pr)
  const merged = pr?.merged === true
  const skip = (reason: string) => ({ready:false, merged, checks:[], reason})
  try {
    const snapshot = snapshotOf(pr, policy, task, merged, task.reviewer)
    if (options?.evidenceActor?.toLowerCase() === snapshot.author.toLowerCase()) return skip('EVIDENCE_ROLE_SEPARATION')
    const previous = task.evidence
    if (merged && previous?.merged && previous.sha === task.sha) return skip('ALREADY_COLLECTED')
    if (merged && !task.approvedBy) return skip('APPROVAL_REQUIRED')
    const required = [...policy.checks.map(c => c.name), ...(options?.requiredChecks ?? []), ...(task.extraChecks ?? [])]
    if (!required.every(checkName)) throw Error('INVALID_HOSTED_GATE')
    const {branch, triggered} = await checkedChanges(read, policy, task.sha, merged, snapshot, required)
    const names = [...required, ...triggered]
    const passed = await passedChecks(read, task.sha, policy, names)
    if (!required.every(name => passed.has(name))) return skip('HOSTED_CHECK_FAILED')
    const checks = [...passed].sort()
    if (!merged && previous && !previous.merged && previous.sha === task.sha && previous.pr === task.pr &&
        new Set(previous.checks).size === passed.size && previous.checks?.every(name => passed.has(name)))
      return skip('ALREADY_COLLECTED')
    // Repeat the full hosted verification, including every automatically derived check.
    await verifyHostedGate(repo, policy, task, merged, request, {reviewerLogin:task.reviewer, checks},
      {...options, requiredChecks:checks, expectedBranch:branch})
    return {ready:true, merged, checks}
  } catch (err) {
    if (err instanceof Error && ['RECHECK_REQUIRED','EVIDENCE_ROLE_SEPARATION','HOSTED_CHECK_FAILED','HOSTED_REVIEW_REQUIRED','PATH_GATE_REQUIRED',
        'HOSTED_PR_MISMATCH','HOSTED_BRANCH_UNPROTECTED_OR_STALE','HOSTED_MERGE_MISMATCH',
        'HOSTED_COMMIT_MISMATCH','INCOMPLETE_TREE','INCOMPLETE_CHECKS','INCOMPLETE_REVIEWS'].includes(err.message))
      return skip(err.message)
    throw err
  }
}
