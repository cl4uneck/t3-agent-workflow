// Owner CLI for the claims registry. Only configuration can select endpoints,
// identities and credentials. GitHub access is limited to repository and issue GETs.
import { randomUUID } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { verifyCI } from '../collab/ci-verify.ts'
import { ClaimError, identifier, issueKeyOf, proofOf, repository, runClaim, type Claim, type Repository, type RunClaim } from '../collab/claims.ts'
import { createClaimsClient } from '../collab/claims-client.ts'
import { createGitHubApi, type GitHubIssue } from '../collab/github-api.ts'
import { checkBeforeStart, StartGuardError } from '../collab/start-guard.ts'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import { atomicReplace, restrictDir } from '../engine/profile.ts'
import type { RunJournal } from '../engine/run-journal.ts'
import { CliCommandError, CliUsageError } from './errors.ts'
import { openFlow, type Flow } from './flow-context.ts'
import type { CliContext } from './main.ts'

type Settings = {
  claimsUrl: string; githubUrl: string; actor: string; source: Repository & { repoPath: string }
  keyId: string; githubAuth: boolean
}
type Config = { schemaVersion: 1; projects: Record<string, Settings> }
type Receipt = Claim & { githubAssignees: string[] }
const configureFix = 'Review the project and run claims configure with the trusted endpoints and credential files.'
const conflictFix = 'Reconcile the registry holder and GitHub assignee before starting. Ask the holder to release or transfer the claim.'

function configError(): never {
  throw new CliCommandError('CLAIMS_CONFIG_INVALID', configureFix, { fix: configureFix })
}

function projectFor(flow: Flow, id: string) {
  if (!Object.hasOwn(flow.profile.projects, id)) throw new CliCommandError('PROJECT_UNKNOWN', 'Project is not registered', { fix: 'Run projects list' })
  identifier(id)
  const project = flow.profile.projects[id]
  if (project.mode !== 'team') throw new CliCommandError('CLAIMS_TEAM_REQUIRED', 'Claims require a Team project')
  return project
}

function trustedFile(flow: Flow, dir: 'keys' | 'config' | 'claims', name: string) {
  const root = flow.paths.stateDir
  const file = path.join(root, dir, name)
  try {
    assertSafePathNoSymlinks(file, root)
    for (let p = path.resolve(root); ; p = path.dirname(p)) {
      if (fs.existsSync(path.join(p, '.git'))) configError()
      if (p === path.dirname(p)) break
    }
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (st && (!st.isFile() || st.nlink !== 1 || (process.platform !== 'win32' && (st.mode & 0o077)))) configError()
  } catch { configError() }
  return file
}

function readConfig(file: string): Config {
  if (!fs.existsSync(file)) return { schemaVersion: 1, projects: {} }
  try {
    const config = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (config?.schemaVersion === 1 && config.projects && typeof config.projects === 'object' && !Array.isArray(config.projects)) return config
  } catch { /* Never expose parser diagnostics from private files. */ }
  configError()
}

function token(file: string): string {
  try {
    const st = fs.lstatSync(file)
    if (st.isFile() && st.size <= 4096) {
      const value = fs.readFileSync(file, 'utf8').trim()
      if (/^[\x21-\x7e]{1,1024}$/.test(value)) return value
    }
  } catch { /* File names and token values stay private. */ }
  throw new CliCommandError('CLAIMS_CREDENTIAL_INVALID', 'A credential file is unreadable or malformed', { fix: configureFix })
}

function registryEndpoint(input: string) {
  const url = URL.parse(input)
  if (!url || url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || url.username || url.password ||
      /[?#]/.test(url.href) || url.pathname !== '/') configError()
  return url.origin
}

function githubEndpoint(input: string, host: string) {
  const url = URL.parse(input)
  const apiHost = host === 'github.com' ? 'api.github.com' : host
  if (!url || url.username || url.password || /[?#]/.test(url.href) ||
      !((url.protocol === 'https:' && url.host === apiHost) ||
        (url.protocol === 'http:' && url.hostname === '127.0.0.1'))) configError()
  return url.href.replace(/\/$/, '')
}

function repoPath(value: string) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]+\/[a-zA-Z0-9_.-]+$/.test(value) || /^\.{1,2}$/.test(value.split('/')[1])) configError()
  return value
}

// GitHub routes use owner/name. The registry and source identity must instead
// use the immutable repository ID. Resolve the missing half only on confirmation.
async function resolveSource(source: Settings['source'], base: string, credential?: string) {
  if (!base || (source.repoId && source.repoPath)) return source
  try {
    const route = source.repoPath ? '/repos/' + source.repoPath : '/repositories/' + source.repoId
    const response = await fetch(base + route, {
      method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: credential ? { authorization: 'Bearer ' + credential } : {},
    })
    if (!response.ok) configError()
    const data = await response.json()
    if (typeof data?.id !== 'string' && !(Number.isSafeInteger(data?.id) && data.id > 0)) configError()
    const repo = repository({ host: source.host, repoId: String(data.id) })
    if (source.repoId && source.repoId !== repo.repoId) configError()
    return { ...repo, repoPath: repoPath(source.repoPath || data.full_name) }
  } catch {
    throw new CliCommandError('GITHUB_REPOSITORY_MISMATCH', 'Could not resolve the trusted GitHub repository', {
      fix: 'Check the GitHub endpoint, repository ID and --repo-path owner/name.',
    })
  }
}

async function configure(ctx: CliContext, flow: Flow, projectId: string) {
  const bound = projectFor(flow, projectId).repository
  const host = ctx.value('host', { def: bound?.host ?? '' }).toLowerCase()
  const supplied = ctx.value('repo-id', { def: bound?.repoId ?? '' })
  if (!host || !supplied) throw new CliCommandError('USAGE', 'Supply --repo-id owner/name --host github.com or bind a repository in the profile')
  const name = supplied.includes('/') ? supplied : ''
  const boundPath = bound && 'repoPath' in bound && typeof bound.repoPath === 'string' ? bound.repoPath : ''
  const route = ctx.value('repo-path', { def: name || (bound?.repoId.includes('/') ? bound.repoId : boundPath) })
  const id = name ? (bound && !bound.repoId.includes('/') ? bound.repoId : '') : supplied
  const canonical = repository({ host, repoId: id || 'pending' })
  if ((name && name !== route) || (bound && (bound.host.toLowerCase() !== host ||
      bound.repoId.toLowerCase() !== (bound.repoId.includes('/') ? route.toLowerCase() : canonical.repoId)))) configError()
  const source = { host: canonical.host, repoId: id ? canonical.repoId : '', repoPath: route ? repoPath(route) : '' }
  const claimsUrl = registryEndpoint(ctx.value('claims-url', { required: true }))
  const githubUrl = ctx.has('github-url') ? githubEndpoint(ctx.value('github-url', { required: true }), source.host) : ''
  const actor = ctx.value('actor', { required: true })
  identifier(actor)
  const key = token(ctx.value('token-file', { required: true }))
  const githubKey = ctx.has('github-token-file') ? token(ctx.value('github-token-file', { required: true })) : undefined
  const file = trustedFile(flow, 'config', 'collab.json')
  const save = ctx.flag('yes') && !ctx.flag('dry-run')
  const summary = { projectId, actor, claimsUrl, githubUrl, source, installationAlias: flow.profile.installationId }
  if (save) summary.source = await resolveSource(source, githubUrl, githubKey)
  // Do not echo credentials accidentally supplied as a label or returned by a server.
  for (const value of [projectId, actor, claimsUrl, githubUrl, ...Object.values(summary.source)]) {
    if (value === key || value === githubKey || (key.length >= 8 && value.includes(key)) ||
        (githubKey && githubKey.length >= 8 && value.includes(githubKey))) configError()
  }
  if (save) {
    const config = readConfig(file)
    const previous = Object.hasOwn(config.projects, projectId) ? config.projects[projectId] : undefined
    // A fresh pair of files prevents a partial update from sending new credentials to an old endpoint.
    const keyId = randomUUID()
    const keyFile = trustedFile(flow, 'keys', keyId + '.claims')
    const githubFile = trustedFile(flow, 'keys', keyId + '.github')
    restrictDir(flow.paths.stateDir)
    restrictDir(flow.paths.configDir)
    restrictDir(path.dirname(keyFile))
    try {
      atomicReplace(keyFile, key, false)
      if (githubKey) atomicReplace(githubFile, githubKey, false)
      config.projects[projectId] = { claimsUrl, githubUrl, actor, source: summary.source, keyId, githubAuth: !!githubKey }
      atomicReplace(file, JSON.stringify(config, null, 2) + '\n', false)
    } catch {
      fs.rmSync(keyFile, { force: true })
      fs.rmSync(githubFile, { force: true })
      configError()
    }
    if (previous && /^[a-f0-9-]{36}$/.test(previous.keyId)) {
      for (const suffix of ['.claims', '.github']) fs.rmSync(trustedFile(flow, 'keys', previous.keyId + suffix), { force: true })
    }
  }
  return ctx.report({ ...summary, changed: save, dryRun: !save }, () => [
    `${save ? 'Saved' : 'Pending'} claims configuration for ${projectId} · ${actor} · ${summary.installationAlias}`,
    `${host}/${summary.source.repoPath || summary.source.repoId} · registry ${claimsUrl} · GitHub ${githubUrl || 'disabled until --github-url is set'}`,
    ...(save ? [] : ['Rerun with --yes to save.']),
  ].join('\n'))
}

function connect(flow: Flow, projectId: string, issueNumber: number) {
  const project = projectFor(flow, projectId)
  const { projects } = readConfig(trustedFile(flow, 'config', 'collab.json'))
  if (!Object.hasOwn(projects, projectId)) throw new CliCommandError('CLAIMS_NOT_CONFIGURED', configureFix, { fix: configureFix })
  const settings = projects[projectId]
  if (!settings || !/^[a-f0-9-]{36}$/.test(settings.keyId) || !settings.source) configError()
  const { actor, source, keyId } = settings
  identifier(actor)
  const bound = project.repository
  if (bound && (bound.host.toLowerCase() !== source.host ||
      bound.repoId.toLowerCase() !== (bound.repoId.includes('/') ? source.repoPath.toLowerCase() : source.repoId))) configError()
  if (!source.repoId) throw new CliCommandError('GITHUB_NOT_CONFIGURED', 'Resolve the repository with claims configure --github-url', { fix: configureFix })
  const issueKey = issueKeyOf({ host: source.host, repoId: source.repoId, number: issueNumber })
  const file = trustedFile(flow, 'claims', `${projectId}-${issueNumber}.json`)
  const key = token(trustedFile(flow, 'keys', keyId + '.claims'))
  const githubKey = settings.githubAuth ? token(trustedFile(flow, 'keys', keyId + '.github')) : undefined
  const client = createClaimsClient({ projectId, url: registryEndpoint(settings.claimsUrl), token: key })
  const installationAlias = flow.profile.installationId
  function safe(s: string) {
    const value = s.replaceAll(key, '[redacted]')
    return githubKey ? value.replaceAll(githubKey, '[redacted]') : value
  }
  const github = {
    async getIssue() {
      if (!settings.githubUrl) throw new CliCommandError('GITHUB_NOT_CONFIGURED', 'GitHub reads require an explicit --github-url', { fix: configureFix })
      try {
        const api = createGitHubApi({ source, baseUrl: githubEndpoint(settings.githubUrl, source.host), token: githubKey })
        return await api.getIssue(issueKey)
      } catch {
        throw new CliCommandError('GITHUB_READ_FAILED', 'Cannot verify the repository and issue', { fix: 'Check the GitHub binding, issue number and read permission.' })
      }
    },
  }
  function receipt(): Receipt | null {
    if (!fs.existsSync(file)) return null
    try { return JSON.parse(fs.readFileSync(file, 'utf8')) } catch { throw new CliCommandError('CLAIM_MISMATCH', 'Unreadable claim receipt', { fix: conflictFix }) }
  }
  function conflict(code: string, holder: string | null, assignees: string[], state?: string): never {
    const claimHolder = holder ? safe(holder) : null
    const githubAssignees = assignees.map(safe)
    throw new CliCommandError(code, `Registry holder ${claimHolder ?? 'none'}, GitHub ${state ? state + ' ' : ''}assignees ${JSON.stringify(githubAssignees)}. ${conflictFix}`,
      { claimHolder, githubAssignees, githubState: state, fix: conflictFix })
  }
  const backgroundHttp = { endpoint: settings.claimsUrl, token: key, projectId }
  return { backgroundHttp, actor, client, issueKey, github, file, receipt, conflict, safe, projectId, installationAlias, baseSha: project.baseSha }
}
type Session = ReturnType<typeof connect>

// The registry call stays outside the lock. Every writer compares its generation
// against the receipt that actually exists at publication time.
// The receipt is guarded by a genuine SQLite write transaction (BEGIN IMMEDIATE) that stays open
// across the whole read -> compute -> atomic replace section. The OS-level SQLite lock is released
// on COMMIT/ROLLBACK or when the process dies, so a paused writer can never be overtaken after a
// TTL and no stale row can outlive its owner (atomic on Windows and POSIX).
const RECEIPT_LOCK_DEADLINE_MS = 3000

function isSqliteBusy(error: unknown) {
  const e = error as { errcode?: number; code?: string; message?: string }
  return e?.errcode === 5 || e?.errcode === 6 || /database (table )?is locked|SQLITE_BUSY|SQLITE_LOCKED/i.test(String(e?.message))
}

function beginReceiptTransaction(db: DatabaseSync, timeoutMs: number) {
  const deadline = performance.now() + timeoutMs
  const pause = new Int32Array(new SharedArrayBuffer(4))
  for (;;) {
    try { db.exec('BEGIN IMMEDIATE'); return }
    catch (error) {
      if (!isSqliteBusy(error)) throw error
      const left = deadline - performance.now()
      if (left <= 0) throw new CliCommandError('CLAIMS_UNAVAILABLE', 'The claim receipt is locked by another process', { fix: 'Retry the same request.' })
      Atomics.wait(pause, 0, 0, Math.max(1, Math.min(15, Math.floor(left))))
    }
  }
}

// The registry call stays outside the lock. Every writer compares its generation
// against the receipt that actually exists at publication time.
function updateReceipt(s: Session, next: (current: Receipt | null) => Receipt) {
  const db = new DatabaseSync(s.file + '.lock.db')
  let open = false
  try {
    db.exec('PRAGMA busy_timeout = 0')
    beginReceiptTransaction(db, RECEIPT_LOCK_DEADLINE_MS)
    open = true
    const saved = s.receipt()
    const value = next(saved)
    if (saved && saved.claimId === value.claimId && saved.leaseExpiresAt > value.leaseExpiresAt)
      value.leaseExpiresAt = saved.leaseExpiresAt
    atomicReplace(s.file, JSON.stringify(value, null, 2) + '\n', false)
    db.exec('COMMIT')
    open = false
  } catch (error) {
    if (open) { try { db.exec('ROLLBACK') } catch { /* The original failure is the useful one. */ } }
    throw error
  } finally { try { db.close() } catch { /* Closing also drops any lock. */ } }
}

function replaceActive(s: Session, receipt: Receipt, next: Claim) {
  updateReceipt(s, saved => {
    if (!saved || saved.state !== 'active' ||
        [saved, next].some(c => c.claimId !== receipt.claimId || c.fencingToken !== receipt.fencingToken))
      throw new ClaimError('STALE_FENCING_TOKEN')
    return { ...saved, ...next }
  })
}

function failure(error: unknown): never {
  if (error instanceof CliCommandError || error instanceof CliUsageError) throw error
  if (error instanceof ClaimError && ['CLAIM_MISMATCH', 'FOREIGN_PROJECT', 'INVALID_REQUEST', 'UNAUTHORIZED', 'STALE_FENCING_TOKEN',
    'REQUEST_ID_REUSED', 'NOT_RECOVERABLE', 'REGISTRY_UNAVAILABLE', 'INVALID_RESPONSE'].includes(error.code)) {
    const fix = error.code === 'STALE_FENCING_TOKEN' ? conflictFix : configureFix
    throw new CliCommandError(error.code, `Claims operation refused (${error.code}). ${fix}`, { fix })
  }
  throw new CliCommandError('CLAIMS_UNAVAILABLE', 'Cannot confirm the claims operation', { fix: 'Check the registry and private state, then retry the same request.' })
}

async function guard(s: Session, status: boolean) {
  const receipt = s.receipt()
  if (!receipt || receipt.projectId !== s.projectId || receipt.installationAlias !== s.installationAlias || receipt.baseSha !== s.baseSha) {
    const issue = await s.github.getIssue()
    const current = await s.client.current(s.issueKey)
    return s.conflict('CLAIM_MISMATCH', current?.actor ?? null, issue.assignees, issue.state)
  }
  function stop(e: unknown): never {
    if (e instanceof StartGuardError) {
      // A fresh status call has no in-memory guard. Compare against the last
      // recorded assignment to distinguish a subsequent change from an initial mismatch.
      const changed = status && receipt?.githubAssignees?.length === 1 &&
        receipt.githubAssignees[0].toLowerCase() === s.actor.toLowerCase() &&
        (e.githubAssignees.length !== 1 || e.githubAssignees[0].toLowerCase() !== s.actor.toLowerCase())
      s.conflict(changed ? 'ASSIGNEE_CHANGED' : e.code, e.claimHolder, e.githubAssignees)
    }
    failure(e)
  }
  try {
    function saveRenewal(renewed: Claim) {
      if (renewed.state !== 'active') throw new ClaimError('STALE_FENCING_TOKEN')
      replaceActive(s, receipt!, renewed)
    }
    const checked = await checkBeforeStart({
      backgroundHttp: { ...s.backgroundHttp, ...proofOf(receipt), installationAlias: receipt.installationAlias, runId: receipt.runId },
      onRenewed: saveRenewal,
      github: s.github, claims: s.client.confirmed(receipt), issueKey: s.issueKey, actor: s.actor,
      onFailure: stop,
      async renew() {
        const renewed = await s.client.renew(proofOf(receipt))
        saveRenewal(renewed)
        return { ...renewed, expiresAt: new Date(renewed.leaseExpiresAt).toISOString() }
      },
    })
    return checked
  } catch (e) { stop(e) }
}

export async function verifyClaimBeforeStart(_ctx: CliContext | undefined, flow: Flow, projectId: string, issueNumber: number) {
  try {
    const checked = await guard(connect(flow, projectId, issueNumber), false)
    return { ok: true as const, ...checked }
  } catch (e) { failure(e) }
}

function markerFile(flow: Flow, claimId: string) {
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(claimId)) configError()
  const file = path.join(flow.paths.stateDir, 'claims', 'runs', claimId + '.json')
  try { assertSafePathNoSymlinks(file, flow.paths.stateDir) } catch { configError() }
  return file
}

function bindingCode(binding: RunClaim) { return 'sha256:' + sha256Hex(canonicalJson(binding)) }

/** Publish a complete marker exclusively. A competing CLI can immediately read the winning run ID. */
export async function bindRunClaim(flow: Flow, journal: RunJournal, runDir: string, projectId: string, issueNumber: number) {
  const checked = await verifyClaimBeforeStart(undefined, flow, projectId, issueNumber)
  const runId = path.basename(runDir)
  const binding = runClaim(checked.claim, runId)
  const marker = markerFile(flow, binding.claimId)
  const file = path.join(runDir, 'claim.json')
  const data = JSON.stringify(binding, null, 2) + '\n'
  try {
    assertSafePathNoSymlinks(file, flow.paths.stateDir)
    restrictDir(runDir)
    restrictDir(path.dirname(marker))
    // A hard link publishes a fully written file without replacing an existing reservation.
    const tmp = marker + '.' + runId + '.tmp'
    fs.writeFileSync(tmp, data, { flag: 'wx', mode: 0o600, flush: true })
    try { fs.linkSync(tmp, marker) }
    catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e
      // The winner may still have the temporary name linked to this inode.
      if (!fs.lstatSync(marker).isFile()) configError()
      const previous = JSON.parse(fs.readFileSync(marker, 'utf8'))
      if (!/^local-[a-f0-9]{24}$/.test(previous?.runId)) configError()
      throw new CliCommandError('CLAIM_RUN_EXISTS', `This claim already belongs to run ${previous.runId}`, {
        runId: previous.runId, fix: `Check that run with status or resume it with start --resume ${previous.runId}.`,
      })
    } finally { fs.unlinkSync(tmp) }
    atomicReplace(file, data, false)
  } catch (e) { failure(e) }
  const { issueKey, issueId, claimId, revision, actor, fencingToken } = binding
  journal.append({ runId, stage: 'claim-bound', outcome: 'ok', idempotencyKey: 'claim-bound', code: bindingCode(binding), metrics: {
    githubHost: issueKey.host, githubRepoId: issueKey.repoId, githubIssueNumber: issueKey.number, githubIssueId: issueId,
    claimId, claimRevision: revision, claimActor: actor, fencingGeneration: fencingToken,
  } })
  journal.setRun(runId, { sourceId: binding.githubSourceId })
  return { ...checked, binding }
}

export async function checkRunClaim(flow: Flow, journal: RunJournal, runDir: string) {
  const runId = path.basename(runDir)
  const file = path.join(runDir, 'claim.json')
  const run = journal.getRun(runId)
  const event = journal.events({ runId }).find(e => e.stage === 'claim-bound')
  const mismatch = () => new CliCommandError('CLAIM_MISMATCH', `Cannot confirm the original claim for run ${runId}`, {
    fix: 'Check the original receipt and claim status. A replacement lease requires a new run.',
  })
  let binding: RunClaim
  try {
    assertSafePathNoSymlinks(file, flow.paths.stateDir)
    if (!run) throw mismatch()
    if (!event && !run.sourceId?.startsWith('github:') && !fs.existsSync(file)) return undefined
    binding = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (!event || run.status === 'blocked' || binding.runId !== runId || binding.projectId !== run.projectId ||
        binding.baseSha !== run.baseSha || binding.githubSourceId !== run.sourceId || bindingCode(binding) !== event.code ||
        canonicalJson(binding) !== canonicalJson(JSON.parse(fs.readFileSync(markerFile(flow, binding.claimId), 'utf8'))))
      throw mismatch()
  } catch { throw mismatch() }
  const checked = await verifyClaimBeforeStart(undefined, flow, binding.projectId, binding.issueKey.number)
  if (canonicalJson(runClaim(checked.claim, runId)) !== canonicalJson(binding)) throw mismatch()
  return { ...checked, binding }
}

function report(ctx: CliContext, s: Session, claim: Claim, issue?: GitHubIssue) {
  const claimHolder = s.safe(claim.actor)
  const githubAssignees = issue?.assignees.map(s.safe)
  const data = {
    projectId: s.projectId, issue: s.issueKey.number, claimHolder, githubAssignees, githubState: issue?.state,
    claimId: s.safe(claim.claimId), runId: s.safe(claim.runId), state: s.safe(claim.state), leaseExpiresAt: Number(claim.leaseExpiresAt),
    baseSha: s.safe(claim.baseSha), revision: s.safe(claim.revision), sourceId: s.safe(claim.sourceId), installationAlias: s.safe(claim.installationAlias),
  }
  return ctx.report(data, () => [
    `OK · ${s.projectId} #${s.issueKey.number} · ${data.state} · registry holder ${claimHolder} · run ${data.runId}`,
    ...(issue ? [`GitHub ${issue.state} · assignees ${JSON.stringify(githubAssignees)}`] : []),
  ].join('\n'))
}

async function acquire(ctx: CliContext, s: Session, op: 'claim' | 'recover') {
  const issue = await s.github.getIssue()
  const { installationAlias, actor, issueKey, baseSha, client } = s
  const binding = { installationAlias, actor, issueKey, baseSha, issueId: issue.issueId, revision: issue.revision }
  let runId = ctx.value('run-id')
  if (!runId) {
    // A lost response must replay the same request, even without a local receipt.
    // After another expiry a new recovery needs a distinct request ID.
    const previous = op === 'recover' ? s.receipt() : null
    if (previous && previous.actor === actor && previous.runId.startsWith('recover-') &&
        (await client.current(issueKey))?.claimId === previous.claimId) runId = previous.runId
    else runId = op + '-' + sha256Hex(canonicalJson({ ...binding, previous: previous?.claimId ?? null }))
  }
  identifier(runId)
  const requestId = sha256Hex(canonicalJson({ op, ...binding, runId }))
  // A transfer back to a prior holder can coexist with their terminal original request.
  // Pick up only the appointment for this installation, without extending its lease.
  const current = op === 'claim' ? await client.current(issueKey) : null
  let claim: Claim
  if (current && current.state === 'active' && current.installationAlias === installationAlias && current.actor === actor &&
      canonicalJson(current.issueKey) === canonicalJson(issueKey) && current.issueId === issue.issueId &&
      current.runId.startsWith('transfer-') && (!ctx.has('run-id') || current.runId === runId) &&
      current.sourceId === issue.sourceId && current.revision === issue.revision && current.baseSha === baseSha) {
    claim = current
  } else {
    try { claim = await client[op]({ ...binding, runId, requestId }) }
    catch (e) {
      if (!(e instanceof ClaimError) || e.code !== 'CLAIM_CONFLICT') throw e
      return s.conflict(e.code, e.holder ?? null, issue.assignees, issue.state)
    }
  }
  if (claim.state !== 'active') {
    const fix = claim.state === 'expired' ? 'Run claims recover after lease expiry.' : 'Use a new --run-id for a new claim.'
    throw new CliCommandError('CLAIM_MISMATCH', 'This request already ended. ' + fix, { fix })
  }
  // Replaying a request after reassignment must not erase evidence of the change.
  updateReceipt(s, previous => {
    if (previous && (previous.fencingToken > claim.fencingToken ||
        (previous.fencingToken === claim.fencingToken && (previous.claimId !== claim.claimId || previous.state !== 'active'))))
      throw new ClaimError('STALE_FENCING_TOKEN')
    return { ...claim, githubAssignees: previous?.claimId === claim.claimId ? previous.githubAssignees : issue.assignees.map(s.safe) }
  })
  return report(ctx, s, claim, issue)
}

async function change(ctx: CliContext, s: Session, op: 'renew' | 'release' | 'cancel' | 'transfer') {
  const receipt = s.receipt()
  if (!receipt || receipt.projectId !== s.projectId || receipt.actor !== s.actor || receipt.installationAlias !== s.installationAlias ||
      receipt.state !== 'active' || canonicalJson(receipt.issueKey) !== canonicalJson(s.issueKey))
    throw new CliCommandError('CLAIM_MISMATCH', 'No matching active receipt on this installation', { fix: conflictFix })
  const proof = proofOf(receipt)
  let result: Claim
  if (op === 'transfer') {
    const toActor = ctx.value('to', { required: true })
    const toInstallationAlias = ctx.value('to-alias', { required: true })
    identifier(toActor)
    identifier(toInstallationAlias)
    if (s.safe(toActor) !== toActor || s.safe(toInstallationAlias) !== toInstallationAlias) configError()
    if (!ctx.flag('yes') || ctx.flag('dry-run'))
      return ctx.report({ dryRun: true, changed: false, toActor, toInstallationAlias }, () =>
        `Would transfer #${s.issueKey.number} to ${toActor} (${toInstallationAlias}). Rerun with --yes to confirm.`)
    result = await s.client.transfer({ ...proof, toActor, toInstallationAlias, runId: 'transfer-' + randomUUID() })
  } else result = await s.client[op](proof)
  // Never save the recipient's authority as the sender's local proof.
  if (op === 'renew' && result.state !== 'active') throw new ClaimError('STALE_FENCING_TOKEN')
  replaceActive(s, receipt, op === 'transfer' ? { ...receipt, state: 'transferred' } : result)
  return report(ctx, s, result)
}

async function keepAlive(ctx: CliContext, s: Session) {
  const duration = ctx.value('max-duration-ms', { def: '2147483647' })
  if (!/^[1-9]\d*$/.test(duration) || Number(duration) > 2_147_483_647)
    throw new CliCommandError('USAGE', '--max-duration-ms must be between 1 and 2147483647')
  const checked = await guard(s, true)
  const keeper = checked.keepAlive()
  const { promise, resolve } = Promise.withResolvers<void>()
  const finish = () => resolve()
  // Only this foreground command should hold the process open.
  const timer = setTimeout(finish, Number(duration))
  process.on('SIGINT', finish)
  process.on('SIGTERM', finish)
  keeper.signal.addEventListener('abort', finish)
  try {
    await keeper.renewNow()
    await promise
  } finally {
    clearTimeout(timer)
    await keeper.stop()
    keeper.signal.removeEventListener('abort', finish)
    process.off('SIGINT', finish)
    process.off('SIGTERM', finish)
  }
  keeper.assertAlive()
  const renewals = keeper.renewCount()
  return ctx.report({ projectId: s.projectId, issue: s.issueKey.number, renewals }, () =>
    `Stopped keeping #${s.issueKey.number} alive after ${renewals} renewals.`)
}

export async function claims(ctx: CliContext): Promise<number> {
  const sub = ctx.args.positionals[0]
  if (sub === 'ci-verify') {
    const result = verifyCI({
      repo: ctx.value('repo', { required: true }), sha: ctx.value('sha', { required: true }),
      trustedPolicy: ctx.value('trusted-policy', { required: true }), report: ctx.value('report', { required: true }),
    })
    const ok = result.verdict === 'pass'
    ctx.report({ ok, ...result }, () => [`CI ${result.verdict} · ${result.sha}`, ...result.reasons].join('\n'))
    return ok ? 0 : 1
  }
  if (!['configure', 'claim', 'recover', 'status', 'renew', 'keep-alive', 'release', 'cancel', 'transfer'].includes(sub))
    throw new CliCommandError('USAGE', 'claims configure | claim | recover | status | renew | keep-alive [--max-duration-ms N] | release | cancel | transfer | ci-verify')
  const flow = openFlow(ctx)
  const projectId = ctx.value('project', { required: true })
  try {
    if (sub === 'configure') return await configure(ctx, flow, projectId)
    const number = ctx.value('issue', { required: true })
    if (!/^[1-9]\d*$/.test(number) || !Number.isSafeInteger(Number(number))) throw new CliCommandError('USAGE', '--issue must be a positive integer')
    const s = connect(flow, projectId, Number(number))
    if (sub === 'keep-alive') return await keepAlive(ctx, s)
    if (sub === 'status') {
      const { issue, claim } = await guard(s, true)
      return report(ctx, s, claim, issue)
    }
    if (sub === 'claim' || sub === 'recover') {
      restrictDir(path.dirname(s.file))
      return await acquire(ctx, s, sub)
    }
    if (sub === 'renew' || sub === 'release' || sub === 'cancel' || sub === 'transfer') return await change(ctx, s, sub)
    throw new CliCommandError('USAGE', 'Unknown claims operation')
  } catch (e) { failure(e) }
}
