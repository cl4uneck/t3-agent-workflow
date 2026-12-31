import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import type { CliContext } from '../cli/main.ts'
import { buildFlowManifest, releaseKeyId, RUNTIME_DIRS, RUNTIME_FILES, signFlowManifest } from '../engine/flow-manifest.ts'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { Worker } from 'node:worker_threads'
import { dispatch } from '../collab/dispatch.ts'
import { buildLocalProject, CSV_SUITE, ensureTutorialRepo, tutorialProjectAnswers, tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { newInstallationId, profilePaths, saveProfile } from '../engine/profile.ts'
import { pinTeamRules } from '../engine/team-rules.ts'
import { canonicalJson } from '../engine/canonical.ts'
import { importIssues } from '../collab/cutover.ts'

const member = { role: 'member', slots: 1 }
const policy = {
  project: 'fixture', repo: 'example/synthetic', maxActive: 2, ttlMs: 100,
  users: { alice: member, bob: member, charlie: member, admin: { role: 'admin', slots: 0 },
    human: { role: 'human', slots: 0 }, ci: { role: 'evidence', slots: 0 } },
  checks: ['lint', 'unit'],
}
const task = (i: number, extra = {}) => ({
  id: 'T' + i, number: i, issueId: String(10000 + i), priority: 10 - i, depends: [], zones: ['zone-' + i],
  extraChecks: [], status: 'ready', ...extra,
})
const id = 'T1', owned = { id, fence: 1 }, sha = 'a'.repeat(40), baseSha = 'b'.repeat(40), newer = 'c'.repeat(40)
const start = { ...owned, baseSha, branch: 'task/one' }
const activate = { legacyStopped: true }
function fixture(t: TestContext, tasks = [task(1)], initial = true) {
  const dir = mkdtempSync(join(tmpdir(), 'dispatch fixture '))
  const file = join(dir, 'queue.db')
  let db = new DatabaseSync(file, { timeout: 5000 })
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }) })
  let now = 1000
  const call = (actor: string, op: string, fields = {}) => dispatch(db, policy, actor, { op, ...fields }, now)
  call('admin', 'migrate', { tasks })
  if (initial) call('admin', 'activate', activate)
  return {
    call, file, get db() { return db }, tick(ms: number) { now += ms },
    reopen() { db.close(); db = new DatabaseSync(file, { timeout: 5000 }) },
    events() { return db.prepare('SELECT op FROM dispatch_events ORDER BY seq').all().map(row => row.op) },
  }
}

test('start after resolve and next requires both the pre-cutover PR and accepted Team base', async t => {
  const root = mkdtempSync(join(tmpdir(), 'flow start '))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 3 }))
  const release = join(root, 'release'), profile = join(root, 'profile'), worktree = join(root, 'task')
  for (const rel of [...RUNTIME_DIRS, ...RUNTIME_FILES])
    cpSync(join(import.meta.dirname, '..', rel), join(release, rel), { recursive: true })
  const save = (path: string, data: unknown) => writeFileSync(path, JSON.stringify(data), { mode: 0o600 })
  const {privateKey, publicKey} = generateKeyPairSync('ed25519')
  const pem = publicKey.export({type:'spki', format:'pem'}).toString()
  const engine = join(release, 'engine/flow-manifest.ts')
  const keys = JSON.stringify({[releaseKeyId(pem)]:pem})
  writeFileSync(engine, readFileSync(engine,'utf8').replace(/\/\/ BEGIN PINNED_RELEASE_KEYS[\s\S]*?\/\/ END PINNED_RELEASE_KEYS/,
    'export const PINNED_RELEASE_KEYS = Object.freeze(' + keys + ')'))
  const manifest = buildFlowManifest(release, sha)
  const bytes = Buffer.from(JSON.stringify(manifest))
  writeFileSync(join(release,'flow-manifest.json'), bytes)
  writeFileSync(join(release,'flow-manifest.sig'), JSON.stringify(signFlowManifest(bytes,
    privateKey.export({type:'pkcs8',format:'pem'}).toString())))
  const { coordinate } = await import(pathToFileURL(join(release, 'cli/coordinate.ts')).href)
  const {version} = manifest, project = 'csv-demo'
  const team = tutorialTeamDeclaration(version)
  const bound = ensureTutorialRepo(join(root, 'target'), release, {team})
  const repo = bound.repo
  const local = buildLocalProject({...tutorialProjectAnswers('team'), id:project, repo, sha:bound.sha})
  const git = (cwd: string, ...args: string[]) => execFileSync('git', ['-c', 'user.name=Fixture',
    '-c', 'user.email=fixture@example.invalid', ...args], { cwd, encoding: 'utf8' }).trim()
  git(repo, 'config', 'core.autocrlf', 'false')
  git(repo, 'worktree', 'add', '-q', '-b', 'task/1-pr', worktree, 'HEAD')
  // Construct a fork and synchronized head in the disposable tutorial repository.
  const tree = git(repo, 'rev-parse', 'HEAD^{tree}')
  const revision = (message: string, ...parents: string[]) =>
    git(repo, 'commit-tree', tree, ...parents.flatMap(parent => ['-p', parent]), '-m', message)
  const submitted = revision('Submitted PR', 'HEAD')
  git(worktree, 'reset', '--soft', submitted)
  local.baseSha = revision('Team cutover', 'HEAD')
  git(repo, 'reset', '--soft', local.baseSha)
  const paths = profilePaths(profile)
  const now = new Date().toISOString()
  const {hash} = pinTeamRules(paths.teamDir, project, team)
  local.team = {rulesHash:hash, acceptedAt:now, acceptedFromSha:bound.sha, flowVersion:team.flowVersion}
  saveProfile(profile, {schemaVersion:1, kind:'t3-flow-profile', installationId:newInstallationId(),
    createdAt:now, updatedAt:now, setupMethod:'manual', flow:{version, sourceSha:sha},
    paths:{stateDir:paths.stateDir, t3Home:paths.t3Home, installRoot:paths.installRoot},
    projects:{[project]:local}, testSuites:{csv:CSV_SUITE}, t3:{}, modelCatalog:[]})

  const { call } = fixture(t, [task(1, { status: 'blocked', pr: 7, sha: submitted })])
  assert.equal(call('admin', 'resolve', { id, proof: 'confirmed' }).task.status, 'ready')
  const claimed = call('alice', 'next').task
  assert.equal(claimed.status, 'working')
  const input = join(root, 'input.json'), tokenFile = join(root, 'credential')
  save(input, { id, fence: claimed.fence })
  writeFileSync(tokenFile, randomBytes(32).toString('hex'), { mode: 0o600 })
  save(join(profile, 'coordinator.json'), { endpoint: 'http://127.0.0.1', tokenFile })
  t.mock.method(globalThis, 'fetch', async (_url: URL, init: RequestInit) => {
    const { op, ...fields } = JSON.parse(String(init.body)).request
    return Response.json(call('alice', op, fields))
  })
  const args: Record<string, string> = { profile, project, input, worktree, op: 'start' }
  const attempt = async () => {
    let error: string | undefined
    const status = await coordinate({
      repoRoot: release, value: key => args[key], has: key => key in args,
      error: code => { error = code; return 1 }, report: () => 0,
    } as CliContext)
    return error ?? status
  }
  assert.equal(await attempt(), 'COORDINATOR_ERROR') // The old PR alone lacks the accepted base.
  git(worktree, 'switch', '-qc', 'task/1-sibling', local.baseSha)
  assert.equal(await attempt(), 'STALE_SHA')
  git(worktree, 'switch', '-q', 'task/1-pr')
  git(worktree, 'reset', '--soft', revision('Synchronize Team base', submitted, local.baseSha))
  assert.equal(await attempt(), 0)
  const [started] = call('alice', 'list').tasks
  assert.equal(started.sha, submitted)
  assert.equal(started.baseSha, git(worktree, 'rev-parse', 'HEAD'))
  git(worktree, 'reset', '--soft', revision('New commit after binding', started.baseSha))
  save(input, { id, fence: claimed.fence, sha: git(worktree, 'rev-parse', 'HEAD'), pr: 7 })
  args.op = 'submit'
  assert.equal(await attempt(), 0)
  assert.equal(call('alice', 'list').tasks[0].sha, git(worktree, 'rev-parse', 'HEAD'))
})

test('frozen cutover, handoff and replay preserve immutable imports and local progress across restarts', t => {
  const tasks = [task(1, { status: 'working', owner: 'legacy', history: ['old'], checkpoint: 'draft' })]
  const { call, reopen, events } = fixture(t, tasks, false)
  assert.throws(() => call('alice', 'next'), /PAUSED/)
  assert.throws(() => call('alice', 'activate', activate), /FORBIDDEN/)
  assert.throws(() => call('admin', 'activate'), /LEGACY_NOT_STOPPED/)
  assert.throws(() => call('admin', 'activate', activate), /HANDOFF_REQUIRED/)
  assert.throws(() => call('bob', 'transfer', { id, fence: 0, to: 'bob' }), /FORBIDDEN/)
  const a = call('admin', 'transfer', { id, fence: 0, to: 'alice' }).task
  assert.equal(a.fence, 1)
  assert.equal(a.checkpoint, 'draft')
  assert.equal(a.history[0], 'old')
  assert.throws(() => call('alice', 'start', start), /PAUSED/)
  call('admin', 'activate', activate)
  call('alice', 'checkpoint', { ...owned, checkpoint: 'updated' })
  assert.equal(call('admin', 'migrate', { tasks }).imported, 0)
  reopen()
  assert.equal(call('alice', 'resume', { id }).task.checkpoint, 'updated')
  assert.deepEqual(events(), ['migrate', 'transfer', 'activate', 'checkpoint'])
  assert.throws(() => call('admin', 'migrate', { tasks: [task(2), task(1)] }), /IMPORT_CONFLICT/)
  assert.equal(call('alice', 'list').tasks.length, 1)
  assert.throws(() => call('admin', 'migrate', { tasks: [task(2, { status: 'review' })] }), /PAUSE_REQUIRED/)
  assert.equal(call('admin', 'migrate', { tasks: [task(2)] }).imported, 1)
  call('admin', 'pause')
  assert.throws(() => call('alice', 'renew', owned), /PAUSED/)
})

const defer = { id, fence: 0, to: 'alice', proof: 'confirmed by existing owner' }

type Call = ReturnType<typeof fixture>['call']
const review = { id, sha, verdict: 'approve' }
const evidence = { id, sha, pr: 5, checks: policy.checks, merged: false }

function complete(call: Call, id: string, pr: number, fence: number) {
  const proof = { ...evidence, id, pr }
  assert.equal(call('bob', 'review', { ...review, id }).task.expiresAt, 0)
  assert.equal(call('ci', 'evidence', proof).task.status, 'human')
  assert.equal(call('human', 'approve', { id, sha }).task.status, 'review')
  call('ci', 'evidence', { ...proof, merged: true })
  const done = call('alice', 'finish', { id, fence }).task
  assert.equal(done.status, 'done')
  assert.equal(done.expiresAt, 0)
  assert.equal(done.recipient, undefined)
}

test('imported review cannot be approved or finished until its dependency is done', t => {
  const { call } = fixture(t, [
    task(1, { status: 'review', owner: 'alice', sha, pr: 5, depends: ['T2'] }),
    task(2, { status: 'blocked', humanOnly: true }),
  ], false)
  call('admin', 'defer-handoff', defer)
  call('admin', 'activate', activate)
  call('bob', 'review', review)
  call('ci', 'evidence', evidence)
  assert.throws(() => call('human', 'approve', { id, sha }), /BLOCKED/)
  assert.throws(() => call('alice', 'finish', { id, fence: 0 }), /BLOCKED/)
  assert.equal(call('human', 'resolve', { id: 'T2', proof: 'confirmed' }).task.status, 'done')
  call('human', 'approve', { id, sha })
  call('ci', 'evidence', { ...evidence, merged: true })
  assert.equal(call('alice', 'finish', { id, fence: 0 }).task.status, 'done')
})

test('paused admin restores an ownerless 1.6.0 review without taking a working slot', t => {
  const { call, file } = fixture(t, [task(1), task(2)])
  call('charlie', 'next')
  call('charlie', 'start', start)
  call('charlie', 'submit', { ...owned, sha, pr: 5 })
  const legacy = new DatabaseSync(file)
  legacy.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.owner',NULL) WHERE id='T1'")
  legacy.close()
  assert.throws(() => call('bob', 'review', { ...review, verdict: 'changes' }), /RECONCILE_OWNER/)
  assert.throws(() => call('ci', 'evidence', evidence), /RECONCILE_OWNER/)
  assert.throws(() => call('human', 'approve', { id, sha }), /RECONCILE_OWNER/)
  call('alice', 'next', { id: 'T2' })
  call('admin', 'pause')
  const recovery = { ...owned, to: 'alice' }
  assert.throws(() => call('alice', 'transfer', recovery), /FORBIDDEN/)
  assert.throws(() => call('admin', 'transfer', { ...recovery, fence: 0 }), /STALE_FENCE/)
  assert.throws(() => call('admin', 'transfer', { ...recovery, to: 'human' }), /INVALID_MEMBER/)
  const restored = call('admin', 'transfer', recovery).task
  assert.equal(restored.owner, 'alice')
  assert.equal(restored.recipient, 'alice')
  assert.deepEqual(restored.authors, ['charlie', 'alice'])
  assert.equal(restored.fence, 2)
  assert.equal(restored.expiresAt, 0)
  call('admin', 'activate', activate)
  complete(call, id, 5, 2)
  call('alice', 'renew', { id: 'T2', fence: 1 })
})

test('explicit release returns resumed rework to the next available member', t => {
  const { call } = fixture(t)
  call('alice', 'next')
  call('alice', 'start', start)
  call('alice', 'submit', { ...owned, sha, pr: 5 })
  call('bob', 'review', { ...review, verdict: 'changes' })
  const { fence } = call('alice', 'resume', owned).task
  assert.equal(call('alice', 'release', { id, fence }).task.recipient, undefined)
  const claimed = call('charlie', 'next').task
  assert.equal(claimed.id, id)
  assert.equal(claimed.owner, 'charlie')
  assert.equal(claimed.fence, fence + 1)
})

test('three expired reviews finish at fence one while the author holds a working slot', t => {
  const rows = [task(1), task(2), task(3)]
  const { call, file, tick } = fixture(t, [...rows, task(4)])
  for (const row of rows) {
    call('alice', 'next', { id: row.id })
    call('alice', 'start', { ...start, id: row.id, branch: 'task/' + row.number + '-work' })
    call('alice', 'submit', { id: row.id, fence: 1, sha, pr: 100 + row.number })
  }
  const legacy = new DatabaseSync(file)
  assert.equal(legacy.prepare("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',1100) WHERE json_extract(current,'$.status')='review'").run().changes, 3)
  legacy.close()
  tick(101)
  assert.equal(call('alice', 'next').task.id, 'T4')
  for (const row of rows) complete(call, row.id, 100 + row.number, 1)
  call('alice', 'renew', { id: 'T4', fence: 1 })
})

test('26 deferred reviews survive replay and finish at fence zero without acquiring slots', t => {
  const tasks = Array.from({ length: 26 }, (_, i) =>
    task(i + 1, { status: 'review', owner: 'alice', sha, pr: 200 + i, history: ['imported'], checkpoint: 'draft' }))
  const { call, reopen, events } = fixture(t, tasks, false)
  assert.throws(() => call('admin', 'activate', activate), /HANDOFF_REQUIRED/)
  for (const [i, row] of tasks.entries()) {
    const result = call('admin', 'defer-handoff', { ...defer, id: row.id }).task
    assert.equal(result.status, 'review')
    assert.equal(result.sha, sha)
    assert.equal(result.pr, 200 + i)
    assert.equal(result.owner, 'alice')
    assert.equal(result.recipient, 'alice')
    assert.equal(result.handoffRequired, false)
    assert.equal(result.expiresAt, 0)
    assert.equal(result.fence, 0)
    assert.equal(result.history[0], 'imported')
    assert.equal(result.history[1].proof, defer.proof)
    assert.equal(result.checkpoint, 'draft')
  }
  assert.equal(events().filter(op => op === 'defer-handoff').length, tasks.length)
  assert.throws(() => call('bob', 'review', review), /PAUSED/)
  assert.equal(call('admin', 'migrate', { tasks }).imported, 0)
  reopen()
  call('admin', 'activate', activate)
  for (const [i, row] of tasks.entries()) complete(call, row.id, 200 + i, 0)
})

test('review and human cannot be claimed, resumed or used for work', t => {
  const { call } = fixture(t)
  call('alice', 'next')
  call('alice', 'start', start)
  assert.equal(call('alice', 'submit', { ...owned, sha, pr: 5 }).task.expiresAt, 0)
  for (const status of ['review', 'human']) {
    assert.equal(call('alice', 'list').tasks[0].status, status)
    for (const actor of ['alice', 'bob']) {
      assert.throws(() => call(actor, 'next'), /NO_TASK/)
      assert.throws(() => call(actor, 'next', { id }), /INVALID_STAGE/)
      assert.throws(() => call(actor, 'resume', owned), /INVALID_STAGE/)
    }
    for (const op of ['renew', 'checkpoint', 'start', 'submit', 'release'])
      assert.throws(() => call('alice', op, owned), /LEASE_EXPIRED/)
    if (status === 'review') {
      call('bob', 'review', review)
      call('ci', 'evidence', evidence)
    }
  }
})

test('finish checks stage, owner, proofs and fence while the author works in the same zone', t => {
  const { call } = fixture(t, [task(1), task(2, { zones: ['zone-1'] }), task(3, { status: 'blocked' })])
  for (const key of [id, 'T3']) assert.throws(() => call('alice', 'finish', { id: key, fence: 0 }), /INVALID_STAGE/)
  call('alice', 'next')
  assert.throws(() => call('alice', 'finish', owned), /INVALID_STAGE/)
  call('alice', 'start', start)
  call('alice', 'submit', { ...owned, sha, pr: 5 })
  assert.equal(call('alice', 'next').task.id, 'T2')
  assert.throws(() => call('bob', 'finish', owned), /NOT_OWNER/)
  assert.throws(() => call('alice', 'finish', { id, fence: 0 }), /STALE_FENCE/)
  assert.throws(() => call('alice', 'finish', owned), /PROOFS_REQUIRED/)
  complete(call, id, 5, 1)
  assert.throws(() => call('alice', 'finish', owned), /INVALID_STAGE/)
  call('alice', 'renew', { id: 'T2', fence: 1 })
})

test('legacy review expiry and rework reserve the PR for its owner and reacquire capacity and zones', t => {
  const { call, file, tick } = fixture(t, [task(1), task(2, { zones: ['zone-1'] })])
  call('alice', 'next')
  call('alice', 'start', start)
  call('alice', 'submit', { ...owned, sha, pr: 5 })
  // A 1.6.0 submission retained the old work deadline in SQLite.
  const legacy = new DatabaseSync(file)
  legacy.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',1100) WHERE id='T1'")
  legacy.close()
  const other = { id: 'T2', fence: 1 }
  call('alice', 'next', { id: other.id })
  tick(31 * 60_000)
  const returned = call('bob', 'review', { ...review, verdict: 'changes' }).task
  assert.equal(returned.status, 'rework')
  assert.equal(returned.owner, 'alice')
  assert.equal(returned.recipient, 'alice')
  assert.equal(returned.expiresAt, 0)
  for (const field of ['branch', 'baseSha', 'evidence', 'approvedBy', 'reviewer']) assert.equal(returned[field], undefined)
  assert.throws(() => call('bob', 'next', { id }), /NOT_RECIPIENT/)
  assert.throws(() => call('bob', 'resume', owned), /NOT_OWNER/)
  assert.throws(() => call('alice', 'finish', owned), /INVALID_STAGE/)
  assert.throws(() => call('alice', 'start', start), /LEASE_EXPIRED/)
  assert.equal(call('alice', 'next').task.id, other.id)
  assert.throws(() => call('alice', 'resume', owned), /CAPACITY/)
  call('alice', 'transfer', { ...other, fence: 2, to: 'bob' })
  assert.throws(() => call('alice', 'resume', owned), /ZONE_BUSY/)
  call('bob', 'release', { ...other, fence: 3 })
  assert.throws(() => call('alice', 'resume', { id, fence: 0 }), /STALE_FENCE/)
  assert.equal(call('alice', 'resume', owned).task.fence, 2)
  assert.throws(() => call('bob', 'next', { id: other.id }), /ZONE_BUSY/)
  call('alice', 'start', { ...start, fence: 2 })
  assert.equal(call('alice', 'submit', { id, fence: 2, sha: newer, pr: 5 }).task.expiresAt, 0)
  assert.equal(call('alice', 'next').task.id, other.id)
})

test('frozen and active PR transfers preserve fencing without slots and invalidate self-review', t => {
  const { call } = fixture(t, [
    task(1, { status: 'review', owner: 'charlie', sha, pr: 5 }),
    task(2, { status: 'working', owner: 'alice', zones: ['zone-1'] }),
    task(3, { zones: ['zone-1'] }),
  ], false)
  call('admin', 'transfer', { id: 'T2', fence: 0, to: 'alice' })
  const held = call('admin', 'transfer', { id, fence: 0, to: 'alice' }).task
  assert.equal(held.recipient, 'alice')
  assert.equal(held.fence, 1)
  assert.equal(held.expiresAt, 0)
  assert.equal(held.handoffRequired, false)
  call('admin', 'activate', activate)
  assert.throws(() => call('charlie', 'review', review), /SELF_REVIEW/)
  call('bob', 'review', review)
  call('ci', 'evidence', evidence)
  call('alice', 'release', { id: 'T2', fence: 1 })
  call('bob', 'next', { id: 'T3' })
  assert.throws(() => call('alice', 'transfer', { id, fence: 0, to: 'bob' }), /STALE_FENCE/)
  for (const to of ['alice', 'ci']) assert.throws(() => call('alice', 'transfer', { ...owned, to }), /INVALID_MEMBER/)
  const taken = call('alice', 'transfer', { ...owned, to: 'bob' }).task
  assert.equal(taken.status, 'review')
  assert.equal(taken.reviewer, undefined)
  assert.equal(taken.recipient, undefined)
  assert.equal(taken.fence, 2)
  assert.equal(taken.expiresAt, 0)
  assert.throws(() => call('bob', 'review', review), /SELF_REVIEW/)
  const back = call('bob', 'transfer', { id, fence: 2, to: 'alice' }).task
  assert.equal(back.fence, 3)
  assert.equal(back.expiresAt, 0)
})

test('transfer to an approved reviewer revokes approval and rework stays targeted across transfer and expiry', t => {
  const { call, tick } = fixture(t)
  call('alice', 'next')
  call('alice', 'start', start)
  call('alice', 'submit', { ...owned, sha, pr: 5 })
  call('bob', 'review', review)
  call('ci', 'evidence', evidence)
  call('human', 'approve', { id, sha })
  const pr = call('alice', 'transfer', { ...owned, to: 'bob' }).task
  assert.equal(pr.approvedBy, undefined)
  assert.equal(pr.reviewer, undefined)
  assert.throws(() => call('ci', 'evidence', { ...evidence, merged: true }), /PROOFS_REQUIRED/)
  call('charlie', 'review', { ...review, verdict: 'changes' })
  assert.throws(() => call('bob', 'next'), /NO_TASK/)
  const resumed = call('bob', 'resume', { id, fence: pr.fence }).task
  const moved = call('bob', 'transfer', { id, fence: resumed.fence, to: 'alice' }).task
  tick(policy.ttlMs)
  assert.throws(() => call('bob', 'next', { id }), /NOT_RECIPIENT/)
  assert.equal(call('alice', 'resume', { id, fence: moved.fence }).task.fence, moved.fence + 1)
})

test('only an admin may confirm a pending frozen handoff to the existing eligible recipient', t => {
  const { call, tick } = fixture(t, [
    task(1, { status: 'working', owner: 'alice', recipient: 'alice' }),
    task(2, { status: 'rework', owner: 'alice', recipient: 'bob' }),
    task(3, { status: 'working', owner: 'former' }), task(4),
  ], false)
  assert.throws(() => call('alice', 'defer-handoff', defer), /FORBIDDEN/)
  assert.throws(() => call('admin', 'defer-handoff', { ...defer, fence: 1 }), /STALE_FENCE/)
  assert.throws(() => call('admin', 'defer-handoff', { ...defer, proof: '  ' }), /PROOF_REQUIRED/)
  assert.throws(() => call('admin', 'defer-handoff', { ...defer, to: 'bob' }), /INVALID_MEMBER/)
  assert.throws(() => call('admin', 'defer-handoff', { ...defer, id: 'T2' }), /NOT_RECIPIENT/)
  assert.throws(() => call('admin', 'defer-handoff', { ...defer, id: 'T3', to: 'former' }), /INVALID_MEMBER/)
  assert.throws(() => call('admin', 'defer-handoff', { ...defer, id: 'T4' }), /HANDOFF_NOT_PENDING/)
  assert.equal(call('admin', 'defer-handoff', defer).task.status, 'working')
  assert.throws(() => call('admin', 'defer-handoff', defer), /HANDOFF_NOT_PENDING/)
  assert.throws(() => call('admin', 'activate', activate), /HANDOFF_REQUIRED/)
  assert.equal(call('admin', 'transfer', { id: 'T2', fence: 0, to: 'bob' }).task.status, 'rework')
  call('admin', 'transfer', { id: 'T3', fence: 0, to: 'charlie' })
  call('admin', 'activate', activate)
  assert.throws(() => call('admin', 'defer-handoff', defer), /PAUSE_REQUIRED/)
  tick(policy.ttlMs)
  assert.throws(() => call('alice', 'next', { id: 'T2' }), /NOT_RECIPIENT/)
})

test('unclaimed active tasks and incomplete reviews fail the entire frozen import', t => {
  const { call } = fixture(t, [task(1)], false)
  for (const extra of [
    { status: 'working' }, { status: 'rework' }, { status: 'review', sha, pr: 42 },
    { status: 'review', owner: 'alice', pr: 42 }, { status: 'review', owner: 'alice', sha },
    { status: 'review', owner: 'alice', sha, pr: -1 },
  ]) {
    assert.throws(() => call('admin', 'migrate', { tasks: [task(2), task(3, extra)] }), /RECONCILE_|INVALID_TASK/)
    assert.equal(call('admin', 'list').tasks.length, 1)
  }
})

test('invalid or cyclic imports, manual blocks, unresolved dependencies and role escalation fail closed', t => {
  const { call } = fixture(t, [task(1, { status: 'human' }), task(2, { depends: [id] }), task(3, { status: 'blocked' })])
  assert.throws(() => call('admin', 'migrate', { tasks: [task(4, { depends: ['T5'] })] }), /UNKNOWN_DEPENDENCY/)
  assert.throws(() => call('admin', 'migrate', { tasks: [task(4, { depends: ['T5'] }), task(5, { depends: ['T4'] })] }), /DEPENDENCY_CYCLE/)
  assert.throws(() => call('admin', 'migrate', { tasks: [task(4, { issueId: '10001' })] }), /IMPORT_CONFLICT/)
  assert.throws(() => call('unknown', 'list'), /FORBIDDEN/)
  assert.throws(() => call('alice', 'migrate', { tasks: [task(4)] }), /FORBIDDEN/)
  assert.throws(() => call('alice', 'next', { id, actor: 'admin' }), /INVALID_REQUEST/)
  assert.throws(() => call('alice', 'next'), /NO_TASK/)
  assert.throws(() => call('alice', 'next', { id: 'T2' }), /BLOCKED/)
  assert.throws(() => call('alice', 'resolve', { id, proof: 'fake' }), /FORBIDDEN/)
  assert.throws(() => call('admin', 'resolve', { id }), /RESOLUTION_REQUIRED/)
  call('admin', 'resolve', { id, proof: 'operator-confirmation' })
  assert.equal(call('alice', 'next').task.id, id)
  assert.throws(() => call('bob', 'next'), /NO_TASK/)
})

test('lease expiry, transfer and release fence old writers and preserve checkpoints', t => {
  const { call, tick } = fixture(t)
  call('alice', 'next')
  call('alice', 'checkpoint', { ...owned, checkpoint: 'handoff' })
  tick(50)
  assert.equal(call('alice', 'renew', owned).task.expiresAt, 1150)
  tick(100)
  assert.throws(() => call('alice', 'renew', owned), /LEASE_EXPIRED/)
  assert.equal(call('alice', 'resume', owned).task.fence, 2)
  assert.throws(() => call('alice', 'start', start), /STALE_FENCE/)
  assert.throws(() => call('alice', 'transfer', { id, fence: 2, to: 'ci' }), /INVALID_MEMBER/)
  const next = call('alice', 'transfer', { id, fence: 2, to: 'bob' }).task
  assert.equal(next.fence, 3)
  assert.throws(() => call('alice', 'resume', { id, fence: 2 }), /STALE_FENCE/)
  assert.throws(() => call('alice', 'resume', { id }), /NOT_OWNER/)
  assert.equal(next.checkpoint, 'handoff')
  assert.throws(() => call('alice', 'renew', { id, fence: 3 }), /NOT_OWNER/)
  call('bob', 'release', { id, fence: 3 })
  assert.equal(call('alice', 'next', { id }).task.fence, 4)
  tick(101)
  assert.equal(call('bob', 'next').task.fence, 5)
  assert.throws(() => call('alice', 'checkpoint', { id, fence: 4, checkpoint: 'late' }), /NOT_OWNER/)
})

test('priority, parent/child zone overlap, per-user slots, global capacity and expiry', t => {
  const { call, tick } = fixture(t, [task(1, { zones: ['src/ui'] }), task(2, { zones: ['src'], priority: 12 }), task(3), task(4)])
  assert.equal(call('alice', 'next').task.id, 'T2')
  assert.throws(() => call('alice', 'next', { id: 'T3' }), /CAPACITY/)
  assert.throws(() => call('bob', 'next', { id }), /ZONE_BUSY/)
  assert.equal(call('bob', 'next').task.id, 'T3')
  assert.throws(() => call('charlie', 'next', { id: 'T4' }), /CAPACITY/)
  assert.throws(() => call('bob', 'transfer', { id: 'T3', fence: 1, to: 'alice' }), /CAPACITY/)
  tick(100)
  assert.equal(call('charlie', 'next', { id }).task.id, id)
  assert.throws(() => call('alice', 'renew', { id: 'T2', fence: 1 }), /LEASE_EXPIRED/)
})

test('wildcards reserve their fixed directory across clients without locking unrelated directories', t => {
  const { call } = fixture(t, [
    task(1, { zones: ['src/modules/*.rs'] }),
    task(2, { zones: ['src/modules/main.rs'] }),
    task(3, { zones: ['src/services/*.ts'] }),
  ])
  call('alice', 'next', { id })
  assert.throws(() => call('bob', 'next', { id: 'T2' }), /ZONE_BUSY/)
  assert.equal(call('bob', 'next').task.id, 'T3')
})

test('rework binds all proofs to the new revision, requires integration checks, human approval and a confirmed merge', t => {
  const { call, reopen } = fixture(t, [task(1, { extraChecks: ['integration-gate'] }), task(2, { depends: [id] })])
  call('alice', 'next')
  assert.throws(() => call('alice', 'submit', { ...owned, sha, pr: 5 }), /START_REQUIRED/)
  assert.throws(() => call('alice', 'start', { ...start, branch: 'main' }), /INVALID_REQUEST/)
  call('alice', 'start', start)
  call('alice', 'submit', { ...owned, sha, pr: 5 })
  const evidence = { id, sha, pr: 5, checks: ['lint', 'unit', 'integration-gate'], merged: false }
  const review = { id, sha, verdict: 'approve' }
  assert.throws(() => call('alice', 'review', review), /SELF_REVIEW/)
  assert.throws(() => call('bob', 'evidence', evidence), /FORBIDDEN/)
  assert.throws(() => call('ci', 'evidence', { ...evidence, pr: 4 }), /PR_MISMATCH/)
  assert.throws(() => call('ci', 'evidence', { ...evidence, checks: ['lint', 'unit'] }), /CHECKS_REQUIRED/)
  call('ci', 'evidence', evidence)
  assert.throws(() => call('human', 'approve', { id, sha }), /PROOFS_REQUIRED/)
  call('bob', 'review', { ...review, verdict: 'changes' })
  const revised = { id, fence: call('alice', 'resume', owned).task.fence }
  call('alice', 'start', { ...start, ...revised })
  assert.throws(() => call('alice', 'submit', { ...revised, sha, pr: 5 }), /NEW_SHA_REQUIRED/)
  assert.throws(() => call('alice', 'submit', { ...revised, sha: newer, pr: 7 }), /PR_MISMATCH/)
  const resubmitted = call('alice', 'submit', { ...revised, sha: newer, pr: 5 }).task
  assert.equal(resubmitted.evidence, undefined)
  assert.throws(() => call('ci', 'evidence', evidence), /STALE_SHA/)
  assert.throws(() => call('bob', 'review', review), /STALE_SHA/)
  call('bob', 'review', { ...review, sha: newer })
  assert.equal(call('ci', 'evidence', { ...evidence, sha: newer }).task.status, 'human')
  assert.throws(() => call('alice', 'approve', { id, sha: newer }), /FORBIDDEN/)
  assert.throws(() => call('human', 'approve', { id, sha }), /STALE_SHA/)
  call('human', 'approve', { id, sha: newer })
  assert.throws(() => call('alice', 'finish', revised), /PROOFS_REQUIRED/)
  call('ci', 'evidence', { ...evidence, sha: newer, merged: true })
  reopen()
  assert.equal(call('alice', 'finish', revised).task.status, 'done')
  assert.equal(call('alice', 'next').task.id, 'T2')
})

test('two clients on independent SQLite connections cannot both acquire a task', async t => {
  const { file, call } = fixture(t)
  const url = new URL('../collab/dispatch.ts', import.meta.url).href
  const claims = await Promise.all(['alice', 'bob'].map(actor => new Promise<string>((resolve, reject) => {
    const worker = new Worker(`
      const { workerData: { file, url, actor, policy }, parentPort } = require('node:worker_threads')
      const { DatabaseSync } = require('node:sqlite')
      import(url).then(({dispatch}) => {
        const db = new DatabaseSync(file, { timeout: 5000 })
        try { parentPort.postMessage(dispatch(db, policy, actor, { op: 'next' }, 1000).task.owner) }
        catch (e) { parentPort.postMessage(e.message) }
        finally { db.close() }
      })
    `, { eval: true, workerData: { url, file, actor, policy } })
    worker.once('error', reject)
    worker.once('message', resolve)
  })))
  const winner = call('admin', 'list').tasks[0]
  assert.equal(winner.fence, 1)
  assert.deepEqual(claims.sort(), ['NO_TASK', winner.owner].sort())
})

test('targeted imports remain exclusive until a fenced handoff', t => {
  const { call } = fixture(t, [task(1, { recipient:'alice' })])
  assert.throws(() => call('bob', 'next'), /NO_TASK/)
  assert.throws(() => call('bob', 'next', { id }), /NOT_RECIPIENT/)
  call('alice', 'next')
  assert.equal(call('alice', 'transfer', { ...owned, to:'bob' }).task.owner, 'bob')
  assert.throws(() => call('alice', 'checkpoint', { ...owned, checkpoint:'late' }), /NOT_OWNER/)
})

test('a human-only dependency cannot be assigned or released by an administrator', t => {
  const { call } = fixture(t, [task(1, { humanOnly:true, status:'blocked' }), task(2, {depends:[id]})])
  assert.throws(() => call('alice','next'), /NO_TASK/)
  assert.throws(() => call('admin','resolve',{ id, proof:'admin' }), /FORBIDDEN/)
  assert.throws(() => call('human','resolve',{ id }), /RESOLUTION_REQUIRED/)
  assert.equal(call('human','resolve',{ id, proof:'owner receipt' }).task.status,'done')
  assert.equal(call('alice','next').task.id,'T2')
})

test('frozen inventory replay keeps history, links and deferred owners above session capacity', t => {
  const tasks = Array.from({length: 769}, (_, i) => task(i + 1, {
    status: i < 668 ? 'done' : i < 733 ? 'blocked' : i < 735 ? 'ready' : 'review',
    depends: i > 0 && i <= 686 ? ['T' + i] : [],
    history: Array.from({length: 17}, (_, j) => ({kind:'fixture', ref:String(i * 17 + j)})),
    ...(i < 735 ? {} : {sha, pr:i + 1, owner:'alice', checkpoint:'held fixture'}),
  }))
  const {call, reopen} = fixture(t, tasks, false)
  const frozen = call('admin', 'list')
  assert.equal(frozen.active, false)
  assert.equal(frozen.tasks.length, tasks.length)
  for (const row of tasks.slice(735)) call('admin', 'defer-handoff', {...defer, id:row.id})
  reopen()
  const replay = call('admin','migrate',{tasks})
  assert.equal(replay.imported, 0)
  for (const row of replay.tasks) {
    const expected = tasks[row.number - 1]
    assert.equal(row.id, expected.id)
    assert.deepEqual(row.depends, expected.depends)
    assert.deepEqual(row.history.slice(0,17), expected.history)
    assert.equal(row.status, expected.status)
    if (row.status === 'review') {
      assert.equal(row.owner,'alice')
      assert.equal(row.expiresAt,0)
      assert.equal(row.pr,row.number)
      assert.equal(row.sha,sha)
      assert.equal(row.checkpoint,'held fixture')
    }
  }
  call('admin','activate',activate)
  for (const id of ['T736', 'T737']) call('bob', 'review', { id, sha, verdict: 'changes' })
  assert.equal(call('alice','resume',{id:'T736',fence:0}).task.fence,1)
  assert.throws(() => call('alice','resume',{id:'T737',fence:0}), /CAPACITY/)
})


test('legacy schema requires explicit mapping before activation and preserves required checks', t => {
  const {call, file} = fixture(t, [task(1)], false)
  const db = new DatabaseSync(file)
  const legacy = call('admin','list').tasks[0]
  delete legacy.taskSchemaVersion
  delete legacy.extraChecks
  legacy.legacy_gate = true
  db.prepare('UPDATE dispatch_tasks SET current=? WHERE id=?').run(JSON.stringify(legacy), id)
  db.close()
  for (const [actor, op] of [['admin','activate'], ['alice','next'], ['ci','evidence']])
    assert.throws(() => call(actor,op,op === 'activate' ? activate : {}), /LEGACY_TASK_SCHEMA_REQUIRED/)
  assert.throws(() => call('admin','migrate-schema'), /LEGACY_CHECK_MAPPING_REQUIRED/)
  assert.throws(() => call('alice','migrate-schema',{legacyFlagChecks:{legacy_gate:['integration']}}), /FORBIDDEN/)
  const migrated = call('admin','migrate-schema',{legacyFlagChecks:{legacy_gate:['integration']}})
  assert.equal(migrated.migrated,1)
  assert.equal(migrated.tasks[0].taskSchemaVersion,2)
  assert.deepEqual(migrated.tasks[0].extraChecks,['integration'])
  assert.equal('legacy_gate' in migrated.tasks[0],false)
  call('admin','activate',activate)
  call('alice','next',{id})
  call('alice','start',start)
  call('alice','submit',{...owned,sha,pr:1})
  assert.throws(() => call('ci','evidence',{id,sha,pr:1,checks:['lint','unit'],merged:false}), /CHECKS_REQUIRED/)
  assert.deepEqual(call('ci','evidence',{id,sha,pr:1,checks:['lint','unit','integration'],merged:false}).task.evidence.checks,['lint','unit','integration'])
})

test('direct imports reject malformed checks and zones', t => {
  const {call} = fixture(t, [task(1)], false)
  for (const extra of [{extraChecks:null},{extraChecks:['']},{extraChecks:['x','x']},{extraChecks:['a\0b']},
    {zones:null},{zones:['']},{zones:['x','x']},{zones:['a/../b']},{zones:['a//b']}])
    assert.throws(() => call('admin','migrate',{tasks:[task(2,extra)]}), /INVALID_TASK/)
})


test('issue imports reject malformed checks and zones', () => {
  const card = {id:123, number:42, title:'[T] issue', state:'open', labels:['status:ready'],
    html_url:'https://github.com/example/synthetic/issues/42', updated_at:'2026-12-19T00:00:00Z'}
  for (const extra of [{required_checks:null},{required_checks:['']},{required_checks:['x','x']},{required_checks:['a\0b']},
    {exclusive_zones:null},{exclusive_zones:['']},{exclusive_zones:['x','x']},{exclusive_zones:['a/../b']},{exclusive_zones:['a//b']}]) {
    const body = '<!-- swarm:task ' + JSON.stringify({id:'T',depends_on:[],files:[],...extra}) + ' -->'
    assert.throws(() => importIssues([{...card,body}], 'example/synthetic'), /INVALID_TASK_META/)
  }
})


test('legacy import flags fail closed and migrated originals replay unchanged', t => {
  const {call, file} = fixture(t, [task(1)], false)
  assert.throws(() => call('admin', 'migrate', {tasks:[task(2,{legacy_gate:false})]}), /LEGACY_TASK_SCHEMA_REQUIRED/)
  assert.throws(() => call('admin', 'migrate', {tasks:[task(2,{taskSchemaVersion:1})]}), /LEGACY_TASK_SCHEMA_REQUIRED/)
  const card = {id:123, number:42, title:'[T] issue', state:'open', labels:['status:ready'],
    html_url:'https://github.com/example/synthetic/issues/42', updated_at:'2026-12-19T00:00:00Z',
    body:'<!-- swarm:task {"id":"T","depends_on":[],"files":[],"legacy_gate":false} -->'}
  assert.throws(() => importIssues([card], 'example/synthetic'), /LEGACY_TASK_SCHEMA_REQUIRED/)
  const db = new DatabaseSync(file)
  for (const flag of [false,true]) {
    const original = task(1,{legacy_gate:flag})
    const current = {...call('admin','list').tasks[0], legacy_gate:flag} as any
    delete current.taskSchemaVersion
    delete current.extraChecks
    db.prepare('UPDATE dispatch_tasks SET original=?, current=? WHERE id=?').run(canonicalJson(original), JSON.stringify(current), id)
    assert.equal(call('admin','migrate-schema',{legacyFlagChecks:{legacy_gate:['integration']}}).migrated,1)
    assert.equal(call('admin','migrate',{tasks:[original]}).imported,0)
    assert.throws(() => call('admin','migrate',{tasks:[{...original,legacy_gate:!flag}]}), /IMPORT_CONFLICT/)
  }
  db.close()
})

test('legacy task constructor uses only own migration mappings', t => {
  const {call, file} = fixture(t, [task(1,{id:'constructor'})], false)
  const db = new DatabaseSync(file)
  const current = call('admin','list').tasks[0]
  delete current.taskSchemaVersion
  delete current.extraChecks
  db.prepare('UPDATE dispatch_tasks SET current=? WHERE id=?').run(JSON.stringify(current), 'constructor')
  db.close()
  for (const invalid of [null, [], new Date()]) {
    assert.throws(() => call('admin','migrate-schema',{taskChecks:invalid}), /INVALID_REQUEST/)
    assert.throws(() => call('admin','migrate-schema',{legacyFlagChecks:invalid}), /INVALID_REQUEST/)
  }
  assert.deepEqual(call('admin','migrate-schema').tasks[0].extraChecks, [])
})


test('human import rejects unknown legacy marker fields', () => {
  const issue = {id:123, number:42, title:'[H] decision', state:'open', labels:['type:human'],
    html_url:'https://github.com/example/synthetic/issues/42', updated_at:'2026-12-19T00:00:00Z',
    body:'<!-- swarm:human {"id":"H","kind":"decision","blocks":[],"legacy_gate":true} -->'}
  assert.throws(() => importIssues([issue], 'example/synthetic'), /LEGACY_TASK_SCHEMA_REQUIRED/)
})

test('evidence retries preserve the task and audit trail, and a confirmed merge cannot regress', t => {
  const {call, events, reopen, file} = fixture(t)
  assert.equal(call('admin', 'list').evidenceMode, 'auto')
  call('alice', 'next')
  call('alice', 'start', start)
  call('alice', 'submit', {...owned, sha, pr:5})
  call('bob', 'review', {id, sha, verdict:'approve'})
  const proof = {id, sha, pr:5, checks:['unit','lint'], merged:false}
  for (const checks of [[], ['unit','lint','lint'], ['unit','lint',' ']])
    assert.throws(() => call('ci', 'evidence', {...proof, checks}), /INVALID_REQUEST/)
  const first = call('ci', 'evidence', proof).task
  const before = events()
  reopen()
  const db = new DatabaseSync(file)
  try {
    db.exec("CREATE TRIGGER reject_update BEFORE UPDATE ON dispatch_tasks BEGIN SELECT RAISE(ABORT,'duplicate write'); END")
    assert.deepEqual(call('ci', 'evidence', {...proof, checks:['lint','unit']}), {ok:true, idempotent:true, task:first})
    assert.throws(() => call('admin', 'evidence', proof), /FORBIDDEN/)
    assert.deepEqual(events(), before)
    db.exec('DROP TRIGGER reject_update')
  } finally { db.close() }
  const merged = {...proof, merged:true}
  assert.throws(() => call('ci', 'evidence', merged), /PROOFS_REQUIRED/)
  call('human', 'approve', {id, sha})
  const confirmed = call('ci', 'evidence', merged).task
  assert.equal(confirmed.evidence.merged, true)
  assert.deepEqual(call('ci', 'evidence', merged), {ok:true, idempotent:true, task:confirmed})
  assert.throws(() => call('ci', 'evidence', proof), /PROOF_MISMATCH/)
  for (const verdict of ['changes', 'approve'])
    assert.throws(() => call('bob', 'review', {id, sha, verdict}), /PROOF_MISMATCH/)
  assert.throws(() => call('alice', 'transfer', {...owned, to:'bob'}), /PROOF_MISMATCH/)
  assert.deepEqual(call('alice', 'list').tasks[0], confirmed)
  assert.deepEqual(events(), [...before, 'approve', 'evidence'])
  assert.equal(call('alice', 'finish', owned).task.status, 'done')
})

test('hosted revocation waits for an unchanged authorized task and writes no intermediate event', t => {
  const {db, events} = fixture(t)
  const config = {...policy, users:{...policy.users, owner:member, reviewer:member, alternate:member}}
  const call = (actor:string, request:object, guard?:Parameters<typeof dispatch>[5]) =>
    dispatch(db, config, actor, request, 1000, guard)
  call('owner', {op:'next'})
  call('owner', {op:'start', ...start})
  call('owner', {op:'submit', ...owned, sha, pr:5})
  call('reviewer', {op:'review', ...review})
  call('ci', {op:'evidence', ...evidence})
  const approved = call('human', {op:'approve', id, sha}).task
  const before = events()
  const change = {op:'review', id, sha, verdict:'changes'}
  assert.throws(() => call('owner', change, 'check-merge'), /SELF_REVIEW/)
  assert.deepEqual(call('reviewer', change, 'check-merge'), {checkMerge:approved})
  assert.deepEqual(events(), before)
  const transferred = call('owner', {op:'transfer', ...owned, to:'alternate'}, 'check-merge').task
  assert.equal(transferred.approvedBy, 'human')
  assert.throws(() => call('reviewer', change, {verifiedTask:approved}), /RECHECK_REQUIRED/)
  const result = call('reviewer', change, {verifiedTask:transferred}).task
  assert.equal(result.status, 'rework')
  assert.equal(result.approvedBy, undefined)
  assert.deepEqual(events(), [...before, 'transfer', 'review'])
})

test('paused recovery of a merged PR preserves its independent reviewer and approval', t => {
  const {call, file} = fixture(t)
  call('alice', 'next')
  call('alice', 'start', start)
  call('alice', 'submit', {...owned, sha, pr:5})
  call('bob', 'review', review)
  call('ci', 'evidence', evidence)
  call('human', 'approve', {id, sha})
  const merged = call('ci', 'evidence', {...evidence, merged:true}).task
  call('admin', 'pause')
  const legacy = new DatabaseSync(file)
  try { legacy.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.owner',NULL) WHERE id='T1'") }
  finally { legacy.close() }
  assert.throws(() => call('admin', 'transfer', {...owned, to:'bob'}), /PROOF_MISMATCH/)
  assert.deepEqual(call('admin', 'list').tasks[0], {...merged, owner:null})
  const restored = call('admin', 'transfer', {...owned, to:'charlie'}).task
  assert.equal(restored.reviewer, 'bob')
  assert.equal(restored.approvedBy, 'human')
  assert.deepEqual(restored.evidence, merged.evidence)
  call('admin', 'activate', activate)
  assert.equal(call('charlie', 'finish', {id, fence:2}).task.status, 'done')
})
