import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { buildSourceId, sha256Hex } from '../engine/canonical.ts'
import { hashSnapshot, snapshotFromGitHubItem } from '../engine/ingestion.ts'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { teamRulesHash, validateTeamDeclaration } from '../shared/team-schema.ts'
import { startClaimsServer } from '../server/claims-server.ts'
import { ClaimError, proofOf } from '../collab/claims.ts'
import { createClaimsClient } from '../collab/claims-client.ts'
import { createGitHubApi } from '../collab/github-api.ts'
import { startGitHubDouble } from '../collab/github-double.ts'
import { checkBeforeStart } from '../collab/start-guard.ts'
import { verifyCI } from '../collab/ci-verify.ts'
import type { CIReport, TrustedPolicy } from '../collab/ci-verify.ts'

const repo = { host: 'github.example', repoId: '314' }
const source = { ...repo, repoPath: 'example/project' }
const issueKey = { ...repo, number: 7 }
const item = {
  id: '920012345678987654', number: 7, title: ' Example ', body: ' body ', labels: ['z', 'a', 'z'],
  assignees: [{ login: 'Alice' }], state: 'OPEN', updated_at: '2026-02-01T00:00:00Z',
}
const revision = hashSnapshot(snapshotFromGitHubItem(item))
function request(actor = 'alice', number = 7, requestId = 'req-' + number) {
  return {
    actor, installationAlias: 'pc-' + actor, requestId, issueKey: { ...issueKey, number },
    issueId: number === 7 ? item.id : String(900 + number), revision, runId: 'run-' + requestId, baseSha: 'a'.repeat(40),
  }
}

async function registry(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'T3 claims '))
  const dbPath = join(root, 'private', 'claims.sqlite')
  const token = randomBytes(32).toString('hex')
  let now = 1_000
  const opts = {
    dbPath, host: '127.0.0.1', port: 0, clock: () => now, leaseMs: 1_000,
    projects: {
      p: { tokenHash: sha256Hex(token), repository: repo },
      q: { tokenHash: sha256Hex('other-project-token'), repository: repo },
    },
  }
  const servers: Awaited<ReturnType<typeof startClaimsServer>>[] = []
  t.after(async () => {
    await Promise.all(servers.map(s => s.close()))
    rmSync(root, { recursive: true, force: true })
  })
  async function open() {
    const server = await startClaimsServer(opts)
    servers.push(server)
    return createClaimsClient({ url: server.url, projectId: 'p', token })
  }
  const client = await open()
  return { client, open, opts, dbPath, url: servers[0].url, token, advance(ms: number) { now += ms } }
}

async function githubFixture(t: TestContext) {
  const double = await startGitHubDouble({ source, issues: [
    item, { ...item, id: '987', number: 8, pull_request: {} }, { ...item, id: '988', number: 9, state: 'closed' },
  ] })
  t.after(double.close)
  return { double, github: createGitHubApi({ baseUrl: double.url, source, perPage: 1 }) }
}

test('32 parallel requests on two connections yield one winner and identify the holder to every loser', async t => {
  const { client, open, dbPath, token } = await registry(t)
  const second = await open()
  const results = await Promise.allSettled(Array.from({ length: 32 }, (_, i) => {
    const input = request('actor' + i)
    if (i % 2) input.issueKey.host = repo.host.toUpperCase()
    return (i % 2 ? second : client).claim(input)
  }))
  const winners = results.filter(r => r.status === 'fulfilled')
  assert.equal(winners.length, 1)
  const winner = winners[0].value
  assert.equal(winner.state, 'active')
  assert.equal(winner.fencingToken, 1)
  assert.equal(winner.sourceId, buildSourceId({ ...repo, issueId: item.id }))
  for (const r of results) if (r.status === 'rejected') {
    assert.ok(r.reason instanceof ClaimError)
    assert.equal(r.reason.code, 'CLAIM_CONFLICT')
    assert.equal(r.reason.holder, winner.actor)
    assert.equal(r.reason.status, 409)
  }
  assert.deepEqual(await second.current(issueKey), winner)
  if (process.platform !== 'win32') {
    assert.equal(statSync(dirname(dbPath)).mode & 0o777, 0o700)
    assert.equal(statSync(dbPath).mode & 0o777, 0o600)
  }
  assert.equal(readFileSync(dbPath).includes(token), false)
})

test('different issues proceed independently and request replay neither extends nor resurrects a lease', async t => {
  const { client, open, advance } = await registry(t)
  const [a, b, replay] = await Promise.all([client.claim(request()), client.claim(request('alice', 8)), client.claim(request())])
  assert.notEqual(a.claimId, b.claimId)
  assert.equal(b.fencingToken, 1)
  assert.deepEqual(replay, a)
  advance(100)
  assert.deepEqual(await (await open()).claim(request()), a)
  await assert.rejects(client.claim({ ...request(), baseSha: 'b'.repeat(40) }), { code: 'REQUEST_ID_REUSED' })
  assert.equal((await client.release(proofOf(a))).state, 'released')
  assert.equal((await client.claim(request())).state, 'released')
  assert.equal(await client.current(issueKey), null)
  assert.deepEqual(await client.current(b.issueKey), b)
})

test('renew, transfer and cancellation fence the previous holder, even if an actor returns', async t => {
  const { client, advance, dbPath } = await registry(t)
  const first = await client.claim(request())
  advance(900)
  const proof = proofOf(first)
  const renewed = await client.renew(proof)
  assert.equal(renewed.leaseExpiresAt, first.leaseExpiresAt + 900)
  advance(100)
  await assert.rejects(client.renew({ ...proof, fencingToken: 999 }), { code: 'STALE_FENCING_TOKEN' })
  await assert.rejects(client.cancel({ ...proof, actor: 'bob' }), { code: 'STALE_FENCING_TOKEN' })
  const next = await client.transfer({ ...proof, toActor: 'bob', toInstallationAlias: 'pc-bob', runId: 'bob-run' })
  assert.equal(next.actor, 'bob')
  assert.ok(next.fencingToken > first.fencingToken)
  assert.notEqual(next.claimId, first.claimId)
  assert.equal((await client.claim(request())).state, 'transferred')
  await assert.rejects(client.release(proof), { code: 'STALE_FENCING_TOKEN' })
  assert.equal((await client.cancel(proofOf(next))).state, 'canceled')
  const back = await client.claim(request('alice', 7, 'again'))
  assert.ok(back.fencingToken > next.fencingToken)
  await assert.rejects(client.renew(proof), { code: 'STALE_FENCING_TOKEN' })
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    assert.deepEqual(db.prepare('SELECT state FROM claims ORDER BY fencingToken').all().map(row => row.state),
      ['transferred', 'canceled', 'active'])
  } finally { db.close() }
})

test('disconnect blocks recovery until expiry, then all stale operations fail and cannot affect the successor', async t => {
  const { client, advance, open } = await registry(t)
  const old = await client.claim(request())
  const other = await open()
  const input = request('bob')
  advance(999)
  await assert.rejects(other.recover(input), { code: 'CLAIM_CONFLICT', holder: 'alice' })
  advance(1)
  const next = await other.recover(input)
  assert.ok(next.fencingToken > old.fencingToken)
  assert.deepEqual(await other.recover(input), next)
  assert.equal((await client.claim(request())).state, 'expired')
  const stale = proofOf(old)
  for (const command of [client.renew, client.release, client.cancel]) {
    await assert.rejects(command(stale), { code: 'STALE_FENCING_TOKEN' })
  }
  await assert.rejects(client.transfer({ ...stale, toActor: 'sam', toInstallationAlias: 'pc', runId: 'next' }),
    { code: 'STALE_FENCING_TOKEN' })
  assert.deepEqual(await other.current(issueKey), next)
})

test('project credentials and repository scope cannot be crossed, even for the same issue', async t => {
  const { client, token, url, opts } = await registry(t)
  await assert.rejects(startClaimsServer({ ...opts, host: '0.0.0.0' }), { code: 'INVALID_REQUEST' })
  await assert.rejects(startClaimsServer({ ...opts, port: -1 }), { code: 'INVALID_REQUEST' })
  const foreign = createClaimsClient({ url, token, projectId: 'q' })
  await assert.rejects(foreign.claim(request()), { status: 403 })
  await assert.rejects(client.claim({ ...request(), issueKey: { ...issueKey, repoId: '123' } }), { status: 403 })
  const first = await client.claim(request())
  const second = createClaimsClient({ url, token: 'other-project-token', projectId: 'q' })
  await assert.rejects(second.claim(request()), { status: 403 })
  await assert.rejects(second.current(issueKey), { status: 403 })
  await assert.rejects(second.cancel(proofOf(first)), { status: 403 })
  assert.deepEqual(await client.current(issueKey), first)
})

test('claim API rejects unauthenticated, oversized, malformed and unknown input before writing', async t => {
  const { client, token, url } = await registry(t)
  const post = async (body: string, type = 'application/json', auth = 'Bearer ' + token) => {
    const r = await fetch(url + '/v1/claims/p/claim', { method: 'POST', body, headers: { 'content-type': type, authorization: auth } })
    await r.text()
    return r.status
  }
  assert.equal(await post('{}', 'application/json', ''), 401)
  assert.equal(await post('x'.repeat(100_000)), 413)
  assert.equal(await post('{'), 400)
  assert.equal(await post('{}', 'text/plain'), 415)
  for (const invalid of [null, [], { ...request(), admin: true }, { ...request(), issueKey: null },
    { ...request(), issueKey: { ...issueKey, extra: true } }, { ...request(), issueKey: { ...issueKey, number: '7' } },
    { ...request(), revision: 'short' }, { ...request(), issueId: '077' }, { ...request(), requestId: ['bad'] }]) {
    assert.equal(await post(JSON.stringify(invalid)), 400)
  }
  assert.equal(await client.current(issueKey), null)
})

test('GitHub ingestion traverses pages, skips PRs and preserves normalized source identity and snapshots', async t => {
  const { github, double } = await githubFixture(t)
  const pages: number[] = []
  const state = { cursor: { page: 1, nextUrl: null, fetchedPages: 0, completed: false }, etags: {} }
  const issues = await github.listIssues({ state, sink: {
    getExisting: () => undefined,
    async persistPage(page) { pages.push(page.page) },
    async persistState(next) { assert.equal(pages.length, next.cursor.fetchedPages) },
  } })
  assert.deepEqual(pages, [1, 2, 3])
  assert.equal(state.cursor.completed, true)
  assert.deepEqual(issues.map(i => i.issueKey.number), [7, 9])
  assert.deepEqual(issues[0], await github.getIssue(issueKey))
  assert.equal(issues[0].sourceId, buildSourceId({ ...repo, issueId: item.id }))
  assert.equal(issues[0].revision, revision)
  assert.deepEqual(issues[0].snapshot.labels, ['a', 'z'])
  assert.equal(issues[1].state, 'closed')
  await assert.rejects(github.getIssue({ ...issueKey, number: 8 }), /INVALID_GITHUB_ISSUE/)
  assert.deepEqual(double.writes, [])
})

test('guard names both sides of a mismatch and stops permanently on reassignment during work', async t => {
  const { github, double } = await githubFixture(t)
  const { client } = await registry(t)
  const claims = client.confirmed(await client.claim(request()))
  const args = { github, claims, issueKey, actor: 'alice' }
  await assert.rejects(checkBeforeStart({ ...args, claims: { ...claims,
    receipt: { ...claims.receipt, revision: '0'.repeat(64) } } }), { code: 'CLAIM_MISMATCH' })
  double.setAssignees(7, ['bob'])
  await assert.rejects(checkBeforeStart(args), { code: 'CLAIM_MISMATCH', githubAssignees: ['bob'], claimHolder: 'alice' })
  double.setAssignees(7, ['Alice'])
  const guard = await checkBeforeStart(args)
  assert.equal((await guard.recheck()).claim.runId, request().runId)
  double.setAssignees(7, ['Alice', 'bob'])
  await assert.rejects(guard.recheck(), { code: 'ASSIGNEE_CHANGED', githubAssignees: ['Alice', 'bob'], claimHolder: 'alice' })
  double.setAssignees(7, ['alice'])
  await assert.rejects(guard.recheck(), { code: 'ASSIGNEE_CHANGED' })
  assert.deepEqual(double.writes, [])
})

test('guard refuses missing, expired and replaced leases, even when the new holder has the same login', async t => {
  const { github } = await githubFixture(t)
  const { client, advance } = await registry(t)
  const old = await client.claim(request())
  const args = { github, claims: client.confirmed(old), actor: 'alice', issueKey }
  const guard = await checkBeforeStart(args)
  advance(1000)
  await assert.rejects(checkBeforeStart(args), { code: 'CLAIM_MISMATCH', claimHolder: null })
  const replacement = await client.recover(request('alice', 7, 'new'))
  await assert.rejects(guard.recheck(), { code: 'CLAIM_MISMATCH' })
  await assert.rejects(checkBeforeStart(args), { code: 'CLAIM_MISMATCH' })
  await checkBeforeStart({ ...args, claims: client.confirmed(replacement) })
})

test('every GitHub write is denied locally unless explicitly authorized for that action and repository', async t => {
  const { github, double } = await githubFixture(t)
  const sha = 'a'.repeat(40)
  const permit = { ...source, action: 'comment' as const }
  for (const attempt of [
    () => github.assign(7, 'bob'), () => github.comment(7, 'hello'), () => github.push('main', sha),
    () => github.createPR({ head: 'topic', base: 'main', title: 'demo' }), () => github.merge(7, sha),
    () => github.deploy(sha, 'test'), () => github.assign(7, 'bob', permit),
    () => github.comment(7, 'hello', { ...permit, repoId: '99' }),
    () => github.comment(7, 'hello', { ...permit, host: 'other.example' }),
    () => github.comment(7, 'hello', { ...permit, repoPath: 'example/other' }),
  ]) await assert.rejects(attempt(), { code: 'EXTERNAL_WRITE_NOT_PERMITTED' })
  const mismatched = { ...source, repoId: '222' }
  const wrong = createGitHubApi({ baseUrl: double.url, source: mismatched })
  await assert.rejects(wrong.comment(7, 'wrong repository', { ...mismatched, action: 'comment' }), /GITHUB_REPOSITORY_MISMATCH/)
  await assert.rejects(github.push('../main', sha, { ...source, action: 'push' }), /INVALID_GITHUB_TARGET/)
  await assert.rejects(github.deploy('main', 'test', { ...source, action: 'deploy' }), /INVALID_GITHUB_SHA/)
  assert.deepEqual(double.writes, [])
  await github.comment(7, 'only the local double', permit)
  assert.deepEqual(double.writes, [{ method: 'POST', path: '/repos/example/project/issues/7/comments' }])
})

function ciFixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'T3 CI проверка '))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'candidate')
  const trustedPolicy = join(root, 'policy.json')
  const report = join(root, 'report.json')
  const rules = join(repo, '.orchestration', 'team.json')
  const env = { ...buildScrubbedEnv(process.env), GIT_CONFIG_GLOBAL: '', GIT_CONFIG_NOSYSTEM: '1' }
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', ...args],
    { cwd: repo, encoding: 'utf8', windowsHide: true, env }).trim()
  const save = (file: string, data: unknown) => writeFileSync(file, JSON.stringify(data), { mode: 0o600 })
  mkdirSync(dirname(rules), { recursive: true, mode: 0o700 })
  git('init', '-q')
  const team = validateTeamDeclaration({
    schemaVersion: 1, kind: 't3-flow-team', projectId: 'p', flowVersion: '^1.3.0',
    roles: { required: ['reviewer'] }, models: {}, paths: { allowed: ['src'], blocked: ['secrets'] },
    actions: { allowed: ['propose'] }, tests: { required: ['team-test'] },
    review: { independent: true, minReviewers: 1, distinctModelFamily: true },
    journal: { local: 'required', delivery: 'none', retentionDays: 30 }, limits: {},
  })
  // Synthetic commit objects only. No checkout, hooks, remote, or changes to this project's Git state.
  function makeCommit(declaration: unknown, parent?: string) {
    save(rules, declaration)
    git('add', '--', '.orchestration/team.json')
    return git('commit-tree', git('write-tree'), ...(parent ? ['-p', parent] : []), '-m', 'fixture')
  }
  const sha = makeCommit(team)
  const policy: TrustedPolicy = {
    schemaVersion: 1, projectId: 'p', rulesHash: teamRulesHash(team), requiredTests: ['ci-test'],
    review: { independent: true, minReviewers: 1, distinctModelFamily: false },
  }
  function evidence(forSha: string): CIReport {
    return {
      schemaVersion: 1, sha: forSha, authorId: 'author', authorModelFamily: 'family-a',
      tests: [{ name: 'team-test', status: 'pass' }, { name: 'ci-test', status: 'pass' }],
      reviews: [{ sha: forSha, reviewerId: 'reviewer', reviewerModel: 'model-b', reviewerModelFamily: 'family-b', verdict: 'clean' }],
    }
  }
  save(trustedPolicy, policy)
  save(report, evidence(sha))
  const files = { repo, sha, trustedPolicy, report }
  function cli(candidate: string, expected: number) {
    const solo = join(repo, 'local-profile.json')
    save(solo, { mode: 'solo', verdict: 'pass', ready: true })
    const run = spawnSync(process.execPath, [join(import.meta.dirname, '../collab/ci-verify.ts'),
      '--repo', repo, '--sha', candidate, '--trusted-policy', trustedPolicy, '--report', report],
      { cwd: root, encoding: 'utf8', windowsHide: true, env: { ...env, T3_WORKFLOW_POLICY_FILE: solo } })
    assert.equal(run.status, expected, run.stderr + run.stdout)
    return JSON.parse(run.stdout)
  }
  return { files, cli, evidence, team, rules, policy, makeCommit, save, git }
}

test('coordinate rejects a blank GitHub token file before loading the profile or making requests', () => {
  for (const flag of ['--github-token-file=', '--github-token-file=  ', '--github-token-file']) {
    const result = spawnSync(process.execPath, [join(import.meta.dirname, '../cli/main.ts'),
      'coordinate', '--project', 'demo', '--op', 'evidence-collect', '--offline', '--json', flag],
      {encoding:'utf8', windowsHide:true})
    assert.equal(result.status, 1, result.stdout + result.stderr)
    assert.equal(JSON.parse(result.stdout).code, 'INVALID_EVIDENCE_CONFIG')
  }
})

test('CI CLI accepts only matching SHA evidence, ignores local Solo marks and rejects stale reviews separately', t => {
  const { files, cli, evidence, team, policy, makeCommit, save } = ciFixture(t)
  assert.deepEqual(cli(files.sha, 0), { sha: files.sha, rulesHash: policy.rulesHash, verdict: 'pass', reasons: [] })
  const next = makeCommit(team, files.sha)
  assert.notEqual(next, files.sha)
  assert.deepEqual(cli(next, 1), { sha: next, rulesHash: policy.rulesHash, verdict: 'fail', reasons: ['STALE_SHA'] })
  save(files.report, { ...evidence(files.sha), sha: next })
  assert.deepEqual(verifyCI({ ...files, sha: next }).reasons, ['STALE_SHA'])
  save(files.report, evidence(next))
  assert.equal(verifyCI({ ...files, sha: next }).verdict, 'pass')
})

test('CI compares the committed rules to the protected hash even when the working tree disguises a substitution', t => {
  const { files, cli, team, makeCommit, save, evidence, rules } = ciFixture(t)
  const changed = validateTeamDeclaration({ ...team, tests: { required: [] } })
  const next = makeCommit(changed, files.sha)
  save(rules, team)
  assert.deepEqual(verifyCI({ ...files, sha: next }).reasons, ['STALE_SHA', 'TEAM_RULES_CHANGED'])
  save(files.report, evidence(next))
  assert.deepEqual(cli(next, 1), { sha: next, rulesHash: teamRulesHash(changed), verdict: 'fail', reasons: ['TEAM_RULES_CHANGED'] })
  save(rules, changed)
  save(files.report, evidence(files.sha))
  assert.equal(verifyCI(files).verdict, 'pass')
})

test('CI enforces the union of protected and team tests, refusing missing, skipped, failed and ambiguous evidence', t => {
  const { files, cli, evidence, save } = ciFixture(t)
  const record = evidence(files.sha)
  const [team, ci] = record.tests
  save(files.report, { ...record, tests: [team] })
  assert.deepEqual(cli(files.sha, 1).reasons, ['MISSING_REQUIRED_TEST:ci-test'])
  save(files.report, { ...record, tests: [ci] })
  assert.deepEqual(verifyCI(files).reasons, ['MISSING_REQUIRED_TEST:team-test'])
  for (const status of ['skip', 'fail']) {
    save(files.report, { ...record, tests: [team, { ...ci, status }] })
    assert.deepEqual(verifyCI(files).reasons, ['TEST_NOT_PASSED:ci-test'])
  }
  save(files.report, { ...record, tests: [team, ci, ci] })
  assert.deepEqual(verifyCI(files).reasons, ['INVALID_REPORT'])
})

test('CI enforces independent reviewers, family separation, clean verdicts and unique reviewer counts', t => {
  const { files, policy, evidence, save } = ciFixture(t)
  const record = evidence(files.sha)
  const review = record.reviews[0]
  for (const [change, code] of [
    [{ reviewerId: 'AUTHOR' }, 'REVIEW_NOT_INDEPENDENT'],
    [{ reviewerModelFamily: 'Family-A' }, 'REVIEW_NOT_INDEPENDENT'],
    [{ verdict: 'changes_requested' }, 'REVIEW_NOT_CLEAN'],
  ] as const) {
    save(files.report, { ...record, reviews: [{ ...review, ...change }] })
    assert.deepEqual(verifyCI(files).reasons, [code])
  }
  save(files.report, { ...record, reviews: [] })
  assert.deepEqual(verifyCI(files).reasons, ['REVIEW_REQUIRED'])
  save(files.trustedPolicy, { ...policy, review: { ...policy.review, minReviewers: 2 } })
  save(files.report, { ...record, reviews: [review, { ...review, reviewerId: 'Reviewer' }] })
  assert.deepEqual(verifyCI(files).reasons, ['REVIEW_REQUIRED'])
  save(files.report, { ...record, reviews: [review, { ...review, reviewerId: 'reviewer-2' }] })
  assert.equal(verifyCI(files).verdict, 'pass')
})

test('CI fails closed on candidate-provided policy or evidence, unknown policy, tree IDs and Git replacement refs', t => {
  const { files, save, evidence, policy, git, makeCommit, team } = ciFixture(t)
  const fake = join(files.repo, 'fake.json')
  save(fake, policy)
  assert.deepEqual(verifyCI({ ...files, trustedPolicy: fake }).reasons, ['INVALID_POLICY'])
  save(fake, evidence(files.sha))
  assert.deepEqual(verifyCI({ ...files, report: fake }).reasons, ['INVALID_REPORT'])
  save(files.trustedPolicy, { ...policy, mode: 'solo' })
  assert.deepEqual(verifyCI(files).reasons, ['INVALID_POLICY'])
  save(files.trustedPolicy, policy)
  assert.deepEqual(verifyCI({ ...files, sha: git('write-tree') }).reasons, ['INVALID_SHA'])
  const next = makeCommit(team, files.sha)
  git('replace', files.sha, next)
  assert.deepEqual(verifyCI(files).reasons, ['GIT_REPLACEMENT_REF'])
})
