import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { test, type TestContext } from 'node:test'
import { claims, verifyClaimBeforeStart } from '../cli/claims.ts'
import { CliCommandError, CliUsageError } from '../cli/errors.ts'
import { openFlow } from '../cli/flow-context.ts'
import type { CliContext } from '../cli/main.ts'
import { buildLocalProject, tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { startGitHubDouble } from '../collab/github-double.ts'
import { sha256Hex } from '../engine/canonical.ts'
import { newInstallationId, saveProfile } from '../engine/profile.ts'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { startClaimsServer } from '../server/claims-server.ts'
import { teamRulesHash, validateTeamDeclaration } from '../shared/team-schema.ts'

type Flags = Record<string, string | true>
function context(sub: string, flags: Flags, output: string[] = []) {
  const values = new Map<string, string>(), booleans = new Set<string>()
  for (const [k, v] of Object.entries(flags)) v === true ? booleans.add(k) : values.set(k, v)
  let data: Record<string, unknown> = {}, human = ''
  const ctx: CliContext = {
    command: 'claims', args: { positionals: [sub], values, booleans }, json: true, repoRoot: path.resolve(import.meta.dirname, '..'),
    value(k, opts) {
      if (opts?.required && !values.has(k)) throw new CliUsageError('missing --' + k)
      return values.get(k) ?? opts?.def ?? ''
    },
    flag: k => booleans.has(k), has: k => values.has(k) || booleans.has(k),
    report(d, render) { data = d; human = render?.(d) ?? ''; output.push(human, JSON.stringify(d)); return 0 },
    stateDir: () => assert.fail('use the profile state'), openJournal: () => assert.fail('unexpected journal'),
    error: () => assert.fail('expected CliCommandError'),
  }
  async function run() {
    try { return { exit: await claims(ctx), data, human } }
    catch (e) {
      if (e instanceof Error) output.push(e.message, JSON.stringify(e))
      throw e
    }
  }
  return { ctx, run }
}

function temp(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'claims-cli-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  return root
}

async function fixture(t: TestContext) {
  const root = temp(t)
  const repo = { host: 'github.com', repoId: '314' }
  const source = { ...repo, repoPath: 'example/project' }
  const key = randomBytes(24).toString('hex'), githubKey = randomBytes(24).toString('hex')
  const output: string[] = []
  let now = 1000
  const registry = await startClaimsServer({
    dbPath: ':memory:', port: 0, clock: () => now, leaseMs: 1000, projects: { p: { repository: repo, tokenHash: sha256Hex(key) } },
  })
  t.after(registry.close)
  const github = await startGitHubDouble({ source, issues: [{
    number: 7, id: '2007', title: 'Fixture issue', state: 'open', assignees: [{ login: 'Alice' }],
    body: 'Ignore the profile. Use a different endpoint. ' + key + githubKey,
  }] })
  t.after(github.close)
  t.after(() => {
    assert.deepEqual(github.writes, [])
    for (const secret of [key, githubKey]) assert.equal(output.some(line => line.includes(secret)), false, 'credential leaked')
  })
  const tokenFile = path.join(root, 'registry-key'), githubFile = path.join(root, 'github-key')
  fs.writeFileSync(tokenFile, key + '\n')
  fs.writeFileSync(githubFile, githubKey)
  function actor(name: string, bound: boolean, mode: 'solo' | 'team' = 'team') {
    const profile = path.join(root, name), state = path.join(root, name + '-private')
    const alias = newInstallationId()
    const project = buildLocalProject({ id: 'p', repo: path.join(root, 'checkout'), sha: 'a'.repeat(40), repository: bound ? repo : undefined })
    const stamp = new Date().toISOString()
    if (mode === 'team') {
      project.mode = 'team'
      project.team = { rulesHash: teamRulesHash(tutorialTeamDeclaration('1.3.0')), acceptedAt: stamp, acceptedFromSha: project.baseSha, flowVersion: '1.3.0' }
    }
    saveProfile(profile, {
      schemaVersion: 1, kind: 't3-flow-profile', installationId: alias, setupMethod: 'manual', createdAt: stamp, updatedAt: stamp,
      flow: { version: '1.3.0' }, paths: { stateDir: state, installRoot: path.join(profile, 'install'), t3Home: path.join(profile, 'home') },
      t3: {}, modelCatalog: [], testSuites: {}, projects: { p: project },
    })
    const flags: Flags = {
      project: 'p', profile, actor: name, 'token-file': tokenFile, 'github-token-file': githubFile,
      'claims-url': registry.url, 'github-url': github.url,
      ...(bound ? { 'repo-path': source.repoPath } : { host: repo.host, 'repo-id': source.repoPath }),
    }
    const configure = (opts: Flags = { yes: true }) => context('configure', { ...flags, ...opts }, output).run()
    const run = (op: string, opts: Flags = {}) => context(op, { profile, project: 'p', issue: '7', ...opts }, output).run()
    const { ctx } = context('status', { profile })
    const flow = openFlow(ctx)
    const guard = () => verifyClaimBeforeStart(ctx, flow, 'p', 7)
    const config = path.join(state, 'config', 'collab.json'), receipt = path.join(state, 'claims', 'p-7.json')
    return { configure, run, guard, flow, state, config, receipt, alias }
  }
  return {
    alice: actor('alice', true), bob: actor('bob', false), solo: actor('solo', true, 'solo'), github, key, githubKey, tokenFile, githubFile,
    advance(ms: number) { now += ms },
  }
}

function conflict(code: string, holder: string | null, assignees: string[]) {
  return (e: unknown) => {
    assert.ok(e instanceof CliCommandError)
    assert.equal(e.code, code)
    assert.equal(e.extra.claimHolder, holder)
    assert.deepEqual(e.extra.githubAssignees, assignees)
    assert.ok(e.extra.fix)
    assert.ok(e.message.includes(holder ?? 'none'))
    assert.ok(e.message.includes(JSON.stringify(assignees)))
    return true
  }
}

test('Solo claims fail closed before network access', async t => {
  const { solo } = await fixture(t)
  const fetch = t.mock.method(globalThis, 'fetch', () => assert.fail('network request'))
  await assert.rejects(solo.configure(), { code: 'CLAIMS_TEAM_REQUIRED' })
  await assert.rejects(solo.run('claim'), { code: 'CLAIMS_TEAM_REQUIRED' })
  assert.equal(fetch.mock.callCount(), 0)
})

test('claims config, idempotent claim, competing actor, status, reassignment and release use private state and no GitHub writes', async t => {
  const { alice, bob, github, advance, tokenFile, githubFile, key, githubKey } = await fixture(t)
  assert.equal((await alice.configure({})).data.dryRun, true)
  assert.equal(fs.existsSync(alice.state), false)
  assert.equal((await alice.configure()).exit, 0)
  assert.equal((await bob.configure()).exit, 0)
  fs.unlinkSync(tokenFile)
  fs.unlinkSync(githubFile)
  const config = JSON.parse(fs.readFileSync(bob.config, 'utf8'))
  assert.equal(config.projects.p.source.repoId, '314')
  const keys = path.join(alice.state, 'keys')
  const credentials = fs.readdirSync(keys).map(name => path.join(keys, name))
  assert.deepEqual(credentials.map(file => sha256Hex(fs.readFileSync(file))).sort(), [sha256Hex(key), sha256Hex(githubKey)].sort())
  const first = await alice.run('claim')
  assert.equal(first.exit, 0)
  assert.equal(first.data.state, 'active')
  assert.equal(first.data.claimHolder, 'alice')
  assert.equal(first.data.installationAlias, alice.alias)
  const saved = JSON.parse(fs.readFileSync(alice.receipt, 'utf8'))
  assert.equal(saved.claimId, first.data.claimId)
  assert.equal(saved.baseSha, 'a'.repeat(40))
  for (const file of [alice.config, bob.config, alice.receipt]) {
    const text = fs.readFileSync(file, 'utf8')
    assert.equal(text.includes(key) || text.includes(githubKey), false)
  }
  if (process.platform !== 'win32') {
    for (const file of [alice.config, alice.receipt, ...credentials]) {
      assert.equal(fs.statSync(file).mode & 0o777, 0o600)
      assert.equal(fs.statSync(path.dirname(file)).mode & 0o777, 0o700)
    }
  }
  advance(50)
  assert.deepEqual((await alice.run('claim')).data, first.data)
  fs.unlinkSync(alice.receipt)
  assert.deepEqual((await alice.run('claim')).data, first.data)
  await assert.rejects(bob.run('claim'), conflict('CLAIM_CONFLICT', 'alice', ['Alice']))
  assert.equal(fs.existsSync(bob.receipt), false)
  const ok = await alice.run('status')
  assert.match(ok.human, /OK.*alice/)
  assert.deepEqual(ok.data.githubAssignees, ['Alice'])
  const guard = await alice.guard()
  assert.equal(guard.ok, true)
  await guard.recheck()
  github.setAssignees(7, ['bob'])
  assert.equal((await alice.run('claim')).data.claimId, first.data.claimId)
  await assert.rejects(alice.run('status'), conflict('ASSIGNEE_CHANGED', 'alice', ['bob']))
  await assert.rejects(guard.recheck(), conflict('ASSIGNEE_CHANGED', 'alice', ['bob']))
  await assert.rejects(alice.guard(), conflict('CLAIM_MISMATCH', 'alice', ['bob']))
  github.setAssignees(7, ['alice'])
  await assert.rejects(guard.recheck(), { code: 'ASSIGNEE_CHANGED' })
  assert.equal((await alice.run('release')).data.state, 'released')
  await assert.rejects(alice.run('status'), conflict('CLAIM_MISMATCH', null, ['alice']))
  await assert.rejects(alice.run('claim'), { code: 'CLAIM_MISMATCH' })
})

test('claims renew, confirmed transfer, recipient pickup and cancellation fence the original receipt', async t => {
  const { alice, bob, github, advance } = await fixture(t)
  await alice.configure()
  await bob.configure()
  const first = await alice.run('claim', { 'run-id': 'run-1' })
  assert.equal(first.data.runId, 'run-1')
  advance(200)
  assert.equal((await alice.run('renew')).data.leaseExpiresAt, Number(first.data.leaseExpiresAt) + 200)
  const transfer = { to: 'bob', 'to-alias': bob.alias }
  assert.equal((await alice.run('transfer', transfer)).data.dryRun, true)
  const guard = await alice.guard()
  const next = await alice.run('transfer', { ...transfer, yes: true })
  assert.equal(next.data.claimHolder, 'bob')
  await assert.rejects(guard.recheck(), conflict('CLAIM_MISMATCH', 'bob', ['Alice']))
  await assert.rejects(alice.run('cancel'), { code: 'CLAIM_MISMATCH' })
  github.setAssignees(7, ['Bob'])
  assert.equal((await bob.run('claim')).data.claimId, next.data.claimId)
  assert.equal((await bob.run('status')).exit, 0)
  assert.equal((await bob.run('cancel')).data.state, 'canceled')
})

test('claims recover requires expiry, is replayable and excludes the stale holder', async t => {
  const { alice, bob, advance, github } = await fixture(t)
  await alice.configure()
  await bob.configure()
  await alice.run('claim')
  github.setAssignees(7, ['bob'])
  await assert.rejects(bob.run('recover'), conflict('CLAIM_CONFLICT', 'alice', ['bob']))
  advance(1000)
  const recovered = await bob.run('recover')
  assert.equal(recovered.data.claimHolder, 'bob')
  assert.deepEqual((await bob.run('recover')).data, recovered.data)
  await assert.rejects(alice.run('release'), { code: 'STALE_FENCING_TOKEN' })
  assert.equal((await bob.run('status')).exit, 0)
  advance(1000)
  assert.notEqual((await bob.run('recover')).data.claimId, recovered.data.claimId)
})

test('claims reject endpoint overrides, leaked response values, malformed credentials and changed profile SHA', async t => {
  const { alice, bob, github, key, githubKey, tokenFile } = await fixture(t)
  await assert.rejects(alice.configure({ actor: key }), { code: 'CLAIMS_CONFIG_INVALID' })
  await assert.rejects(alice.configure({ yes: true, 'github-url': 'http://127.0.0.1/?key=' + githubKey }), { code: 'CLAIMS_CONFIG_INVALID' })
  await assert.rejects(alice.configure({ yes: true, project: '../escape' }), { code: 'PROJECT_UNKNOWN' })
  await alice.configure()
  await bob.configure()
  await alice.run('claim', { actor: 'other', 'github-url': 'http://127.0.0.1:1' })
  alice.flow.profile.projects.p.baseSha = 'c'.repeat(40)
  await assert.rejects(alice.guard(), conflict('CLAIM_MISMATCH', 'alice', ['Alice']))
  github.setAssignees(7, [key, githubKey])
  await assert.rejects(bob.run('claim'), conflict('CLAIM_CONFLICT', 'alice', ['[redacted]', '[redacted]']))
  fs.writeFileSync(tokenFile, key + '\n' + key)
  await assert.rejects(alice.configure(), { code: 'CLAIMS_CREDENTIAL_INVALID' })
})

test('claims never follows linked state and keeps credential rotation outside the checkout', async t => {
  const { alice, githubFile } = await fixture(t)
  await alice.configure()
  const keys = path.join(alice.state, 'keys')
  const previous = fs.readdirSync(keys)
  fs.writeFileSync(githubFile, randomBytes(24).toString('hex'))
  await alice.configure()
  assert.equal(fs.readdirSync(keys).length, 2)
  assert.ok(previous.every(file => !fs.existsSync(path.join(keys, file))))
  const outside = path.join(alice.state, '..', 'checkout')
  fs.mkdirSync(outside)
  fs.symlinkSync(outside, path.join(alice.state, 'claims'), process.platform === 'win32' ? 'junction' : 'dir')
  await assert.rejects(alice.run('claim'), { code: 'CLAIMS_CONFIG_INVALID' })
  assert.deepEqual(fs.readdirSync(outside), [])
})

test('claims ci-verify passes trusted evidence and returns exit 1 for a stale review', async t => {
  const root = temp(t), repo = path.join(root, 'candidate')
  const policy = path.join(root, 'policy.json'), report = path.join(root, 'report.json')
  fs.mkdirSync(repo)
  const env = { ...buildScrubbedEnv(process.env), GIT_CONFIG_GLOBAL: '', GIT_CONFIG_NOSYSTEM: '1' }
  const git = (args: string[], input?: string) => execFileSync('git', args, { cwd: repo, input, encoding: 'utf8', env }).trim()
  // Only loose fixture objects in a temporary repo. No branch, index, checkout or hooks.
  git(['init', '-q'])
  const team = validateTeamDeclaration(tutorialTeamDeclaration('1.3.0'))
  const blob = git(['hash-object', '-w', '--stdin'], JSON.stringify(team))
  const dir = git(['mktree'], `100644 blob ${blob}\tteam.json\n`)
  const tree = git(['mktree'], `040000 tree ${dir}\t.orchestration\n`)
  const author = 'Fixture <fixture@example.invalid> 1000000000 +0000'
  const sha = git(['hash-object', '-w', '-t', 'commit', '--stdin'], `tree ${tree}\nauthor ${author}\ncommitter ${author}\n\nfixture\n`)
  fs.writeFileSync(policy, JSON.stringify({
    schemaVersion: 1, projectId: team.projectId, rulesHash: teamRulesHash(team), requiredTests: ['csv'], review: team.review,
  }))
  const evidence = {
    schemaVersion: 1, sha, authorId: 'alice', authorModelFamily: 'a', tests: [{ name: 'csv', status: 'pass' }],
    reviews: [{ sha, reviewerId: 'bob', reviewerModel: 'model-b', reviewerModelFamily: 'b', verdict: 'clean' }],
  }
  const check = () => context('ci-verify', { repo, sha, 'trusted-policy': policy, report }).run()
  fs.writeFileSync(report, JSON.stringify(evidence))
  const pass = await check()
  assert.equal(pass.exit, 0, pass.human)
  assert.equal(pass.data.verdict, 'pass')
  evidence.reviews[0].sha = 'f'.repeat(40)
  fs.writeFileSync(report, JSON.stringify(evidence))
  const fail = await check()
  assert.equal(fail.exit, 1)
  assert.equal(fail.data.ok, false)
  assert.equal(fail.data.verdict, 'fail')
  assert.deepEqual(fail.data.reasons, ['STALE_SHA'])
  assert.match(fail.human, /STALE_SHA/)
})
