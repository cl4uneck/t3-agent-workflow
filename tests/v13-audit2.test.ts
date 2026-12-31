// Audit 2, Collaboration. Only private temporary profiles, synthetic repos and loopback servers.
import assert from 'node:assert/strict'
import { execFile, spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { openFlow } from '../cli/flow-context.ts'
import type { CliContext } from '../cli/main.ts'
import { CSV_SUITE, ensureTutorialRepo, tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { verifyCI } from '../collab/ci-verify.ts'
import { ClaimError, proofOf } from '../collab/claims.ts'
import { createClaimsClient } from '../collab/claims-client.ts'
import { ClaimsStore } from '../collab/claims-store.ts'
import { listen, send } from '../collab/loopback.ts'
import { canonicalJson, computeProposalDigest, sha256Hex } from '../engine/canonical.ts'
import { githubSourceId, hashSnapshot, snapshotFromGitHubItem } from '../engine/ingestion.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { startClaimsServer } from '../server/claims-server.ts'
import { teamRulesHash } from '../shared/team-schema.ts'
import { projectEvent } from '../telemetry/event-schema.ts'

const root = resolve(import.meta.dirname, '..')
const cli = join(root, 'cli', 'main.ts')
const repository = { host: 'github.com', repoId: '314' }
const project = 'csv-demo'
const item = { number: 7, id: '2007', title: 'Keep first entry for issue seven', body: 'CSV rows', labels: ['z', 'a'], state: 'open',
  updated_at: '2026-12-01T00:00:00Z', user: { login: 'author' }, html_url: 'https://github.com/example/project/issues/7' }
const score = ['--score', 'impact=3,urgency=3,confidence=3,effort=0']
const start = ['start', '--claim-issue', '7', ...score]
const claim = ['claims', 'claim', '--issue', '7']
const json = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'))
const write = (file: string, data: unknown) => fs.writeFileSync(file, JSON.stringify(data), { mode: 0o600 })
const temp = () => fs.mkdtempSync(join(tmpdir(), 'flow-audit2-claims-'))

async function fixture(t: TestContext) {
  const dir = temp()
  const key = randomBytes(24).toString('hex')
  const token = join(dir, 'registry.token')
  fs.writeFileSync(token, key, { mode: 0o600 })
  let now = 1000
  const registry = await startClaimsServer({ dbPath: ':memory:', clock: () => now, leaseMs: 1000,
    projects: { [project]: { repository, tokenHash: sha256Hex(key) } } })
  let reads = 0, writes = 0, changeAt = Infinity, holder = 'Alice'
  const github = await listen(0, (req, res) => {
    if (req.method !== 'GET') { writes++; return send(res, 405, {}) }
    if (req.url === '/repos/example/project') return send(res, 200, { id: repository.repoId })
    if (req.url !== '/repos/example/project/issues/7') return send(res, 404, {})
    if (++reads === changeAt) holder = 'Bob'
    send(res, 200, { ...item, assignees: [{ login: holder }] })
  })
  t.after(async () => {
    await Promise.all([registry.close(), github.close()])
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 })
    assert.equal(writes, 0)
  })
  function actor(name: string) {
    const profile = join(dir, name)
    const state = join(profile, 'state')
    const receipt = join(state, 'claims', project + '-7.json')
    const run = (args: string[], crashAfter = '') => new Promise<Record<string, any>>((resolve, reject) => {
      execFile(process.execPath, [cli, ...args, '--profile', profile, '--project', project, '--json'], {
        encoding: 'utf8', timeout: 60_000, windowsHide: true, env: { ...process.env,
          T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '', T3_FLOW_PROFILE: profile,
          T3_FLOW_TEST_CRASH_AFTER: crashAfter, T3_EXECUTABLE: '', T3CODE_LAUNCHER_PATH: '' },
      }, (err, stdout, stderr) => {
        try {
          assert.ok(stdout, stderr)
          assert.ok(!(stdout + stderr).includes(key))
          resolve({ ...JSON.parse(stdout), exit: err ? err.code : 0 })
        } catch (e) { reject(e) }
      })
    })
    const ok = async (args: string[]) => {
      const result = await run(args)
      assert.equal(result.exit, 0, JSON.stringify(result))
      return result
    }
    const configure = (githubUrl = github.url, claimsUrl = registry.url, host = repository.host) => [
      'claims', 'configure', '--claims-url', claimsUrl, '--token-file', token, '--actor', name,
      '--host', host, '--repo-id', 'example/project', '--github-url', githubUrl,
    ]
    const flow = () => openFlow({ value: () => profile } as unknown as CliContext)
    const inspect = (id?: string) => {
      const journal = new RunJournal(state, flow().profile.installationId)
      try {
        assert.equal(journal.verify().ok, true)
        const run = id ? journal.getRun(id)! : journal.listRuns()[0]
        return { run, events: journal.events({ runId: run.runId }) }
      } finally { journal.close() }
    }
    const interrupt = async (args = start, stage = 'export-snapshot') => {
      const result = await run(args, stage)
      assert.equal(result.exit, 1, JSON.stringify(result))
      const current = inspect().run
      assert.equal(current.status, 'running', JSON.stringify(result))
      assert.equal(current.currentStage, stage)
      return current.runId
    }
    return { profile, state, receipt, run, ok, flow, inspect, interrupt, configure }
  }
  const alice = actor('Alice')
  await alice.ok(['setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--yes'])
  await alice.ok([...alice.configure(), '--yes'])
  return { ...alice, actor, advance(ms: number) { now += ms }, assign(name: string) { holder = name },
    reassignAfter(n: number) { changeAt = reads + n } }
}

function blocked(f: Awaited<ReturnType<typeof fixture>>, runId: string, code: string) {
  const { run, events } = f.inspect(runId)
  assert.equal(run.status, 'blocked')
  assert.equal(run.currentStage, 'claim-check')
  assert.equal(events.at(-1)?.stage, 'claim-check')
  assert.equal(events.at(-1)?.outcome, 'blocked')
  assert.equal(events.at(-1)?.code, code)
}

test('A2-07 simultaneous CLI starts reserve a single run, and the loser identifies it', async t => {
  const f = await fixture(t)
  const receipt = await f.ok(claim)
  const results = await Promise.all([f.run(start), f.run(start)])
  const [winner, loser] = results.sort((a, b) => a.exit - b.exit)
  assert.equal(winner.exit, 0, JSON.stringify(results))
  assert.equal(winner.run.status, 'waiting_owner')
  assert.equal(loser.exit, 1)
  assert.equal(loser.code, 'CLAIM_RUN_EXISTS', JSON.stringify(loser))
  assert.ok(loser.error.includes(winner.run.runId))
  const marker = json(join(f.state, 'claims', 'runs', receipt.claimId + '.json'))
  assert.equal(marker.runId, winner.run.runId)
  assert.deepEqual(marker, json(join(winner.artifacts, 'claim.json')))
  // A missing binding cannot silently turn a claimed run into an ordinary manual run.
  fs.unlinkSync(join(winner.artifacts, 'claim.json'))
  const missing = await f.run(['start', '--resume', winner.run.runId])
  assert.equal(missing.exit, 1)
  assert.equal(missing.code, 'CLAIM_MISMATCH', JSON.stringify(missing))
  blocked(f, winner.run.runId, missing.code)
})

test('A2-07 replacement lease for the very same actor, source and installation cannot resume an older run', async t => {
  const f = await fixture(t)
  const first = await f.ok(claim)
  const id = await f.interrupt()
  const old = json(f.receipt)
  f.advance(1000)
  const next = await f.ok(['claims', 'recover', '--issue', '7'])
  assert.notEqual(next.claimId, first.claimId)
  assert.ok(json(f.receipt).fencingToken > old.fencingToken)
  const denied = await f.run(['start', '--resume', id])
  assert.equal(denied.exit, 1)
  assert.equal(denied.code, 'CLAIM_MISMATCH')
  blocked(f, id, denied.code)
  assert.equal((await f.ok(start)).run.status, 'waiting_owner')
})

test('A2-08 verified GitHub snapshot, journal and digest identify the same work, decision re-checks the lease', async t => {
  const f = await fixture(t)
  const receipt = await f.ok(claim)
  const card = join(f.profile, 'unrelated.json')
  write(card, { uuid: 'b3d26029-a3ff-4391-a614-80bc35cc2111', title: 'Manual issue' })
  for (const extra of [['--tutorial'], ['--issue', card]]) {
    const bad = await f.run([...start, ...extra])
    assert.notEqual(bad.exit, 0)
    assert.equal(bad.code, 'USAGE')
  }
  const result = await f.ok(start)
  const id = result.run.runId
  const binding = json(join(result.artifacts, 'claim.json'))
  const source = githubSourceId(repository.host, repository.repoId, item.id)
  assert.equal(result.run.sourceId, source)
  assert.equal(binding.sourceId, receipt.sourceId)
  assert.equal(binding.registryRunId, receipt.runId)
  assert.equal(binding.githubSourceId, source)
  assert.equal(binding.revision, hashSnapshot(snapshotFromGitHubItem(item)))
  assert.equal(binding.fencingToken, json(f.receipt).fencingToken)
  const ingest = json(join(result.artifacts, 'ingest-and-route.json'))
  assert.equal(ingest.title, item.title)
  assert.equal(ingest.snapshotHash, binding.revision)
  const proposal = json(join(result.artifacts, 'proposal.json'))
  assert.equal(proposal.goal, item.title)
  assert.equal(proposal.source.sourceId, source)
  const { fencingToken, ...other } = binding
  assert.deepEqual(proposal.source.claim, { ...other, fencingGeneration: fencingToken })
  assert.equal(computeProposalDigest(proposal), result.proposal.digest)
  const event = f.inspect(id).events.find(e => e.stage === 'claim-bound')!
  assert.deepEqual(event.metrics, {
    githubHost: repository.host, githubRepoId: repository.repoId, githubIssueNumber: item.number, githubIssueId: item.id,
    claimActor: 'Alice', claimId: receipt.claimId, claimRevision: receipt.revision, fencingGeneration: fencingToken,
  })
  assert.equal(event.code, 'sha256:' + sha256Hex(canonicalJson(binding)))
  const projected = projectEvent(event, { installationAlias: 'alias' })
  assert.deepEqual(projected.metrics, {})
  assert.equal(projected.code, null)
  const { verifyRunClaim } = await import('../cli/start.ts')
  assert.deepEqual(await verifyRunClaim(f.flow(), result.artifacts), binding)
  f.assign('Bob')
  await assert.rejects(verifyRunClaim(f.flow(), result.artifacts), { code: 'CLAIM_MISMATCH' })
  const decision = await f.run(['start', '--decide', id, '--choice', 'proceed_local_approval'])
  assert.equal(decision.exit, 1)
  assert.equal(decision.code, 'CLAIM_MISMATCH')
  assert.equal(fs.existsSync(join(result.artifacts, 'decision.json')), false)
  blocked(f, id, decision.code)
  f.assign('Alice')
  await assert.rejects(verifyRunClaim(f.flow(), result.artifacts), { code: 'CLAIM_MISMATCH' })
})

test('A2-17 initial and mid-step claim loss persist blocked on start and resume', async t => {
  const f = await fixture(t)
  const missing = await f.run(start)
  assert.equal(missing.exit, 1)
  assert.equal(missing.code, 'CLAIM_MISMATCH')
  blocked(f, f.inspect().run.runId, missing.code)
  await f.ok(claim)
  const interrupted = await f.interrupt()
  f.assign('Bob')
  const mismatch = await f.run(['start', '--resume', interrupted])
  assert.equal(mismatch.exit, 1)
  assert.equal(mismatch.code, 'CLAIM_MISMATCH')
  blocked(f, interrupted, mismatch.code)
  for (const resume of [false, true]) {
    f.assign('Alice')
    f.advance(1000)
    await f.ok(['claims', 'recover', '--issue', '7'])
    const id = resume ? await f.interrupt() : null
    f.reassignAfter(2)
    const lost = await f.run(id ? ['start', '--resume', id] : start)
    assert.equal(lost.exit, 1)
    assert.equal(lost.code, 'ASSIGNEE_CHANGED')
    blocked(f, id ?? f.inspect().run.runId, lost.code)
  }
})

test('A2-18 transfer back to the original holder is picked up by ordinary, repeatable claims claim', async t => {
  const alice = await fixture(t)
  const bob = alice.actor('Bob')
  const answers = join(bob.profile + '-answers.json')
  write(answers, { method: 'manual', project: { id: project, mode: 'team', repo: alice.flow().profile.projects[project].targetRepo, testSuites: ['csv'] }, testSuites: { csv: CSV_SUITE } })
  await bob.ok(['setup', '--answers', answers, '--accept-team-rules', '--yes'])
  await bob.ok([...bob.configure(), '--yes'])
  const first = await alice.ok(claim)
  const transfer = (to: string, alias: string) => ['claims', 'transfer', '--issue', '7', '--to', to, '--to-alias', alias, '--yes']
  const assigned = await alice.ok(transfer('Bob', bob.flow().profile.installationId))
  alice.assign('Bob')
  assert.equal((await bob.ok(claim)).claimId, assigned.claimId)
  const returned = await bob.ok(transfer('Alice', alice.flow().profile.installationId))
  alice.assign('Alice')
  assert.notEqual(returned.claimId, first.claimId)
  assert.equal((await alice.ok(claim)).claimId, returned.claimId)
  alice.advance(200)
  const replay = await alice.ok(claim)
  assert.equal(replay.claimId, returned.claimId)
  assert.equal(replay.leaseExpiresAt, returned.leaseExpiresAt)
})

test('A2-19 configure previews allow trusted GitHub HTTPS, reject other destinations and non-loopback registries', async t => {
  const f = await fixture(t)
  assert.equal((await f.ok(f.configure('https://api.github.com'))).dryRun, true)
  assert.equal((await f.ok(f.configure('https://github.example/api/v3', undefined, 'github.example'))).dryRun, true)
  for (const args of [
    f.configure('http://api.github.com'), f.configure('https://other.example'), f.configure('https://user@api.github.com'),
    f.configure('https://api.github.com', 'https://127.0.0.1'), f.configure('https://api.github.com', 'http://registry.example'),
  ]) {
    const denied = await f.run(args)
    assert.equal(denied.exit, 1)
    assert.equal(denied.code, 'CLAIMS_CONFIG_INVALID')
  }
})

test('A2-09 CI checks model and family independently, including explicit human evidence', t => {
  const dir = temp()
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const team = tutorialTeamDeclaration('1.3.0')
  team.models.reviewer = { allowed: ['trusted/model-a@1'], families: ['family-a'] }
  const { repo, sha } = ensureTutorialRepo(join(dir, 'candidate'), root, { team })
  const trustedPolicy = join(dir, 'policy.json'), report = join(dir, 'evidence.json')
  write(trustedPolicy, { schemaVersion: 1, projectId: project, rulesHash: teamRulesHash(team), requiredTests: ['csv'], review: team.review })
  const check = (reviewerModel?: string, reviewerModelFamily = 'family-a') => {
    write(report, {
      schemaVersion: 1, sha, authorId: 'author', authorModelFamily: 'family-c', tests: [{ name: 'csv', status: 'pass' }],
      reviews: [{ sha, reviewerId: 'reviewer', reviewerModel, reviewerModelFamily, verdict: 'clean' }],
    })
    return verifyCI({ repo, sha, trustedPolicy, report })
  }
  assert.equal(check('trusted/model-a@1').verdict, 'pass')
  assert.deepEqual(check('model-b').reasons, ['REVIEWER_MODEL_NOT_ALLOWED'])
  assert.deepEqual(check('trusted/model-a@1', 'family-b').reasons, ['REVIEWER_FAMILY_NOT_ALLOWED'])
  assert.deepEqual(check(undefined).reasons, ['INVALID_REPORT'])
  assert.deepEqual(check('human').reasons, ['INVALID_REPORT'])
  assert.deepEqual(check('human', 'human').reasons, ['REVIEWER_MODEL_NOT_ALLOWED', 'REVIEWER_FAMILY_NOT_ALLOWED'])
  const denied = spawnSync(process.execPath, [cli, 'claims', 'ci-verify', '--repo', repo, '--sha', sha,
    '--trusted-policy', trustedPolicy, '--report', report, '--json'], { encoding: 'utf8' })
  assert.equal(denied.status, 1, denied.stderr)
  assert.equal(JSON.parse(denied.stdout).verdict, 'fail')
})

test('A2-31 step checks use registry time, renew under half a lease, and stop on a failed renewal', async t => {
  const executeLegacy = ClaimsStore.prototype.execute
  t.mock.method(ClaimsStore.prototype, 'execute', function (this: ClaimsStore, ...args: Parameters<typeof executeLegacy>) {
    const result = executeLegacy.apply(this, args)
    if (!result) return result
    const { leaseMs, ...legacy } = result
    return legacy
  })
  const f = await fixture(t)
  const first = await f.ok(claim)
  const proof = proofOf(json(f.receipt))
  f.advance(500)
  const id = await f.interrupt()
  assert.equal(json(f.receipt).leaseExpiresAt, first.leaseExpiresAt, 'exactly half remains')
  f.advance(1)
  const current = await f.ok(['start', '--resume', id])
  assert.equal(current.run.status, 'waiting_owner')
  assert.equal(json(f.receipt).leaseExpiresAt, first.leaseExpiresAt + 501)
  assert.deepEqual(proofOf(json(f.receipt)), proof)
  f.advance(1000)
  await f.ok(['claims', 'recover', '--issue', '7'])
  const expected = proofOf(json(f.receipt))
  f.advance(501)
  let sent: unknown
  const execute = ClaimsStore.prototype.execute
  t.mock.method(ClaimsStore.prototype, 'execute', function (this: ClaimsStore, ...args: Parameters<typeof execute>) {
    if (args[2] === 'renew') {
      sent = args[3]
      throw new ClaimError('STALE_FENCING_TOKEN')
    }
    return execute.apply(this, args)
  })
  const lost = await f.run(start)
  assert.deepEqual(sent, expected)
  assert.equal(lost.exit, 1)
  assert.equal(lost.code, 'STALE_FENCING_TOKEN')
  blocked(f, f.inspect().run.runId, lost.code)
})

test('A2-31 registry CLI accepts --lease-ms and refuses an invalid duration', async t => {
  const dir = temp()
  const projects = join(dir, 'projects.json')
  const token = randomBytes(24).toString('hex')
  write(projects, { [project]: { repository, tokenHash: sha256Hex(token) } })
  const args = [join(root, 'server/claims-server.ts'), '--db', ':memory:', '--projects', projects, '--lease-ms']
  const processHandle = spawn(process.execPath, [...args, '180000'], { stdio: ['ignore', 'pipe', 'pipe'] })
  const exited = once(processHandle, 'exit')
  t.after(async () => {
    if (processHandle.exitCode === null) processHandle.kill()
    await exited
    fs.rmSync(dir, { recursive: true, force: true })
  })
  const url = await Promise.race([once(processHandle.stdout, 'data').then(([data]) => String(data).trim()), exited.then(() => '')])
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/)
  const client = createClaimsClient({ url, token, projectId: project })
  const before = Date.now()
  const result = await client.claim({ actor: 'Alice', installationAlias: 'alias', requestId: 'req', runId: 'run',
    issueKey: { ...repository, number: 7 }, issueId: item.id, revision: hashSnapshot(snapshotFromGitHubItem(item)), baseSha: 'a'.repeat(40) })
  assert.equal(result.leaseMs, 180000)
  assert.ok(result.leaseExpiresAt >= before + 180000 && result.leaseExpiresAt <= Date.now() + 180000)
  const invalid = spawnSync(process.execPath, [...args, '0'], { encoding: 'utf8', timeout: 5_000 })
  assert.equal(invalid.status, 1)
  assert.match(invalid.stderr, /--lease-ms/)
})

test('A2-32 replay after losing a step artifact preserves event IDs, preflight and close are keyed', async t => {
  const f = await fixture(t)
  const id = await f.interrupt(['start', '--tutorial'], 'ingest-and-route')
  const original = f.inspect(id).events.find(e => e.stage === 'ingest-and-route')!
  fs.unlinkSync(join(f.state, 'runs', id, 'ingest-and-route.json'))
  await f.ok(['start', '--resume', id])
  for (let i = 0; i < 2; i++) await f.ok(['start', '--close', id])
  const { events } = f.inspect(id)
  assert.deepEqual(events.filter(e => e.stage === 'ingest-and-route'), [original])
  assert.equal(events.filter(e => e.stage === 'close').length, 1)
  const db = new DatabaseSync(join(f.state, 'journal', 'runs.sqlite'), { readOnly: true })
  try {
    const rows = db.prepare('SELECT event_id FROM event_keys WHERE run_id=?').all(id)
    const keyed = new Set(rows.map(r => r.event_id))
    for (const e of events) if (e.stage !== 'resume') assert.ok(keyed.has(e.eventId), e.stage)
  } finally { db.close() }
})

test('A2-08 approve re-checks the claim of a claimed run before signing', async t => {
  const f = await fixture(t)
  await f.ok(claim)
  const result = await f.ok(start)
  const file = join(result.artifacts, 'proposal.json')
  const signed = await f.run(['approve', '--proposal', file, '--run-id', 'fix-claimed-1'])
  assert.equal(signed.exit, 0, JSON.stringify(signed))
  const forged = json(file)
  forged.source.claim.claimId = 'claim-' + 'f'.repeat(32)
  const forgedFile = join(f.profile, 'forged-proposal.json'); write(forgedFile, forged)
  const wrong = await f.run(['approve', '--proposal', forgedFile, '--run-id', 'fix-claimed-2'])
  assert.equal(wrong.exit, 1); assert.equal(wrong.code, 'CLAIM_MISMATCH')
  for (const change of [
    (p: any) => { delete p.source.claim },
    (p: any) => { delete p.source.claim; p.source.sourceId = 'manual:changed' },
    (p: any) => { p.source.claim.fencingGeneration++ },
    (p: any) => { p.source.sourceId += '9' },
    (p: any) => { p.goal += ' changed' },
  ]) {
    const edited = json(file)
    change(edited)
    write(forgedFile, edited)
    const rejected = await f.run(['approve', '--proposal', forgedFile, '--run-id', 'fix-edited'])
    assert.equal(rejected.exit, 1)
    assert.equal(rejected.code, 'CLAIM_MISMATCH', JSON.stringify(rejected))
  }
  f.assign('Bob')
  const lost = await f.run(['approve', '--proposal', file, '--run-id', 'fix-claimed-3'])
  assert.equal(lost.exit, 1); assert.equal(lost.code, 'CLAIM_MISMATCH', JSON.stringify(lost))
})

test('A3-06 only one process can resume an interrupted claim', async t => {
  const f = await fixture(t)
  await f.ok(claim)
  const id = await f.interrupt()
  const args = ['start', '--resume', id]
  const db = new DatabaseSync(join(f.state, 'journal', id + '.lock.db'))
  try {
    db.exec('BEGIN IMMEDIATE')
    const busy = await f.run(args)
    assert.equal(busy.code, 'RUN_BUSY', JSON.stringify(busy))
    assert.equal(f.inspect(id).events.some(e => e.stage === 'resume'), false)
  } finally { db.close() }
  const results = await Promise.all([f.run(args), f.run(args)])
  assert.ok(results.some(r => r.exit === 0))
  for (const r of results) assert.ok(r.code === 'RUN_BUSY' || r.run?.status === 'waiting_owner', JSON.stringify(r))
  assert.equal(f.inspect(id).events.filter(e => e.stage === 'resume').length, 1)
})
