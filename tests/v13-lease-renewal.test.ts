import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { verifyClaimBeforeStart } from '../cli/claims.ts'
import type { Flow } from '../cli/flow-context.ts'
import { ClaimsStore } from '../collab/claims-store.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { createClaimsClient } from '../collab/claims-client.ts'
import { proofOf } from '../collab/claims.ts'
import { startGitHubDouble } from '../collab/github-double.ts'
import { createGitHubApi } from '../collab/github-api.ts'
import { startLeaseKeeper } from '../collab/lease-keeper.ts'
import { checkBeforeStart } from '../collab/start-guard.ts'
import { sha256Hex } from '../engine/canonical.ts'
import { startClaimsServer } from '../server/claims-server.ts'

const repository = { host: 'github.com', repoId: '314' }
const source = { ...repository, repoPath: 'example/project' }
const issueKey = { ...repository, number: 7 }
const projectId = 'csv-demo'
const actor = 'Alice'

async function fixture(t: TestContext, clock = Date.now) {
  const token = randomBytes(24).toString('hex')
  const server = await startClaimsServer({ dbPath: ':memory:', port: 0, leaseMs: 400, clock,
    projects: { [projectId]: { repository, tokenHash: sha256Hex(token) } } })
  t.after(server.close)
  const gh = await startGitHubDouble({ source, issues: [{
    number: 7, id: '2007', title: 'CSV first row', body: 'synthetic', state: 'open', assignees: [{ login: actor }],
  }] })
  t.after(gh.close)
  const client = createClaimsClient({ projectId, token, url: server.url })
  const github = createGitHubApi({ source, baseUrl: gh.url })
  async function session() {
    const { issueId, revision } = await github.getIssue(issueKey)
    const receipt = await client.claim({ actor, issueKey, issueId, revision, requestId: 'request', runId: 'run',
      installationAlias: 'local', baseSha: 'a'.repeat(40) })
    const proof = proofOf(receipt)
    const guard = await checkBeforeStart({ github, claims: client.confirmed(receipt), issueKey, actor,
      async renew() { await client.renew(proof) } })
    return { proof, guard }
  }
  return { token, server, gh, client, session }
}

test('400 ms lease covers a 1300 ms step without changing fencing generation', async t => {
  const { session } = await fixture(t)
  const { guard, proof } = await session()
  const keeper = guard.keepAlive()
  try {
    await delay(1300, undefined, { signal: keeper.signal })
    keeper.assertAlive()
    assert.ok(keeper.renewCount() >= 2)
    assert.deepEqual(proofOf((await guard.recheck()).claim), proof)
  } finally { await keeper.stop() }
})

test('transfer during work aborts the step and permanently fences queued checks', async t => {
  const { session, client } = await fixture(t)
  const { guard, proof } = await session()
  const lost: unknown[] = []
  const keeper = guard.keepAlive({ onLost: e => lost.push(e) })
  try {
    const step = assert.rejects(delay(1300, undefined, { signal: keeper.signal }), { name: 'AbortError' })
    await delay(170)
    await client.transfer({ ...proof, toActor: 'Bob', toInstallationAlias: 'pc-b', runId: 'transfer-b' })
    await step
    assert.equal(keeper.signal.aborted, true)
    assert.deepEqual(lost, [keeper.signal.reason])
    assert.throws(() => keeper.assertAlive(), { code: 'CLAIM_MISMATCH' })
    await assert.rejects(guard.recheck(), { code: 'CLAIM_MISMATCH' })
    assert.equal((await client.current(issueKey))?.actor, 'Bob')
  } finally { await keeper.stop() }
})

async function team(t: TestContext, clock: () => number) {
  const { server, token, gh, client } = await fixture(t, clock)
  const root = fs.mkdtempSync(join(tmpdir(), 'lease-test-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const file = join(root, 'token')
  fs.writeFileSync(file, token, { mode: 0o600 })
  const profile = join(root, 'profile')
  const state = join(profile, 'state')
  const receipt = join(state, 'claims', projectId + '-7.json')
  const nodeArgs: string[] = []
  const cli = async (...args: string[]) => {
    const { stdout } = await promisify(execFile)(process.execPath, [
      ...nodeArgs, join(import.meta.dirname, '..', 'cli', 'main.ts'), ...args, '--profile', profile,
      '--project', projectId, '--json',
    ], { timeout: 180_000, windowsHide: true, env: { ...process.env, T3_WORKFLOW_STATE_DIR: '', T3_FLOW_TEST_CRASH_AFTER: '' } })
    return JSON.parse(stdout)
  }
  const { installationId } = await cli('setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--yes')
  await cli('claims', 'configure', '--claims-url', server.url, '--token-file', file, '--actor', actor,
    '--host', repository.host, '--repo-id', source.repoPath, '--github-url', gh.url, '--yes')
  await cli('claims', 'claim', '--issue', '7')
  return { cli, gh, client, profile, receipt, state, installationId, nodeArgs }
}

test('claimed CLI run survives waiting_owner for more than two leases and accepts a decision', async t => {
  let now = 1000, increment = 0
  const { cli, gh, client, profile } = await team(t, () => now += increment)
  const { run, ownerAction, leaseKeepAliveCommand } = await cli('start', '--claim-issue', '7', '--score', 'impact=3,urgency=3,confidence=3,effort=0')
  assert.equal(run.status, 'waiting_owner')
  assert.equal(leaseKeepAliveCommand, `node cli/main.ts claims keep-alive --project csv-demo --issue 7 --profile '${profile}'`)
  const status = await cli('status', '--run', run.runId)
  const waiting = status.flow.runs[0]
  assert.equal(waiting.leaseKeepAliveCommand, leaseKeepAliveCommand)
  assert.ok(waiting.ownerAction.includes(leaseKeepAliveCommand))
  assert.ok(ownerAction.includes(leaseKeepAliveCommand))
  increment = 50
  const wait = await cli('claims', 'keep-alive', '--issue', '7', '--max-duration-ms', '3300')
  increment = 0
  assert.ok(now > 1800)
  assert.ok((await client.current(issueKey))!.leaseExpiresAt > now)
  assert.ok(wait.renewals >= 2)
  const result = await cli('start', '--decide', run.runId, '--choice', 'defer')
  assert.equal(result.run.status, 'completed')
  assert.deepEqual(gh.writes, [])
})

test('stop drains one in-flight renewal, refuses queued work and clears the timer', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const gate = Promise.withResolvers<void>()
  let calls = 0
  const keeper = startLeaseKeeper({ leaseMs: 300, async renew() { calls++; await gate.promise } })
  t.mock.timers.tick(100)
  await Promise.resolve()
  const queued = keeper.renewNow()
  let stopped = false
  const done = keeper.stop().then(() => { stopped = true })
  await Promise.resolve()
  assert.equal(stopped, false)
  assert.equal(calls, 1)
  gate.resolve()
  await assert.rejects(queued, /stopped/)
  await done
  t.mock.timers.tick(10_000)
  assert.equal(calls, 1)
  assert.equal(keeper.isAlive(), false)
  assert.equal(keeper.signal.aborted, false)
})

test('an outage latches the original error before another check can enter', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const outage = new Error('registry unreachable')
  let calls = 0
  const keeper = startLeaseKeeper({ leaseMs: 60_000, async renew() { calls++; throw outage } })
  t.mock.timers.tick(14_999)
  await Promise.resolve()
  assert.equal(calls, 0)
  t.mock.timers.tick(1)
  await assert.rejects(keeper.runSerialized(async () => assert.fail('entered after loss')), e => e === outage)
  assert.equal(keeper.lostError, outage)
  assert.equal(keeper.isAlive(), false)
  t.mock.timers.tick(60_000)
  await keeper.stop()
  assert.equal(calls, 1)
})

test('hung HTTP renewal times out at the confirmed deadline even while the main thread blocks', async t => {
  const received = Promise.withResolvers<string | undefined>()
  const closed = Promise.withResolvers<void>()
  const server = createServer((req, res) => {
    received.resolve(req.url)
    res.once('close', () => closed.resolve())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.close(); server.closeAllConnections() })
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  const start = performance.now()
  const keeper = startLeaseKeeper({ leaseMs: 1000, backgroundHttp: {
    endpoint: `http://127.0.0.1:${address.port}`, projectId, issueKey, actor, token: 'test',
    claimId: 'claim', installationAlias: 'local', runId: 'run', fencingToken: 1,
  } })
  try {
    assert.equal(await Promise.race([received.promise, keeper.ready]), '/v1/claims/csv-demo/renew')
    keeper.assertAlive()
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1050 - (performance.now() - start))
    assert.throws(() => keeper.assertAlive(), { code: 'CLAIM_MISMATCH' })
    assert.equal(keeper.isAlive(), false)
    await closed.promise
    assert.ok(performance.now() - start < 3000)
  } finally { await keeper.stop() }
})

test('legacy registry cadence uses remaining time with a one second minimum', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  for (const [remaining, interval] of [[200, 1000], [9000, 3000], [90000, 15000]]) {
    let calls = 0
    const keeper = startLeaseKeeper({ expiresAt: new Date(remaining).toISOString(), now: () => 0,
      async renew() { calls++ } })
    t.mock.timers.tick(interval - 1)
    await Promise.resolve()
    assert.equal(calls, 0)
    t.mock.timers.tick(1)
    await Promise.resolve()
    assert.equal(calls, 1)
    await keeper.stop()
  }
})

// A genuine SQLite write transaction on the receipt's lock database, held like a paused writer.
function holdLock(receipt: string) {
  const db = new DatabaseSync(receipt + '.lock.db')
  db.exec('PRAGMA busy_timeout = 0')
  db.exec('BEGIN IMMEDIATE')
  let open = true
  return { release() { if (!open) return; open = false; try { db.exec('ROLLBACK') } finally { db.close() } } }
}

test('claims renew is mutually excluded by a real BEGIN IMMEDIATE and recovers once it is released', async t => {
  const { cli, receipt } = await team(t, () => 1000)
  const held = holdLock(receipt)
  try {
    const started = performance.now()
    await assert.rejects(cli('claims', 'renew', '--issue', '7'), (e: any) => JSON.parse(e.stdout).code === 'CLAIMS_UNAVAILABLE')
    const elapsed = performance.now() - started
    assert.ok(elapsed >= 2500, `gave up after ${elapsed} ms`)
  } finally { held.release() }
  await cli('claims', 'renew', '--issue', '7')
  // A crashed or closed holder leaves no residue: a second renewal succeeds immediately.
  await cli('claims', 'renew', '--issue', '7')
})

test('a paused writer and a concurrent publisher are serialized without overwriting newer receipts', async t => {
  const { cli, receipt } = await team(t, () => 1000)
  const old = JSON.parse(fs.readFileSync(receipt, 'utf8'))
  const held = holdLock(receipt)
  let attempt: Promise<unknown> | undefined
  const newer = { ...old, leaseExpiresAt: old.leaseExpiresAt + 600_000 }
  try {
    attempt = cli('claims', 'renew', '--issue', '7')
    attempt.catch(() => {})
    await delay(1200)
    // The paused writer publishes while the competitor is blocked, well after any 30 s TTL would matter.
    fs.writeFileSync(receipt, JSON.stringify(newer, null, 2) + '\n')
    assert.equal((await Promise.race([attempt.then(() => 'done'), delay(100).then(() => 'blocked')])), 'blocked')
  } finally { held.release() }
  await attempt
  const final = JSON.parse(fs.readFileSync(receipt, 'utf8'))
  assert.equal(final.claimId, old.claimId)
  assert.ok(final.leaseExpiresAt >= newer.leaseExpiresAt, 'a stale writer overwrote the newer receipt')
})
test('worker renews a 600 ms lease while the main thread blocks for 1500 ms', async t => {
  const root = fs.mkdtempSync(join(tmpdir(), 'lease-worker-'))
  const token = randomBytes(24).toString('hex')
  const projects = join(root, 'projects.json')
  fs.writeFileSync(projects, JSON.stringify({ [projectId]: { repository, tokenHash: sha256Hex(token) } }))
  const server = spawn(process.execPath, [join(import.meta.dirname, '..', 'server', 'claims-server.ts'),
    '--projects', projects, '--db', ':memory:', '--lease-ms', '600'], { windowsHide: true })
  t.after(async () => {
    if (server.exitCode === null && !server.signalCode) {
      const done = once(server, 'exit')
      server.kill()
      await done
    }
    fs.rmSync(root, { recursive: true, force: true })
  })
  const lines = createInterface({ input: server.stdout })
  const [endpoint] = await once(lines, 'line', { signal: AbortSignal.timeout(10000) })
  const client = createClaimsClient({ url: endpoint, projectId, token })
  const installationAlias = 'local', runId = 'run'
  const claim = await client.claim({ actor, issueKey, issueId: '2007', revision: 'a'.repeat(64),
    requestId: 'request', runId, installationAlias, baseSha: 'a'.repeat(40) })
  const proof = proofOf(claim)
  const keeper = startLeaseKeeper({ leaseMs: 600, backgroundHttp: {
    ...proof, token, endpoint, projectId, installationAlias, runId,
  } })
  try {
    await keeper.ready
    keeper.assertAlive()
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500)
    keeper.assertAlive()
    assert.ok(keeper.renewCount() >= 2)
    const current = await client.current(issueKey)
    assert.equal(current?.state, 'active')
    assert.deepEqual(proofOf(current!), proof)
    await client.transfer({ ...proof, toActor: 'Bob', toInstallationAlias: 'other', runId: 'transfer-b' })
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500)
    assert.throws(() => keeper.assertAlive(), { code: 'CLAIM_MISMATCH' })
  } finally { await keeper.stop() }
})

test('lease cadence ignores a local clock skew of either sign', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  for (const skew of [-60_000, 60_000]) {
    let calls = 0
    const keeper = startLeaseKeeper({ now: () => Date.now() + skew, expiresAt: new Date(900).toISOString(),
      ...(skew > 0 ? { leaseMs: 900 } : { updatedAt: new Date(0).toISOString() }),
      async renew() { calls++ } })
    t.mock.timers.tick(299)
    await Promise.resolve()
    assert.equal(calls, 0)
    t.mock.timers.tick(1)
    await Promise.resolve()
    assert.equal(calls, 1)
    await keeper.stop()
  }
})

test('a delayed CLI renewal re-reads the receipt after a concurrent transfer', async t => {
  const { cli, receipt, client } = await team(t, () => 1000)
  const old = JSON.parse(fs.readFileSync(receipt, 'utf8'))
  let held: ReturnType<typeof holdLock> | undefined
  const entered = Promise.withResolvers<void>()
  const execute = ClaimsStore.prototype.execute
  t.mock.method(ClaimsStore.prototype, 'execute', function (this: ClaimsStore, ...args: Parameters<typeof execute>) {
    const result = execute.apply(this, args)
    if (args[2] === 'renew') {
      held = holdLock(receipt)
      entered.resolve()
    }
    return result
  })
  const attempt = cli('claims', 'renew', '--issue', '7')
  await Promise.race([entered.promise, attempt.then(() => assert.fail('unexpected success'))])
  try {
    await client.transfer({ ...proofOf(old), toActor: 'Bob', toInstallationAlias: 'other', runId: 'transfer-b' })
    await delay(200)
    fs.writeFileSync(receipt, JSON.stringify({ ...old, state: 'transferred' }))
  } finally { held?.release() }
  await assert.rejects(attempt, (e: any) => JSON.parse(e.stdout).code === 'STALE_FENCING_TOKEN')
  assert.equal(JSON.parse(fs.readFileSync(receipt, 'utf8')).state, 'transferred')
})

test('transfer inside synchronous snapshot export blocks the run before saving the step', async t => {
  const { cli, nodeArgs, receipt, state, installationId, client } = await team(t, () => 1000)
  const marker = join(state, 'export-started')
  // Pause only for the run directory, never for the sibling manifest's temporary file.
  // The lease worker inherits --import and exits on refusal while the CLI is blocked.
  const preload = `
    import fs from 'node:fs'
    import { syncBuiltinESMExports } from 'node:module'
    import { basename, dirname } from 'node:path'
    import { workerData } from 'node:worker_threads'
    const marker = ${JSON.stringify(marker)}
    const stopped = marker + '.worker-stopped'
    if (workerData?.controlBuf) process.once('exit', () => fs.writeFileSync(stopped, ''))
    const original = fs.rmSync
    fs.rmSync = function (path, options) {
      if (typeof path === 'string' && basename(dirname(path)) === 'snapshots' && /^local-[a-f0-9]{24}$/.test(basename(path))) {
        fs.writeFileSync(marker, basename(path), { flag: 'wx' })
        const wait = new Int32Array(new SharedArrayBuffer(4))
        const deadline = performance.now() + 10000
        while (!fs.existsSync(stopped) && performance.now() < deadline) Atomics.wait(wait, 0, 0, 10)
        if (!fs.existsSync(stopped)) fs.writeFileSync(marker + '.timeout', '')
      }
      return original(path, options)
    }
    syncBuiltinESMExports()
  `
  nodeArgs.push('--import', 'data:text/javascript,' + encodeURIComponent(preload))
  const result = cli('start', '--claim-issue', '7', '--score', 'impact=3,urgency=3,confidence=3,effort=0')
    .catch(e => JSON.parse(e.stdout))
  while (!fs.existsSync(marker)) {
    const early = await Promise.race([result, delay(25)])
    if (early) assert.fail(JSON.stringify(early))
  }
  const proof = proofOf(JSON.parse(fs.readFileSync(receipt, 'utf8')))
  await client.transfer({ ...proof, toActor: 'Bob', toInstallationAlias: 'other', runId: 'transfer-b' })
  assert.equal((await result).code, 'CLAIM_MISMATCH')
  assert.ok(!fs.existsSync(marker + '.timeout'), 'Lease worker did not stop during export')
  const runId = fs.readFileSync(marker, 'utf8')
  const journal = new RunJournal(state, installationId)
  try {
    assert.equal(journal.getRun(runId)?.status, 'blocked')
    assert.ok(!journal.events({ runId }).some(e => e.stage === 'export-snapshot' && e.outcome === 'ok'))
    assert.ok(!fs.existsSync(join(state, 'runs', runId, 'export-snapshot.json')))
  } finally { journal.close() }
})

test('Solo rejects claims before opening private files or attempting network access', async t => {
  const flow = {
    profile: { projects: { [projectId]: { mode: 'solo' } } },
    get paths() { assert.fail('accessed private state') },
  } as unknown as Flow
  const fetch = t.mock.method(globalThis, 'fetch', () => assert.fail('network request'))
  await assert.rejects(verifyClaimBeforeStart(undefined, flow, projectId, 7), { code: 'CLAIMS_TEAM_REQUIRED' })
  assert.equal(fetch.mock.callCount(), 0)
})
