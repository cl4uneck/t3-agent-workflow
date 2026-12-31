// tests/v12-cli.test.ts — v1.2 through the real CLI: Team delivery to the local test receiver, doctor probe,
// status separation, Solo sends nothing, tokens never printed. Receiver runs in-process on 127.0.0.1:0.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { setTimeout as wait } from 'node:timers/promises'
import { execFile, execFileSync, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { startReceiver } from '../server/telemetry-receiver.ts'
import { CSV_SUITE, tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { loadProfile, profilePaths } from '../engine/profile.ts'
import { readFlowVersion } from '../engine/flow-manifest.ts'

const REPO = path.resolve(import.meta.dirname, '..')
const CLI = path.join(REPO, 'cli', 'main.ts')
const TOKEN = 'tok-' + 'Zx9'.repeat(10)
type Res = { status: number; stdout: string; stderr: string; json: any }
function cli(args: string[]): Promise<Res> {
  return new Promise(resolve => execFile(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 180_000, env: { ...process.env, T3_WORKFLOW_STATE_DIR: '' } }, (err, stdout, stderr) => {
    let json: any = null
    try { json = JSON.parse(stdout) } catch { /* human */ }
    resolve({ status: err ? Number((err as any).code ?? 1) : 0, stdout, stderr, json })
  }))
}
function g(repo: string, ...a: string[]) { return execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@invalid', ...a], { cwd: repo, encoding: 'utf8' }).trim() }
const noToken = (r: Res) => assert.ok(!r.stdout.includes(TOKEN) && !r.stderr.includes(TOKEN), 'token never printed')

async function teamProfile(root: string, delivery: 'team-receiver' | 'none') {
  fs.mkdirSync(root, { recursive: true })
  const repo = path.join(root, 'команда repo')
  fs.cpSync(path.join(REPO, 'examples', 'csv-first-row', 'repo'), repo, { recursive: true })
  fs.mkdirSync(path.join(repo, '.orchestration'))
  const decl = tutorialTeamDeclaration(readFlowVersion(REPO))
  decl.journal = { ...decl.journal, delivery }
  fs.writeFileSync(path.join(repo, '.orchestration', 'team.json'), JSON.stringify(decl, null, 2))
  g(repo, 'init', '-q', '-b', 'main'); g(repo, 'add', '-A'); g(repo, 'commit', '-qm', 'base')
  const answers = path.join(root, 'answers.json')
  fs.writeFileSync(answers, JSON.stringify({ method: 'manual', project: { id: 'csv-demo', mode: 'team', repo, allowedPaths: ['src/'], snapshotPaths: ['src/', 'tests/', 'fixtures/'], testSuites: ['csv'] }, testSuites: { csv: CSV_SUITE } }))
  const profile = path.join(root, 'профиль')
  const s = await cli(['setup', '--answers', answers, '--accept-team-rules', '--yes', '--profile', profile, '--json'])
  assert.equal(s.status, 0, s.stdout + s.stderr)
  return profile
}

test('Team automatic delivery, explicit idempotent flush, readback and watch recovery after outage', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'v12 cli '))
  const rx = await startReceiver({ dbPath: path.join(root, 'receiver', 'events.sqlite'), projects: { 'csv-demo': createHash('sha256').update(TOKEN).digest('hex') } })
  try {
    const profile = await teamProfile(root, 'team-receiver')
    const tokenFile = path.join(root, 'token.txt'); fs.writeFileSync(tokenFile, TOKEN + '\n')
    const c = await cli(['telemetry', 'contract', '--project', 'csv-demo', '--profile', profile, '--json'])
    assert.equal(c.status, 0); assert.ok(c.json.excluded.length >= 5); assert.equal(c.json.teamRequiresDelivery, true)
    assert.equal(c.json.schemaVersion, 2)
    assert.equal(c.json.changes.needsConsent, true)
    assert.ok(['provider','model','retries'].every(k => c.json.changes.addedMetrics.includes(k)))
    const dry = await cli(['telemetry', 'enable', '--project', 'csv-demo', '--endpoint', rx.url, '--token-file', tokenFile, '--recipient', 'test receiver', '--profile', profile, '--json'])
    assert.equal(dry.json.changed, false, 'no consent → nothing enabled'); noToken(dry)
    const en = await cli(['telemetry', 'enable', '--project', 'csv-demo', '--endpoint', rx.url, '--token-file', tokenFile, '--recipient', 'test receiver', '--accept-data-contract', '--yes', '--profile', profile, '--json'])
    assert.equal(en.status, 0, en.stdout); noToken(en)
    const run = await cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', profile, '--json'])
    assert.equal(run.status, 0, run.stdout)
    const automatic = await cli(['telemetry', 'status', '--profile', profile, '--json'])
    const delivered = automatic.json.projects[0].queue.delivered
    assert.ok(delivered >= 8, `run events delivered automatically (${delivered})`)
    const f1 = await cli(['telemetry', 'flush', '--profile', profile, '--json'])
    assert.equal(f1.status, 0, f1.stdout); noToken(f1)
    assert.equal(f1.json.projects['csv-demo'].delivered, 0, 'already delivered before manual flush')
    const f2 = await cli(['telemetry', 'flush', '--profile', profile, '--json'])
    assert.equal(f2.json.projects['csv-demo'].enqueued, 0, 'repeat flush enqueues nothing new')
    const stats = await (await fetch(`${rx.url}/v1/stats?projectId=csv-demo`, { headers: { authorization: `Bearer ${TOKEN}` } })).json() as any
    assert.equal(stats.count, delivered, 'server counts each event once')
    const t = await cli(['telemetry', 'test', '--project', 'csv-demo', '--profile', profile, '--json'])
    assert.equal(t.status, 0, t.stdout); assert.equal(t.json.status, 'verified')
    const st = await cli(['telemetry', 'status', '--profile', profile, '--json'])
    const p = st.json.projects[0]
    assert.equal(p.journal.ok, true); assert.equal(p.queue.queued, 0); assert.ok(p.queue.lastDeliveryAgeMs !== null)
    noToken(st)
    // Doctor reports delivery separately and sends exactly one probe.
    const before = (await (await fetch(`${rx.url}/v1/stats?projectId=csv-demo`, { headers: { authorization: `Bearer ${TOKEN}` } })).json() as any).probes
    const d = await cli(['doctor', '--project', 'csv-demo', '--profile', profile, '--json'])
    assert.ok(d.json.checks.some((x: any) => x.id === 'telemetry.csv-demo' && x.status === 'ok'), d.stdout)
    const after = (await (await fetch(`${rx.url}/v1/stats?projectId=csv-demo`, { headers: { authorization: `Bearer ${TOKEN}` } })).json() as any).probes
    assert.equal(after, before + 1)
    // Receiver down: delivery waits, the local journal stays healthy, status says so.
    await rx.close()
    await cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', profile, '--json'])

    const st2 = await cli(['status', '--profile', profile, '--json'])
    const outbox = st2.json.flow.telemetry[0].queue
    assert.equal(st2.json.flow.telemetry[0].journal.ok, true)
    assert.ok(outbox.queued > 0 && outbox.nextAttemptAt > 0)
    assert.equal(outbox.lastError, 'TELEMETRY_UNAVAILABLE')
    const resumed = await startReceiver({ dbPath: path.join(root, 'receiver', 'events.sqlite'), port: Number(new URL(rx.url).port),
      projects: { 'csv-demo': createHash('sha256').update(TOKEN).digest('hex') } })
    const worker = spawn(process.execPath, [CLI, 'telemetry', 'watch', '--project', 'csv-demo', '--profile', profile, '--json'],
      { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, T3_WORKFLOW_STATE_DIR: '' } })
    const exited = once(worker, 'exit')
    let output = ''
    worker.stdout.on('data', data => { output += data })
    worker.stderr.on('data', data => { output += data })
    try {
      const deadline = Date.now() + 20_000
      while (!output.includes('"state":"ready"') && worker.exitCode === null && Date.now() < deadline) await wait(50)
      assert.ok(output.includes('"state":"ready"'), output)
      assert.ok(!output.includes(TOKEN))
      const afterRestart = await cli(['telemetry', 'status', '--profile', profile, '--json'])
      const queue = afterRestart.json.projects[0].queue
      assert.equal(queue.queued, 0)
      assert.equal(queue.lastError, null)
      assert.equal(queue.delivered, outbox.delivered + outbox.queued)
      assert.ok(queue.retries >= outbox.queued)
      const check = await cli(['telemetry', 'test', '--project', 'csv-demo', '--profile', profile, '--json'])
      assert.equal(check.json.comparison.matches, true)
      assert.equal(check.json.comparison.receiver.count, queue.delivered + 1)
    } finally {
      worker.kill('SIGTERM')
      await exited
      await resumed.close()
    }
  } finally { await rx.close().catch(() => {}); fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) }
})

test('v1.2 Solo sends nothing and Team rules without delivery refuse enabling', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'v12 solo '))
  try {
    const solo = path.join(root, 'solo')
    assert.equal((await cli(['setup', '--method', 'tutorial', '--mode', 'solo', '--yes', '--profile', solo, '--json'])).status, 0)
    const tokenFile = path.join(root, 'token.txt'); fs.writeFileSync(tokenFile, TOKEN)
    const r = await cli(['telemetry', 'enable', '--project', 'csv-demo', '--endpoint', 'http://127.0.0.1:9', '--token-file', tokenFile, '--recipient', 'x', '--accept-data-contract', '--yes', '--profile', solo, '--json'])
    assert.equal(r.json.code, 'TELEMETRY_SOLO_FORBIDDEN')
    await cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', solo, '--json'])
    const f = await cli(['telemetry', 'flush', '--profile', solo, '--json'])
    assert.deepEqual(f.json.projects, {}); assert.equal(fs.existsSync(path.join(solo, 'state', 'telemetry')), false, 'no outbox in Solo')
    const team = await teamProfile(path.join(root, 't'), 'none')
    const n = await cli(['telemetry', 'enable', '--project', 'csv-demo', '--endpoint', 'http://127.0.0.1:9', '--token-file', tokenFile, '--recipient', 'x', '--accept-data-contract', '--yes', '--profile', team, '--json'])
    assert.equal(n.json.code, 'TELEMETRY_NOT_AGREED')
    const remote = await teamProfile(path.join(root, 'r'), 'team-receiver')
    const insecure = await cli(['telemetry', 'enable', '--project', 'csv-demo', '--endpoint', 'http://receiver.example.invalid', '--token-file', tokenFile, '--recipient', 'x', '--accept-data-contract', '--yes', '--profile', remote, '--json'])
    assert.equal(insecure.json.code, 'TELEMETRY_INSECURE_TRANSPORT')
  } finally { fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) }
})

test('a pre-v2 agreement cannot trigger delivery or probes, and new consent excludes old runs', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'v16 consent '))
  const id = 'csv-demo'
  const rx = await startReceiver({ dbPath: path.join(root, 'receiver.sqlite'), projects: { [id]: createHash('sha256').update(TOKEN).digest('hex') } })
  // t.after hooks run in registration order: close the receiver (SQLite/HTTP) before removing the directory (Windows EBUSY).
  t.after(() => rx.close())
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const profile = await teamProfile(root, 'team-receiver')
  const run = (...args: string[]) => cli([...args, '--profile', profile, '--project', id, '--json'])
  const input = path.join(root, 'input')
  fs.writeFileSync(input, TOKEN)
  const enable = () => run('telemetry', 'enable', '--endpoint', rx.url, '--token-file', input, '--recipient', 'Team', '--accept-data-contract', '--yes')
  assert.equal((await enable()).status, 0)
  const file = path.join(profilePaths(profile, loadProfile(profile)!).configDir, 'telemetry.json')
  const cfg = JSON.parse(fs.readFileSync(file, 'utf8'))
  cfg.projects[id].consentMetrics = ['calls', 'tokensIn', 'tokensOut', 'costUsd', 'checks', 'warnings']
  cfg.projects[id].consentHash = '0'.repeat(64)
  fs.writeFileSync(file, JSON.stringify(cfg))
  const changed = await run('telemetry', 'contract')
  assert.equal(changed.json.changes.needsConsent, true)
  assert.deepEqual(changed.json.changes.addedMetrics, ['retries', 'provider', 'model'])
  assert.equal((await run('start', '--tutorial')).status, 0)
  assert.equal((await run('telemetry', 'test')).json.code, 'TELEMETRY_NOT_AGREED')
  assert.equal((await run('telemetry', 'watch')).json.code, 'TELEMETRY_NOT_AGREED')
  assert.equal((await enable()).status, 0)
  assert.equal((await run('telemetry', 'contract')).json.changes.needsConsent, false)
  const check = await run('telemetry', 'test')
  assert.equal(check.json.comparison.receiver.count, 1)
  assert.equal(check.json.comparison.receiver.probes, 1)
  assert.equal(check.json.comparison.matches, true)
  rx.replaceCredentials({})
  const denied = await run('telemetry', 'test')
  assert.equal(denied.status, 1)
  assert.equal(denied.json.error, 'TELEMETRY_ACCESS_DENIED')
  noToken(denied)
})
