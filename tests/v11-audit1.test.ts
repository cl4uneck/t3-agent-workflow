// tests/v11-audit1.test.ts — regression tests for the confirmed findings of audit 1/3 (A1-02…A1-14).
// A1-01, A1-06 and A1-13 (tutorial cleanup) are covered in tests/v11-cli.test.ts.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { RunJournal } from '../engine/run-journal.ts'
import { policyPattern } from '../engine/profile.ts'
import { RUNTIME_DIRS } from '../engine/flow-manifest.ts'

const REPO = path.resolve(import.meta.dirname, '..')
const CLI = path.join(REPO, 'cli', 'main.ts')
type Res = { status: number | null; stdout: string; stderr: string; json: any }
function cli(args: string[], env: NodeJS.ProcessEnv = {}, cwdCli = CLI): Res {
  const r = spawnSync(process.execPath, [cwdCli, ...args], { encoding: 'utf8', windowsHide: true, timeout: 180_000, env: { ...process.env, T3_WORKFLOW_STATE_DIR: '', ...env } })
  let json: any = null
  try { json = JSON.parse(r.stdout) } catch { /* human output */ }
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', json }
}
const sha256 = (f: string) => createHash('sha256').update(fs.readFileSync(f)).digest('hex')
function g(repo: string, ...a: string[]): string { return execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@invalid', ...a], { cwd: repo, encoding: 'utf8' }).trim() }
const tutorial = (profile: string, extra: string[] = [], env: NodeJS.ProcessEnv = {}) => cli(['setup', '--method', 'tutorial', '--mode', 'solo', '--yes', '--profile', profile, '--json', ...extra], env)
function withRoot(fn: (root: string) => void | Promise<void>) {
  return async () => { const root = fs.mkdtempSync(path.join(os.tmpdir(), 'Аудит 1 ')); try { await fn(root) } finally { fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) } }
}
const policyOf = (profile: string) => JSON.parse(fs.readFileSync(path.join(profile, 'state', 'config', 'policy.json'), 'utf8'))

test('A1-02 a removed project loses its server policy entry', withRoot(root => {
  const p = path.join(root, 'p')
  assert.equal(tutorial(p).status, 0)
  assert.ok(policyOf(p).projects['csv-demo'])
  const r = cli(['projects', 'remove', '--project', 'csv-demo', '--yes', '--no-active-t3-runs', '--profile', p, '--json'])
  assert.equal(r.status, 0, r.stdout)
  assert.equal(policyOf(p).projects['csv-demo'], undefined, 'no stale write permissions remain')
  // Rolling the profile back brings the project and its entry back; nothing else changes.
  assert.equal(cli(['configure', '--rollback', '--yes', '--no-active-t3-runs', '--profile', p, '--json']).status, 0)
  assert.equal(cli(['configure', '--apply', '--yes', '--no-active-t3-runs', '--profile', p, '--json']).status, 0)
  assert.ok(policyOf(p).projects['csv-demo'])
}))

test('A1-03 hand-written v1 policy values are never replaced silently', withRoot(root => {
  const p = path.join(root, 'p')
  const cfg = path.join(p, 'state', 'config')
  fs.mkdirSync(cfg, { recursive: true })
  const v1 = { authorPolicy: { authorId: 'codex/real', authorModelFamily: 'openai' }, projects: { legacy: { targetRepo: '/nowhere', suiteId: 'unit' } }, testSuites: { unit: { command: 'node', args: ['--test', 'tests/my.test.ts'] } } }
  fs.writeFileSync(path.join(cfg, 'policy.json'), JSON.stringify(v1))
  assert.equal(cli(['setup', '--update', '--profile', p, '--json']).status, 0)
  assert.equal(tutorial(p).status, 0)
  const after = policyOf(p)
  assert.deepEqual(after.authorPolicy, v1.authorPolicy, 'v1 authorPolicy kept')
  assert.deepEqual(after.projects.legacy, v1.projects.legacy)
  assert.deepEqual(after.testSuites.unit, v1.testSuites.unit)
  // Same suite id with different content: refused, and policy.json is byte-identical afterwards.
  const p2 = path.join(root, 'p2'); const cfg2 = path.join(p2, 'state', 'config'); fs.mkdirSync(cfg2, { recursive: true })
  fs.writeFileSync(path.join(cfg2, 'policy.json'), JSON.stringify({ ...v1, testSuites: { csv: { command: 'node', args: ['--test', 'tests/other.test.ts'] } } }))
  assert.equal(cli(['setup', '--update', '--profile', p2, '--json']).status, 0)
  const before = sha256(path.join(cfg2, 'policy.json'))
  const r = tutorial(p2)
  assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'POLICY_UNMANAGED_CLASH')
  assert.equal(sha256(path.join(cfg2, 'policy.json')), before)
}))

test('A1-04 setup --update adopts v1 state from T3_WORKFLOW_STATE_DIR or --state-dir and never starts an empty one beside it', withRoot(root => {
  const v1state = path.join(root, 'v1 состояние')
  assert.equal(cli(['approve', '--run-id', 'r', '--digest', 'a'.repeat(64), '--unsafe-raw-digest', '--state-dir', v1state, '--json']).status, 0)
  const keyHash = sha256(path.join(v1state, 'keys', 'owner_ed25519.pem'))
  // A plain setup into a new profile refuses while v1 state lives elsewhere.
  const fresh = tutorial(path.join(root, 'fresh'), [], { T3_WORKFLOW_STATE_DIR: v1state })
  assert.equal(fresh.status, 1, fresh.stdout); assert.equal(fresh.json.code, 'V1_STATE_ELSEWHERE')
  const p = path.join(root, 'p')
  const u = cli(['setup', '--update', '--profile', p, '--json'], { T3_WORKFLOW_STATE_DIR: v1state })
  assert.equal(u.status, 0, u.stdout)
  assert.equal(u.json.migratedFromV1, true); assert.equal(u.json.stateSource, 'T3_WORKFLOW_STATE_DIR')
  assert.equal(JSON.parse(fs.readFileSync(path.join(p, 'profile.json'), 'utf8')).paths.stateDir, path.resolve(v1state))
  assert.equal(fs.existsSync(path.join(p, 'state', 'keys')), false, 'no second key pair')
  assert.equal(sha256(path.join(v1state, 'keys', 'owner_ed25519.pem')), keyHash)
  const st = cli(['status', '--profile', p, '--json'])
  assert.equal(st.status, 0); assert.equal(st.json.counts.approvals, 1, 'owner commands use the migrated state')
  // Two different v1 states: stop instead of guessing.
  const other = path.join(root, 'other')
  assert.equal(cli(['approve', '--run-id', 'r', '--digest', 'b'.repeat(64), '--unsafe-raw-digest', '--state-dir', path.join(other, 'state'), '--json']).status, 0)
  const amb = cli(['setup', '--update', '--profile', other, '--json'], { T3_WORKFLOW_STATE_DIR: v1state })
  assert.equal(amb.status, 1); assert.equal(amb.json.code, 'STATE_AMBIGUOUS')
}))

test('A1-05 blocked paths nested in a snapshot path never reach the research snapshot', withRoot(async root => {
  const repo = path.join(root, 'repo')
  fs.mkdirSync(path.join(repo, 'src', 'secrets'), { recursive: true })
  fs.writeFileSync(path.join(repo, 'src', 'a.ts'), 'export const a = 1\n')
  fs.writeFileSync(path.join(repo, 'src', 'secrets', 'key.ts'), 'export const marker = "BLOCKED-MARKER"\n')
  g(repo, 'init', '-q', '-b', 'main'); g(repo, 'add', '-A'); g(repo, 'commit', '-qm', 'base')
  const sha = g(repo, 'rev-parse', 'HEAD')
  const state = path.join(root, 'state'); fs.mkdirSync(state)
  const prev = process.env.T3_WORKFLOW_STATE_DIR
  process.env.T3_WORKFLOW_STATE_DIR = state
  try {
    const { exportSanitizedSnapshot } = await import('../workflows/lib/snapshot.ts')
    const out = exportSanitizedSnapshot({ targetRepo: repo, baseSha: sha, destDir: path.join(state, 'snap'), policy: { allow: ['src/'] }, allowedSnapshotPaths: ['src/'], blockedPaths: ['src/secrets/'] })
    assert.deepEqual(out.manifest.map(f => f.path), ['src/a.ts'])
    assert.equal(fs.existsSync(path.join(state, 'snap', 'src', 'secrets')), false)
  } finally { if (prev === undefined) delete process.env.T3_WORKFLOW_STATE_DIR; else process.env.T3_WORKFLOW_STATE_DIR = prev }
}))

test('A1-07 approve stays inside the effective policy: TTL, paths, base SHA', withRoot(root => {
  const p = path.join(root, 'p')
  assert.equal(tutorial(p).status, 0)
  const run = cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', p, '--json'])
  assert.equal(run.status, 0, run.stdout)
  const file = path.join(p, 'state', 'runs', run.json.run.runId, 'proposal.json')
  const ok = cli(['approve', '--proposal', file, '--run-id', 'fix-a', '--profile', p, '--json'])
  assert.equal(ok.status, 0, ok.stdout); assert.equal(ok.json.ttlSec, 3600, 'effective approvalTtlSec is the default')
  const ttl = cli(['approve', '--proposal', file, '--run-id', 'fix-b', '--ttl-sec', '7200', '--profile', p, '--json'])
  assert.equal(ttl.json.code, 'TTL_EXCEEDS_POLICY')
  const prop = JSON.parse(fs.readFileSync(file, 'utf8'))
  for (const [name, change] of [['path', { allowedPaths: ['tests/csv.test.ts'] }], ['sha', { baseSha: 'c'.repeat(40) }], ['tests', { requiredTests: ['only one'] }]] as const) {
    const f = path.join(root, `${name}.json`); fs.writeFileSync(f, JSON.stringify({ ...prop, ...change }))
    const r = cli(['approve', '--proposal', f, '--run-id', `fix-${name}`, '--profile', p, '--json'])
    assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'POLICY_VIOLATION', name)
  }
}))

test('A1-08 a T3 run is closed explicitly; --force reaches the policy writer; a refused save keeps the backup', withRoot(root => {
  const p = path.join(root, 'p')
  assert.equal(tutorial(p).status, 0)
  const prof = JSON.parse(fs.readFileSync(path.join(p, 'profile.json'), 'utf8'))
  const j = new RunJournal(path.join(p, 'state'), prof.installationId)
  j.createRun({ runId: 'T3RUN00000001', projectId: 'csv-demo', projectMode: 'solo', execMode: 'deterministic', via: 't3', sourceId: null, baseSha: prof.projects['csv-demo'].baseSha, flowVersion: prof.flow.version, rulesHash: null, t3RunId: 'T3RUN00000001' })
  j.close()
  assert.equal(cli(['configure', '--project', 'csv-demo', '--max-calls', '5', '--yes', '--force', '--profile', p, '--json']).status, 0, 'creates profile.json.bak')
  const bak = sha256(path.join(p, 'profile.json.bak'))
  const blocked = cli(['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--no-active-t3-runs', '--profile', p, '--json'])
  assert.equal(blocked.json.code, 'ACTIVE_RUNS')
  assert.equal(sha256(path.join(p, 'profile.json.bak')), bak, 'refused change never reaches the backup')
  const forced = cli(['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--force', '--profile', p, '--json'])
  assert.equal(forced.status, 0, forced.stdout)
  assert.equal(policyOf(p).projects['csv-demo'].budget.maxCalls, 3)
  const close = cli(['start', '--close', 'T3RUN00000001', '--profile', p, '--json'])
  assert.equal(close.json.code, 'T3_UNREACHABLE', close.stdout)
  const closed = cli(['start', '--close', 'T3RUN00000001', '--force', '--profile', p, '--json'])
  assert.equal(closed.status, 0, closed.stdout); assert.equal(closed.json.run.status, 'canceled')
  assert.equal(cli(['configure', '--project', 'csv-demo', '--max-calls', '4', '--yes', '--no-active-t3-runs', '--profile', p, '--json']).status, 0)
}))

test('A1-09 an artifact without flow-manifest.json is refused unless --dev; verified installs are not downgraded', withRoot(root => {
  const art = path.join(root, 'artifact')
  execFileSync('tar', ['-xf', '-', '-C', (fs.mkdirSync(art), art)], { input: execFileSync('git', ['-C', REPO, 'archive', 'HEAD'], { maxBuffer: 256 * 1024 * 1024 }), maxBuffer: 64 * 1024 * 1024 })
  for (const d of RUNTIME_DIRS) if (fs.existsSync(path.join(REPO, d))) fs.cpSync(path.join(REPO, d), path.join(art, d), { recursive: true })
  for (const f of ['flow.json', 'triage.ts']) fs.copyFileSync(path.join(REPO, f), path.join(art, f))
  fs.rmSync(path.join(art, 'flow-manifest.json'), { force: true })
  fs.rmSync(path.join(art, 'flow-manifest.sig'), { force: true })
  const p = path.join(root, 'p')
  // BL-28: a leftover signature without its manifest is tampering, not a development checkout.
  fs.writeFileSync(path.join(art, 'flow-manifest.sig'), '{}')
  const orphan = cli(['setup', '--update', '--dev', '--profile', p, '--json'], {}, path.join(art, 'cli', 'main.ts'))
  assert.equal(orphan.status, 1, orphan.stdout); assert.equal(orphan.json.code, 'INTEGRITY_FAILED')
  fs.rmSync(path.join(art, 'flow-manifest.sig'))
  const r = cli(['setup', '--update', '--profile', p, '--json'], {}, path.join(art, 'cli', 'main.ts'))
  assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'INTEGRITY_MANIFEST_MISSING')
  assert.equal(fs.existsSync(path.join(p, 'install', 'workflows', 'triage.ts')), false)
  const dev = cli(['setup', '--update', '--dev', '--profile', p, '--json'], {}, path.join(art, 'cli', 'main.ts'))
  assert.equal(dev.status, 0, dev.stdout)
}))

test('A1-11 resume refuses a run whose project was re-pinned to another commit', withRoot(root => {
  const p = path.join(root, 'p')
  assert.equal(tutorial(p).status, 0)
  const crash = cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', p, '--json'], { T3_FLOW_TEST_CRASH_AFTER: 'branch-reproduction' })
  assert.equal(crash.status, 1)
  const runId = fs.readdirSync(path.join(p, 'state', 'runs'))[0]
  const repo = path.join(p, 'tutorial', 'csv-solo')
  fs.writeFileSync(path.join(repo, 'NOTE.md'), 'second commit\n'); g(repo, 'add', '-A'); g(repo, 'commit', '-qm', 'second')
  // The crashed process left its run 'running': only the owner, who knows the process is gone, may force the change.
  assert.equal(cli(['configure', '--project', 'csv-demo', '--sha', g(repo, 'rev-parse', 'HEAD'), '--yes', '--profile', p, '--json']).json.code, 'ACTIVE_RUNS')
  const re = cli(['configure', '--project', 'csv-demo', '--sha', g(repo, 'rev-parse', 'HEAD'), '--yes', '--force', '--profile', p, '--json'])
  assert.equal(re.status, 0, re.stdout)
  const r = cli(['start', '--resume', runId, '--profile', p, '--json'])
  assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'RUN_BASE_CHANGED')
}))

test('A1-12 journal: tail truncation is detected; a replayed append with a key is stored once', withRoot(root => {
  const j = new RunJournal(root, 'inst-0123456789abcdef')
  const runId = 'local-' + 'b'.repeat(24)
  j.createRun({ runId, projectId: 'p', projectMode: 'solo', execMode: 'deterministic', via: 'local', sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1.1.0', rulesHash: null })
  const e1 = j.append({ runId, stage: 'preflight', outcome: 'ok', idempotencyKey: 'step-1' })
  const again = j.append({ runId, stage: 'preflight', outcome: 'ok', idempotencyKey: 'step-1' })
  assert.equal(again.eventId, e1.eventId); assert.equal(j.events({ runId }).length, 1)
  j.append({ runId, stage: 'ingest', outcome: 'ok' }); j.append({ runId, stage: 'route', outcome: 'ok' })
  assert.equal(j.verify().ok, true)
  j.close()
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite') as typeof import('node:sqlite')
  const db = new DatabaseSync(path.join(root, 'journal', 'runs.sqlite'))
  db.exec('DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)'); db.close()
  const j2 = new RunJournal(root, 'inst-0123456789abcdef')
  const v = j2.verify(); j2.close()
  assert.equal(v.ok, false); assert.match(!v.ok ? v.reason : '', /truncated|rolled back/)
}))

test('A1-13 a path outside the repository is a usage error with a fix, not INTERNAL', withRoot(root => {
  const p = path.join(root, 'p')
  assert.equal(tutorial(p).status, 0)
  for (const bad of ['../outside', '/etc', 'C:/x', 'src/../..']) {
    const r = cli(['configure', '--project', 'csv-demo', '--allowed-paths', bad, '--yes', '--profile', p, '--json'])
    assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'USAGE_PATH', bad); assert.ok(r.json.fix)
  }
}))

test('A1-14 server path patterns follow the pinned tree, not the presence of a dot', () => {
  assert.equal(policyPattern('lib.v2', 'dir'), 'lib.v2/')
  assert.equal(policyPattern('Makefile', 'file'), 'Makefile')
  assert.equal(policyPattern('src/', 'file'), 'src')
  assert.equal(policyPattern('docs'), 'docs/'); assert.equal(policyPattern('a.ts'), 'a.ts')
})
