import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { RUNTIME_DIRS, RUNTIME_FILES } from '../engine/flow-manifest.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { activeWork, projectActiveRuns, writeServerPolicy } from '../cli/flow-context.ts'
import { profilePaths } from '../engine/profile.ts'

const repo = path.resolve(import.meta.dirname, '..')
function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'flow bl27 '))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const profile = path.join(root, 'profile'), src = path.join(root, 'src')
  for (const rel of [...RUNTIME_DIRS, ...RUNTIME_FILES]) fs.cpSync(path.join(repo, rel), path.join(src, rel), { recursive: true })
  const stub = path.join(root, process.platform === 'win32' ? 't3.cmd' : 't3')
  const script = path.join(root, 'bin.mjs')
  fs.writeFileSync(stub, process.platform === 'win32' ? `"${process.execPath}" "${script}" %*` : `#!/bin/sh\nexec "${process.execPath}" "${script}" "$@"\n`, { mode: 0o755 })
  fs.writeFileSync(script, 'process.exit(1)')
  function cli(status: number, ...args: string[]) {
    const r = spawnSync(process.execPath, [path.join(src, 'cli/main.ts'), ...args, '--dev', '--profile', profile, '--json'], {
      encoding: 'utf8', windowsHide: true, timeout: 90_000,
      env: { ...process.env, T3_EXECUTABLE: stub, T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '', T3_FLOW_SKIP_AUTO_DEMO: '1' },
    })
    assert.equal(r.status, status, r.stdout + r.stderr)
    return JSON.parse(r.stdout)
  }
  function cliAsync(...args: string[]): Promise<{ status: number | null; json: any }> {
    return new Promise((resolve, reject) => {
      const c = spawn(process.execPath, [path.join(src, 'cli/main.ts'), ...args, '--dev', '--profile', profile, '--json'], {
        windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, T3_EXECUTABLE: stub, T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '', T3_FLOW_SKIP_AUTO_DEMO: '1' },
      })
      let out = '', err = ''
      c.stdout.on('data', d => { out += d }); c.stderr.on('data', d => { err += d })
      c.on('error', reject)
      c.on('close', status => { try { resolve({ status, json: JSON.parse(out) }) } catch { reject(new Error(out + err)) } })
    })
  }
  return { root, src, profile, cli, script, cliAsync }
}

test('BL-27 install stages only updates, and confirmation never overrides known work', t => {
  const { root, src, cli, script } = fixture(t)
  const dest = path.join(root, 'install'), home = path.join(root, 'home')
  fs.mkdirSync(path.join(home, 'userdata'), { recursive: true })
  const install = (status: number, ...args: string[]) => cli(status, 'install', '--t3-workflows-dir', dest, '--t3-base-dir', home, ...args)
  const live = () => ['VERSION.json', 'triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts']
    .map(rel => fs.readFileSync(path.join(dest, 'workflows', rel), 'utf8'))
  assert.equal(install(0).t3Runs, 'unknown')
  const before = live()
  fs.appendFileSync(path.join(src, 'workflows/triage.ts'), '\n// new version\n')
  const refusal = install(1)
  assert.equal(refusal.code, 'ACTIVE_RUNS')
  assert.match(refusal.fix, /--defer/)
  const staged = install(0, '--defer')
  assert.equal(staged.t3Runs, 'unknown')
  assert.equal(staged.deferred, true)
  assert.match(staged.fix, /--no-active-t3-runs/)
  assert.ok(fs.existsSync(staged.pendingFile))
  assert.deepEqual(live(), before)
  fs.writeFileSync(script, `console.log('[{"runId":"busy","status":"running"}]')`)
  assert.equal(install(1, '--no-active-t3-runs', '--active-runs', '0').code, 'ACTIVE_RUNS')
  fs.writeFileSync(script, 'process.exit(1)')
  assert.equal(install(1, '--no-active-t3-runs', '--active-runs', '1').code, 'ACTIVE_RUNS')
  assert.equal(install(0, '--no-active-t3-runs').deferred, false)
  assert.equal(fs.existsSync(staged.pendingFile), false)
  assert.notDeepEqual(live(), before)
  assert.equal(install(1, '--rollback').code, 'ACTIVE_RUNS')
  // A manual estimate never stands in for an unreadable T3 run list.
  assert.equal(install(1, '--rollback', '--active-runs', '0').code, 'ACTIVE_RUNS')
  install(0, '--rollback', '--no-active-t3-runs', '--active-runs', '0')
})

test('BL-27 configure previews, checks drift and active work, then applies and rolls back', t => {
  const { profile, cli } = fixture(t)
  cli(0, 'setup', '--method', 'tutorial', '--mode', 'solo', '--yes')
  const file = path.join(profile, 'profile.json'), policy = path.join(profile, 'state/config/policy.json')
  const original = fs.readFileSync(file), originalPolicy = fs.readFileSync(policy)
  const change = ['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes']
  const apply = ['configure', '--apply-pending', '--yes']
  const confirm = '--no-active-t3-runs'
  assert.equal(cli(1, ...change).code, 'ACTIVE_RUNS')
  const staged = cli(0, ...change, '--defer')
  assert.equal(staged.deferred, true)
  assert.equal(staged.changed, false)
  assert.equal(staged.t3Runs, 'unknown')
  assert.equal(staged.pendingFile, path.join(profile, 'PENDING_CONFIGURE.json'))
  assert.equal(cli(0, 'configure', '--apply-pending').dryRun, true)
  assert.equal(cli(0, ...apply, '--dry-run').dryRun, true)
  assert.equal(cli(1, ...apply).code, 'ACTIVE_RUNS')
  assert.deepEqual(fs.readFileSync(file), original)
  assert.deepEqual(fs.readFileSync(policy), originalPolicy)
  fs.appendFileSync(file, '\n')
  assert.equal(cli(1, ...apply, confirm).code, 'PENDING_CONFLICT')
  fs.writeFileSync(file, original)
  const prof = JSON.parse(original.toString())
  const journal = new RunJournal(prof.paths.stateDir, prof.installationId)
  try {
    journal.createRun({ runId: 'T3RUN00000001', projectId: 'csv-demo', projectMode: 'solo', execMode: 'deterministic', via: 't3',
      sourceId: null, baseSha: prof.projects['csv-demo'].baseSha, flowVersion: prof.flow.version, rulesHash: null, t3RunId: 'T3RUN00000001' })
  } finally { journal.close() }
  assert.equal(cli(1, ...apply, confirm).code, 'ACTIVE_RUNS')
  assert.equal(cli(0, ...change, confirm, '--defer').deferred, true)
  cli(0, 'start', '--close', 'T3RUN00000001', '--force')
  assert.equal(cli(0, ...apply, confirm).appliedPending, true)
  assert.equal(fs.existsSync(staged.pendingFile), false)
  assert.equal(JSON.parse(fs.readFileSync(policy, 'utf8')).projects['csv-demo'].budget.maxCalls, 3)
  assert.equal(cli(1, 'configure', '--rollback', '--yes').code, 'ACTIVE_RUNS')
  cli(0, 'configure', '--rollback', '--yes', confirm)
})

test('BL-27 projects stages Team pinning without touching live rules', t => {
  const { cli, profile, script } = fixture(t)
  cli(0, 'setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--yes')
  const args = ['projects', 'accept-rules', '--project', 'csv-demo']
  const hash = JSON.parse(fs.readFileSync(path.join(profile, 'profile.json'), 'utf8')).projects['csv-demo'].team.rulesHash
  const pin = path.join(profile, 'state/config/team/csv-demo', hash + '.json')
  fs.unlinkSync(pin)
  assert.equal(cli(0, ...args, '--yes', '--defer').deferred, true)
  assert.equal(fs.existsSync(pin), false)
  fs.writeFileSync(script, 'console.log("[]")')
  assert.equal(cli(0, 'configure', '--apply-pending', '--yes').appliedPending, true)
  assert.ok(fs.existsSync(pin))
})


function setupSolo(f: ReturnType<typeof fixture>) {
  f.cli(0, 'setup', '--method', 'tutorial', '--mode', 'solo', '--yes')
  const file = path.join(f.profile, 'profile.json'), policy = path.join(f.profile, 'state/config/policy.json')
  return { file, policy, pending: path.join(f.profile, 'PENDING_CONFIGURE.json'), prof: JSON.parse(fs.readFileSync(file, 'utf8')) }
}

test('BL-27 a tampered run journal fails closed even with --no-active-t3-runs and --force', t => {
  const f = fixture(t)
  const { cli } = f
  const { file, policy, pending, prof } = setupSolo(f)
  const confirm = '--no-active-t3-runs'
  const change = ['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes']
  assert.equal(cli(0, ...change, '--defer').deferred, true)
  const journal = new RunJournal(prof.paths.stateDir, prof.installationId)
  try {
    journal.createRun({ runId: 'LOCALRUN0001', projectId: 'csv-demo', projectMode: 'solo', execMode: 'deterministic', via: 'local',
      sourceId: null, baseSha: prof.projects['csv-demo'].baseSha, flowVersion: prof.flow.version, rulesHash: null })
  } finally { journal.close() }
  // An honest active run blocks, but a tampered state must not look like "no active runs".
  assert.equal(cli(1, 'configure', '--apply-pending', '--yes', confirm).code, 'ACTIVE_RUNS')
  const db = new DatabaseSync(path.join(prof.paths.stateDir, 'journal', 'runs.sqlite'))
  try { db.prepare("UPDATE runs SET status='completed' WHERE run_id='LOCALRUN0001'").run() } finally { db.close() }
  const flow = { root: f.profile, profile: prof, paths: profilePaths(f.profile, prof) }
  const stale = JSON.parse(fs.readFileSync(policy, 'utf8')); stale.projects['csv-demo'].budget.maxCalls = 99
  fs.writeFileSync(policy, JSON.stringify(stale))
  assert.throws(() => writeServerPolicy(flow, repo, { force: true }), { code: 'JOURNAL_DIVERGED' })
  const before = [file, policy, pending].map(p => fs.readFileSync(p))
  for (const args of [
    ['configure', '--project', 'csv-demo', '--max-calls', '6', '--yes', confirm],
    ['configure', '--project', 'csv-demo', '--max-calls', '6', '--yes', confirm, '--force'],
    ['configure', '--apply-pending', '--yes', confirm],
    ['configure', '--apply-pending', '--yes', confirm, '--force'],
    ['configure', '--apply', '--yes', confirm],
    ['configure', '--rollback', '--yes', confirm],
    ['projects', 'remove', '--project', 'csv-demo', '--yes', confirm, '--force'],
    ['install', '--t3-workflows-dir', prof.paths.installRoot, '--rollback', confirm],
    ['setup', '--update', '--force', confirm],
  ]) assert.equal(cli(1, ...args).code, 'JOURNAL_DIVERGED', args.join(' '))
  assert.deepEqual([file, policy, pending].map(p => fs.readFileSync(p)), before)
  // Read-only reporting still works and says why.
  const doctor = cli(1, 'doctor')
  assert.match(JSON.stringify(doctor), /run journal failed verification/)
})

test('BL-27 configure --apply uses the same T3 and active-work gate as other policy changes', t => {
  const f = fixture(t)
  const { cli } = f
  const { policy } = setupSolo(f)
  const stale = JSON.parse(fs.readFileSync(policy, 'utf8'))
  stale.projects['csv-demo'].budget.maxCalls = 99
  fs.writeFileSync(policy, JSON.stringify(stale, null, 2) + '\n')
  const edited = fs.readFileSync(policy)
  assert.equal(cli(0, 'configure', '--apply', '--dry-run').changed, true)
  assert.deepEqual(fs.readFileSync(policy), edited)
  assert.equal(cli(1, 'configure', '--apply', '--yes').code, 'ACTIVE_RUNS')
  assert.deepEqual(fs.readFileSync(policy), edited)
  assert.equal(cli(0, 'configure', '--apply', '--yes', '--no-active-t3-runs').changed, true)
  assert.notEqual(JSON.parse(fs.readFileSync(policy, 'utf8')).projects['csv-demo'].budget.maxCalls, 99)
})

test('BL-27 concurrent --apply-pending applies once and never rolls back the winner', async t => {
  const f = fixture(t)
  const { cli, cliAsync } = f
  const { file, policy, pending } = setupSolo(f)
  cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--defer')
  assert.ok(fs.existsSync(pending))
  const results = await Promise.all([1, 2].map(() => cliAsync('configure', '--apply-pending', '--yes', '--no-active-t3-runs')))
  const ok = results.filter(r => r.status === 0), failed = results.filter(r => r.status !== 0)
  assert.equal(ok.length, 1, JSON.stringify(results))
  assert.equal(ok[0].json.appliedPending, true)
  assert.equal(failed.length, 1, JSON.stringify(results))
  assert.ok(['NO_PENDING', 'PENDING_CONFLICT'].includes(failed[0].json.code), JSON.stringify(failed[0].json))
  assert.equal(fs.existsSync(pending), false)
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).projects['csv-demo'].limits.maxCalls, 3)
  assert.equal(JSON.parse(fs.readFileSync(policy, 'utf8')).projects['csv-demo'].budget.maxCalls, 3)
})

test('BL-27 pending file is read safely, schema-checked, explained and cleared by rollback', t => {
  const f = fixture(t)
  const { cli } = f
  const { file, pending } = setupSolo(f)
  cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--defer')
  const staged = fs.readFileSync(pending)
  // Dry-run / no --yes names the exact command, the operation and when it was staged.
  const preview = cli(0, 'configure', '--apply-pending')
  assert.equal(preview.operation, 'configure')
  assert.equal(typeof preview.stagedAt, 'string')
  assert.match(preview.fix, /configure --apply-pending --yes/)
  assert.match(preview.fix, /configure/)
  // Exactly the eight known keys: same count with a renamed key is rejected.
  const renamed = JSON.parse(staged.toString())
  renamed.extra = renamed.suite; delete renamed.suite
  fs.writeFileSync(pending, JSON.stringify(renamed))
  assert.equal(cli(1, 'configure', '--apply-pending').code, 'PENDING_CONFLICT')
  // A size cap, and no hard-linked pending file.
  fs.writeFileSync(pending, ' '.repeat(300 * 1024) + staged.toString())
  assert.equal(cli(1, 'configure', '--apply-pending').code, 'PENDING_CONFLICT')
  fs.writeFileSync(pending, staged)
  fs.linkSync(pending, path.join(f.root, 'pending-alias'))
  assert.equal(cli(1, 'configure', '--apply-pending').code, 'PENDING_CONFLICT')
  fs.rmSync(path.join(f.root, 'pending-alias'))
  assert.equal(cli(0, 'configure', '--apply-pending').dryRun, true)
  // A staged request is stale once the profile it was prepared against has been rolled back.
  assert.equal(cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '5', '--yes', '--no-active-t3-runs').changed, true)
  assert.ok(fs.existsSync(pending))
  cli(0, 'configure', '--rollback', '--yes', '--no-active-t3-runs')
  assert.equal(fs.existsSync(pending), false)
  assert.ok(fs.existsSync(file))
})


test('BL-27 missing database with each anchor fails closed', t => {
  const f = fixture(t)
  const { prof, policy } = setupSolo(f)
  const flow = { root: f.profile, profile: prof, paths: profilePaths(f.profile, prof) }
  assert.equal(activeWork(flow).journalIntegrityFailed, undefined)
  const state = prof.paths.stateDir
  const journal = new RunJournal(state, prof.installationId)
  try { journal.createRun({ runId: 'LOCALRUN0002', projectId: 'csv-demo', projectMode: 'solo', execMode: 'deterministic', via: 'local', sourceId: null, baseSha: prof.projects['csv-demo'].baseSha, flowVersion: prof.flow.version, rulesHash: null }) } finally { journal.close() }
  const head = path.join(state, 'journal/head.json'), witness = path.join(state, 'run-journal-witness.json'), merged = path.join(state, 'witness.json')
  const anchor = fs.readFileSync(head), external = fs.readFileSync(witness)
  fs.unlinkSync(path.join(state, 'journal/runs.sqlite'))
  for (const kind of ['head', 'standalone', 'merged']) {
    fs.rmSync(head, { force: true }); fs.rmSync(witness, { force: true }); fs.rmSync(merged, { force: true })
    if (kind === 'head') fs.writeFileSync(head, anchor)
    if (kind === 'standalone') fs.writeFileSync(witness, external)
    if (kind === 'merged') fs.writeFileSync(merged, JSON.stringify({ runJournalHead: JSON.parse(external.toString()) }))
    const info = activeWork(flow)
    assert.equal(info.journalIntegrityFailed, true)
    assert.equal(info.journalError, 'run journal database missing while head/witness anchor exists')
    assert.ok(info.total > 0 && info.details.some(x => x.includes(info.journalError!)))
    assert.throws(() => projectActiveRuns(flow, 'csv-demo'), { code: 'JOURNAL_DIVERGED' })
    const edited = JSON.parse(fs.readFileSync(policy, 'utf8')); edited.projects['csv-demo'].budget.maxCalls = 99
    fs.writeFileSync(policy, JSON.stringify(edited))
    assert.throws(() => writeServerPolicy(flow, repo, { force: true }), { code: 'JOURNAL_DIVERGED' })
    assert.equal(f.cli(1, 'configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--force', '--no-active-t3-runs').code, 'JOURNAL_DIVERGED')
    assert.equal(f.cli(1, 'models', '--add', 'example:family', '--yes', '--force', '--no-active-t3-runs').code, 'JOURNAL_DIVERGED')
  }
})

test('BL-27 oversized staged suite is rejected before writing', t => {
  const f = fixture(t); const { pending } = setupSolo(f)
  const suite = path.join(f.root, 'suite.json')
  fs.writeFileSync(suite, JSON.stringify({ id: 'large', command: 'node', args: ['--test', 'tests/unit.test.ts'], entrypoint: 'tests/unit.test.ts', timeoutMs: 60000, maxOutputBytes: 1000000, requiredTests: Array(1500).fill('x'.repeat(200)) }))
  assert.equal(f.cli(1, 'configure', '--add-suite', suite, '--yes', '--defer').code, 'PENDING_TOO_LARGE')
  assert.equal(fs.existsSync(pending), false)
})

test('setup probes external T3 work before changing an existing policy', t => {
  const f = fixture(t)
  const { file, policy } = setupSolo(f)
  const before = [file, policy].map(name => fs.readFileSync(name))
  const add = ['setup', '--method', 'tutorial', '--project', 'second', '--yes']
  assert.equal(f.cli(1, ...add).code, 'ACTIVE_RUNS')
  fs.writeFileSync(f.script, `console.log('[{"runId":"external","status":"running"}]')`)
  assert.equal(f.cli(1, ...add, '--no-active-t3-runs').code, 'ACTIVE_RUNS')
  assert.deepEqual([file, policy].map(name => fs.readFileSync(name)), before)
  f.cli(0, ...add, '--force')
})

test('same-bundle setup and update defer without replacing live definitions or the staged update', t => {
  const f = fixture(t)
  const { prof } = setupSolo(f)
  const dir = path.join(prof.paths.installRoot, 'workflows')
  const pending = path.join(dir, 'PENDING_UPDATE.json')
  fs.writeFileSync(pending, '{"bundleId":"another-staged-update"}')
  const files = ['VERSION.json', 'triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts', 'PENDING_UPDATE.json']
  const snapshot = () => files.map(rel => {
    const file = path.join(dir, rel)
    return [fs.statSync(file).mtimeMs, fs.readFileSync(file)]
  })
  const before = snapshot()
  for (const busy of [false, true]) {
    if (busy) fs.writeFileSync(f.script, `console.log('[{"runId":"busy","status":"running"}]')`)
    for (const args of [['--method', 'tutorial', '--mode', 'solo', '--yes', '--replace'], ['--update']]) {
      const { install } = f.cli(0, 'setup', ...args, ...(busy ? ['--no-active-t3-runs'] : []))
      assert.equal(install.deferred, true)
      assert.equal(install.bundleId, prof.flow.bundleId)
      assert.equal(install.t3Runs, busy ? 1 : 'unknown')
      assert.deepEqual(snapshot(), before)
    }
  }
})

test('managed install drops incompatible Team entries, rollback restores them and doctor detects drift', t => {
  const f = fixture(t)
  f.cli(0, 'setup', '--method', 'tutorial', '--mode', 'team', '--yes', '--accept-team-rules')
  const read = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'))
  const profile = path.join(f.profile, 'profile.json')
  const { paths, flow } = read(profile)
  const policy = path.join(paths.stateDir, 'config/policy.json')
  const version = path.join(paths.installRoot, 'workflows/VERSION.json')
  const source = path.join(f.src, 'flow.json')
  const install = (status: number, ...args: string[]) => f.cli(status, 'install', '--t3-workflows-dir', paths.installRoot, '--no-active-t3-runs', ...args)
  const original = read(policy)
  assert.equal(original.projects['csv-demo'].projectMode, 'team')
  fs.writeFileSync(source, JSON.stringify({ ...read(source), version: '2.0.0' }))
  const upgraded = install(0)
  assert.equal(upgraded.policy.changed, true)
  assert.equal(upgraded.policy.conflicts['csv-demo'][0].code, 'FLOW_VERSION_MISMATCH')
  assert.equal(read(policy).projects['csv-demo'], undefined)
  assert.equal(read(policy).flowProfile.flowVersion, '2.0.0')
  assert.equal(read(profile).projects['csv-demo'].mode, 'team')
  const restored = install(0, '--rollback')
  assert.equal(restored.policy.changed, true)
  assert.deepEqual(restored.policy.conflicts, {})
  assert.deepEqual(read(policy).projects, original.projects)
  assert.equal(read(policy).flowProfile.flowVersion, flow.version)
  assert.equal(f.cli(0, 'doctor').ready, true)
  const stale = read(policy)
  stale.projects['csv-demo'].budget.maxCalls = 999
  for (const content of [JSON.stringify(stale), '{broken']) {
    fs.writeFileSync(policy, content)
    const check = f.cli(1, 'doctor').checks.find((c: any) => c.id === 'policy.server')
    assert.equal(check.status, 'fail')
    assert.equal(check.fix, 'node cli/main.ts configure --apply')
    assert.equal(fs.readFileSync(policy, 'utf8'), content)
  }
  const snapshot = () => [profile, profile + '.bak', version, path.join(paths.installRoot, 'workflows/triage.ts'), policy, policy + '.bak'].map(file => fs.readFileSync(file))
  const before = snapshot()
  assert.equal(install(1).code, 'POLICY_INVALID')
  assert.deepEqual(snapshot(), before)
})

test('managed install and rollback respect local work and keep live metadata across configure rollback', t => {
  const f = fixture(t)
  const { prof, file } = setupSolo(f)
  const version = path.join(prof.paths.installRoot, 'workflows/VERSION.json')
  const read = (name: string) => JSON.parse(fs.readFileSync(name, 'utf8'))
  const install = (status: number, ...args: string[]) => f.cli(status, 'install', '--t3-workflows-dir', prof.paths.installRoot,
    '--no-active-t3-runs', '--active-runs', '0', ...args)
  const flow = path.join(f.src, 'flow.json')
  fs.writeFileSync(flow, JSON.stringify({ ...read(flow), version: '1.8.0' }))
  const journal = new RunJournal(prof.paths.stateDir, prof.installationId)
  try {
    journal.createRun({ runId: 'LOCALRUN0001', projectId: 'csv-demo', projectMode: 'solo', execMode: 'deterministic', via: 'local',
      sourceId: null, baseSha: prof.projects['csv-demo'].baseSha, flowVersion: prof.flow.version, rulesHash: null })
    assert.equal(install(1).code, 'ACTIVE_RUNS')
    assert.equal(install(0, '--defer').deferred, true)
    assert.equal(read(version).bundleId, prof.flow.bundleId)
    journal.setRun('LOCALRUN0001', { status: 'completed' })
  } finally { journal.close() }
  f.cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--no-active-t3-runs')
  const updated = install(0)
  assert.equal(read(file).flow.version, '1.8.0')
  assert.equal(read(file).flow.bundleId, updated.bundleId)
  f.cli(0, 'configure', '--rollback', '--yes', '--no-active-t3-runs')
  assert.equal(read(file).flow.bundleId, updated.bundleId)
  assert.equal(read(file).projects['csv-demo'].limits.maxCalls, prof.projects['csv-demo'].limits.maxCalls)
  assert.equal(install(0, '--rollback').bundleId, prof.flow.bundleId)
  assert.deepEqual(read(file).flow, prof.flow)
  assert.equal(read(file).flow.installedAt, read(version).installedAt)
  const changed = read(file)
  changed.flow.version = '0.1.0'
  fs.writeFileSync(file, JSON.stringify(changed))
  assert.ok(f.cli(1, 'doctor').checks.some((c: any) => c.id === 'flow.profile-version' && c.status === 'fail'))
})

test('executor read failures and orphan locks block policy changes without counting matching locks twice', t => {
  const f = fixture(t)
  const { prof } = setupSolo(f)
  const flow = { profile: prof, paths: profilePaths(f.profile, prof) }
  const file = path.join(prof.paths.stateDir, 'executor.sqlite')
  const args = ['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--force', '--no-active-t3-runs']
  const db = new DatabaseSync(file)
  try {
    db.exec(`CREATE TABLE intents(intent_id, project_id, status);
      CREATE TABLE project_locks(intent_id, project_id);
      INSERT INTO intents VALUES ('i','one','started'), ('j','two','done');
      INSERT INTO project_locks VALUES ('i','one')`)
    assert.equal(activeWork(flow).total, 1)
    assert.equal(activeWork(flow).executorIntegrityFailed, undefined)
    db.exec("INSERT INTO project_locks VALUES ('j','two'), ('missing','three')")
    const info = activeWork(flow)
    assert.equal(info.total, 3)
    assert.equal(info.executorIntegrityFailed, true)
    assert.equal(f.cli(1, ...args).code, 'ACTIVE_RUNS')
  } finally { db.close() }
  const alias = path.join(f.root, 'executor-alias')
  fs.linkSync(file, alias)
  assert.equal(f.cli(1, ...args).code, 'EXECUTOR_UNREADABLE')
  fs.unlinkSync(alias)
  fs.writeFileSync(file, 'invalid sqlite database')
  assert.equal(activeWork(flow).total, 1)
  assert.equal(activeWork(flow).executorIntegrityFailed, true)
  assert.equal(f.cli(1, ...args).code, 'EXECUTOR_UNREADABLE')
})

test('corrupt-profile rollback checks independent ownership before accessing backup paths', t => {
  const f = fixture(t)
  const { file, prof, policy } = setupSolo(f)
  const other = setupSolo(fixture(t))
  const args = ['configure', '--rollback', '--yes', '--force', '--no-active-t3-runs']
  const anchor = path.join(f.profile, 'installation.json')
  const identity = fs.readFileSync(anchor)
  const before = fs.readFileSync(policy)
  const reject = (backup: unknown, damaged = '{broken') => {
    fs.writeFileSync(file + '.bak', JSON.stringify(backup))
    fs.writeFileSync(file, damaged)
    assert.equal(f.cli(1, ...args).code, 'PROFILE_MISMATCH')
    assert.equal(fs.readFileSync(file, 'utf8'), damaged)
    assert.deepEqual(fs.readFileSync(policy), before)
    assert.equal(fs.existsSync(file + '.corrupt'), false)
  }
  reject(other.prof)
  reject({ ...prof, installationId: other.prof.installationId })
  for (const k of ['stateDir', 'profileRoot', 'installRoot', 't3Home']) {
    reject({ ...prof, paths: { ...prof.paths, [k]: other.prof.paths[k] } })
    reject(prof, JSON.stringify({ paths: { [k]: other.prof.paths[k] } }))
  }
  reject(prof, JSON.stringify({ installationId: other.prof.installationId }).slice(0, -1))
  fs.unlinkSync(anchor)
  reject(prof)
  fs.writeFileSync(anchor, identity)
  assert.equal(f.cli(0, ...args).restored, true)
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), prof)
})

test('rollback cannot remove a project with a local waiting_owner run, even with force or a corrupt profile', t => {
  const f = fixture(t)
  const { file, policy, prof } = setupSolo(f)
  f.cli(0, 'setup', '--method', 'tutorial', '--project', 'second', '--yes', '--no-active-t3-runs')
  const journal = new RunJournal(prof.paths.stateDir, prof.installationId)
  try {
    journal.createRun({ runId: 'LOCALRUN0003', projectId: 'second', projectMode: 'solo', execMode: 'deterministic', via: 'local',
      sourceId: null, baseSha: prof.projects['csv-demo'].baseSha, flowVersion: prof.flow.version, rulesHash: null })
    journal.setRun('LOCALRUN0003', { status: 'waiting_owner' })
  } finally { journal.close() }
  const args = ['configure', '--rollback', '--yes', '--no-active-t3-runs']
  const before = [file, policy, file + '.bak'].map(p => fs.readFileSync(p))
  for (const flags of [[], ['--force']]) {
    assert.equal(f.cli(1, ...args, ...flags).code, 'ACTIVE_RUNS')
    assert.deepEqual([file, policy, file + '.bak'].map(p => fs.readFileSync(p)), before)
  }
  fs.writeFileSync(file, '{broken')
  assert.equal(f.cli(1, ...args, '--force').code, 'ACTIVE_RUNS')
  assert.equal(fs.readFileSync(file, 'utf8'), '{broken')
})

test('configure rollback recovers a corrupt profile only after checking work against its backup', t => {
  const f = fixture(t)
  const { prof, file, policy, pending } = setupSolo(f)
  f.cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--no-active-t3-runs')
  f.cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '2', '--yes', '--defer')
  const backup = fs.readFileSync(file + '.bak')
  fs.writeFileSync(file, '{broken')
  const args = ['configure', '--rollback', '--yes']
  assert.equal(f.cli(1, ...args).code, 'ACTIVE_RUNS')
  assert.equal(fs.existsSync(file + '.corrupt'), false)
  fs.writeFileSync(f.script, 'console.log("[]")')
  f.cli(0, ...args)
  assert.equal(fs.readFileSync(file + '.corrupt', 'utf8'), '{broken')
  assert.deepEqual(fs.readFileSync(file + '.bak'), backup)
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), prof)
  assert.equal(JSON.parse(fs.readFileSync(policy, 'utf8')).projects['csv-demo'].budget.maxCalls, prof.projects['csv-demo'].limits.maxCalls)
  assert.equal(fs.existsSync(pending), false)
})

test('BL-27 rollback tolerates absent pending file', t => {
  const f = fixture(t); const { pending } = setupSolo(f)
  f.cli(0, 'configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--no-active-t3-runs')
  assert.equal(fs.existsSync(pending), false)
  f.cli(0, 'configure', '--rollback', '--yes', '--no-active-t3-runs')
  assert.equal(fs.existsSync(pending), false)
})
