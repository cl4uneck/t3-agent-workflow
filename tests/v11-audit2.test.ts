// Audit 2. Exercise the actual CLI, trusted policy reader, Git export and candidate executor.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { spawnSync, execFileSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import { CSV_SUITE } from '../cli/project-builder.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { guardApproval } from '../cli/approve-guard.ts'
import type { CliContext } from '../cli/main.ts'
import { loadProfile, renderServerPolicy } from '../engine/profile.ts'
import { exportSanitizedSnapshot, projectPolicy } from '../workflows/lib/snapshot.ts'
import { applyCandidate, auditCandidateDiff, exportCandidateSnapshot, finalizeFix, prepareFix, runCandidateSuite } from '../workflows/fix.ts'

const REPO = path.resolve(import.meta.dirname, '..')
const json = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'))
const write = (file: string, data: unknown) => fs.writeFileSync(file, JSON.stringify(data))
const git = (repo: string, ...args: string[]) => execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', ...args], { cwd: repo, encoding: 'utf8' }).trim()

function fixture(root: string) {
  const profile = path.join(root, 'profile')
  const state = path.join(profile, 'state')
  const policy = path.join(state, 'config', 'policy.json')
  const answers = path.join(root, 'answers.json')
  const profileFile = path.join(profile, 'profile.json')
  const cli = (args: string[], env: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync(process.execPath, [path.join(REPO, 'cli/main.ts'), ...args, '--json'], {
      encoding: 'utf8', timeout: 60000, windowsHide: true,
      env: { ...process.env, T3_FLOW_PROFILE: path.join(root, 'unrelated'), T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '', T3_EXECUTABLE: '', T3CODE_LAUNCHER_PATH: '', ...env },
    })
    assert.ok(r.stdout, r.stderr || String(r.error))
    return { status: r.status, ...JSON.parse(r.stdout) }
  }
  const run = (args: string[], env?: NodeJS.ProcessEnv) => cli([...args, '--profile', profile], env)
  const ok = (args: string[]) => {
    const result = run(args)
    assert.equal(result.status, 0, JSON.stringify(result))
    return result
  }
  const tutorial = (team = false) => ok(['setup', '--method', 'tutorial', '--yes', ...(team ? ['--mode', 'team', '--accept-team-rules'] : [])])
  const start = () => {
    const r = ok(['start', '--tutorial'])
    const file = path.join(r.artifacts, 'proposal.json')
    const proposal = json(file)
    return { file, proposal, payload: { targetRepo: json(policy).projects['csv-demo'].targetRepo, stateDir: state, baseSha: proposal.baseSha, projectId: 'csv-demo', mode: 'deterministic',
      testSuite: { suiteId: 'csv' }, proposal, digest: r.proposal.digest, patch: fs.readFileSync(path.join(REPO, 'examples/csv-first-row/expected-fix.patch'), 'utf8') } }
  }
  return { root, profile, profileFile, state, policy, answers, cli, run, ok, tutorial, start }
}

function isolated(fn: (f: ReturnType<typeof fixture>) => unknown) {
  return async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit2 flow '))
    const f = fixture(root)
    const old = { T3_WORKFLOW_STATE_DIR: process.env.T3_WORKFLOW_STATE_DIR, T3_WORKFLOW_POLICY_FILE: process.env.T3_WORKFLOW_POLICY_FILE }
    process.env.T3_WORKFLOW_STATE_DIR = f.state
    process.env.T3_WORKFLOW_POLICY_FILE = f.policy
    try { await fn(f) } finally {
      for (const [k, v] of Object.entries(old)) if (v === undefined) delete process.env[k]; else process.env[k] = v
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 })
    }
  }
}

test('A2-01 an answers file cannot turn on execution or choose trusted models', isolated(({ root, answers, run, profileFile }) => {
  const repo = path.join(root, 'repo')
  fs.mkdirSync(repo); git(repo, 'init', '-q'); git(repo, 'commit', '-qm', 'base', '--allow-empty')
  for (const change of [{ syntheticFixture: true }, { models: { reviewer: { model: 'x', family: 'y' } } }, { executionModes: ['agent'] }, { review: { independent: false } }]) {
    write(answers, { method: 'agent', project: { id: 'victim', repo, ...change } })
    const r = run(['setup', '--answers', answers, '--yes'])
    assert.equal(r.status, 1); assert.equal(r.code, 'ANSWERS_HUMAN_ONLY_FIELD'); assert.ok(r.fix)
  }
  for (const extra of [{ modelCatalog: ['x'] }, { method: 'tutorial' }]) {
    write(answers, { project: { id: 'victim', repo }, ...extra })
    assert.equal(run(['setup', '--answers', answers, '--yes']).code, 'ANSWERS_HUMAN_ONLY_FIELD')
  }
  assert.equal(fs.existsSync(profileFile), false)
}))

test('A2-01 refuse suite replacement, show all additions, project effects, execution and reviewer choices', isolated(({ tutorial, answers, run, profileFile, policy }) => {
  tutorial()
  const before = fs.readFileSync(policy)
  const repo = json(profileFile).projects['csv-demo'].targetRepo
  const project = { id: 'second', repo, testSuites: [] }
  write(answers, { method: 'agent', project, testSuites: { csv: { ...CSV_SUITE, requiredTests: ['changed'] } } })
  const clash = run(['setup', '--answers', answers, '--yes'])
  assert.equal(clash.status, 1); assert.ok(clash.fix); assert.deepEqual(fs.readFileSync(policy), before)
  write(answers, { method: 'agent', project, testSuites: { extra: CSV_SUITE } })
  const preview = run(['setup', '--answers', answers, '--model', 'reviewer=trusted:independent'])
  assert.equal(preview.status, 3)
  assert.match(preview.summary.trustedTestCommands.extra, /node --test/)
  assert.deepEqual(preview.summary.suiteChanges.extra.after, CSV_SUITE)
  assert.equal(preview.summary.projects.second.syntheticFixture, false)
  assert.equal(preview.summary.projects.second.reviewer.model, 'trusted')
  assert.equal(preview.summary.projects['csv-demo'].syntheticFixture, true)
  assert.deepEqual(fs.readFileSync(policy), before)
}))

test('A2-01 a changed tutorial HEAD cannot inherit synthetic execution through setup or re-pinning', isolated(({ tutorial, profileFile, policy, run, ok }) => {
  tutorial()
  const repo = json(profileFile).projects['csv-demo'].targetRepo
  fs.appendFileSync(path.join(repo, 'tests/csv.test.ts'), '\n// modified\n')
  git(repo, 'commit', '-qam', 'untrusted')
  const reuse = run(['setup', '--method', 'tutorial', '--replace', '--yes'])
  assert.equal(reuse.status, 1); assert.ok(reuse.fix)
  ok(['configure', '--project', 'csv-demo', '--sha', 'HEAD', '--yes', '--no-active-t3-runs'])
  assert.equal(json(policy).projects['csv-demo'].allowSyntheticFixtureTests, false)
}))

test('A2-02 state-only, symlink and environment selections enforce managed policy and require its owner', isolated(({ root, profile, state, profileFile, cli, tutorial, start }) => {
  tutorial()
  const { file, proposal } = start()
  const args = ['approve', '--proposal', file, '--ttl-sec', '7200']
  assert.equal(cli([...args, '--state-dir', state]).code, 'TTL_EXCEEDS_POLICY')
  assert.equal(cli(args, { T3_FLOW_PROFILE: profile }).code, 'TTL_EXCEEDS_POLICY')
  const alias = path.join(root, 'alias')
  fs.symlinkSync(state, alias, 'junction')
  const ctx = { repoRoot: REPO, value: () => path.join(root, 'missing') } as unknown as CliContext
  assert.throws(() => guardApproval(ctx, alias, proposal, 'apply_local_patch', 7200), { code: 'TTL_EXCEEDS_POLICY' })
  const p = json(profileFile)
  write(profileFile, { ...p, installationId: 'inst-0000000000000000' })
  assert.equal(cli([...args, '--state-dir', state]).code, 'POLICY_PROFILE_MISMATCH')
  fs.rmSync(profileFile)
  assert.equal(cli([...args, '--state-dir', state]).code, 'POLICY_PROFILE_MISMATCH')
  assert.equal(cli(['approve', '--proposal', file, '--state-dir', path.join(root, 'legacy')]).status, 0)
}))

test('A2-03 preparation checks current managed actions, paths, SHA and required tests after signing', isolated(({ tutorial, start, ok, policy }) => {
  tutorial()
  const { file, payload } = start()
  ok(['approve', '--proposal', file, '--run-id', 'fix'])
  prepareFix(payload, 'fix')
  const saved = json(policy)
  for (const change of [{ allowedActions: ['propose'] }, { blockedPaths: ['SRC/csv.ts'] }, { allowedPaths: ['docs/'] }, { baseSha: 'f'.repeat(40) }]) {
    const next = structuredClone(saved)
    Object.assign(next.projects['csv-demo'], change)
    write(policy, next)
    assert.throws(() => prepareFix(payload, 'fix'), /POLICY_VIOLATION|untrusted.*SHA/)
  }
  saved.testSuites.csv.requiredTests.push('new mandatory test')
  write(policy, saved)
  assert.throws(() => prepareFix(payload, 'fix'), /POLICY_VIOLATION/)
}))

test('A2-03 applying a signed approval checks its actual TTL and policy digest before reserving a write', isolated(async ({ tutorial, start, ok, policy, state }) => {
  tutorial()
  const { file, payload } = start()
  const signed = ok(['approve', '--proposal', file, '--run-id', 'fix', '--ttl-sec', '1800'])
  const before = json(policy)
  for (const change of [{ approvalTtlSec: 60 }, { budget: { ...before.projects['csv-demo'].budget, maxCalls: 3 } }]) {
    const next = structuredClone(before)
    Object.assign(next.projects['csv-demo'], change)
    write(policy, next)
    const applied = await applyCandidate(payload, 'fix', signed.nonce)
    assert.equal(applied.ok, false, JSON.stringify(applied))
    assert.match(JSON.stringify(applied), /TTL_EXCEEDS_POLICY|policy.*changed/i)
    const db = new DatabaseSync(path.join(state, 'executor.sqlite'), { readOnly: true })
    try { assert.equal(db.prepare('SELECT count(*) AS n FROM intents').get()!.n, 0) } finally { db.close() }
  }
  write(policy, before)
  const allowed = await applyCandidate(payload, 'fix', signed.nonce)
  assert.equal(allowed.ok, true, JSON.stringify(allowed))
}))

test('A2-03 a Team receipt cannot authorize tests, export or READY after a policy change', isolated(async ({ tutorial, start, ok, policy, state }) => {
  tutorial(true)
  const { file, payload } = start()
  const signed = ok(['approve', '--proposal', file, '--run-id', 'fix'])
  const applied = await applyCandidate(payload, 'fix', signed.nonce)
  assert.ok(applied.ok && applied.receipt, JSON.stringify(applied))
  const { receipt } = applied
  const report = runCandidateSuite(payload, receipt)
  const review = auditCandidateDiff({ ...receipt, ...json(policy).authorPolicy, allowedPaths: payload.proposal.allowedPaths, runId: 'fix' })
  const finalize = () => finalizeFix(payload, 'fix', receipt, report, review)
  assert.equal(finalize().ok, true)

  // The first change only alters the digest. The second also revokes the action.
  for (const change of [['--max-calls', '3'], ['--actions', 'propose']]) {
    ok(['configure', '--project', 'csv-demo', ...change, '--yes', '--no-active-t3-runs'])
    assert.throws(() => runCandidateSuite(payload, receipt), /APPROVAL_REJECTED/)
    assert.throws(() => exportCandidateSnapshot(payload, receipt, 'fix'), /APPROVAL_REJECTED/)
    assert.equal(fs.existsSync(path.join(state, 'candidates', 'fix')), false)
    const result = finalize()
    assert.ok(!result.ok && result.code === 'APPROVAL_REJECTED', JSON.stringify(result))
    assert.match(result.reasons.join(' '), change[0] === '--actions' ? /POLICY_VIOLATION/ : /policy changed/i)
  }
}))

function capture(profile: string) {
  return ['profile.json', 'profile.json.bak', 'state/config/policy.json', 'state/config/policy.json.bak', 'install/workflows/VERSION.json', 'install/workflows/PENDING_UPDATE.json', 'install/workflows/triage.ts', 'install/workflows/fix.ts', 'install/workflows/lib/research.ts', 'install/workflows/lib/snapshot.ts'].map(rel => {
    const file = path.join(profile, rel)
    return [rel, fs.existsSync(file) ? createHash('sha256').update(fs.readFileSync(file)).digest('hex') : null]
  })
}

test('A2-21 failed setup restores backups, pending metadata and installed version byte for byte', isolated(({ profile, tutorial, ok, run }) => {
  tutorial()
  ok(['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--no-active-t3-runs'])
  fs.writeFileSync(path.join(profile, 'install/workflows/PENDING_UPDATE.json'), 'prior pending bytes')
  const before = capture(profile)
  for (const stage of ['after-profile', 'after-policy']) {
    const result = run(['setup', '--method', 'tutorial', '--project', 'two', '--yes', '--no-active-t3-runs'], { T3_FLOW_TEST_FAIL_SETUP: stage })
    assert.equal(result.status, 1); assert.equal(result.code, 'SETUP_FAILED')
    assert.deepEqual(capture(profile), before)
  }
}))

// Model a different installed bundle while keeping its managed shims and files intact.
function previousBundle(profile: string, profileFile: string, version?: string) {
  const file = path.join(profile, 'install/workflows/VERSION.json')
  const v = json(file), p = json(profileFile)
  const bundles = path.join(profile, 'install/bundles')
  const id = 'a'.repeat(64)
  fs.cpSync(path.join(bundles, v.bundleId), path.join(bundles, id), { recursive: true })
  v.bundleId = p.flow.bundleId = id
  if (version) v.flowVersion = p.flow.version = version
  write(file, v)
  write(profileFile, p)
  return p
}

const teamSetup = ['setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--replace', '--yes']
const offline = { T3_EXECUTABLE: process.execPath } // Node rejects "workflow list" without contacting T3.

test('Team setup rolls back an offline upgrade until the owner confirms no T3 runs', isolated(({ profile, profileFile, tutorial, run }) => {
  tutorial()
  previousBundle(profile, profileFile, '0.9.0')
  const before = capture(profile)
  const r = run(teamSetup, offline)
  assert.equal(r.status, 1); assert.equal(r.code, 'DEFERRED_T3_OFFLINE')
  assert.equal(r.rolledBack, true); assert.match(r.error, /offline.*--no-active-t3-runs/)
  assert.equal(r.install.deferred, true); assert.equal(r.install.t3Runs, 'unknown'); assert.equal(r.install.activeRuns, 0)
  assert.deepEqual(capture(profile), before)
  assert.equal(fs.existsSync(path.join(profile, 'tutorial/csv-team')), false)
  const retry = run([...teamSetup, '--no-active-t3-runs'], offline)
  assert.equal(retry.status, 0, retry.error); assert.equal(retry.install.deferred, false)
  assert.equal(json(profileFile).flow.version, retry.flowVersion)
}))

test('Team setup prioritizes known active runs over an offline T3 probe', isolated(({ profile, profileFile, state, tutorial, run }) => {
  tutorial()
  const p = previousBundle(profile, profileFile, '0.9.0')
  const j = new RunJournal(state, p.installationId)
  try {
    j.createRun({ runId: 'T3RUN00000001', projectId: 'csv-demo', projectMode: 'solo', execMode: 'deterministic', via: 't3',
      sourceId: null, baseSha: p.projects['csv-demo'].baseSha, flowVersion: p.flow.version, rulesHash: null, t3RunId: 'T3RUN00000001' })
  } finally { j.close() }
  const before = capture(profile)
  const r = run(teamSetup, offline)
  assert.equal(r.status, 1); assert.equal(r.code, 'DEFERRED_ACTIVE_RUNS')
  assert.equal(r.rolledBack, true); assert.match(r.error, /Finish open runs/)
  assert.equal(r.install.deferred, true); assert.equal(r.install.activeRuns, 1); assert.equal(r.install.t3Runs, 'unknown')
  assert.deepEqual(capture(profile), before)
  const db = new DatabaseSync(path.join(state, 'journal/runs.sqlite'))
  try { db.exec("UPDATE runs SET status='completed'") } finally { db.close() }
  assert.equal(run([...teamSetup, '--force'], offline).code, 'JOURNAL_DIVERGED')
  assert.deepEqual(capture(profile), before)
}))

test('Team update distinguishes an incompatible deferred bundle from a compatible one', isolated(({ profile, profileFile, tutorial, run }) => {
  tutorial(true)
  const p = previousBundle(profile, profileFile)
  const update = ['setup', '--update']
  const same = run(update, offline)
  assert.equal(same.status, 0, same.error); assert.equal(same.install.deferred, true)
  p.flow.version = '0.9.0'
  write(profileFile, p)
  const before = capture(profile)
  const r = run(update, offline)
  assert.equal(r.code, 'DEFERRED_T3_OFFLINE')
  assert.equal(r.retry, 'node cli/main.ts setup --update')
  assert.deepEqual(capture(profile), before)
}))

test('Team rule acceptance checks the installed Flow before repairing a missing pin', isolated(({ profile, profileFile, state, tutorial, run }) => {
  tutorial(true)
  const p = previousBundle(profile, profileFile, '0.9.0')
  const pin = path.join(state, 'config/team/csv-demo', p.projects['csv-demo'].team.rulesHash + '.json')
  fs.unlinkSync(pin)
  const before = capture(profile)
  const result = run(['projects', 'accept-rules', '--project', 'csv-demo', '--yes', '--no-active-t3-runs'])
  assert.equal(result.code, 'POLICY_CONFLICT')
  assert.ok(result.conflicts.some((c: any) => c.code === 'FLOW_VERSION_MISMATCH'))
  assert.equal(fs.existsSync(pin), false)
  assert.deepEqual(capture(profile), before)
}))

test('A2-21 failed configure --rollback restores active files and backups', isolated(({ profile, policy, tutorial, ok, run }) => {
  tutorial()
  ok(['projects', 'remove', '--project', 'csv-demo', '--yes', '--no-active-t3-runs'])
  const p = json(policy)
  p.projects['csv-demo'] = { targetRepo: '/handwritten' }
  write(policy, p)
  const before = capture(profile)
  const preview = run(['configure', '--rollback', '--yes', '--dry-run', '--no-active-t3-runs'])
  assert.equal(preview.dryRun, true); assert.deepEqual(capture(profile), before)
  assert.equal(run(['configure', '--rollback', '--yes', '--no-active-t3-runs']).code, 'POLICY_UNMANAGED_CLASH')
  assert.deepEqual(capture(profile), before)
}))

test('A2-22 rendering preserves legacy bindings and leaves equal handwritten suites unmanaged', isolated(({ profile, policy, tutorial }) => {
  tutorial()
  const prof = loadProfile(profile)!
  const { targetRepo, baseSha } = prof.projects['csv-demo']
  for (const allowedRepos of [{ legacy: { targetRepo } }, [{ projectId: 'legacy', targetRepo }], [targetRepo]]) {
    const rendered = renderServerPolicy(prof, {}, { projectId: 'legacy', allowedRepos, allowDeterministicMode: true, allowedSnapshotPaths: ['src/'], testSuites: { csv: CSV_SUITE } })
    write(policy, rendered)
    assert.equal(projectPolicy({ projectId: 'legacy', targetRepo, baseSha }).targetRepo, targetRepo)
    assert.deepEqual(rendered.flowProfile.managedSuites, [])
    assert.throws(() => renderServerPolicy({ ...prof, testSuites: { csv: { ...CSV_SUITE, timeoutMs: 321 } } }, {}, rendered), { code: 'POLICY_UNMANAGED_CLASH' })
  }
  assert.throws(() => renderServerPolicy(prof, {}, { projects: { legacy: targetRepo }, allowedRepos: { legacy: '/other' } }), { code: 'POLICY_UNMANAGED_CLASH' })
}))

test('A2-23 snapshot export preserves dotted directory and extensionless file patterns from the pinned tree', isolated(({ root, ok, state, policy }) => {
  const repo = path.join(root, 'source')
  fs.mkdirSync(path.join(repo, 'lib.v2'), { recursive: true })
  for (const rel of ['lib.v2/example.ts', 'Makefile', 'Makefile.extra', 'lib.v2.extra']) fs.writeFileSync(path.join(repo, rel), 'sample\n')
  git(repo, 'init', '-q'); git(repo, 'add', '-A'); git(repo, 'commit', '-qm', 'base')
  ok(['setup', '--repo', repo, '--project', 'dotted', '--snapshot-paths', 'lib.v2,Makefile', '--yes'])
  const allow = json(policy).projects.dotted.allowedSnapshotPaths
  assert.deepEqual(allow, ['lib.v2/', 'Makefile'])
  for (const [i, rel] of allow.entries()) {
    const out = exportSanitizedSnapshot({ targetRepo: repo, baseSha: git(repo, 'rev-parse', 'HEAD'), destDir: path.join(state, 'snap-' + i), policy: { allow: [rel] }, allowedSnapshotPaths: allow })
    assert.deepEqual(out.manifest.map(f => f.path), [i === 0 ? 'lib.v2/example.ts' : 'Makefile'])
  }
}))

test('A2-25 failed update reports failure, rolls back and offers confirmed repair of an unchanged pin', isolated(({ profile, profileFile, state, run, tutorial, ok }) => {
  tutorial(true)
  const hash = json(profileFile).projects['csv-demo'].team.rulesHash
  const pin = path.join(state, 'config/team/csv-demo', hash + '.json')
  fs.rmSync(pin)
  const before = capture(profile)
  const doc = run(['doctor', '--offline'])
  assert.equal(doc.status, 1)
  assert.match(doc.checks.find((c: any) => c.id === 'project.policy.TEAM_PIN_MISSING').fix, /projects accept-rules --project csv-demo/)
  const update = run(['setup', '--update'])
  assert.equal(update.code, 'SELF_CHECK_FAILED')
  assert.equal(update.status, 1); assert.equal(update.ok, false); assert.equal(update.selfCheck.ok, false)
  assert.ok(update.selfCheck.failed.includes('project.policy.TEAM_PIN_MISSING'))
  assert.match(update.fix, /accept-rules/)
  assert.deepEqual(capture(profile), before)
  const accept = ['projects', 'accept-rules', '--project', 'csv-demo', '--no-active-t3-runs']
  const preview = ok(accept)
  assert.equal(preview.dryRun, true); assert.equal(fs.existsSync(pin), false)
  assert.match(preview.changes.join(' '), /repair/i)
  assert.equal(ok([...accept, '--yes']).changed, true)
  assert.equal(fs.existsSync(pin), true)
  assert.equal(ok(['doctor', '--offline']).ready, true)
  assert.equal(ok(['setup', '--update']).selfCheck.ok, true)
}))

test('A2-29 the actual distributed answers template reaches preview and installs a synthetic checkout', isolated(({ root, answers, run, ok, policy }) => {
  const repo = path.join(root, 'template-repo')
  fs.mkdirSync(repo); git(repo, 'init', '-q'); git(repo, 'commit', '-qm', 'base', '--allow-empty')
  const data = json(path.join(REPO, 'examples/setup-answers.json'))
  Object.assign(data.project, { repo, sha: git(repo, 'rev-parse', 'HEAD') })
  write(answers, data)
  const preview = run(['setup', '--answers', answers])
  assert.equal(preview.status, 3, JSON.stringify(preview))
  ok(['setup', '--answers', answers, '--yes'])
  assert.equal(json(policy).projects[data.project.id].allowSyntheticFixtureTests, false)
}))
