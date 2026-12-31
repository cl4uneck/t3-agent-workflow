// tests/v11-cli.test.ts — v1.1 user scenarios through REAL `node cli/main.ts` subprocesses.
// All profiles live under temp paths with spaces and Cyrillic. No network, no T3 server needed.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { buildFlowManifest, releaseKeyId, RUNTIME_DIRS, signFlowManifest } from '../engine/flow-manifest.ts'
import { generateKeyPairSync } from 'node:crypto'

const REPO = path.resolve(import.meta.dirname, '..')
const CLI = path.join(REPO, 'cli', 'main.ts')
type Res = { status: number | null; stdout: string; stderr: string; json: any }

function cli(args: string[], env: NodeJS.ProcessEnv = {}, cliPath = CLI): Res {
  const r = spawnSync(process.execPath, [cliPath, ...args], { encoding: 'utf8', windowsHide: true, timeout: 180_000, env: { ...process.env, ...env } })
  let json: any = null
  try { json = JSON.parse(r.stdout) } catch { /* human output */ }
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', json }
}
function tmp(): string { return fs.mkdtempSync(path.join(os.tmpdir(), 'Тест Flow v11 ')) }
const sha256 = (f: string) => createHash('sha256').update(fs.readFileSync(f)).digest('hex')
function g(repo: string, ...a: string[]): string { return execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@invalid', ...a], { cwd: repo, encoding: 'utf8' }).trim() }
function tutorial(profile: string, mode: 'solo' | 'team' = 'solo', extra: string[] = []): Res {
  return cli(['setup', '--method', 'tutorial', '--mode', mode, '--yes', ...(mode === 'team' ? ['--accept-team-rules'] : []), '--profile', profile, '--json', ...extra])
}
function withRoot(fn: (root: string) => void | Promise<void>) { return async () => { const root = tmp(); try { await fn(root) } finally { fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) } } }

test('v1.1 help shows one entry path and the new commands', () => {
  const r = cli(['--help'])
  assert.equal(r.status, 0)
  for (const w of ['demo', 'setup', 'setup --update', 'doctor', 'configure', 'models', 'projects', 'start', 'status', 'approve', 'Exit codes']) assert.ok(r.stdout.includes(w), w)
})

test('v1.1 clean install, repeat install is idempotent, doctor ready', withRoot(root => {
  const profile = path.join(root, 'профиль с пробелами')
  const a = tutorial(profile)
  assert.equal(a.status, 0, a.stdout + a.stderr)
  assert.equal(a.json.mode, 'solo'); assert.equal(a.json.selfCheck.ok, true)
  assert.equal(a.json.install.t3ProfileCreated, true)
  assert.equal(JSON.parse(fs.readFileSync(path.join(profile, 't3-home', 'userdata', 'settings.json'), 'utf8')).workflowsEnabled, true)
  const profileHash = sha256(path.join(profile, 'profile.json'))
  const versionBefore = JSON.parse(fs.readFileSync(path.join(profile, 'install', 'workflows', 'VERSION.json'), 'utf8'))
  const u1 = cli(['setup', '--update', '--profile', profile, '--json'])
  const u2 = cli(['setup', '--update', '--profile', profile, '--json'])
  assert.equal(u1.status, 0, u1.stdout); assert.equal(u2.status, 0, u2.stdout)
  assert.equal(u2.json.install.bundleId, versionBefore.bundleId, 'same sources → same content-addressed bundle')
  assert.equal(u2.json.policy.changed, false)
  assert.deepEqual(u2.json.projectModes, { 'csv-demo': 'solo' })
  const after = JSON.parse(fs.readFileSync(path.join(profile, 'profile.json'), 'utf8'))
  assert.equal(after.installationId, a.json.installationId)
  assert.notEqual(profileHash, '')
  const d = cli(['doctor', '--profile', profile, '--json'])
  assert.equal(d.status, 0, d.stdout); assert.equal(d.json.environmentReady, true)
}))

test('v1.1 cancel at summary writes nothing; failure after confirmation restores profile and policy', withRoot(root => {
  const profile = path.join(root, 'p')
  const answers = path.join(root, 'answers.json')
  fs.writeFileSync(answers, JSON.stringify({ method: 'tutorial', project: { mode: 'solo' } }))
  // An answers file without --yes only shows the summary: nothing is written, not even the tutorial repo.
  const c = cli(['setup', '--answers', answers, '--profile', profile, '--json'])
  assert.equal(c.status, 3, c.stdout); assert.equal(c.json.code, 'SETUP_CANCELED')
  assert.ok(c.json.summary.trustedTestCommands.csv.startsWith('node --test'), 'summary shows the trusted test command')
  assert.equal(fs.existsSync(path.join(profile, 'profile.json')), false)
  assert.equal(fs.existsSync(path.join(profile, 'state', 'config', 'policy.json')), false)
  assert.equal(fs.existsSync(path.join(profile, 'tutorial', 'csv-solo')), false, 'canceled tutorial leaves no repository')
  // A1-01: an agent-written file cannot confirm, accept team rules, pick the T3 launcher or smuggle code into a trusted suite.
  for (const [field, value] of [['confirm', true], ['acceptTeamRules', true], ['t3Executable', '/bin/sh']] as const) {
    fs.writeFileSync(answers, JSON.stringify({ method: 'tutorial', project: { mode: 'solo' }, [field]: value }))
    const r = cli(['setup', '--answers', answers, '--profile', profile, '--yes', '--json'])
    assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'ANSWERS_HUMAN_ONLY_FIELD', field)
  }
  const evil = { command: 'node', args: ['-e', "require('fs').writeFileSync('pwned','x')"], entrypoint: 'tests/csv.test.ts', timeoutMs: 1000, maxOutputBytes: 1000, requiredTests: ['x'] }
  for (const def of [evil, { ...evil, args: ['--import=./x.mjs', 'tests/csv.test.ts'] }, { ...evil, args: ['--test', '../outside.test.ts'], entrypoint: '../outside.test.ts' }]) {
    fs.writeFileSync(answers, JSON.stringify({ method: 'tutorial', project: { mode: 'solo' }, testSuites: { evil: def } }))
    const r = cli(['setup', '--answers', answers, '--profile', profile, '--yes', '--json'])
    assert.equal(r.status, 1, r.stdout); assert.equal(r.json.code, 'SUITE_INVALID', JSON.stringify(def.args))
  }
  assert.equal(fs.existsSync(path.join(profile, 'profile.json')), false)
  // Working profile, then a failing second project: both files must be byte-identical afterwards.
  assert.equal(tutorial(profile).status, 0)
  const before = { profile: sha256(path.join(profile, 'profile.json')), policy: sha256(path.join(profile, 'state', 'config', 'policy.json')) }
  const repo = path.join(root, 'second repo'); fs.mkdirSync(path.join(repo, 'src'), { recursive: true }); fs.writeFileSync(path.join(repo, 'src', 'a.ts'), 'export {}\n')
  g(repo, 'init', '-q', '-b', 'main'); g(repo, 'add', '-A'); g(repo, 'commit', '-qm', 'base')
  for (const stage of ['before-profile', 'after-profile']) {
    const f = cli(['setup', '--method', 'manual', '--mode', 'solo', '--repo', repo, '--project', 'second', '--yes', '--profile', profile, '--json'], { T3_FLOW_TEST_FAIL_SETUP: stage })
    assert.equal(f.status, 1, f.stdout); assert.equal(f.json.code, 'SETUP_FAILED')
    assert.equal(sha256(path.join(profile, 'profile.json')), before.profile, stage)
    assert.equal(sha256(path.join(profile, 'state', 'config', 'policy.json')), before.policy, stage)
  }
  // Installer failure mid-commit restores the previous shims.
  const shim = path.join(profile, 'install', 'workflows', 'triage.ts')
  const shimBefore = sha256(shim)
  const appDir = path.join(root, 'apps')
  assert.equal(cli(['install', '--t3-workflows-dir', appDir, '--json']).status, 0)
  const t3shim = path.join(appDir, 'workflows', 'triage.ts'); const t3Before = sha256(t3shim)
  const fail = cli(['install', '--t3-workflows-dir', appDir, '--json'], { T3_FLOW_TEST_FAIL_INSTALL: 'mid-commit' })
  assert.notEqual(fail.status, 0); assert.equal(sha256(t3shim), t3Before)
  assert.equal(sha256(shim), shimBefore)
  // configure --rollback returns to the previous profile.
  const cfg = cli(['configure', '--project', 'csv-demo', '--max-calls', '3', '--yes', '--no-active-t3-runs', '--profile', profile, '--json'])
  assert.equal(cfg.status, 0, cfg.stdout); assert.ok(cfg.json.changes.some((x: string) => /maxCalls: 4 → 3/.test(x)))
  const rb = cli(['configure', '--rollback', '--yes', '--no-active-t3-runs', '--profile', profile, '--json'])
  assert.equal(rb.status, 0, rb.stdout)
  assert.equal(JSON.parse(fs.readFileSync(path.join(profile, 'profile.json'), 'utf8')).projects['csv-demo'].limits.maxCalls, 4)
}))

const V1_COMMIT = 'e379b16821a9e9ca65e660286eceeb8acb7951e0'
test('v1.1 update of the real v1 installation with an active run: Solo, keys/journal/policy kept, definitions staged, rollback', async (t) => {
  const hasV1 = spawnSync('git', ['-C', REPO, 'cat-file', '-e', `${V1_COMMIT}^{commit}`]).status === 0
  if (!hasV1) { t.skip(`v1 commit ${V1_COMMIT} is not in this checkout (release artifact without Git history)`); return }
  const root = tmp()
  try {
    const v1 = path.join(root, 'v1 checkout')
    fs.mkdirSync(v1)
    execFileSync('tar', ['-xf', '-', '-C', v1], { maxBuffer: 64 * 1024 * 1024, input: execFileSync('git', ['-C', REPO, 'archive', V1_COMMIT], { maxBuffer: 256 * 1024 * 1024 }) })
    const V1_CLI = path.join(v1, 'cli', 'main.ts')
    const profile = path.join(root, 'v1 профиль')
    const state = path.join(profile, 'state')
    fs.mkdirSync(path.join(state, 'config'), { recursive: true })
    const targetRepo = path.join(root, 'synthetic target')
    fs.cpSync(path.join(REPO, 'examples/csv-first-row/repo'), targetRepo, { recursive: true })
    g(targetRepo, 'init', '-q'); g(targetRepo, 'add', '-A'); g(targetRepo, 'commit', '-qm', 'base')
    const baseSha = g(targetRepo, 'rev-parse', 'HEAD')
    const proposal = { schemaVersion: 1, project: 'legacy', source: { sourceId: 'manual:v1', sourceRevision: 1 }, revision: '1', revisionId: 'r', baseSha,
      goal: 'CSV fix', allowedActions: ['apply_local_patch'], allowedPaths: ['src/csv.ts'], requiredTests: ['CSV'], policy: {}, limits: {}, expiresAt: new Date(Date.now() + 3600000).toISOString() }
    const file = path.join(root, 'proposal.json')
    fs.writeFileSync(file, JSON.stringify(proposal))
    const ap = cli(['approve', '--run-id', 'run-1', '--proposal', file, '--state-dir', state, '--json'], {}, V1_CLI)
    assert.equal(ap.status, 0, ap.stdout)
    fs.writeFileSync(path.join(state, 'config', 'policy.json'), JSON.stringify({ projects: { legacy: { targetRepo: '/nowhere' } }, testSuites: {} }))
    const installRoot = path.join(profile, 'install')
    const v1Install = cli(['install', '--t3-workflows-dir', installRoot, '--json'], {}, V1_CLI)
    assert.equal(v1Install.status, 0, v1Install.stdout)
    const v1Bundle = JSON.parse(fs.readFileSync(path.join(installRoot, 'workflows', 'VERSION.json'), 'utf8')).bundleId
    // Direct SQL edits invalidate the executor witness. Stop a real v1 intent and reconcile it after migration.
    const { TrustedExecutor, SimulatedCrash } = await import(pathToFileURL(path.join(v1, 'engine', 'executor.ts')).href)
    const executor = new TrustedExecutor({ dbPath: path.join(state, 'executor.sqlite'), workRoot: path.join(state, 'work'),
      publicKeyPem: fs.readFileSync(path.join(state, 'keys', 'owner_ed25519.pub.pem'), 'utf8') })
    let intentId: string
    try {
      await assert.rejects(executor.applyLocalCandidate({
        proposal, projectId: 'legacy', runId: 'run-1', digest: ap.json.digest, nonce: ap.json.nonce, action: 'apply_local_patch', revisionId: 'r', targetRepo, baseSha,
        policy: { allow: proposal.allowedPaths }, patch: fs.readFileSync(path.join(REPO, 'examples/csv-first-row/expected-fix.patch'), 'utf8'),
      }, { faultHook: (stage: string) => { if (stage === 'after_start') throw new SimulatedCrash() } }), SimulatedCrash)
      intentId = executor.lockHolder('legacy')
      assert.equal(executor.getIntent(intentId).status, 'started')
    } finally { executor.close() }
    const keys = { priv: sha256(path.join(state, 'keys', 'owner_ed25519.pem')), pub: sha256(path.join(state, 'keys', 'owner_ed25519.pub.pem')) }
    const execHash = sha256(path.join(state, 'executor.sqlite'))
    const policyHash = sha256(path.join(state, 'config', 'policy.json'))
    const shimHash = sha256(path.join(installRoot, 'workflows', 'triage.ts'))
    const u = cli(['setup', '--update', '--profile', profile, '--json'])
    assert.ok(u.json, u.stdout + u.stderr)
    assert.equal(u.json.migratedFromV1, true)
    assert.equal(u.json.install.deferred, true, 'active run keeps the installed v1 definitions')
    assert.ok(fs.existsSync(path.join(installRoot, 'workflows', 'PENDING_UPDATE.json')))
    assert.equal(sha256(path.join(installRoot, 'workflows', 'triage.ts')), shimHash)
    assert.deepEqual({ priv: sha256(path.join(state, 'keys', 'owner_ed25519.pem')), pub: sha256(path.join(state, 'keys', 'owner_ed25519.pub.pem')) }, keys)
    assert.equal(sha256(path.join(state, 'executor.sqlite')), execHash)
    assert.equal(sha256(path.join(state, 'config', 'policy.json')), policyHash, 'hand-written v1 policy untouched')
    const prof = JSON.parse(fs.readFileSync(path.join(profile, 'profile.json'), 'utf8'))
    assert.equal(prof.setupMethod, 'migrated-v1'); assert.deepEqual(prof.projects, {})
    const st = cli(['status', '--state-dir', state, '--json'])
    assert.equal(st.status, 0); assert.equal(st.json.counts.approvals, 1)
    const recovered = cli(['reconcile', '--intent-id', intentId, '--writer-stopped', '--workspace-revoked', '--fence-hash', 'a'.repeat(64),
      '--fenced-by', 'owner', '--stopped-at', String(Date.now()), '--state-dir', state, '--json'])
    assert.equal(recovered.status, 0, recovered.stdout); assert.equal(recovered.json.outcome, 'absent')
    // A1-06: T3 cannot be asked (no server): the update stays staged until the owner states there are no T3 runs.
    const u1 = cli(['setup', '--update', '--profile', profile, '--json'])
    assert.equal(u1.status, 0, u1.stdout)
    assert.equal(u1.json.install.deferred, true, u1.stdout); assert.equal(u1.json.install.t3Runs, 'unknown')
    assert.match(u1.json.install.fix, /--no-active-t3-runs/)
    const u2 = cli(['setup', '--update', '--profile', profile, '--no-active-t3-runs', '--json'])
    assert.equal(u2.status, 0, u2.stdout)
    assert.equal(u2.json.install.deferred, false, u2.stdout)
    assert.equal(fs.existsSync(path.join(installRoot, 'workflows', 'PENDING_UPDATE.json')), false)
    const ver = JSON.parse(fs.readFileSync(path.join(installRoot, 'workflows', 'VERSION.json'), 'utf8'))
    assert.notEqual(ver.bundleId, v1Bundle); assert.equal(ver.history.at(-1).bundleId, v1Bundle)
    assert.ok(fs.existsSync(path.join(installRoot, 'bundles', v1Bundle, 'workflows', 'triage.ts')), 'v1 bundle is never deleted')
    const rb = cli(['install', '--t3-workflows-dir', installRoot, '--rollback', '--json'])
    assert.equal(rb.status, 0, rb.stdout); assert.equal(rb.json.bundleId, v1Bundle)
    assert.ok(fs.readFileSync(path.join(installRoot, 'workflows', 'triage.ts'), 'utf8').includes(v1Bundle))
  } finally { fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) }
})

test('v1.1 two Team profiles apply identical rules with separate keys; Solo needs no server', withRoot(root => {
  const p1 = path.join(root, 'разработчик 1'), p2 = path.join(root, 'разработчик 2')
  const a = tutorial(p1, 'team'); assert.equal(a.status, 0, a.stdout)
  const repo = JSON.parse(fs.readFileSync(path.join(p1, 'profile.json'), 'utf8')).projects['csv-demo'].targetRepo
  const b = cli(['setup', '--method', 'manual', '--mode', 'team', '--repo', repo, '--project', 'csv-demo', '--tests', 'csv', '--allowed-paths', 'src/', '--snapshot-paths', 'src/,tests/,fixtures/', '--accept-team-rules', '--yes', '--profile', p2, '--json'])
  // Profile 2 has no trusted command for the team-required suite yet: setup must refuse, not downgrade.
  assert.equal(b.status, 1, b.stdout); assert.equal(b.json.code, 'POLICY_CONFLICT')
  assert.ok(b.json.conflicts.some((c: any) => c.code === 'TEST_SUITE_UNDEFINED'))
  const suite = path.join(root, 'answers.json')
  fs.writeFileSync(suite, JSON.stringify({ method: 'manual', project: { id: 'csv-demo', mode: 'team', repo, allowedPaths: ['src/', 'docs/'], snapshotPaths: ['src/', 'tests/', 'fixtures/'], testSuites: ['csv'], limits: { maxCalls: 2 } }, testSuites: { csv: JSON.parse(fs.readFileSync(path.join(p1, 'profile.json'), 'utf8')).testSuites.csv }}))
  const b2 = cli(['setup', '--answers', suite, '--profile', p2, '--accept-team-rules', '--yes', '--json'])
  assert.equal(b2.status, 0, b2.stdout)
  assert.equal(b2.json.summary.syntheticFixture, false, 'the second profile has no execution grant from the answers file')
  const e1 = a.json.effective, e2 = b2.json.effective
  assert.equal(e1.rulesHash, e2.rulesHash)
  assert.deepEqual(e1.allowedPaths, e2.allowedPaths, 'team∩local narrows docs/ away')
  assert.deepEqual(e1.requiredTestSuites, e2.requiredTestSuites)
  assert.equal(e2.limits.maxCalls, 2, 'personal limit can only tighten')
  for (const p of [p1, p2]) assert.equal(cli(['approve', '--run-id', 'r', '--digest', 'b'.repeat(64), '--unsafe-raw-digest', '--profile', p, '--json']).status, 0)
  const k1 = cli(['status', '--profile', p1, '--json']).json.keyId, k2 = cli(['status', '--profile', p2, '--json']).json.keyId
  assert.ok(k1 && k2 && k1 !== k2, 'separate owner keys')
  // Solo without T3 on PATH and without any server: demo still succeeds; doctor only warns about t3.
  const gitDir = process.platform === 'win32'
    ? path.dirname(execFileSync('where.exe', ['git.exe'], { encoding: 'utf8' }).trim().split(/\r?\n/)[0])
    : '/usr/bin'
  const systemDir = process.platform === 'win32' ? path.join(process.env.SystemRoot!, 'System32') : '/bin'
  const env = { PATH: [path.dirname(process.execPath), gitDir, systemDir].join(path.delimiter), T3_EXECUTABLE: '', T3CODE_LAUNCHER_PATH: '' }
  const solo = path.join(root, 'solo')
  const d = cli(['demo', '--profile', solo, '--json'], env)
  assert.equal(d.status, 0, d.stdout + d.stderr); assert.equal(d.json.comparison.match, true); assert.equal(d.json.journal.runFound, true)
  const doc = cli(['doctor', '--profile', solo, '--json'], env)
  const t3 = doc.json.checks.find((c: any) => c.id === 'env.t3')
  assert.ok(t3.status === 'warn' || t3.status === 'ok')
  assert.equal(fs.existsSync(path.join(solo, 'state', 'outbox')), false, 'Solo creates no delivery queue')
}))

test('v1.1 Team rule substitution, disabled review, missing model and unavailable journal are reported', withRoot(root => {
  const p = path.join(root, 'команда')
  assert.equal(tutorial(p, 'team').status, 0)
  const prof = () => JSON.parse(fs.readFileSync(path.join(p, 'profile.json'), 'utf8'))
  const repo = prof().projects['csv-demo'].targetRepo
  const teamFile = path.join(repo, '.orchestration', 'team.json')
  const wider = { ...tutorialTeamDeclaration(JSON.parse(fs.readFileSync(path.join(REPO, 'flow.json'), 'utf8')).version), paths: { allowed: ['src/', 'tests/'], blocked: [] } }
  // (a) working-tree edit: warning only, the run still uses the pinned rules.
  fs.writeFileSync(teamFile, JSON.stringify(wider, null, 2))
  const d1 = cli(['doctor', '--profile', p, '--json'])
  assert.equal(d1.status, 0, d1.stdout)
  assert.equal(d1.json.checks.find((c: any) => c.id === 'project.team-rules').status, 'warn')
  const s1 = cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', p, '--json'])
  assert.equal(s1.status, 0, s1.stdout); assert.deepEqual(s1.json.proposal.allowedPaths, ['src/csv.ts'])
  // (b) committed change + re-pinned SHA without acceptance → run refused, no fallback to Solo.
  g(repo, 'commit', '-qam', 'widen rules'); const newSha = g(repo, 'rev-parse', 'HEAD')
  const cfg = cli(['configure', '--project', 'csv-demo', '--sha', newSha, '--yes', '--no-active-t3-runs', '--profile', p, '--json'])
  assert.equal(cfg.status, 0, cfg.stdout)
  const s2 = cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', p, '--json'])
  assert.equal(s2.status, 1); assert.equal(s2.json.code, 'PREFLIGHT_FAILED')
  assert.ok(s2.json.checks.some((c: any) => /TEAM_RULES_CHANGED|differs from the pinned/.test(c.message)), s2.stdout)
  assert.equal(prof().projects['csv-demo'].mode, 'team')
  // Explicit acceptance shows the rule diff and pins it.
  const dry = cli(['projects', 'accept-rules', '--project', 'csv-demo', '--no-active-t3-runs', '--profile', p, '--json'])
  assert.equal(dry.json.dryRun, true); assert.ok(dry.json.changes.some((c: string) => c.includes('rules.paths.allowed')))
  assert.equal(cli(['projects', 'accept-rules', '--project', 'csv-demo', '--yes', '--no-active-t3-runs', '--profile', p, '--json']).status, 0)
  // (c) disabling required review is an error.
  const off = cli(['configure', '--project', 'csv-demo', '--independent-review', 'off', '--yes', '--no-active-t3-runs', '--profile', p, '--json'])
  assert.equal(off.status, 1); assert.equal(off.json.code, 'POLICY_CONFLICT'); assert.ok(off.json.conflicts.some((c: any) => c.code === 'REVIEW_DISABLED'))
  // (d) a model that is not in the catalog.
  const m = cli(['configure', '--project', 'csv-demo', '--model', 'reviewer=ghost-model:fam-r', '--yes', '--no-active-t3-runs', '--profile', p, '--json'])
  assert.equal(m.status, 1); assert.ok(m.json.conflicts.some((c: any) => c.code === 'MODEL_UNAVAILABLE'))
  // (e) tampered pinned rules.
  const pinned = path.join(p, 'state', 'config', 'team', 'csv-demo', `${prof().projects['csv-demo'].team.rulesHash}.json`)
  fs.chmodSync(pinned, 0o600); fs.writeFileSync(pinned, fs.readFileSync(pinned, 'utf8').replace('"maxCalls":4', '"maxCalls":40'))
  const d2 = cli(['doctor', '--profile', p, '--json'])
  assert.equal(d2.status, 1); assert.ok(d2.json.failed.some((id: string) => /TEAM_PIN_CORRUPT/.test(id)), d2.stdout)
  // (f) unavailable journal: the journal directory is replaced by a file.
  const jdir = path.join(p, 'state', 'journal')
  fs.rmSync(jdir, { recursive: true, force: true }); fs.writeFileSync(jdir, 'not a directory')
  const d3 = cli(['doctor', '--profile', p, '--json'])
  const j = d3.json.checks.find((c: any) => c.id === 'journal.local')
  assert.equal(d3.status, 1); assert.equal(j.status, 'fail'); assert.ok(j.fix && j.retry)
  const s3 = cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', p, '--json'])
  assert.equal(s3.status, 1); assert.equal(s3.json.code, 'PREFLIGHT_FAILED')
}))

test('v1.1 a crashed run resumes after restart without repeating completed steps; the owner decision grants nothing', withRoot(root => {
  const p = path.join(root, 'перезапуск')
  assert.equal(tutorial(p).status, 0)
  const crash = cli(['start', '--project', 'csv-demo', '--tutorial', '--profile', p, '--json'], { T3_FLOW_TEST_CRASH_AFTER: 'branch-reproduction' })
  assert.equal(crash.status, 1)
  const st = cli(['status', '--profile', p, '--json'])
  const run = st.json.flow.runs[0]
  assert.equal(run.status, 'running')
  const r = cli(['start', '--resume', run.runId, '--profile', p, '--json'])
  assert.equal(r.status, 0, r.stdout)
  assert.equal(r.json.run.status, 'waiting_owner')
  const stages = r.json.journal.stages as string[]
  assert.equal(stages.filter(s => s === 'branch-reproduction:ok').length, 1, 'completed step not repeated')
  assert.equal(stages.filter(s => s === 'ingest-and-route:ok').length, 1)
  assert.ok(stages.includes('resume:started'))
  const dec = cli(['start', '--decide', run.runId, '--choice', 'proceed_local_approval', '--profile', p, '--json'])
  assert.equal(dec.status, 0, dec.stdout); assert.equal(dec.json.decision.grantsWriteAuthority, false)
  assert.match(dec.json.ownerAction, /approve/)
  const again = cli(['start', '--decide', run.runId, '--choice', 'reject', '--profile', p, '--json'])
  assert.equal(again.json.code, 'RUN_NOT_WAITING')
  assert.equal(cli(['status', '--profile', p, '--json']).json.counts.approvals, 0, 'nothing signed on behalf of the owner')
}))

test('v1.1 release integrity: a tampered artifact is refused before anything is installed', withRoot(root => {
  const copy = path.join(root, 'артефакт')
  for (const d of [...RUNTIME_DIRS, 'examples']) if (fs.existsSync(path.join(REPO, d))) fs.cpSync(path.join(REPO, d), path.join(copy, d), { recursive: true })
  for (const f of ['triage.ts', 'flow.json']) fs.copyFileSync(path.join(REPO, f), path.join(copy, f))
  // BL-28: the artifact is signed by an ephemeral Ed25519 key, and its COPY of the engine pins that key.
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  const engineFile = path.join(copy, 'engine', 'flow-manifest.ts')
  const keysRe = /\/\/ BEGIN PINNED_RELEASE_KEYS[\s\S]*?\/\/ END PINNED_RELEASE_KEYS/
  const engineSource = fs.readFileSync(engineFile, 'utf8')
  assert.match(engineSource, keysRe)
  fs.writeFileSync(engineFile, engineSource.replace(keysRe, () => '// BEGIN PINNED_RELEASE_KEYS\nexport const PINNED_RELEASE_KEYS: Readonly<Record<string, string>> = Object.freeze(' + JSON.stringify({ [releaseKeyId(publicPem)]: publicPem }) + ')\n// END PINNED_RELEASE_KEYS'))
  const manifestBytes = Buffer.from(JSON.stringify(buildFlowManifest(copy, 'd'.repeat(40))))
  fs.writeFileSync(path.join(copy, 'flow-manifest.json'), manifestBytes)
  fs.writeFileSync(path.join(copy, 'flow-manifest.sig'), JSON.stringify(signFlowManifest(manifestBytes, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString())))
  const ok = cli(['install', '--t3-workflows-dir', path.join(root, 'ok'), '--json'], {}, path.join(copy, 'cli', 'main.ts'))
  assert.equal(ok.status, 0, ok.stdout); assert.equal(ok.json.integrity, 'verified'); assert.equal(ok.json.sourceSha, 'd'.repeat(40))
  fs.appendFileSync(path.join(copy, 'engine', 'executor.ts'), '\n// tampered\n')
  const bad = cli(['install', '--t3-workflows-dir', path.join(root, 'bad'), '--json'], {}, path.join(copy, 'cli', 'main.ts'))
  assert.equal(bad.status, 1); assert.equal(bad.json.code, 'INTEGRITY_FAILED')
  assert.equal(fs.existsSync(path.join(root, 'bad')), false)
}))
