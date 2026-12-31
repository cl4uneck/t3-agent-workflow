import assert from 'node:assert/strict';
import child from 'node:child_process';
import * as fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { createServer } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { test, type TestContext } from 'node:test';
import { detectIsolation } from '../isolation/sandbox.ts';
import { parseReproductionTap } from '../workflows/lib/isolated-research.ts';
import { analyzeImpact, exportSnapshotStep, reproduceOnSnapshot } from '../workflows/triage.ts';
import { dispatchRole } from '../workflows/lib/research.ts';
import { dispatchFixReview } from '../workflows/fix.ts';

function fixture(t: TestContext, synthetic = true, script: string | ((root: string) => string) = "require('node:test')('sample', () => {})") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'research-test-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 }));
  const stateDir = path.join(root, 'state');
  const targetRepo = path.join(root, 'repo');
  const policy = path.join(stateDir, 'config', 'policy.json');
  fs.mkdirSync(path.dirname(policy), { recursive: true });
  fs.mkdirSync(path.join(targetRepo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(targetRepo, 'src', 'demo.js'), 'module.exports = 1');
  fs.writeFileSync(path.join(targetRepo, 'src', 'demo.test.cjs'), typeof script === 'string' ? script : script(root));
  const git = (...args: string[]) => child.execFileSync('git', args, { cwd: targetRepo, encoding: 'utf8', windowsHide: true }).trim();
  git('init', '-q');
  git('add', 'src');
  git('-c', 'user.name=fixture', '-c', 'user.email=local@invalid', 'commit', '-qm', 'fixture');
  const p = { projectId: 'demo', mode: 'deterministic', stateDir, targetRepo, baseSha: git('rev-parse', 'HEAD') };
  fs.writeFileSync(policy, JSON.stringify({ projects: { demo: { targetRepo, allowedSnapshotPaths: ['src/'],
    allowSyntheticFixtureTests: synthetic, allowDeterministicMode: true } } }));
  for (const [key, value] of Object.entries({ T3_WORKFLOW_STATE_DIR: stateDir, T3_WORKFLOW_POLICY_FILE: policy,
    RESEARCH_FAKE_TOKEN: 'parent-only' })) {
    const old = process.env[key];
    process.env[key] = value;
    t.after(() => { if (old === undefined) delete process.env[key]; else process.env[key] = old; });
  }
  const { snapshotDir } = exportSnapshotStep(p, 'run');
  return { root, p, policy, snapshotDir, run: () => reproduceOnSnapshot(p, snapshotDir, 'issue') };
}

test('static research runs only the Windows reparse metadata probe and never repository code', async t => {
  const { run, p, snapshotDir } = fixture(t, false);
  const opens = t.mock.method(fs.default, 'openSync');
  for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'fork'] as const)
    t.mock.method(child, name, () => assert.fail('unexpected child process'));
  const probe = t.mock.method(child, 'execFileSync', (cmd: string, args: string[], options: any) => {
    assert.equal(process.platform, 'win32');
    assert.equal(cmd, path.join(process.env.SystemRoot!, 'System32/WindowsPowerShell/v1.0/powershell.exe'));
    assert.deepEqual(args.slice(0, 3), ['-NoProfile', '-NonInteractive', '-Command']);
    assert.match(args[3], /Assert-PlainEntry \$env:RECEIPT/);
    assert.match(args[3], /Test-PlainTree \$env:SNAPSHOT/);
    assert.equal(options.env.SNAPSHOT, snapshotDir);
    assert.equal(options.env.RECEIPT, snapshotDir + '.manifest.json');
    return Buffer.alloc(0);
  });
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  assert.equal((await run()).executed, false);
  assert.equal(analyzeImpact(p, snapshotDir).ok, true);
  assert.equal(probe.mock.callCount(), process.platform === 'win32' ? 2 : 0);
  for (const file of [snapshotDir + '.manifest.json', path.join(snapshotDir, 'src', 'demo.test.cjs')]) {
    const reads = opens.mock.calls.filter(c => c.arguments[0] === file);
    assert.equal(reads.length, 2);
    for (const read of reads)
      assert.equal(read.arguments[1], fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  }
});

test('static research rejects changes to exported bytes, membership and current path permissions', async t => {
  const { p, policy, snapshotDir, run } = fixture(t, false, "import value from './demo.js'");
  const impact = () => analyzeImpact(p, snapshotDir);
  assert.equal(impact().scope, '1 source file(s): src/demo.js');
  const file = path.join(snapshotDir, 'src', 'demo.test.cjs');
  const original = fs.readFileSync(file, 'utf8');
  fs.writeFileSync(file, original.replace('demo.js', 'fake.js'));
  assert.throws(impact, unavailable);
  await assert.rejects(run(), unavailable);
  fs.unlinkSync(file);
  assert.throws(impact, unavailable);
  fs.writeFileSync(file, original);
  const extra = path.join(snapshotDir, 'src', 'extra.js');
  fs.writeFileSync(extra, 'extra');
  assert.throws(impact, unavailable);
  fs.unlinkSync(extra);
  assert.throws(() => analyzeImpact({ ...p, snapshotAllow: ['src/demo.js'] }, snapshotDir), unavailable);
  const config = JSON.parse(fs.readFileSync(policy, 'utf8'));
  config.projects.demo.blockedPaths = ['src/DEMO.js'];
  fs.writeFileSync(policy, JSON.stringify(config));
  assert.throws(impact, unavailable);
});

test('every Git command during snapshot export forbids transports, lazy fetches and replace objects', t => {
  const { p } = fixture(t, false);
  const exec = t.mock.method(child, 'execFileSync');
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  exportSnapshotStep(p, 'offline');
  const commands = new Set<string>();
  for (const { arguments: args } of exec.mock.calls) {
    if (args[0] !== 'git') continue;
    const [, argv, options] = args as unknown as [string, string[], { env: NodeJS.ProcessEnv }];
    commands.add(argv[1]);
    assert.equal(options.env.GIT_NO_LAZY_FETCH, '1');
    assert.equal(options.env.GIT_NO_REPLACE_OBJECTS, '1');
    assert.equal(options.env.GIT_PROTOCOL_FROM_USER, '0');
    assert.equal(options.env.GIT_ALLOW_PROTOCOL, '');
  }
  assert.deepEqual(commands, new Set(['rev-parse', 'ls-tree', 'archive']));
});

test('TAP needs consecutive top-level results matching the plan, counters and process exit', () => {
  const summary = ['1..4', '# tests 1', '# pass 1', '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'];
  const empty = ['TAP version 13', ...summary].join('\n');
  const incomplete = { code: 'REPRODUCTION_INCOMPLETE' };
  assert.throws(() => parseReproductionTap(empty, 0), incomplete);
  const valid = ['TAP version 13', 'ok 1 - first', 'not ok 2 - second', '1..2', '# tests 2', '# pass 1',
    '# fail 1', '# cancelled 0', '# skipped 0', '# todo 0', ''].join('\r\n');
  assert.deepEqual(parseReproductionTap(valid, 1), { exitCode: 1, reproduced: true, failing: ['second'] });
  assert.throws(() => parseReproductionTap(valid, 0), incomplete);
  for (const invalid of [valid.replace('1..2', '1..4'), valid + '1..2\n', valid.replace('ok 2', 'ok 1'),
    valid.replace('ok 1', '    ok 1'), valid.replace('first', 'first # SKIP'), valid.replace('second', 'second # todo'),
    valid.replace('ok 1', 'not ok 1'), valid.replace('not ok 2', 'ok 2'), valid.replace('# pass 1', '# pass 2')])
    assert.throws(() => parseReproductionTap(invalid, 1), incomplete);
});

test('skipped, todo, empty and zero-pass TAP cannot attest to a passing run', () => {
  const tap = (tests: number, pass: number, skipped = 0, todo = 0) =>
    ['TAP version 13', 'ok 1 - sample', '1..1', '# tests ' + tests, '# pass ' + pass, '# fail 0',
      '# cancelled 0', '# skipped ' + skipped, '# todo ' + todo, ''].join('\n');
  for (const output of [tap(1, 0, 1), tap(1, 0, 0, 1), tap(2, 1, 1), tap(0, 0), tap(1, 0),
    tap(1, 1).replace('# pass 1', ''), tap(1, 1) + '# skipped 1\n'])
    assert.throws(() => parseReproductionTap(output, 0), { code: 'REPRODUCTION_INCOMPLETE' });
  assert.equal(parseReproductionTap(tap(1, 1), 0).reproduced, false);
});

test('resume blocks a legacy export without its trusted manifest and directs the owner to a new run', t => {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'legacy-research-'));
  t.after(() => fs.rmSync(profile, { recursive: true, force: true, maxRetries: 4 }));
  const cli = (args: string[], crash = '') => child.spawnSync(process.execPath,
    [path.resolve(import.meta.dirname, '../cli/main.ts'), ...args, '--profile', profile, '--json'],
    { encoding: 'utf8', windowsHide: true, env: { ...process.env, T3_FLOW_TEST_CRASH_AFTER: crash } });
  const setup = cli(['setup', '--method', 'tutorial', '--mode', 'solo', '--yes']);
  assert.equal(setup.status, 0, setup.stdout + setup.stderr);
  assert.equal(cli(['start', '--project', 'csv-demo', '--tutorial'], 'export-snapshot').status, 1);
  const { runId } = JSON.parse(cli(['status']).stdout).flow.runs[0];
  fs.unlinkSync(path.join(profile, 'state', 'snapshots', runId + '.manifest.json'));
  for (let i = 0; i < 2; i++) {
    const resumed = cli(['start', '--resume', runId]);
    const result = JSON.parse(resumed.stdout);
    assert.equal(result.run.status, 'blocked', resumed.stdout);
    assert.equal(result.run.currentStage, 'snapshot-manifest-missing-start-new-run');
    assert.ok(!result.journal.stages.some((s: string) => s.startsWith('branch-')));
  }
});

const unavailable = { code: 'ISOLATION_UNAVAILABLE' };
test('static reads reject a redirected manifest and an identical snapshot behind a junction', async t => {
  const { p, root, snapshotDir, run } = fixture(t, false);
  const receipt = snapshotDir + '.manifest.json';
  const outside = path.join(root, 'outside');
  const input = path.join(snapshotDir, 'src');
  fs.renameSync(input, outside);
  fs.symlinkSync(outside, input, 'junction');
  assert.throws(() => analyzeImpact(p, snapshotDir), unavailable);
  await assert.rejects(run(), unavailable);
  fs.unlinkSync(input);
  fs.renameSync(outside, input);
  if (process.platform === 'win32') {
    // Directory junctions work without the Windows file symlink privilege.
    const parent = path.dirname(receipt);
    fs.renameSync(parent, outside);
    fs.symlinkSync(outside, parent, 'junction');
  } else {
    fs.renameSync(receipt, outside);
    fs.symlinkSync(outside, receipt);
  }
  assert.throws(() => analyzeImpact(p, snapshotDir), unavailable);
  await assert.rejects(run(), unavailable);
});

test('unavailable isolation never executes the fixture on the host', async t => {
  const { run, snapshotDir } = fixture(t, true, "require('node:fs').writeFileSync('executed', 'bad')");
  t.mock.property(process, 'platform', 'aix');
  await assert.rejects(run(), unavailable);
  assert.equal(fs.existsSync(path.join(snapshotDir, 'executed')), false);
});

test('snapshot drift, hard links and junctions are rejected', async t => {
  const { run, p, snapshotDir, root } = fixture(t);
  const file = path.join(snapshotDir, 'src', 'demo.js');
  const original = fs.readFileSync(file);
  fs.writeFileSync(file, 'module.exports = 2');
  await assert.rejects(run(), unavailable);
  fs.writeFileSync(file, original);
  fs.linkSync(file, path.join(root, 'link'));
  assert.throws(() => analyzeImpact(p, snapshotDir), unavailable);
  await assert.rejects(run(), unavailable);
  fs.unlinkSync(path.join(root, 'link'));
  const outside = fs.mkdtempSync(path.join(root, 'outside-'));
  fs.symlinkSync(outside, path.join(snapshotDir, 'extra'), 'junction');
  assert.throws(() => analyzeImpact(p, snapshotDir), unavailable);
  await assert.rejects(run(), unavailable);
});

test('real isolated TAP fixture cannot access state, repo, outside files, host env or loopback', async t => {
  const isolation = detectIsolation();
  if (process.platform === 'win32') assert.equal(isolation.backend, 'appcontainer', isolation.reasons.join(', '));
  if (!isolation.available) return t.skip(isolation.reasons.join(', '));
  if (process.platform === 'linux') assert.equal(isolation.backend, 'bwrap');
  const server = createServer(socket => socket.end());
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const { snapshotDir, run } = fixture(t, true, root => {
    const key = path.join(root, 'state', 'keys', 'marker');
    fs.mkdirSync(path.dirname(key));
    const outside = path.join(root, 'outside');
    fs.writeFileSync(key, 'private');
    fs.writeFileSync(outside, 'private');
    const markers = [key, path.join(root, 'repo', 'src', 'demo.js'), outside,
      path.join(root, 'state', 'snapshots', 'run', 'src', 'demo.js')];
    return `
    const test = require('node:test'), fs = require('node:fs'), assert = require('node:assert/strict')
    test('isolation', async () => {
      assert.equal(process.env.RESEARCH_FAKE_TOKEN, undefined)
      for (const file of ${JSON.stringify(markers)}) assert.throws(() => fs.readFileSync(file))
      fs.writeFileSync('scratch', 'ok')
      await new Promise((resolve, reject) => {
        const s = require('node:net').connect(${address.port}, '127.0.0.1')
        s.once('connect', () => { s.destroy(); reject(Error('connected')) })
        s.once('error', resolve)
        s.setTimeout(2000, () => { s.destroy(); resolve() })
      })
    })
    test('expected defect ghp_' + 'a'.repeat(36), () => assert.fail())
    `;
  });
  const result = await run();
  assert.equal(result.reproduced, true);
  assert.deepEqual(result.failing, ['expected defect [REDACTED:github_token]']);
  assert.equal(fs.existsSync(path.join(snapshotDir, 'scratch')), false);
});

test('agent workflow gates precede any step, registration, approval or model invocation', async t => {
  const { p } = fixture(t);
  const handlers = new Map<string, Function>();
  const unexpected = () => assert.fail('unexpected agent or workflow step');
  const globals = { T3: { workflow: (id: string, _: unknown, fn: Function) => handlers.set(id, fn),
    step: unexpected, tags: unexpected, wait: unexpected, agent: { try: unexpected }, stop: function* (code: string) { return { code }; } },
    Schema: new Proxy({}, { get: () => () => ({}) }), Effect: { fn: (fn: Function) => fn } };
  Object.assign(globalThis, globals);
  t.after(() => { for (const k of Object.keys(globals)) delete (globalThis as any)[k]; });
  await import('../workflows/triage.ts?isolation');
  await import('../workflows/fix.ts?isolation');
  assert.equal(handlers.size, 2);
  for (const handler of handlers.values()) {
    const result = handler({ ...p, mode: 'agent', digest: 'a'.repeat(64), isolationVerified: true,
      agentIsolationContract: { verified: true } }, { id: 'run' }).next();
    assert.equal(result.done, true);
    assert.equal(result.value.code, 'ISOLATION_UNAVAILABLE');
  }
});

test('agent dispatch rejects primary, fallback, escalation and independent review before model calls', () => {
  let calls = 0;
  for (const trigger of [undefined, 'model_failure', 'test_failure']) {
    const input: any = { mode: 'agent', role: 'research_reproduction', trigger, failed: 1, highRisk: true,
      choice: { model: 'base', family: 'a', fallback: { model: 'backup' }, escalation: { model: 'next' }, escalationMode: 'auto' },
      invoke: function* () { calls++; }, isolationVerified: true };
    assert.throws(() => dispatchRole(input).next(), unavailable);
    assert.throws(() => dispatchFixReview(input).next(), unavailable);
  }
  assert.equal(calls, 0);
});
