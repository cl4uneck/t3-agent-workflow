import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts';
import { computeProposalDigest, sha256Hex } from '../engine/canonical.ts';
import { TrustedExecutor } from '../engine/executor.ts';
import { detectIsolation } from '../isolation/sandbox.ts';

test('receipt-bound Node workers run only in the OS sandbox', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'executor-boundary-'));
  let executor: TrustedExecutor | undefined;
  t.after(() => {
    executor?.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  });
  const repo = path.join(root, 'project');
  const state = path.join(root, 'state');
  const key = path.join(state, 'keys', 'owner_ed25519.pem');
  const marker = path.join(repo, 'marker');
  const outside = path.join(root, 'outside');
  const keys = createApprovalKeyPair();
  fs.mkdirSync(path.dirname(key), { recursive: true });
  fs.writeFileSync(key, keys.privateKeyPem);
  fs.writeFileSync(outside, 'private');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'user.name=test',
    '-c', 'user.email=test@local.invalid', ...args], { cwd: repo, encoding: 'utf8', windowsHide: true,
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '' } });
  git('init', '-q');
  const server = net.createServer(socket => socket.destroy());
  server.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const port = (server.address() as net.AddressInfo).port;
  const reporterHash = sha256Hex(fs.readFileSync(new URL('../engine/test-reporter.mjs', import.meta.url)));
  const write = (name: string, body: string) => fs.writeFileSync(path.join(repo, name), body);
  write('src/value', 'base\n');
  write('.gitignore', 'marker\n');
  write('proof.mjs', `
    import { test } from 'node:test';
    import assert from 'node:assert/strict';
    import fs from 'node:fs';
    import path from 'node:path';
    import net from 'node:net';
    import { createHash } from 'node:crypto';
    test('receipt tree', () => {
      assert.equal(process.env.NODE_TEST_CONTEXT, 'child-v8');
      assert.equal(fs.readFileSync('src/value','utf8'), 'candidate\\n');
      assert.equal(fs.existsSync('.git'), false);
      assert.equal(fs.existsSync('marker'), false);
      assert.equal(process.env.EXECUTOR_PRIVATE_TEST_VALUE, undefined);
    });
    test('private files', () => {
      for (const file of ${JSON.stringify([key, marker, outside])})
        assert.throws(() => fs.readFileSync(file), e => ['EACCES','EPERM','ENOENT'].includes(e.code));
    });
    test('trusted reporter', () => {
      const dir = process.platform === 'win32' ? path.join(path.dirname(process.execPath), '0-runtime')
        : path.resolve('../runtime');
      const file = path.join(dir, 'test-reporter.mjs');
      assert.equal(createHash('sha256').update(fs.readFileSync(file)).digest('hex'), '${reporterHash}');
      assert.throws(() => fs.writeFileSync(file, 'changed'), e => ['EROFS','EACCES','EPERM'].includes(e.code));
    });
    test('network blocked', async () => {
      await new Promise((resolve, reject) => {
        const socket = net.connect(${port}, '127.0.0.1');
        socket.once('connect', () => { socket.destroy(); reject(Error('host reachable')); });
        socket.once('error', resolve);
      });
    });
  `);
  write('empty.mjs', "import { describe } from 'node:test'; describe('empty', () => {});");
  write('large.mjs', "import { test } from 'node:test'; test('large', () => console.log('x'.repeat(16384)));");
  write('hang.mjs', `
    import { spawn } from 'node:child_process';
    import { test } from 'node:test';
    const child = spawn(process.execPath, ['-e', 'setInterval(()=>{}, 1000)'], {stdio: 'inherit'});
    test('grandchild ' + child.pid, () => {});
    setInterval(()=>{}, 1000);
  `);
  git('add', '-A');
  git('commit', '-qm', 'base');
  const baseSha = git('rev-parse', 'HEAD').trim();
  write('src/value', 'candidate\n');
  const patch = git('diff');
  git('restore', 'src/value');
  write('marker', 'private');
  const suite = (entrypoint: string, timeoutMs = 15000, maxOutputBytes = 65536) =>
    ({ command: 'node', args: ['--test', entrypoint], entrypoint, timeoutMs, maxOutputBytes });
  const now = Date.now();
  const ex = new TrustedExecutor({ dbPath: path.join(state, 'journal.db'), workRoot: path.join(state, 'work'),
    publicKeyPem: keys.publicKeyPem, clock: () => now, testSuites: {
      proof: suite('proof.mjs'), empty: suite('empty.mjs'), large: suite('large.mjs', 15000, 1024), hang: suite('hang.mjs', 3000),
    } });
  executor = ex;
  const action = 'apply_local_patch';
  const proposal = { schemaVersion: 1 as const, project: 'fixture', source: { sourceId: 'fixture', sourceRevision: 1 },
    revision: '1', baseSha, goal: 'test', revisionId: 'rev', allowedActions: [action], allowedPaths: ['src'],
    requiredTests: [], policy: {}, limits: {}, expiresAt: '2100-01-01T00:00:00Z' };
  const expected = { runId: 'run', nonce: 'nonce', digest: computeProposalDigest(proposal), action };
  const claim = { ...expected, schemaVersion: 1 as const, approvalId: 'approval', issuedAt: now - 1,
    expiresAt: now + 60000, ownerSubject: 'owner', keyId: keys.keyId };
  assert.ok(ex.recordApproval({ signedClaim: signApprovalClaim(claim, keys.privateKeyPem), proposal,
    publicKeyPem: keys.publicKeyPem, expected, nowMs: now }).ok);
  const applied = await ex.applyLocalCandidate({ ...expected, proposal, projectId: proposal.project, revisionId: 'rev',
    targetRepo: repo, baseSha, patch, policy: { allow: ['src'] }, nowMs: now });
  assert.ok(applied.ok, JSON.stringify(applied));
  const { candidateSha, workspacePath, patchHash } = applied.receipt;
  fs.writeFileSync(path.join(workspacePath, 'marker'), 'ignored');
  const run = (suiteId: string, policyRequiredTests?: string[]) => ex.runCandidateTests({
    candidateSha, candidateDir: workspacePath, patchHash, suiteId, policyRequiredTests,
  });
  await t.test('unsupported backend refuses execution', async () => {
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
    try {
      Object.defineProperty(process, 'platform', { value: 'unsupported' });
      await assert.rejects(run('proof'), { code: 'ISOLATION_UNAVAILABLE' });
    } finally { Object.defineProperty(process, 'platform', platform); }
  });
  const isolation = detectIsolation();
  if (!isolation.available) {
    await assert.rejects(run('proof'), { code: 'ISOLATION_UNAVAILABLE' });
    return t.skip(isolation.reasons.join(', '));
  }
  assert.equal(isolation.backend, process.platform === 'win32' ? 'appcontainer' : 'bwrap');
  const names = ['receipt tree', 'private files', 'trusted reporter', 'network blocked'];
  const previous = process.env.EXECUTOR_PRIVATE_TEST_VALUE;
  process.env.EXECUTOR_PRIVATE_TEST_VALUE = 'private';
  try {
    const report = await run('proof', names);
    assert.match(report.outputHash, /^[a-f0-9]{64}$/);
    assert.deepEqual(report, { suiteId: 'proof', candidateSha, patchHash, generation: 1, exitCode: 0,
      complete: true, invalid: false, total: 4, passed: 4, failed: 0, skipped: 0, failedTests: [], executedTests: names,
      runnerToolSha256: reporterHash, outputHash: report.outputHash, timedOut: false, truncated: false });
  } finally {
    if (previous === undefined) delete process.env.EXECUTOR_PRIVATE_TEST_VALUE;
    else process.env.EXECUTOR_PRIVATE_TEST_VALUE = previous;
  }
  const missing = await run('proof', ['absent']);
  assert.equal(missing.passed, 4);
  assert.equal(missing.complete, false);
  const empty = await run('empty');
  assert.equal(empty.total, 0);
  assert.equal(empty.complete, false);
  const large = await run('large');
  assert.equal(large.truncated, true);
  assert.equal(large.complete, false);
  const hang = await run('hang');
  assert.equal(hang.timedOut, true);
  assert.equal(hang.complete, false);
  assert.match(hang.executedTests[0], /^grandchild [1-9]\d*$/);
  // Linux worker PIDs are private to bwrap's PID namespace.
  if (process.platform === 'win32') {
    const pid = Number(hang.executedTests[0].split(' ')[1]);
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
  }
});
