import assert from 'node:assert/strict';
import childProcess, { execFileSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { DatabaseSync, StatementSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts';
import { computeProposalDigest } from '../engine/canonical.ts';
import { TrustedExecutor, verifyAndRestoreJournal, type ApplyRequest, type ExecutorOptions } from '../engine/executor.ts';

const now = 1_800_000_000_000;
const keys = createApprovalKeyPair();
const action = 'apply_local_patch';

function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stage7-executor-'));
  const options = {
    dbPath: path.join(root, 'state', 'journal.db'), witnessPath: path.join(root, 'state', 'witness.json'),
    workRoot: path.join(root, 'work'), publicKeyPem: keys.publicKeyPem,
  };
  const opened: TrustedExecutor[] = [];
  t.after(() => {
    for (const ex of opened) ex.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  });
  const open = (extra: Partial<ExecutorOptions> = {}) => {
    const ex = new TrustedExecutor({ ...options, clock: () => now, ...extra });
    opened.push(ex);
    return ex;
  };
  const dest = path.join(root, 'snapshot.db');
  const witness = () => JSON.parse(fs.readFileSync(options.witnessPath, 'utf8'));
  const assertClean = () => assert.deepEqual(fs.readdirSync(root).filter(name => name.includes('.tmp.')), []);
  return { root, options, open, dest, witness, assertClean };
}

function approval(id: string, proposal?: ApplyRequest['proposal']) {
  const digest = proposal ? computeProposalDigest(proposal) : 'a'.repeat(64);
  const expected = { runId: 'run-' + id, digest, nonce: 'nonce-' + id, action };
  const claim = { ...expected, schemaVersion: 1 as const, approvalId: id, issuedAt: now - 1, expiresAt: now + 60_000,
    ownerSubject: 'owner', keyId: keys.keyId };
  return { signedClaim: signApprovalClaim(claim, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem, expected,
    nowMs: now, proposal, projectId: proposal?.project ?? id, sourceId: id };
}

// Interleave a real second connection exactly after SQLite releases the VACUUM
// snapshot, without a production fault hook or a race against filesystem polling.
function afterVacuum(t: TestContext, run: (attempt: number) => void) {
  const original = StatementSync.prototype.run;
  let attempts = 0;
  t.mock.method(StatementSync.prototype, 'run', function (this: StatementSync, ...args: Parameters<typeof original>) {
    const result = original.apply(this, args);
    if (this.sourceSQL === 'VACUUM INTO ?') run(++attempts);
    return result;
  });
  return () => attempts;
}

function prepareApply(root: string, ex: TrustedExecutor, expiresAt = '2100-01-01T00:00:00Z'): ApplyRequest {
  const targetRepo = path.join(root, 'target');
  fs.mkdirSync(path.join(targetRepo, 'src'), { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-c', 'core.autocrlf=false', ...args], {
    cwd: targetRepo, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_AUTHOR_NAME: 'test',
      GIT_AUTHOR_EMAIL: 'test@example.invalid', GIT_COMMITTER_NAME: 'test', GIT_COMMITTER_EMAIL: 'test@example.invalid' },
  }).trim();
  git('init', '-b', 'main');
  fs.writeFileSync(path.join(targetRepo, 'src', 'value.txt'), 'old\n');
  git('add', 'src/value.txt');
  const baseSha = git('commit-tree', git('write-tree'), '-m', 'base');
  git('update-ref', 'HEAD', baseSha);
  const patch = 'diff --git a/src/value.txt b/src/value.txt\n--- a/src/value.txt\n+++ b/src/value.txt\n@@ -1 +1 @@\n-old\n+new\n';
  const proposal = { schemaVersion: 1 as const, project: 'project', source: { sourceId: 'apply', sourceRevision: 1 },
    revision: '1', revisionId: 'rev-1', baseSha, goal: 'update value', allowedActions: [action], allowedPaths: ['src'],
    requiredTests: [], policy: {}, limits: {}, expiresAt };
  const args = approval('apply', proposal);
  assert.equal(ex.recordApproval(args).ok, true);
  return { ...args.expected, projectId: proposal.project, revisionId: proposal.revisionId, targetRepo, baseSha,
    patch, policy: { allow: ['src'] }, proposal, nowMs: now };
}

// DatabaseSync and Git both block their thread. Open the peer before Step D and
// acknowledge the start of its write so the measured interval excludes startup.
if (!isMainThread) {
  const { options, args, signal } = workerData;
  const peer = new TrustedExecutor(options);
  parentPort!.once('message', () => {
    const start = performance.now();
    Atomics.store(signal, 0, 1);
    Atomics.notify(signal, 0);
    const result = peer.recordApproval(args);
    const waitMs = performance.now() - start;
    peer.close();
    parentPort!.postMessage({ result, waitMs });
  });
  parentPort!.postMessage('ready');
} else {
  test('local Git stays offline and both receipt replay paths require the original intent', async t => {
    const { root, open } = fixture(t);
    const ex = open(), req = prepareApply(root, ex);
    const spawn = t.mock.method(childProcess, 'spawn');
    const sync = t.mock.method(childProcess, 'execFileSync');
    syncBuiltinESMExports();
    t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
    const applied = await ex.applyLocalCandidate(req);
    assert.ok(applied.ok, JSON.stringify(applied));
    for (const mock of [spawn.mock, sync.mock]) {
      const calls = mock.calls.filter(c => c.arguments[0] === 'git');
      assert.ok(calls.length);
      for (const c of calls) {
        const { env } = c.arguments[2] as { env: NodeJS.ProcessEnv };
        assert.equal(env.GIT_NO_LAZY_FETCH, '1');
        assert.equal(env.GIT_NO_REPLACE_OBJECTS, '1');
        assert.equal(env.GIT_PROTOCOL_FROM_USER, '0');
        assert.equal(env.GIT_ALLOW_PROTOCOL, 'file');
      }
    }
    const other = approval('other', req.proposal);
    assert.ok(ex.recordApproval({ ...other, sourceId: 'apply' }).ok);
    const second = { ...other.expected, runId: req.runId, nonce: 'second' };
    const signedClaim = signApprovalClaim({ ...other.signedClaim.claim, ...second, approvalId: 'second' }, keys.privateKeyPem);
    assert.ok(ex.recordApproval({ ...other, signedClaim, expected: second, sourceId: 'apply' }).ok);
    const seq = ex.checkpointSeq();
    const same = await ex.applyLocalCandidate({ ...req, targetRepo: req.targetRepo + path.sep + '.' });
    assert.ok(same.ok && same.replayed);
    for (const mismatch of [other.expected, second, { targetRepo: root }, { patch: req.patch.replace('+new', '+different') }]) {
      assert.deepEqual(await ex.applyLocalCandidate({ ...req, ...mismatch }), { ok: false, code: 'RECEIPT_CONFLICT' });
    }
    // Simulate a concurrent completion between the early lookup and reservation.
    t.mock.method(ex, 'getIntentByDigest', () => undefined, { times: 1 });
    assert.deepEqual(await ex.applyLocalCandidate({ ...req, ...second }), { ok: false, code: 'RECEIPT_CONFLICT' });
    assert.equal(ex.checkpointSeq(), seq);
  });

  test('proposal expiring inside the last Git check cannot produce a receipt', async t => {
    const { root, open } = fixture(t);
    let time = now;
    const ex = open({ clock: () => time, receiptGitCheck: () => { time += 1000; return req.baseSha; } });
    const req = prepareApply(root, ex, new Date(now + 1000).toISOString());
    const result = await ex.applyLocalCandidate(req);
    assert.ok(!result.ok && result.code === 'PROPOSAL_EXPIRED', JSON.stringify(result));
    assert.equal(ex.query('SELECT * FROM receipts').length, 0);
    assert.equal(ex.getIntentByDigest(req.digest, action)?.status, 'unknown');
  });

  test('transition times follow the clock and finalization rechecks expiry after Git', async t => {
    const { root, open } = fixture(t);
    let time = now, finalizing = false;
    const ex = open({ clock: () => {
      const at = time;
      if (finalizing) time += 1000;
      return at;
    }, receiptGitCheck: () => { time += 100; return req.baseSha; } });
    const req = prepareApply(root, ex, new Date(now + 1000).toISOString());
    const result = await ex.applyLocalCandidate(req, { faultHook(stage) {
      if (stage === 'after_reserve' || stage === 'after_start') time += 100;
    } });
    assert.ok(result.ok, JSON.stringify(result));
    const intent = ex.getIntent(result.receipt.intentId)!;
    assert.equal(intent.created_at, now);
    assert.equal(intent.started_at, now + 100);
    assert.equal(intent.finished_at, now + 300);
    assert.equal(result.receipt.createdAt, now + 300);
    finalizing = true;
    const guard = ex.verifyFinalizationGuard({ intentId: intent.intent_id, expectedDigest: req.digest,
      expectedBaseSha: req.baseSha, targetRepo: req.targetRepo, nowMs: now });
    assert.ok(!guard.ok && guard.code === 'PROPOSAL_EXPIRED', JSON.stringify(guard));
  });

  test('BL-02 retries a concurrent advance and restores the exact verified pair', async t => {
    const { root, open, dest, witness, assertClean } = fixture(t);
    const live = open(), peer = open();
    assert.ok(live.recordApproval(approval('initial')).ok);
    const attempts = afterVacuum(t, n => {
      if (n === 1) assert.ok(peer.recordApproval(approval('advance')).ok);
    });
    const { path: snapshotPath, ...meta } = await live.backupJournal(dest);
    assert.equal(attempts(), 2);
    assert.equal(meta.checkpointSeq, 2);
    assert.deepEqual(meta, witness());
    const restored = verifyAndRestoreJournal({ snapshotPath, restoreDir: path.join(root, 'restore'),
      witnessSeq: meta.checkpointSeq, witnessAuditHeadHash: meta.auditHeadHash, witnessStateCommitmentHash: meta.stateCommitmentHash });
    assert.equal(restored.witnessComplete, true);
    assert.equal(restored.writesFrozen, false);
    assert.equal(restored.auditChainOk, true);
    assert.equal(restored.checkpointSeq, meta.checkpointSeq);
    assertClean();
  });

  test('BL-02 exhaustion leaves absent and existing destinations untouched', async t => {
    const { open, dest, assertClean } = fixture(t);
    const live = open(), peer = open();
    const attempts = afterVacuum(t, n => assert.ok(peer.recordApproval(approval('advance-' + n)).ok));
    const error = { code: 'BACKUP_CONCURRENT_WRITE', message: /witness mismatch after concurrent write retries/ };
    await assert.rejects(live.backupJournal(dest, { maxAttempts: 2 }), error);
    assert.equal(attempts(), 2);
    assert.equal(fs.existsSync(dest), false);
    assertClean();
    fs.writeFileSync(dest, 'previous backup');
    await assert.rejects(live.backupJournal(dest), error);
    assert.equal(attempts(), 7);
    assert.equal(fs.readFileSync(dest, 'utf8'), 'previous backup');
    assert.equal(live.writesFrozen(), false);
    assertClean();
  });

  test('BL-02 same-sequence witness tampering freezes writes on the first attempt', async t => {
    const { open, options, dest, witness, assertClean } = fixture(t);
    const live = open(), peer = open();
    assert.ok(peer.recordApproval(approval('original')).ok);
    const attempts = afterVacuum(t, () => {
      fs.writeFileSync(options.witnessPath, JSON.stringify({ ...witness(), stateCommitmentHash: '0'.repeat(64) }));
    });
    await assert.rejects(live.backupJournal(dest), /WRITES_FROZEN/);
    assert.equal(attempts(), 1);
    assert.equal(live.writesFrozen(), true);
    assert.equal(peer.writesFrozen(), true);
    assert.equal(fs.existsSync(dest), false);
    assertClean();
  });

  test('BL-03 validates the Git budget against the actual SQLite busy timeout', t => {
    const { open } = fixture(t);
    for (const sqliteBusyTimeoutMs of [199, 8000.5, 2 ** 31, NaN, Infinity])
      assert.throws(() => open({ sqliteBusyTimeoutMs }), /sqliteBusyTimeoutMs/);
    for (const receiptGitTimeoutMs of [-1, 0, 1.5, NaN, 301, 499, 500, 501])
      assert.throws(() => open({ sqliteBusyTimeoutMs: 500, receiptGitTimeoutMs }), /receiptGitTimeoutMs/);
    assert.equal(open().query('SELECT timeout FROM pragma_busy_timeout')[0].timeout, 8000);
    assert.equal(open({ sqliteBusyTimeoutMs: 500, receiptGitTimeoutMs: 300 }).query('SELECT timeout FROM pragma_busy_timeout')[0].timeout, 500);
  });

  test('BL-03 witness contention respects the smaller budget and does not persist a freeze', t => {
    const { open, options } = fixture(t);
    const live = open({ sqliteBusyTimeoutMs: 500, receiptGitTimeoutMs: 300 });
    assert.ok(live.recordApproval(approval('before-lock')).ok);
    assert.equal(live.readWitness(), 1);
    const lock = new DatabaseSync(options.witnessPath + '.lock');
    try {
      lock.exec('BEGIN IMMEDIATE');
      const start = performance.now();
      assert.equal(live.readWitness(), 0);
      assert.ok(performance.now() - start < 500);
      assert.throws(() => open({ sqliteBusyTimeoutMs: 500, receiptGitTimeoutMs: 300 }), { errcode: 5 });
    } finally { lock.close(); }
    assert.equal(live.writesFrozen(), false);
    assert.equal(live.readWitness(), 1);
    assert.ok(live.recordApproval(approval('after-lock')).ok);
  });

  test('BL-29 backup refuses both external witnesses, their locks and all SQLite sidecars', async t => {
    const { open, root } = fixture(t);
    const witnessPath = path.join(root, 'custom.json');
    const live = open({ witnessPath });
    for (const file of [witnessPath, path.join(root, 'run-journal-witness.json')]) {
      for (const base of [file, file + '.lock']) {
        for (const suffix of ['', '-journal', '-wal', '-shm'])
          await assert.rejects(live.backupJournal(base + suffix), /protected journal path/);
      }
    }
  });

  for (const timeout of [false, true]) test(`BL-03 concurrent approval during Step D Git ${timeout ? 'timeout' : 'success'}`, async t => {
    const { open, options, root } = fixture(t);
    const budgets = { sqliteBusyTimeoutMs: 6000, receiptGitTimeoutMs: 1000 };
    const signal = new Int32Array(new SharedArrayBuffer(4));
    const worker = new Worker(new URL(import.meta.url), {
      workerData: { options: { ...options, ...budgets }, args: approval('peer'), signal },
    });
    try {
      const [ready] = await once(worker, 'message');
      assert.equal(ready, 'ready');
      let calls = 0;
      const live = open({ ...budgets, receiptGitCheck: (repo, timeoutMs) => {
        calls++;
        assert.equal(repo, req.targetRepo);
        assert.equal(timeoutMs, budgets.receiptGitTimeoutMs);
        worker.postMessage('write');
        assert.notEqual(Atomics.wait(signal, 0, 0, 2000), 'timed-out');
        if (timeout) {
          // Exercise a real synchronous child timeout, including OS process termination.
          return execFileSync(process.execPath, ['-e', 'setTimeout(() => {}, 15000)'],
            { timeout: timeoutMs, killSignal: 'SIGKILL', windowsHide: true, encoding: 'utf8' });
        }
        Atomics.wait(signal, 0, 1, 200);
        return req.baseSha;
      } });
      const req = prepareApply(root, live);
      const response = once(worker, 'message');
      const applied = await live.applyLocalCandidate(req);
      assert.equal(calls, 1, JSON.stringify(applied));
      assert.equal(Atomics.load(signal, 0), 1, JSON.stringify(applied));
      const [{ result, waitMs }] = await response;
      t.diagnostic(`Step D ${timeout ? 'timeout' : 'success'}: peer write ${waitMs.toFixed(1)} ms, Git budget ${budgets.receiptGitTimeoutMs} ms, busy_timeout ${budgets.sqliteBusyTimeoutMs} ms`);
      assert.equal(result.ok, true, JSON.stringify(result));
      assert.ok(waitMs >= (timeout ? 900 : 150) && waitMs < budgets.sqliteBusyTimeoutMs);
      assert.equal(live.query("SELECT approval_id FROM approvals WHERE approval_id = 'peer'").length, 1);
      assert.equal(live.writesFrozen(), false);
      const intent = live.getIntentByDigest(req.digest, action)!;
      assert.equal(live.query('SELECT * FROM receipts WHERE intent_id = ?', [intent.intent_id]).length, timeout ? 0 : 1);
      if (timeout) {
        assert.ok(!applied.ok && applied.code === 'UNKNOWN_OUTCOME', JSON.stringify(applied));
        assert.match(applied.detail!, /ETIMEDOUT/);
        assert.equal(intent.status, 'unknown');
        assert.equal(live.lockHolder(req.projectId), intent.intent_id);
      } else {
        assert.ok(applied.ok, JSON.stringify(applied));
        assert.equal(intent.status, 'done');
        assert.equal(live.lockHolder(req.projectId), null);
      }
    } finally { await worker.terminate(); }
  });
}
