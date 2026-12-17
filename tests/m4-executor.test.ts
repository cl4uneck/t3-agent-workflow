import { test } from 'node:test';
import assert from 'node:assert/strict';
import childProcess, { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import * as fs from 'node:fs';
import fsDefault from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts';
import type { ApprovalClaim } from '../engine/approval.ts';
import { computeProposalDigest, sha256Hex } from '../engine/canonical.ts';
import { readOwnerPublicKeySafe, readOwnerPrivateKeySafe, SimulatedCrash, TrustedExecutor, verifyAndRestoreJournal, signFencingProof, verifyFencingProof, DEFAULT_WITNESS_FILENAME, DEFAULT_OWNER_KEY_FILES } from '../engine/executor.ts';
import type { ApplyRequest, FaultStage } from '../engine/executor.ts';

const ACTION = 'apply_local_patch';
const KEYS = createApprovalKeyPair();
const OTHER_KEYS = createApprovalKeyPair();
const NOW = 1_800_000_000_000;
const fence = (i: { intent_id: string; project_id: string; workspace_path: string }) => signFencingProof({ schemaVersion: 1, intentId: i.intent_id, projectId: i.project_id, workspaceId: i.workspace_path, writerStopped: true, workspaceAccessRevoked: true, fenceEvidenceHash: 'a'.repeat(64), fencedBy: 'owner', stoppedAt: NOW }, KEYS.privateKeyPem);
const STAGES: FaultStage[] = ['before_reserve', 'after_reserve', 'after_start', 'after_write', 'before_receipt'];

const GENV = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t.invalid', GIT_TERMINAL_PROMPT: '0' };
function g(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-c', 'core.autocrlf=false', ...args], { cwd, env: GENV, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
}
function w(file: string, text: string): void { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); }

function hashTree(dir: string): string {
  const h = createHash('sha256');
  const walk = (d: string) => {
    for (const n of fs.readdirSync(d).sort()) {
      const p = path.join(d, n);
      const st = fs.lstatSync(p);
      h.update(path.relative(dir, p) + '\0');
      if (st.isDirectory()) walk(p); else h.update(fs.readFileSync(p));
    }
  };
  walk(dir);
  return h.digest('hex');
}

const CSV_BUGGY = `export function parseCsv(text) {
  const lines = text.trim().split('\\n');
  return lines.slice(1).map((l) => l.split(','));
}
`;
const CSV_TEST = `import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCsv } from '../src/csv.mjs';
test('keeps first row', () => {
  assert.deepEqual(parseCsv('a,b\\n1,2'), [['a', 'b'], ['1', '2']]);
});
test('second row', () => {
  assert.deepEqual(parseCsv('x\\ny'), [['x'], ['y']]);
});
test('no secrets in env', () => {
  assert.equal(process.env.M4_FAKE_TOKEN, undefined);
  assert.equal(process.env.GITHUB_TOKEN, undefined);
  assert.equal(process.env.GH_TOKEN, undefined);
  assert.equal(process.env.T3CODE_HOME, undefined);
  assert.equal(process.env.HTTP_PROXY, undefined);
});
`;

type Env = {
  root: string; target: string; origin: string; baseSha: string; patch: string; exec: TrustedExecutor; witness: string;
  dbPath: string; workRoot: string; extra: TrustedExecutor[]; setClock: (now: number) => void; cleanup: () => void;
};

function suites() {
  return { spaced: { command: 'node', args: ['--test', '--test-reporter', 'tap', 'test/csv.test.mjs'], entrypoint: 'test/csv.test.mjs', timeoutMs: 60_000, maxOutputBytes: 1_000_000 },
    csv: { command: 'node', args: ['--test', '--test-reporter=tap', 'test/csv.test.mjs'], entrypoint: 'test/csv.test.mjs', timeoutMs: 60_000, maxOutputBytes: 1_000_000, requiredTests: ['keeps first row'] },
    bailout: { command: 'node', args: ['--test', '--test-reporter=tap', 'test/bailout.test.mjs'], entrypoint: 'test/bailout.test.mjs', timeoutMs: 60_000, maxOutputBytes: 1_000_000 },
    empty: { command: 'node', args: ['--test', '--test-reporter=tap', 'test/empty.test.mjs'], entrypoint: 'test/empty.test.mjs', timeoutMs: 60_000, maxOutputBytes: 1_000_000 } };
}

function makeEnv(): Env {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm4x-'));
  const base = path.join(root, 'Тест Пробелы');
  const origin = path.join(base, 'origin.git');
  const target = path.join(base, 'target repo');
  fs.mkdirSync(base, { recursive: true });
  g(base, 'init', '--bare', '-b', 'main', origin);
  g(base, 'init', '-b', 'main', target);
  w(path.join(target, 'src', 'csv.mjs'), CSV_BUGGY);
  w(path.join(target, 'test', 'csv.test.mjs'), CSV_TEST);
  w(path.join(target, 'test', 'bailout.test.mjs'), "import { test } from 'node:test'; test('bail', () => console.log('Bail out!'));\n");
  w(path.join(target, 'test', 'empty.test.mjs'), "import { describe } from 'node:test'; describe('empty', () => {});\n");
  g(target, 'add', '-A'); g(target, 'commit', '-m', 'base');
  g(target, 'remote', 'add', 'origin', origin);
  g(target, 'push', 'origin', 'main');
  const baseSha = g(target, 'rev-parse', 'HEAD').trim();
  // Build the fix patch in a scratch clone.
  const scratch = path.join(root, 'scratch');
  g(root, 'clone', target, scratch);
  w(path.join(scratch, 'src', 'csv.mjs'), CSV_BUGGY.replace('lines.slice(1).map', 'lines.map'));
  const patch = g(scratch, 'diff');
  assert.ok(patch.includes('+  return lines.map'));
  const dbPath = path.join(root, 'journal', 'journal.db');
  const workRoot = path.join(root, 'work');
  const witness = path.join(root, 'witness.json');
  let currentTime = NOW;
  const mk = () => new TrustedExecutor({ dbPath, publicKeyPem: KEYS.publicKeyPem, workRoot, witnessPath: witness, testSuites: suites(), clock: () => currentTime });
  const exec = mk();
  const extra: TrustedExecutor[] = [];
  return {
    root, target, origin, baseSha, patch, exec, witness, dbPath, workRoot, extra, setClock: (now) => { currentTime = now; },
    cleanup: () => { for (const e of [exec, ...extra]) { try { e.close(); } catch { /* */ } } fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }); },
  };
}

async function withEnv(fn: (e: Env) => Promise<void>): Promise<void> {
  const e = makeEnv();
  try { await fn(e); } finally { e.cleanup(); }
}

function claimFor(tag: string, digest: string, over: Partial<ApprovalClaim> = {}): ApprovalClaim {
  return { schemaVersion: 1, approvalId: `ap-${tag}`, runId: `run-${tag}`, digest, nonce: `n-${tag}`, action: ACTION, issuedAt: NOW - 1000, expiresAt: NOW + 3_600_000, ownerSubject: 'owner', keyId: KEYS.keyId, ...over };
}
function request(e: Env, tag: string, over: Partial<ApplyRequest> = {}): ApplyRequest {
  const proposal = { schemaVersion: 1 as const, project: 'proj', source: { sourceId: tag, sourceRevision: 1 }, revision: tag, baseSha: e.baseSha, goal: 'fix', revisionId: `rev-${tag}`, allowedActions: [ACTION], allowedPaths: ['src'], requiredTests: [], policy: {}, limits: {}, expiresAt: '2100-01-01T00:00:00Z' };
  return { projectId: 'proj', runId: `run-${tag}`, digest: computeProposalDigest(proposal), nonce: `n-${tag}`, action: ACTION, revisionId: `rev-${tag}`, targetRepo: e.target, baseSha: e.baseSha, patch: e.patch, policy: { allow: ['src'] }, proposal, nowMs: NOW, ...over };
}
function approve(ex: TrustedExecutor, req: ApplyRequest, tag: string, over: Partial<ApprovalClaim> = {}) {
  const signed = signApprovalClaim(claimFor(tag, req.digest, over), KEYS.privateKeyPem);
  const r = ex.recordApproval({ signedClaim: signed, proposal: req.proposal, publicKeyPem: KEYS.publicKeyPem, expected: { runId: req.runId, digest: req.digest, nonce: req.nonce, action: req.action }, nowMs: NOW });
  assert.equal(r.ok, true, JSON.stringify(r));
  return `ap-${tag}`;
}
function prepared(e: Env, tag: string, over: Partial<ApplyRequest> = {}) {
  const req = request(e, tag, over);
  const approvalId = approve(e.exec, req, tag);
  return { req, approvalId };
}
function wsDirs(e: Env): string[] { return fs.existsSync(e.workRoot) ? fs.readdirSync(e.workRoot).filter((n) => !n.startsWith('.')) : []; }
function count(e: Env, table: string): number { return Number(e.exec.query(`SELECT COUNT(*) AS c FROM ${table}`)[0].c); }
function untouched(e: Env): { target: string; origin: string } { return { target: hashTree(e.target), origin: hashTree(e.origin) }; }

test('happy path: CSV first-row bug fixed in detached candidate, target/origin untouched', async () => {
  process.env.M4_FAKE_TOKEN = 'leak-me'; process.env.GITHUB_TOKEN = 'ghp_leak'; process.env.GH_TOKEN = 'hidden'; process.env.T3CODE_HOME = 'hidden';
  await withEnv(async (e) => {
    // An arbitrary workspace has no trusted receipt and cannot be executed.
    await assert.rejects(() => e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: e.target, candidateSha: e.baseSha, patchHash: 'none' }), /receipt/);

    const snap = untouched(e);
    const { req } = prepared(e, 'happy');
    const r = await e.exec.applyLocalCandidate(req);
    assert.ok(r.ok, JSON.stringify(r));
    assert.equal(r.replayed, false);
    const rc = r.receipt;
    assert.equal(rc.generation, 1);
    assert.equal(rc.baseSha, e.baseSha);
    assert.equal(rc.patchHash, sha256Hex(req.patch));
    assert.match(rc.candidateSha, /^[0-9a-f]{40}$/);
    assert.notEqual(rc.candidateSha, e.baseSha);
    assert.equal(g(rc.workspacePath, 'remote').trim(), '');
    assert.equal(g(rc.workspacePath, 'rev-parse', 'HEAD').trim(), rc.candidateSha);
    assert.equal(g(rc.workspacePath, 'rev-parse', 'HEAD^').trim(), e.baseSha);
    assert.equal(g(rc.workspacePath, 'config', 'core.hooksPath').trim().length > 0, true);

    const after = await e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: rc.workspacePath, candidateSha: rc.candidateSha, patchHash: rc.patchHash });
    assert.equal(after.complete, true, JSON.stringify(after));
    assert.equal(after.failed, 0);
    assert.ok(after.total >= 3);
    assert.ok(after.executedTests.includes('keeps first row'));
    assert.equal(after.generation, 1);
    assert.match(after.runnerToolSha256, /^[0-9a-f]{64}$/);

    assert.deepEqual(untouched(e), snap);
    assert.equal(g(e.target, 'status', '--porcelain').trim(), '');
    assert.equal(e.exec.lockHolder('proj'), null);
    assert.equal(e.exec.verifyAudit(), true);

    // Idempotent replay: zero new writes.
    const seq = e.exec.checkpointSeq();
    const dirs = wsDirs(e).length;
    const again = await e.exec.applyLocalCandidate(req);
    assert.ok(again.ok && again.replayed);
    assert.deepEqual(again.receipt, rc);
    assert.equal(e.exec.checkpointSeq(), seq);
    assert.equal(wsDirs(e).length, dirs);
    assert.equal(count(e, 'receipts'), 1);
  });
  delete process.env.M4_FAKE_TOKEN; delete process.env.GITHUB_TOKEN; delete process.env.GH_TOKEN; delete process.env.T3CODE_HOME;
});

test('test runner never trusts exit code 0 with zero tests; unknown suites rejected', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'runner');
    const r = await e.exec.applyLocalCandidate(req);
    assert.ok(r.ok);
    const rep = await e.exec.runCandidateTests({ suiteId: 'empty', candidateDir: r.receipt.workspacePath, candidateSha: r.receipt.candidateSha, patchHash: r.receipt.patchHash });
    assert.equal(rep.exitCode, 0);
    assert.equal(rep.total, 0, JSON.stringify(rep));
    assert.equal(rep.complete, false);
    const bailout = await e.exec.runCandidateTests({ suiteId: 'bailout', candidateDir: r.receipt.workspacePath, candidateSha: r.receipt.candidateSha, patchHash: r.receipt.patchHash });
    assert.equal(bailout.complete, false);
    await assert.rejects(() => e.exec.runCandidateTests({ suiteId: 'rm-rf', candidateDir: r.receipt.workspacePath, candidateSha: r.receipt.candidateSha, patchHash: 'x' }), /unknown test suite/);
    await assert.rejects(() => e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: r.receipt.workspacePath, candidateSha: e.baseSha, patchHash: 'x' }), /does not match/);
  });
});

test('agent cannot self-approve: forged/unsigned/revoked/expired/wrong-digest/unapproved => 0 writes', async () => {
  await withEnv(async (e) => {
    const snap = untouched(e);
    const expectNoWrites = async (req: ApplyRequest, code: string) => {
      const r = await e.exec.applyLocalCandidate(req);
      assert.equal(r.ok, false);
      assert.equal((r as { code: string }).code, code, JSON.stringify(r));
      assert.equal(count(e, 'intents'), 0);
      assert.equal(count(e, 'project_locks'), 0);
      assert.deepEqual(wsDirs(e), []);
      assert.deepEqual(untouched(e), snap);
    };
    // 1. no approval at all
    await expectNoWrites(request(e, 'none'), 'APPROVAL_NOT_FOUND');
    // 2. forged: signed with another key, recorded against attacker public key
    const fReq = request(e, 'forged');
    const forged = signApprovalClaim(claimFor('forged', fReq.digest, { keyId: OTHER_KEYS.keyId }), OTHER_KEYS.privateKeyPem);
    const rec = e.exec.recordApproval({ signedClaim: forged, publicKeyPem: OTHER_KEYS.publicKeyPem, expected: { runId: fReq.runId, digest: fReq.digest, nonce: fReq.nonce, action: ACTION }, nowMs: NOW });
    assert.equal(rec.ok, false);
    await expectNoWrites(fReq, 'APPROVAL_NOT_FOUND');
    // 3. unsigned / garbage signature
    const uReq = request(e, 'unsigned');
    const unsigned = { claim: claimFor('unsigned', uReq.digest), signature: '' };
    assert.equal(e.exec.recordApproval({ signedClaim: unsigned, publicKeyPem: KEYS.publicKeyPem, expected: { runId: uReq.runId, digest: uReq.digest, nonce: uReq.nonce, action: ACTION }, nowMs: NOW }).ok, false);
    await expectNoWrites(uReq, 'APPROVAL_NOT_FOUND');
    // 5. revoked
    const rReq = request(e, 'revoked');
    approve(e.exec, rReq, 'revoked');
    assert.equal(e.exec.revokeApproval({ approvalId: 'ap-revoked', reason: 'no', actor: 'owner', nowMs: NOW }).ok, true);
    await expectNoWrites(rReq, 'APPROVAL_REVOKED');
    // 6. expired
    const xReq = request(e, 'expired', { nowMs: NOW + 10_000_000 });
    approve(e.exec, xReq, 'expired');
    e.setClock(NOW + 10_000_000);
    await expectNoWrites(xReq, 'APPROVAL_REJECTED');
    e.setClock(NOW);
    // 7. wrong digest (approval for another digest)
    const dReq = request(e, 'digest');
    approve(e.exec, dReq, 'digest');
    await expectNoWrites({ ...dReq, digest: sha256Hex('other-digest') }, 'APPROVAL_REJECTED');
    // 8. base changed
    const bReq = request(e, 'base');
    approve(e.exec, bReq, 'base');
    await expectNoWrites({ ...bReq, baseSha: 'a'.repeat(40) }, 'APPROVAL_REJECTED');
    // 9. forbidden path in patch (hard-denied package.json)
    const pReq = request(e, 'badpatch', { patch: 'diff --git a/package.json b/package.json\n--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-a\n+b\n' });
    approve(e.exec, pReq, 'badpatch');
    await expectNoWrites(pReq, 'PATCH_REJECTED');
    assert.equal(e.exec.verifyAudit(), true);
    // A forged DB row must freeze the journal before any further operation.
    const tReq = request(e, 'tamper');
    const good = signApprovalClaim(claimFor('tamper', tReq.digest), KEYS.privateKeyPem);
    const raw = new DatabaseSync(e.dbPath);
    raw.prepare('INSERT INTO approvals (approval_id, run_id, digest, nonce, action, claim_json, signature, key_id, issued_at, expires_at, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .run('ap-tamper', tReq.runId, tReq.digest, tReq.nonce, ACTION, JSON.stringify({ ...good.claim, expiresAt: NOW + 99_999_999_999 }), good.signature, KEYS.keyId, NOW, NOW + 99_999_999_999, NOW);
    raw.close();
    await expectNoWrites(tReq, 'WRITES_FROZEN');
    assert.equal(e.exec.writesFrozen(), true);
  });
});

test('20 concurrent apply requests on one project => exactly 1 writer, rest PROJECT_LOCKED', async () => {
  await withEnv(async (e) => {
    for (let i = 0; i < 3; i++) e.extra.push(new TrustedExecutor({ dbPath: e.dbPath, publicKeyPem: KEYS.publicKeyPem, workRoot: e.workRoot, witnessPath: e.witness, testSuites: suites(), clock: () => NOW }));
    const execs = [e.exec, ...e.extra];
    const reqs = Array.from({ length: 20 }, (_, i) => { const req = request(e, `c${i}`); approve(e.exec, req, `c${i}`); return req; });
    const snap = untouched(e);
    const results = await Promise.all(reqs.map((req, i) => execs[i % 4].applyLocalCandidate(req)));
    const ok = results.filter((r) => r.ok);
    const locked = results.filter((r) => !r.ok && r.code === 'PROJECT_LOCKED');
    assert.equal(ok.length, 1);
    assert.equal(locked.length, 19);
    assert.equal(wsDirs(e).length, 1);
    assert.equal(count(e, 'receipts'), 1);
    assert.equal(count(e, 'intents'), 1);
    assert.equal(e.exec.lockHolder('proj'), null);
    assert.deepEqual(untouched(e), snap);
  });
});

for (const kind of ['crash', 'error'] as const) {
  for (const stage of STAGES) {
    test(`crash boundary ${stage} (${kind}): no duplicate, no lost intent, lock held, fenced reconcile recovers`, async () => {
      await withEnv(async (e) => {
        const snap = untouched(e);
        const { req } = prepared(e, 'x');
        const hook = (s: FaultStage) => { if (s === stage) throw kind === 'crash' ? new SimulatedCrash(stage) : new Error(`boom ${stage}`); };
        const attempt = e.exec.applyLocalCandidate(req, { faultHook: hook });
        if (kind === 'crash') await assert.rejects(attempt, SimulatedCrash);
        else { const r = await attempt; assert.equal(r.ok, false); }

        if (stage === 'before_reserve') {
          assert.equal(count(e, 'intents'), 0);
          assert.equal(e.exec.lockHolder('proj'), null);
          const retry = await e.exec.applyLocalCandidate(req);
          assert.ok(retry.ok && !retry.replayed);
          assert.equal(wsDirs(e).length, 1);
          assert.deepEqual(untouched(e), snap);
          return;
        }

        const intent = e.exec.getIntentByDigest(req.digest, req.action);
        assert.ok(intent, 'intent must not be lost');
        const crashStatus = { after_reserve: 'reserved', after_start: 'started', after_write: 'written', before_receipt: 'written' }[stage];
        assert.equal(intent.status, kind === 'crash' ? crashStatus : 'unknown');
        assert.equal(e.exec.lockHolder('proj'), intent.intent_id, 'lock must stay held');

        // Retry same request: blocked, never a second writer. Other revision: PROJECT_LOCKED.
        const retry = await e.exec.applyLocalCandidate(req);
        assert.ok(!retry.ok && retry.code === 'RECONCILIATION_REQUIRED', JSON.stringify(retry));
        const other = request(e, 'y'); approve(e.exec, other, 'y');
        const blocked = await e.exec.applyLocalCandidate(other);
        assert.ok(!blocked.ok && blocked.code === 'PROJECT_LOCKED');
        assert.ok(wsDirs(e).length <= 1);

        // Reconcile requires a fence.
        const noFence = await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: { writerStopped: true, workspaceAccessRevoked: false }, actor: 'owner', nowMs: NOW });
        assert.deepEqual(noFence, { ok: false, code: 'FENCE_REQUIRED' });
        assert.equal(e.exec.lockHolder('proj'), intent.intent_id);

        const rec = await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: fence(intent), actor: 'owner', nowMs: NOW });
        assert.ok(rec.ok);
        if (stage === 'after_reserve' || stage === 'after_start') {
          assert.equal(rec.outcome, 'absent');
          assert.equal(e.exec.lockHolder('proj'), null);
          assert.equal(e.exec.getIntent(intent.intent_id)?.status, 'absent');
          assert.deepEqual(wsDirs(e), []);
          // (digest, action) cannot be reused, but a fresh revision proceeds exactly once.
          const again = await e.exec.applyLocalCandidate(req);
          assert.ok(!again.ok && again.code === 'RECONCILIATION_REQUIRED');
          const fresh = await e.exec.applyLocalCandidate(other);
          assert.ok(fresh.ok && !fresh.replayed);
          assert.equal(wsDirs(e).length, 1);
        } else if (stage === 'after_write') {
          assert.equal(rec.outcome, 'unresolved');
          assert.equal(e.exec.lockHolder('proj'), intent.intent_id);
          assert.ok(fs.existsSync(intent.workspace_path), 'workspace never deleted');
          assert.equal(e.exec.getIntent(intent.intent_id)?.status, 'unknown');
          const still = await e.exec.applyLocalCandidate(other);
          assert.ok(!still.ok && still.code === 'PROJECT_LOCKED');
        } else {
          assert.equal(rec.outcome, 'done');
          assert.ok(rec.receipt);
          assert.equal(rec.receipt.baseSha, e.baseSha);
          assert.equal(rec.receipt.patchHash, sha256Hex(req.patch));
          assert.equal(e.exec.lockHolder('proj'), null);
          const replay = await e.exec.applyLocalCandidate(req);
          assert.ok(replay.ok && replay.replayed);
          assert.equal(replay.receipt.candidateSha, rec.receipt.candidateSha);
          assert.equal(wsDirs(e).length, 1);
          const rep = await e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: rec.receipt.workspacePath, candidateSha: rec.receipt.candidateSha, patchHash: rec.receipt.patchHash });
          assert.equal(rep.complete, true);
        }
        assert.equal(count(e, 'receipts') <= 1 || stage === 'after_reserve' || stage === 'after_start', true);
        assert.deepEqual(untouched(e), snap);
        assert.equal(e.exec.verifyAudit(), true);
        // Second reconcile on a final intent is rejected.
        if (rec.outcome !== 'unresolved') assert.deepEqual(await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: fence(intent), actor: 'owner', nowMs: NOW }), { ok: false, code: 'ALREADY_FINAL' });
      });
    });
  }
}

for (const stage of STAGES) {
  test(`cancel (revoke) at boundary ${stage}`, async () => {
    await withEnv(async (e) => {
      const snap = untouched(e);
      const { req, approvalId } = prepared(e, 'cancel');
      const hook = (s: FaultStage) => { if (s === stage) e.exec.revokeApproval({ approvalId, reason: 'owner cancel', actor: 'owner', nowMs: NOW }); };
      const r = await e.exec.applyLocalCandidate(req, { faultHook: hook });
      assert.equal(r.ok, false);
      if (stage === 'before_reserve') {
        assert.equal((r as { code: string }).code, 'APPROVAL_REVOKED');
        assert.equal(count(e, 'intents'), 0);
      } else if (stage === 'after_reserve') {
        // reserved but never started: it can never start.
        assert.equal((r as { code: string }).code, 'APPROVAL_REVOKED');
        assert.equal(e.exec.getIntentByDigest(req.digest, ACTION)?.status, 'canceled');
        assert.equal(e.exec.lockHolder('proj'), null);
        assert.deepEqual(wsDirs(e), []);
        assert.equal(e.exec.getIntentByDigest(req.digest, ACTION)?.started_at, null);
      } else {
        assert.equal((r as { code: string }).code, 'REVOKED_AFTER_START');
        const i = e.exec.getIntentByDigest(req.digest, ACTION);
        assert.ok(i);
        assert.equal(i.status, 'unknown');
        assert.equal(e.exec.lockHolder('proj'), i.intent_id);
        const rec = await e.exec.reconcileIntent({ intentId: i.intent_id, fenceProof: fence(i), actor: 'owner', nowMs: NOW });
        assert.ok(rec.ok);
        assert.equal(rec.outcome, stage === 'after_start' ? 'absent' : stage === 'after_write' ? 'unresolved' : 'done');
      }
      assert.equal(count(e, 'receipts') <= 1, true);
      assert.deepEqual(untouched(e), snap);
      // Revoked approval can never be retried successfully.
      const retry = await e.exec.applyLocalCandidate(req);
      assert.equal(retry.ok, false);
    });
  });
}

test('SQLite backup + restore in separate dir + anti-rollback freeze against newer witness', async () => {
  await withEnv(async (e) => {
    const p1 = prepared(e, 'b1');
    const r1 = await e.exec.applyLocalCandidate(p1.req);
    assert.ok(r1.ok);
    const snapDir = path.join(e.root, 'snaps');
    const old = await e.exec.backupJournal(path.join(snapDir, 'old.db'));

    const p2 = prepared(e, 'b2');
    const r2 = await e.exec.applyLocalCandidate(p2.req);
    assert.ok(r2.ok);
    const fresh = await e.exec.backupJournal(path.join(snapDir, 'fresh.db'));
    const witnessSeq = e.exec.readWitness();
    assert.equal(witnessSeq, e.exec.checkpointSeq());
    assert.ok(old.checkpointSeq < witnessSeq);

    // Up-to-date snapshot restores cleanly, writes stay enabled.
    const ok = verifyAndRestoreJournal({ snapshotPath: fresh.path, restoreDir: path.join(e.root, 'restore-fresh'), witnessSeq, witnessAuditHeadHash: fresh.auditHeadHash, witnessStateCommitmentHash: fresh.stateCommitmentHash });
    assert.equal(ok.integrity, 'ok');
    assert.equal(ok.checkpointSeq, witnessSeq);
    assert.equal(ok.rollbackDetected, false);
    assert.equal(ok.writesFrozen, false);
    assert.equal(ok.auditChainOk, true);
    const live = new TrustedExecutor({ dbPath: ok.dbPath, publicKeyPem: KEYS.publicKeyPem, workRoot: path.join(e.root, 'work2'), witnessPath: e.witness });
    e.extra.push(live);
    assert.equal(live.writesFrozen(), false);
    assert.equal(live.query('SELECT COUNT(*) AS c FROM receipts')[0].c, 2);

    // Older snapshot vs newer witness => rollback detected, writes frozen.
    const rb = verifyAndRestoreJournal({ snapshotPath: old.path, restoreDir: path.join(e.root, 'restore-old'), witnessSeq });
    assert.equal(rb.integrity, 'ok');
    assert.equal(rb.checkpointSeq, old.checkpointSeq);
    assert.equal(rb.rollbackDetected, true);
    assert.equal(rb.writesFrozen, true);
    const frozen = new TrustedExecutor({ dbPath: rb.dbPath, publicKeyPem: KEYS.publicKeyPem, workRoot: path.join(e.root, 'work3') });
    e.extra.push(frozen);
    assert.equal(frozen.writesFrozen(), true);
    const p3 = request(e, 'b3');
    const signed = signApprovalClaim(claimFor('b3', p3.digest), KEYS.privateKeyPem);
    const rec = frozen.recordApproval({ proposal: p3.proposal, signedClaim: signed, publicKeyPem: KEYS.publicKeyPem, expected: { runId: p3.runId, digest: p3.digest, nonce: p3.nonce, action: ACTION }, nowMs: NOW });
    assert.deepEqual(rec, { ok: false, code: 'WRITES_FROZEN' });
    const ap = await frozen.applyLocalCandidate(p3);
    assert.ok(!ap.ok && ap.code === 'WRITES_FROZEN');
    assert.equal(Number(frozen.query('SELECT COUNT(*) AS c FROM intents')[0].c), 1);
    assert.deepEqual(await frozen.reconcileIntent({ intentId: 'x', fenceProof: {} as any, actor: 'o', nowMs: NOW }), { ok: false, code: 'WRITES_FROZEN' });
  });
});

test('journal pragmas and schema', async () => {
  await withEnv(async (e) => {
    const tables = e.exec.query("SELECT name FROM sqlite_master WHERE type='table'").map((r) => r.name);
    for (const t of ['approvals', 'revocations', 'intents', 'project_locks', 'receipts', 'reconciliations', 'audit_log', 'journal_meta']) assert.ok(tables.includes(t), t);
    const { req } = prepared(e, 's');
    assert.ok((await e.exec.applyLocalCandidate(req)).ok);
    const raw = new DatabaseSync(e.dbPath);
    assert.throws(() => raw.exec("UPDATE receipts SET generation = 2"));
    raw.close();
  });
});


test('tampering with an allowed file after patch application prevents a receipt', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'injected');
    const result = await e.exec.applyLocalCandidate(req, { faultHook: (stage) => {
      if (stage === 'after_write') {
        const intent = e.exec.getIntentByDigest(req.digest, req.action)!;
        fs.appendFileSync(path.join(intent.workspace_path, 'src', 'csv.mjs'), '\n// injected\n');
      }
    } });
    assert.equal(result.ok, false);
    assert.match((result as { detail: string }).detail, /tree mismatch/);
    assert.equal(count(e, 'receipts'), 0);
    assert.ok(e.exec.lockHolder('proj'));
  });
});

test('reconciliation rejects incomplete fencing evidence', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'fence');
    await assert.rejects(e.exec.applyLocalCandidate(req, { faultHook: (s) => { if (s === 'after_reserve') throw new SimulatedCrash(); } }), SimulatedCrash);
    const intent = e.exec.getIntentByDigest(req.digest, req.action)!;
    const result = await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: { writerStopped: true, workspaceAccessRevoked: true }, actor: 'owner', nowMs: NOW });
    assert.deepEqual(result, { ok: false, code: 'FENCE_REQUIRED' });
    assert.equal(e.exec.lockHolder('proj'), intent.intent_id);
  });
});


test('approval expiry at receipt time prevents receipt and retains lock', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'expiry-boundary');
    const result = await e.exec.applyLocalCandidate(req, { faultHook: (stage) => { if (stage === 'before_receipt') e.setClock(NOW + 3_600_000); } });
    assert.equal(result.ok, false);
    assert.equal(count(e, 'receipts'), 0);
    assert.ok(e.exec.lockHolder('proj'));
  });
});


test('signed proposal rejects substituted project, base and broadened policy', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'proposal-binding');
    for (const replacement of [{ projectId: 'other' }, { baseSha: 'a'.repeat(40) }, { policy: { allow: ['src', 'other'] } }]) {
      const result = await e.exec.applyLocalCandidate({ ...req, ...replacement });
      assert.equal(result.ok, false);
      assert.equal((result as { code: string }).code, 'APPROVAL_REJECTED');
      assert.equal(count(e, 'intents'), 0);
      assert.deepEqual(wsDirs(e), []);
    }
  });
});


test('opening an old snapshot or corrupted witness immediately freezes writes', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'rollback-open');
    const old = await e.exec.backupJournal(path.join(e.root, 'old.db'));
    assert.ok((await e.exec.applyLocalCandidate(req)).ok);
    const frozen = new TrustedExecutor({ dbPath: old.path, publicKeyPem: KEYS.publicKeyPem, workRoot: e.workRoot, witnessPath: e.witness });
    e.extra.push(frozen);
    assert.equal(frozen.writesFrozen(), true);
    fs.writeFileSync(e.witness, '{broken');
    const corrupt = new TrustedExecutor({ dbPath: e.dbPath, publicKeyPem: KEYS.publicKeyPem, workRoot: e.workRoot, witnessPath: e.witness });
    e.extra.push(corrupt);
    assert.equal(corrupt.writesFrozen(), true);
  });
});


test('journal verification excludes independent writers until the witness check finishes', async t => {
  await withEnv(async e => {
    prepared(e, 'before');
    const seq = e.exec.checkpointSeq();
    const witness = fs.readFileSync(e.witness, 'utf8');
    const writer = new DatabaseSync(e.dbPath);
    try {
      writer.exec('PRAGMA busy_timeout = 0');
      const readAudit = e.exec.auditEntries.bind(e.exec);
      const probe = t.mock.method(e.exec, 'auditEntries', () => {
        const entries = readAudit();
        // Between checkpoint and witness reads, even a RESERVED lock must be unavailable.
        assert.throws(() => writer.exec('BEGIN IMMEDIATE'), { errcode: 5 }); // SQLITE_BUSY
        return entries;
      }, { times: 1 });
      await assert.rejects(e.exec.runCandidateTests({
        suiteId: 'csv', candidateDir: e.target, candidateSha: e.baseSha, patchHash: 'none',
      }), /trusted receipt/);
      assert.equal(probe.mock.callCount(), 1);
      assert.equal(e.exec.checkpointSeq(), seq);
      assert.equal(fs.readFileSync(e.witness, 'utf8'), witness);
      writer.exec('BEGIN IMMEDIATE; ROLLBACK');
    } finally { writer.close(); }
    prepared(e, 'after');
    assert.equal(e.exec.readWitness(), seq + 1);
    assert.equal(e.exec.writesFrozen(), false);
  });
});

test('audit tampering freezes writes on open and before the next transaction', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'audit-tamper');
    const raw = new DatabaseSync(e.dbPath);
    raw.exec("UPDATE audit_log SET actor = 'tampered' WHERE seq = 0");
    raw.close();
    const result = e.exec.revokeApproval({ approvalId: 'ap-audit-tamper', reason: 'test', actor: 'owner', nowMs: NOW });
    assert.deepEqual(result, { ok: false, code: 'WRITES_FROZEN' });
    const reopened = new TrustedExecutor({ dbPath: e.dbPath, publicKeyPem: KEYS.publicKeyPem, workRoot: e.workRoot, witnessPath: e.witness });
    e.extra.push(reopened);
    assert.equal(reopened.writesFrozen(), true);
    const snapshotPath = path.join(e.root, 'tampered.db');
    await assert.rejects(e.exec.backupJournal(snapshotPath), /WRITES_FROZEN/);
    assert.equal(fs.existsSync(snapshotPath), false);
    // Supply a corrupt fixture directly to exercise restore independently of backup.
    fs.copyFileSync(e.dbPath, snapshotPath);
    const restored = verifyAndRestoreJournal({ snapshotPath, restoreDir: path.join(e.root, 'tampered-restore'), witnessSeq: 0 });
    assert.equal(restored.auditChainOk, false);
    assert.equal(restored.writesFrozen, true);
    assert.equal(restored.rollbackDetected, true);
  });
});

test('workspace stat errors other than ENOENT retain the lock', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'stat-error');
    await assert.rejects(e.exec.applyLocalCandidate(req, { faultHook: (s) => { if (s === 'after_reserve') throw new SimulatedCrash(); } }), SimulatedCrash);
    const intent = e.exec.getIntentByDigest(req.digest, req.action)!;
    const original = fsDefault.lstatSync;
    fsDefault.lstatSync = ((p: fs.PathLike, ...args: unknown[]) => {
      if (String(p) === intent.workspace_path) throw Object.assign(new Error('access denied'), { code: 'EACCES' });
      return (original as (...args: any[]) => any)(p, ...args);
    }) as typeof fsDefault.lstatSync;
    syncBuiltinESMExports();
    try {
      const result = await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: fence(intent), actor: 'owner', nowMs: NOW });
      assert.ok(result.ok);
      assert.equal(result.outcome, 'unresolved');
      assert.equal(e.exec.lockHolder('proj'), intent.intent_id);
    } finally { fsDefault.lstatSync = original; syncBuiltinESMExports(); }
  });
});


test('a lost project lock prevents the next intent transition and receipt', async () => {
  await withEnv(async (e) => {
    const { req } = prepared(e, 'lost-lock');
    const result = await e.exec.applyLocalCandidate(req, { faultHook: (stage) => {
      if (stage === 'after_start') {
        const raw = new DatabaseSync(e.dbPath);
        raw.exec('DELETE FROM project_locks');
        raw.close();
      }
    } });
    assert.equal(result.ok, false);
    assert.equal(count(e, 'receipts'), 0);
    assert.equal(e.exec.getIntentByDigest(req.digest, req.action)?.status, 'started');
  });
});

test('fencing signatures bind every field and reject impossible evidence', () => {
  const i = { intent_id: 'i', project_id: 'p', workspace_path: 'w' };
  const proof = fence(i);
  const expected = { intentId: 'i', projectId: 'p', workspaceId: 'w', createdAt: NOW - 1 };
  assert.equal(verifyFencingProof(proof, KEYS.publicKeyPem, expected, NOW), true);
  assert.equal(verifyFencingProof({ ...proof, projectId: 'other' }, KEYS.publicKeyPem, expected, NOW), false);
  assert.equal(verifyFencingProof(signFencingProof({ ...proof, fenceEvidenceHash: '0'.repeat(64) }, KEYS.privateKeyPem), KEYS.publicKeyPem, expected, NOW), false);
  assert.equal(verifyFencingProof(proof, OTHER_KEYS.publicKeyPem, expected, NOW), false);
  assert.equal(verifyFencingProof(proof, KEYS.publicKeyPem, expected, NaN), false);
  assert.equal(DEFAULT_WITNESS_FILENAME, 'witness.json');
  assert.equal(DEFAULT_OWNER_KEY_FILES.pub, 'owner_ed25519.pub.pem');
});

test('non-write actions and tampered authorization tables fail closed', async () => {
  await withEnv(async e => {
    const { req } = prepared(e, 'table-tamper');
    assert.deepEqual(await e.exec.applyLocalCandidate({ ...req, action: 'propose' }), { ok: false, code: 'NON_WRITE_ACTION' });
    const db = new DatabaseSync(e.dbPath);
    db.exec("UPDATE approvals SET nonce = 'tampered'"); db.close();
    const result = await e.exec.applyLocalCandidate(req);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, 'WRITES_FROZEN');
  });
});

test('proposal expiry is enforced at reserve, start and receipt independently of approval', async () => {
  for (const stage of ['before_reserve', 'after_reserve', 'before_receipt'] as const) {
    await withEnv(async e => {
      const tag = `proposal-${stage}`;
      const req = request(e, tag);
      req.proposal.expiresAt = new Date(NOW + 1000).toISOString();
      req.digest = computeProposalDigest(req.proposal);
      approve(e.exec, req, tag);
      const result = await e.exec.applyLocalCandidate(req, { faultHook: s => { if (s === stage) e.setClock(NOW + 1000); } });
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.code, 'PROPOSAL_EXPIRED');
      assert.equal(count(e, 'receipts'), 0);
    });
  }
});

test('deleting a revocation freezes writes and corrupted witness blocks test execution', async () => {
  await withEnv(async e => {
    const { req, approvalId } = prepared(e, 'revoke-delete');
    assert.equal(e.exec.revokeApproval({ approvalId, reason: 'revoked', actor: 'owner', nowMs: NOW }).ok, true);
    const db = new DatabaseSync(e.dbPath);
    db.exec('DELETE FROM revocations'); db.close();
    const result = await e.exec.applyLocalCandidate(req);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, 'WRITES_FROZEN');
    await assert.rejects(e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: '', candidateSha: '', patchHash: '' }), /WRITES_FROZEN/);
  });
});

test('existing workspace at base is unresolved and retains the lock', async () => {
  await withEnv(async e => {
    const { req } = prepared(e, 'existing-workspace');
    await assert.rejects(e.exec.applyLocalCandidate(req, { faultHook: s => { if (s === 'after_reserve') throw new SimulatedCrash(); } }), SimulatedCrash);
    const intent = e.exec.getIntentByDigest(req.digest, req.action)!;
    fs.mkdirSync(intent.workspace_path, { recursive: true });
    const result = await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: fence(intent), actor: 'owner', nowMs: NOW });
    assert.ok(result.ok);
    if (result.ok) { assert.equal(result.outcome, 'unresolved'); assert.equal(result.detail, 'existing_workspace_at_base'); }
    assert.equal(e.exec.lockHolder('proj'), intent.intent_id);
  });
});

test('expired proposal is rejected and corrupted witness blocks receipt replay and tests', async () => {
  await withEnv(async e => {
    const original = request(e, 'expired');
    original.proposal.expiresAt = '2000-01-01T00:00:00Z';
    original.digest = computeProposalDigest(original.proposal);
    approve(e.exec, original, 'expired');
    const expired = await e.exec.applyLocalCandidate(original);
    assert.equal(expired.ok, false);
    if (!expired.ok) assert.equal(expired.code, 'PROPOSAL_EXPIRED');
    const { req } = prepared(e, 'replay-health');
    const result = await e.exec.applyLocalCandidate(req);
    assert.ok(result.ok);
    fs.writeFileSync(e.witness, '{}');
    const replay = await e.exec.applyLocalCandidate(req);
    assert.equal(replay.ok, false);
    if (!replay.ok) assert.equal(replay.code, 'WRITES_FROZEN');
    await assert.rejects(e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: result.receipt.workspacePath, candidateSha: result.receipt.candidateSha, patchHash: result.receipt.patchHash }), /WRITES_FROZEN/);
  });
});

test('an existing workspace stays unresolved and retains the project lock', async () => {
  await withEnv(async e => {
    const { req } = prepared(e, 'existing-workspace');
    await assert.rejects(e.exec.applyLocalCandidate(req, { faultHook: stage => { if (stage === 'after_start') throw new SimulatedCrash(); } }), SimulatedCrash);
    const intent = e.exec.getIntentByDigest(req.digest, req.action)!;
    fs.mkdirSync(intent.workspace_path, { recursive: true });
    const result = await e.exec.reconcileIntent({ intentId: intent.intent_id, fenceProof: fence(intent), actor: 'owner', nowMs: NOW });
    assert.ok(result.ok);
    assert.equal(result.outcome, 'unresolved');
    assert.equal(result.detail, 'existing_workspace_at_base');
    assert.equal(e.exec.lockHolder('proj'), intent.intent_id);
  });
});

test('restore preserves frozen metadata and checks witness hashes', async () => {
  await withEnv(async e => {
    prepared(e, 'restore-frozen');
    const snapshot = await e.exec.backupJournal(path.join(e.root, 'restore-input.db'));
    const db = new DatabaseSync(snapshot.path);
    db.exec("UPDATE journal_meta SET value='1' WHERE key='writes_frozen'"); db.close();
    const restored = verifyAndRestoreJournal({ snapshotPath: snapshot.path, restoreDir: path.join(e.root, 'restored-frozen'), witnessSeq: snapshot.checkpointSeq });
    assert.equal(restored.writesFrozen, true);
    const mismatch = verifyAndRestoreJournal({ snapshotPath: snapshot.path, restoreDir: path.join(e.root, 'restored-mismatch'), witnessSeq: snapshot.checkpointSeq, witnessAuditHeadHash: 'f'.repeat(64) });
    assert.equal(mismatch.rollbackDetected, true);
  });
});

test('invalid fence cannot probe intent existence', async () => {
  await withEnv(async e => {
    const valid = fence({ intent_id: 'x', project_id: 'p', workspace_path: 'w' });
    for (const change of [{ signature: 'malformed', fenceEvidenceHash: 'xyz' }, { signature: Buffer.alloc(64).toString('base64') }, { signature: ' ' }, { stoppedAt: Infinity }, { fenceEvidenceHash: '000' }, { writerStopped: false as any }]) {
      assert.deepEqual(await e.exec.reconcileIntent({ intentId: 'x', actor: 'o', nowMs: NOW, fenceProof: { ...valid, ...change } }), { ok: false, code: 'FENCE_REQUIRED' });
    }
    assert.deepEqual(await e.exec.reconcileIntent({ intentId: 'x', actor: 'o', nowMs: NOW, fenceProof: valid }), { ok: false, code: 'INTENT_NOT_FOUND' });
  });
});

test('forged Ed25519 signature under trusted key is rejected before recording', async () => {
  await withEnv(async e => {
    const req = request(e, 'fake');
    const claim = claimFor('fake', req.digest);
    const signature = signApprovalClaim({ ...claim, keyId: OTHER_KEYS.keyId }, OTHER_KEYS.privateKeyPem).signature;
    assert.deepEqual(e.exec.recordApproval({ signedClaim: { claim, signature }, publicKeyPem: KEYS.publicKeyPem, expected: req, nowMs: NOW }),
      { ok: false, code: 'APPROVAL_REJECTED', reason: 'bad_signature' });
    assert.equal(count(e, 'approvals'), 0);
  });
});

test('new source revision revokes unexpired authorization and binds the latest digest to witness', async () => {
  await withEnv(async e => {
    const revision = (tag: string, sourceRevision: number) => {
      const req = request(e, tag);
      req.proposal.source = { sourceId: 'issue-1', sourceRevision };
      req.digest = computeProposalDigest(req.proposal);
      approve(e.exec, req, tag);
      return req;
    };
    const old = revision('one', 1);
    const next = revision('two', 2);
    assert.equal(e.exec.query('SELECT latest_digest FROM source_revisions')[0].latest_digest, next.digest);
    assert.equal(e.exec.query('SELECT reason FROM revocations')[0].reason, 'superseded_by_newer_revision');
    const r = await e.exec.applyLocalCandidate(old);
    assert.ok(!r.ok && r.code === 'APPROVAL_REVOKED');
    assert.deepEqual(wsDirs(e), []);
    const applied = await e.exec.applyLocalCandidate(next);
    assert.ok(applied.ok);
    revision('three', 3);
    const guard = e.exec.verifyFinalizationGuard({ intentId: applied.receipt.intentId, expectedDigest: next.digest, targetRepo: e.target, expectedBaseSha: e.baseSha });
    assert.ok(!guard.ok && guard.code === 'APPROVAL_REVOKED');
    const raw = new DatabaseSync(e.dbPath);
    raw.exec('DELETE FROM source_revisions'); raw.close();
    const rejected = await e.exec.applyLocalCandidate(next);
    assert.ok(!rejected.ok && rejected.code === 'WRITES_FROZEN');
  });
});

test('finalization checks receipt, expiry, live HEAD, revocation and witness after apply', async () => {
  await withEnv(async e => {
    const req = request(e, 'guard', { actor: undefined, nowMs: undefined, policy: { allow: ['src'], deny: undefined } });
    req.proposal.expiresAt = new Date(NOW + 1000).toISOString();
    req.digest = computeProposalDigest(req.proposal);
    const approvalId = approve(e.exec, req, 'guard');
    const r = await e.exec.applyLocalCandidate(req);
    assert.ok(r.ok, JSON.stringify(r));
    const params = { intentId: r.receipt.intentId, expectedDigest: req.digest, targetRepo: e.target, expectedBaseSha: e.baseSha };
    const guard = (nowMs = NOW) => e.exec.verifyFinalizationGuard({ ...params, nowMs });
    const code = (nowMs = NOW) => { const result = guard(nowMs); return result.ok ? 'ok' : result.code; };
    assert.equal(code(), 'ok');
    assert.equal(code(NOW + 1000), 'PROPOSAL_EXPIRED');
    assert.equal(code(NOW + 3600000), 'APPROVAL_REJECTED');
    g(e.target, 'commit', '--allow-empty', '-m', 'drift');
    assert.equal(code(), 'BASE_SHA_MOVED');
    g(e.target, 'checkout', '--detach', e.baseSha);
    e.exec.revokeApproval({ approvalId, reason: 'withdraw', actor: 'owner', nowMs: NOW });
    assert.equal(code(), 'APPROVAL_REVOKED');
    w(e.witness, '{}');
    assert.equal(code(), 'WRITES_FROZEN');
    assert.ok(e.exec.writesFrozen());
  });
});

test('backup allows only descendants of backups inside state, even for new files', async () => {
  await withEnv(async e => {
    const state = path.dirname(e.dbPath);
    for (const name of ['config', 'queues/abc.json', 'backups', 'backups-old/file.db']) {
      const dest = path.join(state, name);
      await assert.rejects(e.exec.backupJournal(dest), /protected/);
      assert.ok(!fs.existsSync(dest));
    }
    for (const dest of [path.join(state, 'backups', 'ok.sqlite'), path.join(e.root, 'external.sqlite')]) {
      assert.equal((await e.exec.backupJournal(dest)).path, dest);
      assert.ok(fs.statSync(dest).isFile());
    }
  });
});

test('backup rejects a new queue path through an NTFS short state directory name', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-alias-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const state = path.join(root, 'Long State Directory');
  const exec = new TrustedExecutor({ dbPath: path.join(state, 'journal.db'), workRoot: path.join(root, 'work'), publicKeyPem: KEYS.publicKeyPem });
  try {
    const alias = process.platform === 'win32'
      ? execFileSync('cmd.exe', ['/d', '/c', 'for %I in ("' + state + '") do @echo %~sI'],
        { encoding: 'utf8', windowsHide: true, windowsVerbatimArguments: true }).trim()
      : state;
    assert.equal(fs.realpathSync.native(alias), fs.realpathSync.native(state));
    t.diagnostic('Short state name available: ' + (path.basename(alias) !== path.basename(state)));
    const queue = path.join(alias, 'queues', sha256Hex('pilot') + '.json');
    await assert.rejects(exec.backupJournal(queue), /protected/);
    assert.ok(!fs.existsSync(path.dirname(queue)));
  } finally { exec.close(); }
});

test('backup protects live files and preserves previous copy on rename failure', async () => {
  await withEnv(async e => {
    prepared(e, 'backup');
    for (const p of [e.dbPath, e.witness, e.dbPath + '-wal', e.dbPath + '-shm']) await assert.rejects(e.exec.backupJournal(p), /protected/);
    const dest = path.join(e.root, 'snapshot.db');
    const { path: _, ...meta } = await e.exec.backupJournal(dest);
    assert.deepEqual(meta, JSON.parse(fs.readFileSync(e.witness, 'utf8')));
    const bytes = fs.readFileSync(dest);
    const junction = path.join(e.root, 'backup-junction');
    fs.symlinkSync(path.dirname(e.dbPath), junction, process.platform === 'win32' ? 'junction' : 'dir');
    await assert.rejects(e.exec.backupJournal(path.join(junction, 'backup.db')), /unsafe/);
    const alias = dest + '.link';
    fs.linkSync(dest, alias);
    await assert.rejects(e.exec.backupJournal(alias), /unsafe/);
    fs.unlinkSync(alias);
    prepared(e, 'backup2');
    const rename = fsDefault.renameSync;
    try {
      fsDefault.renameSync = () => { throw new Error('rename failed'); };
      syncBuiltinESMExports();
      await assert.rejects(e.exec.backupJournal(dest), /rename failed/);
    } finally { fsDefault.renameSync = rename; syncBuiltinESMExports(); }
    assert.deepEqual(fs.readFileSync(dest), bytes);
    assert.ok(!fs.readdirSync(e.root).some(p => p.includes('.tmp.')));
  });
});

test('space-separated reporter stripped and trusted policy minimum enforced', async () => {
  await withEnv(async e => {
    const r = await e.exec.applyLocalCandidate(prepared(e, 'spaced').req);
    assert.ok(r.ok);
    const args = { suiteId: 'spaced', candidateDir: r.receipt.workspacePath, candidateSha: r.receipt.candidateSha, patchHash: r.receipt.patchHash };
    assert.ok((await e.exec.runCandidateTests(args)).complete);
    assert.equal((await e.exec.runCandidateTests({ ...args, policyRequiredTests: ['missing'] })).complete, false);
    await assert.rejects(e.exec.runCandidateTests({ ...args, policySuiteConfigHash: 'f'.repeat(64) }), /config hash/);
  });
});

test('a patch modifying the trusted test entrypoint cannot run', async () => {
  await withEnv(async e => {
    const scratch = path.join(e.root, 'scratch');
    w(path.join(scratch, 'test/csv.test.mjs'), CSV_TEST + '\n// changed\n');
    const req = request(e, 'runner', { patch: g(scratch, 'diff'), policy: { allow: ['src', 'test'] } });
    req.proposal.allowedPaths = req.policy.allow;
    req.digest = computeProposalDigest(req.proposal);
    approve(e.exec, req, 'runner');
    const r = await e.exec.applyLocalCandidate(req);
    assert.ok(r.ok, JSON.stringify(r));
    await assert.rejects(e.exec.runCandidateTests({ suiteId: 'csv', candidateDir: r.receipt.workspacePath, candidateSha: r.receipt.candidateSha, patchHash: r.receipt.patchHash }), /entrypoint/);
  });
});

for (const mode of ['timeout', 'truncated']) test(`Git ${mode} kills the process tree and rejects partial stdout`, async () => {
  await withEnv(async e => {
    const originalSpawn = childProcess.spawn;
    const originalTimer = globalThis.setTimeout;
    const pidFile = path.join(e.root, 'descendant.pid');
    const script = `
      const child = require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(()=>{}, 15000)'], {stdio:'ignore', windowsHide:true});
      require('node:fs').writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
      process.stdout.write('partial');
      setTimeout(()=>{}, 15000);
    `;
    try {
      globalThis.setTimeout = ((fn: () => void, ms: number, ...args: any[]) => originalTimer(fn, ms === 60000 ? 1500 : ms, ...args)) as typeof setTimeout;
      childProcess.spawn = ((command: string, args: string[], opts: any) => {
        assert.equal(command, 'git');
        assert.ok(args.includes('clone'));
        const child = originalSpawn(process.execPath, ['-e', script], opts);
        if (mode === 'truncated') child.stdout!.once('data', () => {
          const chunk = Buffer.alloc(1024 * 1024);
          for (let n = 0; n < 65; n++) child.stdout!.emit('data', chunk);
        });
        return child;
      }) as typeof originalSpawn;
      syncBuiltinESMExports();
      const result = await e.exec.applyLocalCandidate(prepared(e, mode).req);
      assert.ok(!result.ok && result.code === 'UNKNOWN_OUTCOME', JSON.stringify(result));
      assert.match(result.detail!, new RegExp(mode));
      assert.equal(count(e, 'receipts'), 0);
      const childPid = Number(fs.readFileSync(pidFile, 'utf8'));
      assert.throws(() => process.kill(childPid, 0), { code: 'ESRCH' });
    } finally {
      globalThis.setTimeout = originalTimer;
      childProcess.spawn = originalSpawn;
      syncBuiltinESMExports();
    }
  });
});

test('external source fields cannot supply or override a signed revision', async () => {
  await withEnv(async e => {
    const tag = 'manual:binding';
    const req = request(e, tag);
    for (const source of [{ sourceId: tag }, { sourceId: tag, sourceRevision: 3 }, { sourceId: 'other', sourceRevision: 4 }]) {
      req.proposal.source = source;
      req.digest = computeProposalDigest(req.proposal);
      const signedClaim = signApprovalClaim(claimFor(tag, req.digest), KEYS.privateKeyPem);
      const external = { sourceId: tag, sourceRevision: 4 };
      const invalid = { ok: false, code: 'INVALID_SOURCE_BINDING' };
      assert.deepEqual(e.exec.recordApproval({ signedClaim, proposal: req.proposal, ...external,
        publicKeyPem: KEYS.publicKeyPem, expected: req, nowMs: NOW }), invalid);
      assert.deepEqual(await e.exec.applyLocalCandidate({ ...req, ...external }), invalid);
    }
    assert.equal(count(e, 'approvals'), 0);
  });
});

test('source binding rejects missing, stale and competing revisions without revoking current approval', async () => {
  await withEnv(async e => {
    const make = (tag: string, source: unknown) => {
      const req = request(e, tag);
      req.proposal.source = source;
      req.digest = computeProposalDigest(req.proposal);
      const signedClaim = signApprovalClaim(claimFor(tag, req.digest), KEYS.privateKeyPem);
      return { req, record: (supersedeSameRevision = false) => e.exec.recordApproval({
        signedClaim, proposal: req.proposal, publicKeyPem: KEYS.publicKeyPem, expected: req, nowMs: NOW, supersedeSameRevision,
      }) };
    };
    for (const source of [null, {}, { sourceId: ' ', sourceRevision: 1 }, { sourceId: 'issue', sourceRevision: 0 }, { sourceId: 'issue' }]) {
      const invalid = make('bad-source', source);
      assert.deepEqual(invalid.record(), { ok: false, code: 'INVALID_SOURCE_BINDING' });
      assert.deepEqual(await e.exec.applyLocalCandidate(invalid.req), { ok: false, code: 'INVALID_SOURCE_BINDING' });
    }
    const binding = { sourceId: 'issue', sourceRevision: 2 };
    const current = make('current', binding);
    assert.ok(current.record().ok);
    assert.deepEqual(make('stale', { ...binding, sourceRevision: 1 }).record(true), { ok: false, code: 'STALE_SOURCE_REVISION' });
    const competing = make('competing', binding);
    assert.deepEqual(competing.record(), { ok: false, code: 'COMPETING_REVISION_PROPOSAL' });
    assert.equal(count(e, 'approvals'), 1);
    assert.equal(count(e, 'revocations'), 0);
    assert.ok((await e.exec.applyLocalCandidate(current.req)).ok);
    assert.ok(competing.record(true).ok);
    assert.equal(count(e, 'revocations'), 1);
  });
});

test('finalization detects hidden tracked changes and ignored files without changing the real index', async () => {
  await withEnv(async e => {
    w(path.join(e.target, '.gitignore'), 'ignored.tmp\n');
    g(e.target, 'add', '.gitignore');
    g(e.target, 'commit', '-m', 'ignore temporary output');
    e.baseSha = g(e.target, 'rev-parse', 'HEAD').trim();
    const { req } = prepared(e, 'hidden');
    const result = await e.exec.applyLocalCandidate(req);
    assert.ok(result.ok, JSON.stringify(result));
    const { workspacePath: ws, intentId } = result.receipt;
    const params = { intentId, expectedDigest: req.digest, targetRepo: e.target, expectedBaseSha: e.baseSha, proposal: req.proposal };
    const guard = () => e.exec.verifyFinalizationGuard(params);
    assert.ok(guard().ok);
    for (const extra of [{ sourceRevision: 4 }, { sourceId: 'other' },
      { proposal: { ...req.proposal, source: { sourceId: 'hidden' } }, sourceRevision: 1 }]) {
      const rejected = e.exec.verifyFinalizationGuard({ ...params, ...extra });
      assert.ok(!rejected.ok && rejected.code === 'INVALID_SOURCE_BINDING');
    }
    const stale = () => {
      assert.equal(g(ws, 'status', '--porcelain'), '');
      const index = path.join(ws, '.git', 'index');
      const before = fs.readFileSync(index);
      const check = guard();
      assert.ok(!check.ok && check.code === 'CANDIDATE_STALE');
      assert.deepEqual(fs.readFileSync(index), before);
    };
    const file = 'src/csv.mjs';
    const original = fs.readFileSync(path.join(ws, file), 'utf8');
    for (const flag of ['assume-unchanged', 'skip-worktree']) {
      w(path.join(ws, file), original + '// hidden change\n');
      const blob = g(ws, 'hash-object', file).trim();
      g(ws, 'update-index', '--' + flag, file);
      stale();
      w(path.join(ws, file), original);
      g(ws, 'update-index', '--no-' + flag, file);
      assert.throws(() => g(ws, 'cat-file', '-e', blob), { status: 1 });
      assert.ok(guard().ok);
    }
    w(path.join(ws, 'ignored.tmp'), 'hidden');
    stale();
  });
});

test('finalization rechecks receipt tree, binary diff, cleanliness and detached HEAD', async () => {
  await withEnv(async e => {
    const { req } = prepared(e, 'stale-candidate');
    const result = await e.exec.applyLocalCandidate(req);
    assert.ok(result.ok);
    const { workspacePath: ws, candidateSha, intentId, treeSha, diffSha256 } = result.receipt;
    assert.equal(treeSha, g(ws, 'rev-parse', 'HEAD^{tree}').trim());
    assert.equal(diffSha256, sha256Hex(g(ws, 'diff', '--binary', e.baseSha + '..' + candidateSha)));
    const guard = () => e.exec.verifyFinalizationGuard({ intentId, expectedDigest: req.digest, targetRepo: e.target, expectedBaseSha: e.baseSha });
    assert.ok(guard().ok);
    w(path.join(ws, 'dirty'), 'dirty');
    const dirty = guard();
    assert.ok(!dirty.ok && dirty.code === 'CANDIDATE_STALE');
    fs.unlinkSync(path.join(ws, 'dirty'));
    g(ws, 'checkout', '--detach', e.baseSha);
    const moved = guard();
    assert.ok(!moved.ok && moved.code === 'CANDIDATE_STALE');
  });
});

test('restore freezes on partial or older witnesses and refuses existing or linked destinations', async () => {
  await withEnv(async e => {
    const { approvalId } = prepared(e, 'partial');
    e.exec.revokeApproval({ approvalId, actor: 'owner', reason: 'revoked', nowMs: NOW });
    const snap = await e.exec.backupJournal(path.join(e.root, 'backup.db'));
    const restoreDir = path.join(e.root, 'restore');
    const opts = { snapshotPath: snap.path, restoreDir, witnessSeq: snap.checkpointSeq, witnessAuditHeadHash: snap.auditHeadHash };
    const ahead = verifyAndRestoreJournal({ ...opts, restoreDir: restoreDir + '-ahead', witnessSeq: snap.checkpointSeq - 1, witnessStateCommitmentHash: snap.stateCommitmentHash });
    assert.ok(ahead.writesFrozen && ahead.witnessMismatch);
    const db = new DatabaseSync(snap.path);
    db.exec('DELETE FROM revocations');
    db.close();
    const restored = verifyAndRestoreJournal(opts);
    assert.ok(restored.writesFrozen && !restored.witnessComplete);
    const frozen = new DatabaseSync(restored.dbPath, { readOnly: true });
    assert.equal(frozen.prepare("SELECT value FROM journal_meta WHERE key='writes_frozen'").get()?.value, '1');
    frozen.close();
    const bytes = fs.readFileSync(restored.dbPath);
    assert.throws(() => verifyAndRestoreJournal(opts), /RESTORE_TARGET_EXISTS/);
    assert.deepEqual(fs.readFileSync(restored.dbPath), bytes);
    const link = path.join(e.root, 'junction');
    fs.symlinkSync(restoreDir, link, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => verifyAndRestoreJournal({ ...opts, restoreDir: path.join(link, 'child') }), /unsafe/);
    assert.ok(!fs.existsSync(path.join(restoreDir, 'child')));
  });
});

test('key readers reject hardlinks and wrong PEM types, backups protect keys and state', async () => {
  await withEnv(async e => {
    const state = path.dirname(e.dbPath);
    const priv = path.join(state, 'keys', DEFAULT_OWNER_KEY_FILES.priv);
    const pub = path.join(state, 'keys', DEFAULT_OWNER_KEY_FILES.pub);
    w(priv, KEYS.privateKeyPem);
    fs.linkSync(priv, pub);
    assert.throws(() => readOwnerPublicKeySafe(pub, state), /hardlink/);
    assert.throws(() => readOwnerPrivateKeySafe(priv, state), /hardlink/);
    fs.unlinkSync(pub);
    w(pub, KEYS.publicKeyPem);
    assert.equal(readOwnerPublicKeySafe(pub, state), KEYS.publicKeyPem);
    assert.equal(readOwnerPrivateKeySafe(priv, state), KEYS.privateKeyPem);
    assert.throws(() => readOwnerPublicKeySafe(priv, state));
    assert.throws(() => readOwnerPrivateKeySafe(pub, state));
    w(path.join(state, 'config'), 'keep');
    for (const name of ['keys/other', 'config', 'VERSION.json', 'witness.json', 'executor.sqlite-wal', 'journal.db.tmp', 'backups/key.pem'])
      await assert.rejects(e.exec.backupJournal(path.join(state, name)), /protected/);
    await assert.rejects(e.exec.backupJournal(priv), /protected/);
    assert.equal(fs.readFileSync(priv, 'utf8'), KEYS.privateKeyPem);
  });
});

test('journal migration adds missing commitment columns and preserves the authenticated checkpoint', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'executor-migrate-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const opts = { dbPath: path.join(root, 'journal.db'), workRoot: path.join(root, 'work'), publicKeyPem: KEYS.publicKeyPem };
  new TrustedExecutor(opts).close();
  const db = new DatabaseSync(opts.dbPath);
  db.exec('ALTER TABLE receipts DROP COLUMN tree_sha; ALTER TABLE receipts DROP COLUMN diff_sha256; ALTER TABLE source_revisions DROP COLUMN latest_revision; ALTER TABLE approval_context DROP COLUMN source_revision');
  db.close();
  const migrated = new TrustedExecutor(opts);
  try {
    assert.equal(migrated.writesFrozen(), false);
    assert.equal(migrated.checkpointSeq(), 0);
    assert.deepEqual(migrated.query('SELECT tree_sha, diff_sha256 FROM receipts'), []);
    const claim = claimFor('legacy', '1'.repeat(64));
    const args = { signedClaim: signApprovalClaim(claim, KEYS.privateKeyPem), publicKeyPem: KEYS.publicKeyPem, expected: claim, nowMs: NOW, projectId: 'project' };
    assert.deepEqual(migrated.recordApproval(args), { ok: false, code: 'INVALID_SOURCE_BINDING' });
    assert.ok(migrated.recordApproval({ ...args, sourceId: 'legacy' }).ok);
    assert.equal(migrated.query('SELECT latest_revision FROM source_revisions')[0].latest_revision, 1);
  } finally { migrated.close(); }
});
