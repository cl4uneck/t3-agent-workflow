import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as net from 'node:net';
import { execFileSync, spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts';
import { verifyAuditChain } from '../engine/audit.ts';
import { SimulatedCrash, TrustedExecutor, signFencingProof, verifyAndRestoreJournal } from '../engine/executor.ts';
import { ingestSnapshot, snapshotFromGitHubItem } from '../engine/ingestion.ts';
import { checkDuplicate } from '../engine/dedup.ts';
import { scorePriority } from '../engine/scoring.ts';
import { resolveDependencies } from '../engine/dependencies.ts';
import { routeIssue } from '../engine/routing.ts';
import { BudgetLedger } from '../engine/budget.ts';
import { verifyTestSuiteReport, verifyIndependentReviewReport, evaluateReadiness } from '../engine/review.ts';
import { initialState, transition } from '../engine/state-machine.ts';
import { computeProposalDigest, sha256Hex } from '../engine/canonical.ts';
import { createT3Cli, resolveT3Launcher } from '../engine/t3-cli.ts';

const gitEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_AUTHOR_NAME: 'm6-test', GIT_AUTHOR_EMAIL: 'm6@example.invalid', GIT_COMMITTER_NAME: 'm6-test', GIT_COMMITTER_EMAIL: 'm6@example.invalid', GIT_TERMINAL_PROMPT: '0' };
function git(cwd: string, ...args: string[]): string { return execFileSync('git', ['-c', 'core.autocrlf=false', ...args], { cwd, env: gitEnv, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }); }
function put(file: string, value: string): void { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, value); }
function treeHash(root: string): string {
  const hash = createHash('sha256');
  const walk = (dir: string) => { for (const name of fs.readdirSync(dir).sort()) { const full = path.join(dir, name); const st = fs.lstatSync(full); hash.update(path.relative(root, full) + '\0'); if (st.isDirectory()) walk(full); else hash.update(fs.readFileSync(full)); } };
  walk(root); return hash.digest('hex');
}

const now = 1_800_000_000_000;
const keys = createApprovalKeyPair();
function approve(ex: TrustedExecutor, id: string) {
  const claim = { schemaVersion: 1 as const, approvalId: `approval-${id}`, runId: `run-${id}`, digest: 'a'.repeat(64), nonce: `nonce-${id}`, action: 'apply_local_patch', issuedAt: now - 1, expiresAt: now + 1000, ownerSubject: 'owner', keyId: keys.keyId };
  // A2-03: every approval must carry a canonical source binding so it can be
  // matched to the trusted journal's source_revisions/approval_context rows.
  return ex.recordApproval({ signedClaim: signApprovalClaim(claim, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem, expected: { runId: claim.runId, digest: claim.digest, nonce: claim.nonce, action: claim.action }, nowMs: now, projectId: `m6-backup-${id}`, sourceId: `manual:m6-backup-${id}` });
}

test('backup recovery rejects rollback and corruption while preserving unknown workspaces', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm6-'));
  const witness = path.join(root, 'witness.json');
  const workRoot = path.join(root, 'Чистая Установка Т3 Пробелы', 'work');
  const unknown = path.join(workRoot, 'unknown-candidate');
  fs.mkdirSync(unknown, { recursive: true });
  fs.writeFileSync(path.join(unknown, 'owner-data.txt'), 'preserve me');
  const opened: TrustedExecutor[] = [];
  const open = (dbPath: string, witnessPath = witness) => {
    const ex = new TrustedExecutor({ dbPath, publicKeyPem: keys.publicKeyPem, workRoot, witnessPath });
    opened.push(ex); return ex;
  };
  try {
    const live = open(path.join(root, 'live', 'journal.db'));
    assert.equal(approve(live, 'one').ok, true);
    const old = await live.backupJournal(path.join(root, 'snapshots', 'old.db'));
    assert.equal(approve(live, 'two').ok, true);
    const fresh = await live.backupJournal(path.join(root, 'snapshots', 'fresh.db'));
    const checkpoint = JSON.parse(fs.readFileSync(witness, 'utf8'));
    const entries = live.auditEntries();
    assert.deepEqual(verifyAuditChain(entries, { expectedLastSeq: entries.length - 1, expectedLastHash: checkpoint.auditHeadHash }), { ok: true });
    // Bind the restore to the FULL witness triple from witness.json: the restore only counts as
    // non-rolled-back when seq, audit head AND the canonical state commitment hash all match.
    const restoreBinding = { witnessSeq: checkpoint.checkpointSeq, witnessAuditHeadHash: checkpoint.auditHeadHash, witnessStateCommitmentHash: checkpoint.stateCommitmentHash };
    const restored = verifyAndRestoreJournal({ snapshotPath: fresh.path, restoreDir: path.join(root, 'restore-fresh'), ...restoreBinding });
    assert.equal(restored.integrity, 'ok');
    assert.equal(restored.auditChainOk, true);
    assert.equal(restored.writesFrozen, false);
    const restoredLive = open(restored.dbPath);
    assert.equal(restoredLive.writesFrozen(), false);
    assert.equal(Number(restoredLive.query('SELECT COUNT(*) AS count FROM approvals')[0].count), 2);
    const rolledBack = verifyAndRestoreJournal({ snapshotPath: old.path, restoreDir: path.join(root, 'restore-old'), ...restoreBinding });
    assert.equal(rolledBack.rollbackDetected, true);
    assert.equal(rolledBack.writesFrozen, true);
    const frozen = open(rolledBack.dbPath, path.join(root, 'old-witness.json'));
    assert.deepEqual(approve(frozen, 'three'), { ok: false, code: 'WRITES_FROZEN' });
    const corruptPath = path.join(root, 'corrupt.db');
    fs.copyFileSync(fresh.path, corruptPath);
    const corrupt = new DatabaseSync(corruptPath);
    corrupt.exec("UPDATE audit_log SET event = 'tampered' WHERE seq = 0");
    corrupt.close();
    const bad = verifyAndRestoreJournal({ snapshotPath: corruptPath, restoreDir: path.join(root, 'restore-corrupt'), ...restoreBinding });
    assert.equal(bad.auditChainOk, false);
    assert.equal(bad.writesFrozen, true);
    assert.equal(fs.readFileSync(path.join(unknown, 'owner-data.txt'), 'utf8'), 'preserve me');
  } finally {
    for (const ex of opened) ex.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
});

test('Чистая Установка Т3 Пробелы: copied Windows Unicode install executes through readiness without touching target or origin', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm6-install-'));
  const app = path.join(root, 'Чистая Установка Т3 Пробелы', 'app');
  const targetRoot = path.join(root, 'Отдельный Чистый Репозиторий');
  const target = path.join(targetRoot, 'target repo');
  const origin = path.join(targetRoot, 'origin.git');
  const opened: InstanceType<typeof TrustedExecutor>[] = [];
  try {
    fs.mkdirSync(app, { recursive: true });
    for (const item of ['triage.ts', 'engine', 'isolation', 'paths', 'examples/csv-first-row']) fs.cpSync(path.join(process.cwd(), item), path.join(app, item), { recursive: true });
    const configUrl = pathToFileURL(path.join(app, 'triage.ts')).href;
    const copiedExecutorUrl = pathToFileURL(path.join(app, 'engine', 'executor.ts')).href;
    const [{ loadAndValidateConfig }, copiedExecutor] = await Promise.all([import(configUrl), import(copiedExecutorUrl)]);
    assert.equal(loadAndValidateConfig((await import(configUrl)).default).project, 'pilot');
    assert.equal(typeof copiedExecutor.TrustedExecutor, 'function');
    fs.mkdirSync(targetRoot, { recursive: true });
    git(targetRoot, 'init', '--bare', '-b', 'main', origin);
    git(targetRoot, 'init', '-b', 'main', target);
    fs.cpSync(path.join(app, 'examples/csv-first-row/repo'), target, { recursive: true });
    git(target, 'add', '-A'); git(target, 'commit', '-m', 'clean base');
    git(target, 'remote', 'add', 'origin', origin); git(target, 'push', 'origin', 'main');
    const before = { target: treeHash(target), origin: treeHash(origin) };
    const baseSha = git(target, 'rev-parse', 'HEAD').trim();
    const patch = fs.readFileSync(path.join(app, 'examples/csv-first-row/expected-fix.patch'), 'utf8');
    const suite = { csv: { command: 'node', args: ['--test', 'tests/csv.test.ts'], entrypoint: 'tests/csv.test.ts', timeoutMs: 60_000, maxOutputBytes: 1_000_000, requiredTests: ['headered input skips only its header and retains data rows', 'headerless input keeps its first row', 'UTF-8 BOM is removed without changing the first row'] } };
    const dbPath = path.join(root, 'state', 'journal.db');
    const workRoot = path.join(root, 'state', 'candidate-work');
    const witnessPath = path.join(root, 'state', 'witness.json');
    const ex = new copiedExecutor.TrustedExecutor({ dbPath, publicKeyPem: keys.publicKeyPem, workRoot, witnessPath, testSuites: suite, clock: () => now }); opened.push(ex);
    const proposal = { schemaVersion: 1 as const, project: 'csv-importer', source: { sourceId: 'manual:m6-csv-1', sourceRevision: 1 }, revision: '1', baseSha, goal: 'preserve CSV first row and BOM semantics', revisionId: 'm6-csv-1', allowedActions: ['apply_local_patch'], allowedPaths: ['src'], requiredTests: ['node --test tests/csv.test.ts'], policy: {}, limits: { maxFiles: 1, maxBytes: 10000, maxLines: 100 }, expiresAt: '2100-01-01T00:00:00Z' };
    const digest = computeProposalDigest(proposal);
    const req = { projectId: 'csv-importer', runId: 'm6-clean-run', digest, nonce: 'm6-clean-nonce', action: 'apply_local_patch', revisionId: proposal.revisionId, targetRepo: target, baseSha, patch, policy: { allow: ['src'], maxFiles: 1, maxBytes: 10000, maxLines: 100 }, proposal, nowMs: now };
    const claim = { schemaVersion: 1 as const, approvalId: 'm6-clean-owner-approval', runId: req.runId, digest, nonce: req.nonce, action: req.action, issuedAt: now - 1, expiresAt: now + 60_000, ownerSubject: 'owner', keyId: keys.keyId };
    assert.equal(ex.recordApproval({ signedClaim: signApprovalClaim(claim, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem, expected: { runId: req.runId, digest, nonce: req.nonce, action: req.action }, nowMs: now, proposal: req.proposal, projectId: req.projectId }).ok, true);
    const applied = await ex.applyLocalCandidate(req);
    assert.equal(applied.ok, true, JSON.stringify(applied));
    if (!applied.ok) return;
    const report = await ex.runCandidateTests({ suiteId: 'csv', candidateDir: applied.receipt.workspacePath, candidateSha: applied.receipt.candidateSha, patchHash: applied.receipt.patchHash });
    assert.equal(report.complete, true, JSON.stringify(report));
    const binding = { digest, patchHash: applied.receipt.patchHash, candidateSha: applied.receipt.candidateSha, generation: 1 as const };
    const trustedCollector = { trustedExecutor: true, collectedBy: 'copied-trusted-executor' };
    const testResult = verifyTestSuiteReport({ ...binding, suiteId: 'csv', runnerToolSha256: report.runnerToolSha256, exitCode: report.exitCode ?? 1, complete: report.complete, total: report.total, passed: report.passed, failed: report.failed, skipped: report.skipped, executedTests: report.executedTests.map(name => ({ name, status: 'pass' })) }, { ...binding, suiteId: 'csv', runnerToolSha256: report.runnerToolSha256, requiredTests: suite.csv.requiredTests }, trustedCollector);
    const reviewResult = verifyIndependentReviewReport({ ...binding, auditId: 'm6-independent-review', reviewerId: 'independent-reviewer', reviewerModelFamily: 'other-family', verdict: 'clean', findings: [], evidenceSummary: 'Reviewed candidate diff, path scope, and passing test report.' }, { ...binding, auditId: 'm6-independent-review', authorId: 'implementer', authorModelFamily: 'author-family', requireCrossFamily: true }, trustedCollector);
    assert.equal(testResult.accepted, true, testResult.reasons.join(',')); assert.equal(reviewResult.accepted, true, reviewResult.reasons.join(','));
    const readiness = evaluateReadiness({ phase: 'ACTIVE', intent: 'done', starts: 1, writes: 1, patch: binding.patchHash, sha: binding.candidateSha }, digest, [testResult.event!, reviewResult.event!]);
    assert.equal(readiness.phase, 'READY');
    assert.deepEqual({ target: treeHash(target), origin: treeHash(origin) }, before);
    assert.equal(git(target, 'status', '--porcelain').trim(), '');
    assert.equal(ex.lockHolder('csv-importer'), null);
    assert.equal(ex.verifyAudit(), true);
  } finally {
    for (const ex of opened) { try { ex.close(); } catch { /* close each created DB */ } }
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
});

test('24-hour virtual-clock soak: duplicate and stale deliveries, restarts, budget settlements, and fenced recovery metrics', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm6-soak-'));
  const checkpointPath = path.join(root, 'external-witness.json');
  let clock = 1_800_000_000_000;
  let seq = 0;
  const ledger = new BudgetLedger({ maxCalls: 200, maxCostUsd: 100 }, { now: () => clock, uuid: () => `reservation-${++seq}` });
  const records = new Map<string, ReturnType<typeof ingestSnapshot>['record']>();
  const waits: number[] = [];
  const deliveries: Array<{ id: string; snapshot: ReturnType<typeof snapshotFromGitHubItem>; issueId: string }> = [];
  let duplicates = 0;
  let ex: TrustedExecutor | undefined;
  const witness = path.join(root, 'witness.json');
  const dbPath = path.join(root, 'journal.db');
  const workRoot = path.join(root, 'work');
  const open = () => { ex = new TrustedExecutor({ dbPath, publicKeyPem: keys.publicKeyPem, workRoot, witnessPath: witness, clock: () => clock }); };
  try {
    const target = path.join(root, 'target');
    git(root, 'init', '-b', 'main', target);
    fs.mkdirSync(path.join(target, 'src'), { recursive: true });
    fs.writeFileSync(path.join(target, 'src', 'value.txt'), 'before\n');
    git(target, 'add', '-A'); git(target, 'commit', '-m', 'base');
    const baseSha = git(target, 'rev-parse', 'HEAD').trim();
    fs.writeFileSync(path.join(target, 'src', 'value.txt'), 'after\n');
    const patch = git(target, 'diff');
    git(target, 'checkout', '--', 'src/value.txt');
    open();
    for (let i = 0; i < 96; i++) {
      clock = 1_800_000_000_000 + Math.floor(i * 24 * 60 * 60_000 / 96);
      const id = `task-${String(i).padStart(3, '0')}`;
      const item = { number: i, title: `Task ${i} resolves service dependency safely`, body: `Dependency chain batch ${Math.floor(i / 8)} processing records ${i} with a deterministic outcome`, state: 'open', labels: ['soak'], updated_at: new Date(clock).toISOString() };
      const snapshot = snapshotFromGitHubItem(item);
      const ingested = ingestSnapshot(records.get(id), snapshot, { sourceId: id, kind: 'github', host: 'example.invalid', repoId: 'soak', issueId: String(i), now: new Date(clock).toISOString() });
      records.set(id, ingested.record);
      deliveries.push({ id, snapshot, issueId: String(i) });
      const stale = { ...snapshot, title: `${snapshot.title} stale`, updatedAt: new Date(clock - 10_000).toISOString() };
      const staleResult = ingestSnapshot(records.get(id), stale, { sourceId: id, kind: 'github', host: 'example.invalid', repoId: 'soak', issueId: String(i), now: new Date(clock).toISOString() });
      assert.equal(staleResult.staleEvent, true);
      assert.equal(checkDuplicate({ sourceId: id, title: snapshot.title, body: snapshot.body }, { sourceId: id, title: snapshot.title, body: snapshot.body }).relation, 'exact_duplicate');
      const score = scorePriority({ sourceId: id, createdAt: snapshot.updatedAt, impact: { value: 2, evidence: 'synthetic impact' }, urgency: { value: 1, evidence: 'synthetic deadline' }, confidence: { value: 3, evidence: 'fixture confidence' }, effort: { value: 1, evidence: 'bounded change' } });
      assert.equal(score.status, 'scored');
      const parentId = `task-${String(Math.max(0, i - 1)).padStart(3, '0')}`;
      const deps = resolveDependencies([{ id: parentId }, { id, dependsOn: i % 8 ? [{ dependencyId: parentId, condition: 'completed_note' as const }] : [] }], { completed: new Set([parentId]), baseShas: new Set() });
      assert.ok(deps.runnable.includes(id));
      assert.equal(routeIssue({ sourceId: id, state: 'open', score: score.status === 'scored' ? score.score : null, needsData: false, risk: 1, hasWritePermission: true, blockedByDependencies: false }, { fixScoreMin: 8, researchScoreMin: 4, maxRisk: 2, allowFixWithoutOwner: false, weeklyReview: { enabled: false } }).route, 'local_fix_proposal');
      const budgetStart = performance.now();
      const reserve = ledger.reserve(id, 'soak', { id: 'synthetic', paid: false }, 'call', { estimatedCostUsd: 0 });
      assert.equal(reserve.ok, true);
      if (reserve.ok) assert.ok(ledger.settle(reserve.reservationId, { costUsd: i % 11 === 0 ? 'unknown' : 0, elapsedMs: performance.now() - budgetStart }));
      const proof = { schemaVersion: 1 as const, approvalId: `soak-approval-${i}`, runId: id, digest: sha256Hex(id), nonce: `soak-nonce-${i}`, action: 'observe_only', issuedAt: clock - 1, expiresAt: clock + 60_000, ownerSubject: 'soak-owner', keyId: keys.keyId };
      assert.equal(ex!.recordApproval({ signedClaim: signApprovalClaim(proof, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem, expected: { runId: id, digest: proof.digest, nonce: proof.nonce, action: proof.action }, nowMs: clock, metadata: { projectId: id, sourceId: `manual:${id}` } }).ok, true);
      if ([10, 25, 40, 55, 70, 85].includes(i)) {
        const projectId = `soak-project-${i}`;
        const revisionId = `revision-${i}`;
        const proposal = { schemaVersion: 1 as const, project: projectId, source: { sourceId: `manual:${projectId}`, sourceRevision: 1 }, revision: String(i), baseSha, goal: 'fix value', revisionId, allowedActions: ['apply_local_patch'], allowedPaths: ['src'], requiredTests: [], policy: {}, limits: {}, expiresAt: '2100-01-01T00:00:00Z' };
        const req = { projectId, runId: `apply-${i}`, digest: computeProposalDigest(proposal), nonce: `apply-nonce-${i}`, action: 'apply_local_patch', revisionId, targetRepo: target, baseSha, patch, policy: { allow: ['src'] }, proposal, nowMs: clock };
        const claim = { schemaVersion: 1 as const, approvalId: `apply-approval-${i}`, runId: req.runId, digest: req.digest, nonce: req.nonce, action: req.action, issuedAt: clock - 1, expiresAt: clock + 60_000, ownerSubject: 'owner', keyId: keys.keyId };
        assert.equal(ex!.recordApproval({ signedClaim: signApprovalClaim(claim, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem, expected: { runId: req.runId, digest: req.digest, nonce: req.nonce, action: req.action }, nowMs: clock, proposal: req.proposal, projectId: req.projectId }).ok, true);
        const started = performance.now();
        const stage = ({ 25: 'after_reserve', 55: 'after_write', 85: 'before_receipt' } as Record<number, string>)[i];
        if (stage) {
          await assert.rejects(ex!.applyLocalCandidate(req, { faultHook: s => { if (s === stage) throw new SimulatedCrash(stage); } }), SimulatedCrash);
          const intent = ex!.query('SELECT intent_id FROM intents WHERE run_id = ?', [req.runId])[0];
          ex!.close(); ex = undefined; open();
          const intentId = String(intent.intent_id);
          const intentRow = ex!.getIntent(intentId);
          assert.ok(intentRow, `fenced reconciliation requires intent ${intentId} to still exist`);
          // reconcileIntent demands an Ed25519-signed FenceProof: claim.workspaceId must equal the
          // FULL reserved intent.workspace_path, projectId must match the intent, and the evidence
          // hash must be a non-zero 64-hex digest with stoppedAt no earlier than the intent.
          const fenceClaim = { schemaVersion: 1 as const, intentId, projectId: intentRow.project_id, workspaceId: intentRow.workspace_path, writerStopped: true as const, workspaceAccessRevoked: true as const, fenceEvidenceHash: sha256Hex(stage), fencedBy: 'owner', stoppedAt: clock };
          const rec = await ex!.reconcileIntent({ intentId, fenceProof: signFencingProof(fenceClaim, keys.privateKeyPem), actor: 'owner', nowMs: clock });
          assert.equal(rec.ok, true, JSON.stringify(rec));
        } else {
          const applied = await ex!.applyLocalCandidate(req);
          assert.equal(applied.ok, true, JSON.stringify(applied));
          const replay = await ex!.applyLocalCandidate(req);
          assert.ok(replay.ok && replay.replayed, JSON.stringify(replay));
        }
        waits.push(performance.now() - started);
      }
      if (i === 30 || i === 62) { ex!.close(); ex = undefined; open(); }
      if (i === 80) { const expired = { schemaVersion: 1 as const, approvalId: 'expired-soak', runId: 'expired-run', digest: 'b'.repeat(64), nonce: 'expired-nonce', action: 'apply_local_patch', issuedAt: clock - 2000, expiresAt: clock - 1000, ownerSubject: 'owner', keyId: keys.keyId }; assert.equal(ex!.recordApproval({ signedClaim: signApprovalClaim(expired, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem, expected: { runId: expired.runId, digest: expired.digest, nonce: expired.nonce, action: expired.action }, nowMs: clock, metadata: { projectId: 'expired-soak', sourceId: 'manual:expired-soak' } }).ok, false); }
      assert.equal(records.size, i + 1);
    }
    for (let i = 0; i < deliveries.length; i++) {
      const { id, snapshot, issueId } = deliveries[(i * 37) % deliveries.length]!;
      const duplicate = ingestSnapshot(records.get(id), snapshot, { sourceId: id, kind: 'github', host: 'example.invalid', repoId: 'soak', issueId, now: new Date(clock).toISOString() });
      if (!duplicate.changed) duplicates++;
    }
    assert.equal(duplicates, 96);
    ex!.close(); ex = undefined; open();
    assert.equal(ex!.verifyAudit(), true);
    const audit = ex!.auditEntries();
    const external = JSON.parse(fs.readFileSync(witness, 'utf8')) as { checkpointSeq: number; auditHeadHash: string };
    fs.writeFileSync(checkpointPath, JSON.stringify(external));
    assert.deepEqual(verifyAuditChain(audit, { expectedLastSeq: audit.length - 1, expectedLastHash: JSON.parse(fs.readFileSync(checkpointPath, 'utf8')).auditHeadHash }), { ok: true });
    const sorted = [...waits].sort((a, b) => a - b);
    const locksAcquired = Number(ex!.query("SELECT COUNT(*) AS count FROM audit_log WHERE event = 'intent.reserved'")[0].count);
    const locksReleased = locksAcquired - Number(ex!.query('SELECT COUNT(*) AS count FROM project_locks')[0].count);
    const manualInterventions = Number(ex!.query('SELECT COUNT(*) AS count FROM reconciliations')[0].count);
    const duplicateApplies = Number(ex!.query('SELECT COUNT(*) AS count FROM (SELECT digest, action FROM receipts GROUP BY digest, action HAVING COUNT(*) > 1)')[0].count);
    const totals = ledger.totals('soak');
    const budgetViolations = Number(totals.calls > 200 || (typeof totals.spentCostUsd === 'number' && totals.spentCostUsd > 100));
    const mid = Math.floor(sorted.length / 2);
    const metrics = { uniqueIdentities: records.size, lostTasks: 96 - records.size, duplicateApplies, budgetViolations, medianWaitMs: (sorted[mid - 1]! + sorted[mid]!) / 2, p95WaitMs: sorted[Math.ceil(sorted.length * 0.95) - 1]!, locksAcquired, locksReleased, manualInterventions, auditChainOk: true };
    console.log(`M6_SOAK_METRICS ${JSON.stringify(metrics)}`);
    assert.equal(metrics.uniqueIdentities, 96); assert.equal(metrics.lostTasks, 0); assert.equal(metrics.duplicateApplies, 0); assert.equal(metrics.budgetViolations, 0);
    assert.ok(Number.isFinite(metrics.medianWaitMs) && Number.isFinite(metrics.p95WaitMs)); assert.equal(metrics.locksAcquired, 6); assert.equal(metrics.locksReleased, 5); assert.equal(Number(ex!.query('SELECT COUNT(*) AS count FROM project_locks')[0].count), 1); assert.ok(metrics.manualInterventions > 0); assert.equal(metrics.auditChainOk, true);
    assert.equal(ledger.totals('soak').calls, 96); assert.equal(ledger.totals('soak').hasUnknownCost, true);
  } finally { ex?.close(); fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }); }
});

/** Discovers the installed T3 launcher from environment variables or PATH; never hardcodes an install location. */
function discoverT3Launcher(): string | undefined {
  const candidates: string[] = [];
  for (const key of ['T3CODE_LAUNCHER_PATH', 'T3_EXECUTABLE']) if (process.env[key]) candidates.push(process.env[key] as string);
  const exts = ['.cmd', '.bat', '.exe', ''];
  for (const dir of String(process.env.PATH ?? '').split(path.delimiter).filter(Boolean)) {
    for (const ext of exts) { const p = path.join(dir, `t3${ext}`); if (fs.existsSync(p)) candidates.push(p); }
  }
  return candidates.find(c => fs.existsSync(c));
}

const ISOLATED_T3_ENV_KEYS = ['SystemRoot', 'COMSPEC', 'WINDIR', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'HOMEDRIVE', 'HOMEPATH', 'NODE_ENV'] as const;

/** Synchronous sleep for retry loops that must not yield the event loop. */
const sleepSync = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };

/** Builds a strictly allowlisted Windows environment for an isolated `t3 serve`: only generic
 *  OS variables plus the explicitly isolated T3 directories. Never inherits host T3 variables
 *  (T3CODE_DESKTOP_HOST_SCOPE, T3X_SERVER_DIR, T3CODE_SERVER_*, T3_*), which would make the
 *  spawned server attach to the already-running host instance or write into the host userdata.
 *  USERPROFILE/APPDATA/LOCALAPPDATA/HOME are redirected into fresh subdirs under the test's own
 *  isolated temp root so no host profile state (Electron caches, T3 config) can be touched. */
function isolatedT3Env(base: string, extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ISOLATED_T3_ENV_KEYS) if (process.env[key] !== undefined) env[key] = process.env[key];
  for (const profileDir of ['profile', 'home', 'appdata', 'local']) fs.mkdirSync(path.join(base, profileDir), { recursive: true });
  env.USERPROFILE = path.join(base, 'profile');
  env.HOME = path.join(base, 'home');
  env.APPDATA = path.join(base, 'appdata');
  env.LOCALAPPDATA = path.join(base, 'local');
  Object.assign(env, extra);
  for (const key of Object.keys(env)) {
    if (!Object.prototype.hasOwnProperty.call(extra, key) &&
      (/^(T3CODE_DESKTOP_HOST_SCOPE|T3X_SERVER_DIR|T3CODE_SERVER(_|$))/i.test(key) || /^T3_/i.test(key))) delete env[key];
  }
  return env;
}

/** PowerShell probe matching processes whose command line references an isolated base directory. */
function orphanProbeScript(base: string): string {
  const escaped = base.replace(/'/g, "''");
  return `$base = '${escaped}'; Get-CimInstance Win32_Process | Where-Object { $_.ProcessName -notmatch 'powershell' -and $_.CommandLine -and $_.CommandLine.Contains($base) } | ForEach-Object { $_.ProcessId }`;
}
function orphanProbe(script: string, base?: string): string {
  if (process.platform !== 'win32') {
    // POSIX: scan /proc/<pid>/cmdline for any live process that still references the isolated base.
    const hits: string[] = [];
    for (const pid of fs.readdirSync('/proc').filter(n => /^\d+$/.test(n) && Number(n) !== process.pid)) {
      try { if (fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes(base as string)) hits.push(pid); } catch { /* exited */ }
    }
    return hits.join('\n');
  }
  return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true }).trim();
}

test('T3 0.1.16+ isolated server survives a forced restart and CLI keeps isolated workflow arguments', async (t) => {
  // The T3 CLI serves through its own Electron binary; keep this live process isolated and always reap it.
  const launcher = discoverT3Launcher();
  if (!launcher) { t.skip('T3 Code 0.1.16+ launcher is not installed (set T3CODE_LAUNCHER_PATH or add t3.cmd to PATH)'); return; }
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm6-t3-'));
  const baseDir = path.join(root, 'server-data'); const t3Home = path.join(baseDir, 'userdata');
  let server: ReturnType<typeof spawn> | undefined;
  try {
    const resolved = resolveT3Launcher({ executable: launcher });
    const packageResult = execFileSync(resolved.executable, [...resolved.prefix, '--version'], { encoding: 'utf8', windowsHide: true });
    assert.match(packageResult, /\bv?0\.1\.(?:1[6-9]|[2-9]\d)\b/);
    const port = await new Promise<number>((resolve, reject) => {
      const probe = net.createServer();
      probe.once('error', reject);
      probe.listen(0, '127.0.0.1', () => {
        const address = probe.address();
        if (!address || typeof address === 'string') { probe.close(); reject(new Error('could not allocate an ephemeral port')); return; }
        probe.close(error => error ? reject(error) : resolve(address.port));
      });
    });
    fs.mkdirSync(t3Home, { recursive: true });
    fs.writeFileSync(path.join(t3Home, 'settings.json'), JSON.stringify({ workflowsEnabled: true }));
    const workflowsDir = path.join(t3Home, 'workflows'); fs.mkdirSync(workflowsDir, { recursive: true });
    const workflowFile = path.join(workflowsDir, 'm6-migration.ts');
    const writeWorkflow = (includeV2: boolean) => fs.writeFileSync(workflowFile, `
if (typeof (globalThis as any).T3 !== 'undefined') {
  const { workflow, ask } = T3;
  const Payload = Schema.Struct({});
  workflow('m6_live_migration', { version: 1, payload: Payload, asks: { pause: 'Pause for migration' } }, Effect.fn(function* () {
    const answer: any = yield* ask('pause', { title: 'Waiting for migration', choices: ['continue'], timeout: '7 days' });
    return { version: 1, answer: answer.value.choice };
  }));
  ${includeV2 ? `workflow('m6_live_migration', { version: 2, payload: Payload }, Effect.fn(function* () { return { version: 2 }; }));` : ''}
}
`);
    writeWorkflow(false);
    let invocation: { executable: string; args: string[]; env: NodeJS.ProcessEnv } | undefined;
    const cli = createT3Cli({ executable: launcher, baseDir, t3Home, runner: (i) => { invocation = i; return { status: 0 } as never; } });
    cli.invoke('workflow', 'list');
    assert.equal(invocation?.env.ELECTRON_RUN_AS_NODE, '1');
    assert.equal(invocation?.env.T3CODE_HOME, t3Home);
    assert.equal(invocation?.args.at(-2), '--base-dir');
    assert.equal(invocation?.args.at(-1), baseDir);
    const startArgs = [...resolved.prefix, 'serve', '--base-dir', baseDir, '--port', String(port), '--host', '127.0.0.1', '--no-browser'];
    // Build a strictly allowlisted environment: no host T3 variables are inherited by the
    // spawned server, so it can never attach to the host instance (T3CODE_DESKTOP_HOST_SCOPE,
    // T3X_SERVER_DIR) or write into the host userdata directory; all T3 state points inside
    // this test's own fresh isolated temp directory.
    const t3env = isolatedT3Env(root, {
      ELECTRON_RUN_AS_NODE: '1',
      T3CODE_DESKTOP_CLI_LAUNCHER: '1',
      T3CODE_HOME: t3Home,
      T3CODE_WORKFLOWS: workflowsDir,
      T3CODE_WORKFLOWS_DIR: workflowsDir,
      T3CODE_USER_DATA_DIR: t3Home,
      T3_WORKFLOW_STATE_DIR: path.join(t3Home, 'workflow-state'),
    });
    for (const key of ['T3CODE_DESKTOP_HOST_SCOPE', 'T3X_SERVER_DIR']) assert.equal(t3env[key], undefined, `host T3 variable ${key} must not leak into the isolated server environment`);
    for (const key of ['T3CODE_HOME', 'T3CODE_WORKFLOWS', 'T3CODE_WORKFLOWS_DIR', 'T3CODE_USER_DATA_DIR', 'T3_WORKFLOW_STATE_DIR']) {
      const value = t3env[key];
      assert.equal(typeof value, 'string', `${key} must be defined in the isolated server environment`);
      assert.ok(path.resolve(value as string).startsWith(path.resolve(root)), `${key} must point only inside the test's isolated temp root`);
    }
    // Stale owner/runtime files from a killed server would make a restart claim a server is
    // already running (exit code 78, ServerAlreadyRunningError). Remove server-owner.sqlite
    // (+ wal/shm) AND server-runtime.json from every location T3 writes them, retrying until
    // each file is really gone — never silently ignoring EBUSY/EPERM held-handle failures.
    const SERVER_STATE_FILES = ['server-owner.sqlite', 'server-owner.sqlite-wal', 'server-owner.sqlite-shm', 'server-runtime.json'];
    const serverStatePaths = (): string[] => {
      const paths: string[] = [];
      for (const dir of [t3Home, path.join(t3Home, 'userdata'), path.join(baseDir, 'userdata')]) {
        for (const name of SERVER_STATE_FILES) paths.push(path.join(dir, name));
      }
      return [...new Set(paths)];
    };
    const cleanServerOwner = () => {
      for (const file of serverStatePaths()) {
        const deadline = Date.now() + 10_000;
        while (fs.existsSync(file) && Date.now() < deadline) {
          try { fs.rmSync(file, { force: true, maxRetries: 10, retryDelay: 100 }); }
          catch { /* handle still held — retry the outer loop */ }
          if (fs.existsSync(file)) sleepSync(100);
        }
        assert.equal(fs.existsSync(file), false, `stale T3 owner/runtime file remains: ${file}`);
      }
    };
    const assertServerStateGone = () => {
      for (const file of serverStatePaths()) assert.equal(fs.existsSync(file), false, `T3 owner/runtime file reappeared: ${file}`);
    };
    let serverOutput = '';
    const boot = () => {
      cleanServerOwner();
      const child = spawn(resolved.executable, startArgs, { env: t3env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, shell: false, detached: process.platform !== 'win32' });
      child.stdout?.on('data', chunk => { serverOutput = (serverOutput + String(chunk)).slice(-4000); });
      child.stderr?.on('data', chunk => { serverOutput = (serverOutput + String(chunk)).slice(-4000); });
      return child;
    };
    const runCli = (args: string[]) => execFileSync(resolved.executable, [...resolved.prefix, ...args, '--base-dir', baseDir, '--json'], { encoding: 'utf8', windowsHide: true, env: t3env });
    const runtimeReady = async (): Promise<boolean> => {
      for (const file of serverStatePaths()) {
        if (!fs.existsSync(file) || !file.endsWith('server-runtime.json')) continue;
        try { JSON.parse(fs.readFileSync(file, 'utf8')); return true; } catch { /* still being written */ }
      }
      return false;
    };
    const waitServer = async () => {
      const deadline = Date.now() + 90_000;
      // Phase 1 — NEVER invoke the CLI (runCli) until the server has published a parseable
      // server-runtime.json. Invoking `t3 workflow list` earlier races `t3 serve`'s
      // acquireServerOwnership on server-owner.sqlite and makes the server exit 78.
      while (Date.now() < deadline) {
        assert.equal(server?.exitCode, null, `isolated server exited during startup: ${serverOutput}`);
        if (await runtimeReady()) break;
        await new Promise(resolve => setTimeout(resolve, 250));
      }
      assert.ok(await runtimeReady(), `isolated T3 server never published a valid server-runtime.json\n${serverOutput}`);
      // Phase 2 — the CLI can now find the running server; confirm HTTP/CLI readiness.
      while (Date.now() < deadline) {
        assert.equal(server?.exitCode, null, `isolated server exited during startup: ${serverOutput}`);
        try { runCli(['workflow', 'list']); return; } catch { await new Promise(resolve => setTimeout(resolve, 250)); }
      }
      assert.fail('isolated T3 server did not become ready');
    };
    // A transient concurrency hazard on Windows: a killed server's file handles (and its
    // server-owner.sqlite rows) release only after the whole tree exits. If a boot attempt
    // dies with code 78 (ServerAlreadyRunningError) because of that lag, fully reap, clean
    // owner/runtime files, settle for 1s, and retry boot up to 2 times before failing.
    const bootWithRetry = async (): Promise<void> => {
      let lastExitCode: number | null = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        server = boot();
        try {
          await waitServer();
          return;
        } catch (error) {
          lastExitCode = server?.exitCode ?? null;
          if (lastExitCode !== 78) throw error; // only the transient ServerAlreadyRunningError is retried
          if (server && server.exitCode === null) { try { kill(server); } catch { /* already exiting */ } }
          await waitForExitAndRelease(server);
          cleanServerOwner();
          await new Promise(resolve => setTimeout(resolve, 1000));
        }
      }
      assert.fail(`isolated T3 server failed to boot after 3 attempts (last exit code ${lastExitCode})`);
    };
    const startRun = (key: string) => {
      const started = JSON.parse(runCli(['workflow', 'start', 'm6_live_migration', '--input', '{}', '--key', key])) as { run: { runId: string } };
      assert.ok(started.run?.runId, `run ${key} should return a runId`); return started.run.runId;
    };
    const showRun = (runId: string) => JSON.parse(runCli(['workflow', 'show', runId])) as { run: { status: string; result?: { version?: number } }; steps: Array<{ status: string }> };
    const waitFor = async (runId: string, predicate: (x: ReturnType<typeof showRun>) => boolean) => {
      const until = Date.now() + 60_000;
      while (Date.now() < until) { try { const shown = showRun(runId); if (predicate(shown)) return shown; } catch { /* server restarting */ } await new Promise(resolve => setTimeout(resolve, 250)); }
      assert.fail(`run ${runId} did not reach expected state`);
    };
    const kill = (child: ReturnType<typeof spawn>) => {
      if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
      if (process.platform === 'win32') execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      else { try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); } }
    };
    const waitForExitAndRelease = async (child: ReturnType<typeof spawn>) => {
      const pid = child.pid;
      const deadline = Date.now() + 30_000;
      while (child.exitCode === null && child.signalCode === null && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 100));
      assert.ok(child.exitCode !== null || child.signalCode !== null, 'isolated server process did not exit after taskkill');
      if (process.platform === 'win32' && pid) {
        while (Date.now() < deadline) {
          try { process.kill(pid, 0); await new Promise(resolve => setTimeout(resolve, 100)); }
          catch (error) { if ((error as NodeJS.ErrnoException).code === 'ESRCH') break; throw error; }
        }
      }
      {
        const script = orphanProbeScript(baseDir);
        while (Date.now() < deadline) {
          const matches = orphanProbe(script, baseDir);
          if (!matches) break;
          await new Promise(resolve => setTimeout(resolve, 100));
        }
        const remaining = orphanProbe(script, baseDir);
        assert.equal(remaining, '', `T3 server processes still reference isolated base directory: ${remaining}`);
      }
      if (process.platform === 'win32') await new Promise(resolve => setTimeout(resolve, 1000));
      assert.equal(child.exitCode === null && child.signalCode === null, false, 'server process must be fully exited before restart');
      // The isolated home belongs only to this test. Clear ownership/runtime records left
      // behind by a killed server after its process tree has exited and SQLite handles settle,
      // then wait briefly and confirm nothing reappeared before the next server boot.
      cleanServerOwner();
      await new Promise(resolve => setTimeout(resolve, 500));
      cleanServerOwner();
      assertServerStateGone();
    };
    await bootWithRetry();
    const v1RunId = startRun('m6-v1');
    await waitFor(v1RunId, x => x.run.status === 'paused' || x.run.status === 'waiting' || x.steps.some(s => s.status === 'waiting'));
    kill(server);
    await waitForExitAndRelease(server);
    writeWorkflow(true);
    await bootWithRetry();
    const v2RunId = startRun('m6-v2');
    const v2Done = await waitFor(v2RunId, x => x.run.status === 'completed');
    assert.equal(v2Done.run.result?.version, 2, JSON.stringify(v2Done));
    execFileSync(resolved.executable, [...resolved.prefix, 'workflow', 'signal', JSON.stringify({ choice: 'continue' }), '--run', v1RunId, '--wait', 'pause', '--base-dir', baseDir], { encoding: 'utf8', windowsHide: true, env: t3env });
    const v1Done = await waitFor(v1RunId, x => x.run.status === 'completed');
    assert.equal(v1Done.run.result?.version, 1, JSON.stringify(v1Done));
    assert.equal(v1Done.steps.filter(s => s.status === 'completed').length, 1, 'v1 step must execute exactly once');
    assert.equal(v1Done.steps.some(s => s.status === 'failed'), false, 'v1 state must not be lost');
    console.log(`M6_T3_MIGRATION_RUN_IDS ${JSON.stringify({ v1: v1RunId, v2: v2RunId })}`);
  } finally {
    let cleanupError: unknown;
    // Reap ONLY this test's spawned process tree, never anything outside it.
    try {
      if (server?.pid && server.exitCode === null && server.signalCode === null) {
        if (process.platform === 'win32') { try { execFileSync('taskkill', ['/PID', String(server.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' }); } catch { /* process may have exited */ } }
        else { try { process.kill(-server.pid, 'SIGKILL'); } catch { server.kill('SIGKILL'); } }
        const pid = server.pid;
        const deadline = Date.now() + 30_000;
        while (server.exitCode === null && server.signalCode === null && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 100));
        if (process.platform === 'win32' && pid) {
          while (Date.now() < deadline) {
            try { process.kill(pid, 0); await new Promise(resolve => setTimeout(resolve, 100)); }
            catch (error) { if ((error as NodeJS.ErrnoException).code === 'ESRCH') break; throw error; }
          }
        }
        // Give the killed tree a moment to release SQLite/journal file handles.
        await new Promise(resolve => setTimeout(resolve, 1000));
        const remaining = orphanProbe(orphanProbeScript(baseDir), baseDir);
        assert.equal(remaining, '', `T3 server processes still reference isolated base directory: ${remaining}`);
      }
    } catch (error) { cleanupError = error; }
    // Windows can hold handles briefly after the last process exits: remove with retry/backoff,
    // and never mask an earlier, more meaningful assertion failure with an EPERM/EBUSY cleanup error.
    try { fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 }); }
    catch (error) { if (cleanupError === undefined) cleanupError = error; }
    if (cleanupError !== undefined) throw cleanupError;
  }
});
