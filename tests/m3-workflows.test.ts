import { audit14Cases, cycle16Cases, cycle16MatrixCases, cycle17Cases, cycle18Cases, cycle19Cases, cycle20Cases, cycle21Cases, cycle22Cases } from './a14-cases.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveRealNode } from '../engine/node-runtime.ts';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as net from 'node:net';
import { execFileSync } from 'node:child_process';
import { exportSanitizedSnapshot } from '../workflows/lib/snapshot.ts';
import { aggregateResearchBranches, researchFindingsHash } from '../workflows/lib/research.ts';
import { agentBudget } from '../workflows/lib/research.ts';
import { projectPolicy, registerSnapshotProject } from '../workflows/lib/snapshot.ts';
import { ingestAndRoute, researchModels, toBranch } from '../workflows/triage.ts';
import { applyCandidate, auditCandidateDiff, buildAgentReviewPackage, exportCandidateSnapshot, finalizeFix, loadOwnerPublicKey, newExecutor, prepareFix, runCandidateSuite, testSuitesFromPayload, verifyApprovalRef } from '../workflows/fix.ts';
import { ingestManualCard } from '../engine/ingestion.ts';
import { canonicalJson, sha256Hex, computeProposalDigest } from '../engine/canonical.ts';

function git(repo: string, ...args: string[]) { return execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim(); }
test('snapshot excludes git metadata and rejects secrets', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm3-'));
  const previousRoot = process.env.T3_WORKFLOW_STATE_DIR;
  process.env.T3_WORKFLOW_STATE_DIR = root;
  try {
    const repo = path.join(root, 'repo'); fs.mkdirSync(repo); git(repo, 'init', '-q');
    git(repo, 'config', 'user.email', 'test@example.invalid'); git(repo, 'config', 'user.name', 'Test');
    fs.writeFileSync(path.join(repo, 'file.txt'), 'safe\n'); git(repo, 'add', '.'); git(repo, 'commit', '-qm', 'base');
    let sha = git(repo, 'rev-parse', 'HEAD');
    const out = exportSanitizedSnapshot({ targetRepo: repo, baseSha: sha, destDir: path.join(root, 'snapshot'), policy: { allow: ['file.txt'] }, allowedSnapshotPaths: ['file.txt'] });
    assert.equal(fs.existsSync(path.join(out.snapshotDir, '.git')), false); assert.equal(out.manifest.length, 1);
    fs.writeFileSync(path.join(repo, 'file.txt'), 'TEST_SECRET_MARKER_123\n'); git(repo, 'add', '.'); git(repo, 'commit', '-qm', 'secret'); sha = git(repo, 'rev-parse', 'HEAD');
    const bad = path.join(root, 'bad'); assert.throws(() => exportSanitizedSnapshot({ targetRepo: repo, baseSha: sha, destDir: bad, policy: { allow: ['file.txt'] }, allowedSnapshotPaths: ['file.txt'] }), /secret_detected/); assert.equal(fs.existsSync(bad), false);
  } finally { if (previousRoot === undefined) delete process.env.T3_WORKFLOW_STATE_DIR; else process.env.T3_WORKFLOW_STATE_DIR = previousRoot; fs.rmSync(root, { recursive: true, force: true }); }
});
const reproduction = { ok: true, reproduced: true, steps: ['Run test'], claims: [{ text: 'Fails', sourceRef: 'issue#1' }] };
const impact = { ok: true, reproduced: false, claims: [{ text: 'Impact', status: 'hypothesis' as const }], unknowns: ['none known'] };
const BASE_SHA = 'a'.repeat(40);
const issue = { projectId: 'p', sourceRevision: '1', reproModelFamily: 'alpha', impactModelFamily: 'beta', title: 'Issue', sourceId: '1', reproAuthorId: 'repro-author', impactAuthorId: 'impact-author', independentReview: { reviewer: 'reviewer', signOff: 'reviewed', reviewerId: 'reviewer', reviewerModelFamily: 'independent', verdict: 'approved', sourceId: '1', baseSha: BASE_SHA, researchFindingsHash: researchFindingsHash({ sourceId: '1', baseSha: BASE_SHA, reproduction, impact }) } };
test('research requires both branches, records disagreement, validates claims and binds proposal', () => {
  assert.deepEqual(aggregateResearchBranches({ reproduction, issue, baseSha: 'a'.repeat(40) }), { ok: false, blockedReason: 'missing_branch' });
  const note = aggregateResearchBranches({ reproduction, impact, issue, baseSha: 'a'.repeat(40) });
  assert.equal(note.ok, true); if (!note.ok) return; assert.equal(note.note.disputedQuestions.length, 1);
  for (const patch of [
    { researchFindingsHash: '0'.repeat(64) },
    { baseSha: 'b'.repeat(40) },
    { sourceId: 'different-source' },
  ]) assert.deepEqual(aggregateResearchBranches({ reproduction, impact, issue: { ...issue, independentReview: { ...issue.independentReview, ...patch } }, baseSha: BASE_SHA }), { ok: false, blockedReason: 'pending_independent_review' });
  const invalid = aggregateResearchBranches({ reproduction: { ...reproduction, claims: [{ text: 'unsourced' }] }, impact, issue, baseSha: 'a'.repeat(40) });
  assert.equal(invalid.ok, false);
  const proposal = { schemaVersion: '1', projectId: 'p', sourceId: '1', sourceRevision: '1', revisionId: 'v1', goal: 'fix', scope: ['src'], exclusions: ['other'], action: 'apply_local_patch' as const, allowedPaths: ['src'], requiredTests: ['test'], riskLevel: 'low' as const, limits: { maxFiles: 1, maxLines: 20, maxCalls: 1, timeoutSec: 60 }, rollbackPlan: 'discard candidate', expiresAt: '2030-01-01T00:00:00Z' };
  for (const bad of [{ projectId: 'another' }, { sourceId: 'other' }, { sourceRevision: '2' }, { baseSha: 'b'.repeat(40) }]) {
    assert.deepEqual(aggregateResearchBranches({ reproduction, impact, issue: { ...issue, proposal: { ...proposal, ...bad } }, baseSha: BASE_SHA }),
      { ok: false, blockedReason: 'source_identity_mismatch' });
  }
  const result = aggregateResearchBranches({ reproduction, impact, issue: { ...issue, proposal }, baseSha: 'a'.repeat(40) });
  assert.equal(result.ok, true); if (!result.ok || result.route !== 'local_fix_proposal') return;
  assert.equal((result.proposal.source as any).sourceRevision, 1);
  assert.equal(result.digest, computeProposalDigest(result.proposal)); assert.equal(Object.isFrozen(result.proposal.policy), true);
});

test('failed research branches cannot produce a proposal', () => {
  assert.deepEqual(aggregateResearchBranches({ reproduction, impact, issue: { title: issue.title, sourceId: issue.sourceId }, baseSha: 'a'.repeat(40) }), { ok: false, blockedReason: 'pending_independent_review' });
  for (const branches of [
    { reproduction: { ...reproduction, ok: false }, impact },
    { reproduction, impact: { ...impact, ok: false } },
  ]) {
    assert.deepEqual(
      aggregateResearchBranches({ ...branches, issue, baseSha: 'a'.repeat(40) }),
      { ok: false, blockedReason: 'missing_branch' },
    );
  }
});

// ---------------------------------------------------------------------------
// LIVE isolated T3 Code 0.1.16 E2E (skipped only on SKIP_LIVE_T3=1).
// A full `t3 serve` on an ephemeral loopback port with an isolated --base-dir runs the real
// `workflows/triage.ts` and `workflows/fix.ts` definitions against a REAL trusted SQLite journal
// and a REAL owner Ed25519 keypair provisioned before any forged-approval test. Scenarios:
//   A: live triage reproduces the CSV first-row bug on a sanitized (no .git) snapshot, returns a
//      canonical digest + signed proposal via ask("owner-proposal") -> proceed_local_approval, 0 writes.
//   B: forged approvals against the REAL journal are blocked — (i) mismatched/unrecorded approvalId,
//      (ii) forged/unrecorded signature+nonce row, (iii) a caller-supplied rogue stateDir. Each ends
//      ok:false, phase !== READY, and leaves 0 intents, 0 receipts and 0 candidate workspaces.
//   C: the owner records a REAL Ed25519 approval bound to (runId, digest, nonce, action); the fix
//      workflow applies the candidate in a detached workspace, passes the CSV tests, passes the
//      independent deterministic audit and reaches READY — while the target repo HEAD/status and the
//      properly rebound bare origin refs stay 100% unchanged.
// ---------------------------------------------------------------------------
import { spawn, spawnSync, execFileSync as execFileSyncRaw } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts';
import type { ApprovalClaim } from '../engine/approval.ts';
import { TrustedExecutor } from '../engine/executor.ts';
import { parseWindowsLauncher } from '../engine/t3-cli.ts';
import { buildScrubbedEnv, validateSnapshotTree } from '../engine/sanitize.ts';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const WORKFLOWS_DIR = path.join(REPO_ROOT, 'workflows');
const EXAMPLE_DIR = path.join(REPO_ROOT, 'examples', 'csv-first-row');
const EXPECTED_FIX_PATCH = (() => { try { return fs.readFileSync(path.join(EXAMPLE_DIR, 'expected-fix.patch'), 'utf8'); } catch { return ''; } })();
const E2E_REQUIRED_TESTS = [
  'headered input skips only its header and retains data rows',
  'headerless input keeps its first row',
  'UTF-8 BOM is removed without changing the first row',
  'UTF-8 BOM is stripped from parsed header and headerless first cell',
];
const E2E_AUTHOR_ID = 'e2e-fixture-author';
const E2E_AUTHOR_MODEL_FAMILY = 'e2e-fixture-model';

/** The T3 server may be an Electron binary; child Node processes must use a real `node`. */
function resolveNodeForTest(): string { return resolveRealNode(); }

/** Resolves the installed T3 launcher like engine/t3-cli.ts: a .cmd wrapper is parsed into the direct exe + bin.mjs. */
export function resolveT3Launcher(): { exe: string; bin: string; cmd: string } {
  const candidates: string[] = [];
  if (process.env.T3CODE_LAUNCHER_PATH) candidates.push(process.env.T3CODE_LAUNCHER_PATH);
  const exts = ['.cmd', '.bat', '.exe', ''];
  for (const dir of String(process.env.PATH ?? '').split(path.delimiter).filter(Boolean)) {
    for (const ext of exts) { const p = path.join(dir, `t3${ext}`); if (fs.existsSync(p)) candidates.push(p); }
  }
  for (const c of candidates) {
    // POSIX: the installed `t3` is a shell launcher `exec '<binary>' "$@"` (or the binary itself).
    if (process.platform !== 'win32') {
      try {
        const text = fs.readFileSync(c).subarray(0, 4096).toString('utf8');
        const m = /^exec\s+'([^'\n]+)'\s+"\$@"\s*$/m.exec(text);
        const exe = m ? m[1] : (text.startsWith('\x7fELF') ? c : '');
        if (exe && fs.existsSync(exe)) return { exe, bin: '', cmd: c };
      } catch { /* try next candidate */ }
      continue;
    }
    try {
      const { executable, script } = parseWindowsLauncher(fs.readFileSync(c, 'utf8'));
      const resolve = (s: string) => s.replace(/%~dp0/gi, path.dirname(c) + path.sep);
      const exe = resolve(executable);
      const bin = resolve(script);
      const asarIdx = bin.toLowerCase().indexOf('.asar');
      const binContainer = asarIdx >= 0 ? bin.slice(0, asarIdx + 5) : bin;
      if (fs.existsSync(exe) && fs.existsSync(binContainer)) return { exe, bin, cmd: c };
    } catch { /* try next candidate */ }
  }
  throw new Error('T3 launcher not found on PATH (set T3CODE_LAUNCHER_PATH to the path of t3.cmd)');
}

const E2E_GIT_ENV = (() => {
  const env = { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_TERMINAL_PROMPT: '0' };
  env.GIT_AUTHOR_NAME = 'm3-e2e'; env.GIT_AUTHOR_EMAIL = 'm3@invalid';
  env.GIT_COMMITTER_NAME = 'm3-e2e'; env.GIT_COMMITTER_EMAIL = 'm3@invalid';
  return env;
})();
function e2eGit(repo: string, ...args: string[]): string {
  const r = execFileSyncRaw('git', ['-c', 'core.autocrlf=false', '-c', 'core.quotepath=off', ...args], { cwd: repo, env: E2E_GIT_ENV, encoding: 'utf8', windowsHide: true, maxBuffer: 64 * 1024 * 1024 });
  return r.trim();
}
const e2eSleep = (ms: number) => new Promise<void>((res) => setTimeout(res, ms));

function e2eMakeRepo(base: string): { target: string; origin: string; baseSha: string } {
  const target = path.join(base, 'target');
  const origin = path.join(base, 'origin.git');
  fs.cpSync(path.join(EXAMPLE_DIR, 'repo'), target, { recursive: true });
  e2eGit(target, 'init', '-b', 'main');
  e2eGit(target, 'add', '-A');
  e2eGit(target, 'commit', '-qm', 'base');
  e2eGit(base, 'init', '--bare', '-b', 'main', origin);
  e2eGit(target, 'remote', 'add', 'origin', origin);
  e2eGit(target, 'push', '-q', 'origin', 'main');
  return { target, origin, baseSha: e2eGit(target, 'rev-parse', 'HEAD') };
}

function e2eFingerprint(r: { target: string; origin: string }): string {
  return JSON.stringify({
    head: e2eGit(r.target, 'rev-parse', 'HEAD'),
    status: e2eGit(r.target, 'status', '--porcelain', '--ignored'),
    refs: e2eGit(r.target, 'for-each-ref'),
    remotes: e2eGit(r.target, 'remote', '-v'),
    originRefs: e2eGit(r.origin, 'for-each-ref'),
  });
}

function e2eTriagePayload(target: string, baseSha: string, stateDir: string, issueUuid: string): Record<string, unknown> {
  return {
    mode: 'deterministic',
    executionPolicy: 'synthetic_trusted_fixture',
    projectId: 'csv-demo',
    targetRepo: target,
    baseSha,
    stateDir,
    issue: {
      kind: 'manual',
      uuid: issueUuid,
      card: {
        title: 'CSV import drops the first row on UTF-8 files without header',
        body: 'Importing a UTF-8 CSV without a header loses the first record and the BOM stays in the first cell.\n\nSynthetic test case: input `Ada,42\\nLin,37\\n` with default options must return two rows, preserving `Ada,42`.',
        state: 'open', labels: ['bug', 'safe-example'], author: 'owner', url: 'https://example.invalid/issues/1', updatedAt: '2026-12-15T00:00:00Z',
      },
    },
    dimensions: {
      impact: { value: 3, evidence: 'owner: breaks CSV imports' },
      urgency: { value: 3, evidence: 'owner: silent data loss' },
      confidence: { value: 3, evidence: 'owner: fixture reproduced' },
      effort: { value: 0, evidence: 'owner: small change' },
    },
    proposalSpec: {
      schemaVersion: '1', projectId: 'csv-demo', sourceId: `manual:${issueUuid}`, sourceRevision: '1', revisionId: `rev-csv-${issueUuid}`,
      goal: 'Preserve the first row and strip the UTF-8 BOM', scope: ['src/csv.ts'], exclusions: ['Other encodings'],
      action: 'apply_local_patch', allowedPaths: ['src/csv.ts'], requiredTests: E2E_REQUIRED_TESTS,
      riskLevel: 'low', limits: { maxFiles: 1, maxLines: 100, maxCalls: 2, timeoutSec: 60 }, rollbackPlan: 'Discard the isolated candidate workspace', expiresAt: '2030-01-01T00:00:00Z',
    },
    independentReview: { reviewer: 'e2e-deterministic-auditor', signOff: 'E2E static consistency check passed' },
  };
}

function e2eFixPayload(triageResult: Record<string, unknown>, target: string, baseSha: string, stateDir: string): Record<string, unknown> {
  return {
    mode: 'deterministic',
    proposal: triageResult.proposal,
    digest: String(triageResult.digest),
    targetRepo: target,
    baseSha,
    stateDir,
    patch: EXPECTED_FIX_PATCH,
    authorId: E2E_AUTHOR_ID,
    authorModelFamily: E2E_AUTHOR_MODEL_FAMILY,
    testSuite: {
      suiteId: 'csv', command: 'node', args: ['--test', '--test-reporter=tap', 'tests/csv.test.ts'], entrypoint: 'tests/csv.test.ts',
      timeoutMs: 60_000, maxOutputBytes: 1_000_000, requiredTests: E2E_REQUIRED_TESTS,
    },
  };
}

function fixturePolicy(repo: { target: string; baseSha: string }) {
  return {
    projects: { 'csv-demo': { targetRepo: fs.realpathSync.native(repo.target), pinnedSyntheticFixtureSha: repo.baseSha,
      allowSyntheticFixtureTests: true, allowDeterministicMode: true, allowedSnapshotPaths: ['src/', 'tests/', 'fixtures/'], suiteId: 'csv' } },
    authorPolicy: { authorId: E2E_AUTHOR_ID, authorModelFamily: E2E_AUTHOR_MODEL_FAMILY },
    testSuites: { csv: { command: 'node', args: ['--test', '--test-reporter=tap', 'tests/csv.test.ts'],
      entrypoint: 'tests/csv.test.ts', timeoutMs: 60_000, maxOutputBytes: 1_000_000, requiredTests: E2E_REQUIRED_TESTS } },
  };
}

/** Direct SQLite + filesystem audit: forged runs must leave 0 intents, 0 receipts, 0 candidate workspaces. */
function assertNoJournalWrites(stateDir: string, label: string): void {
  const db = new DatabaseSync(path.join(stateDir, 'executor.sqlite'));
  let intents = -1; let receipts = -1;
  try {
    intents = Number((db.prepare('SELECT COUNT(*) AS n FROM intents').get() as { n: number }).n);
    receipts = Number((db.prepare('SELECT COUNT(*) AS n FROM receipts').get() as { n: number }).n);
  } finally { db.close(); }
  assert.equal(intents, 0, `${label}: forged scenarios must leave 0 intents in the trusted journal, got ${intents}`);
  assert.equal(receipts, 0, `${label}: forged scenarios must leave 0 receipts in the trusted journal, got ${receipts}`);
  const work = path.join(stateDir, 'work');
  const candidates = path.join(stateDir, 'candidates');
  const workEntries = fs.existsSync(work) ? fs.readdirSync(work).filter((x) => x !== '.empty-hooks').sort() : [];
  assert.equal(workEntries.length, 0, `${label}: no detached candidate workspaces under work/, got ${workEntries.join(',')}`);
  const candidateEntries = fs.existsSync(candidates) ? fs.readdirSync(candidates).sort() : [];
  assert.equal(candidateEntries.length, 0, `${label}: no candidate snapshots under candidates/, got ${candidateEntries.join(',')}`);
}

test('live isolated T3 0.1.16 E2E: triage -> forged refs blocked -> owner Ed25519 approval -> READY', { timeout: 900_000 }, async (t) => {
  // Skip ONLY on an explicit opt-out. T3 is a hard requirement of this test: when it is
  // installed (or T3CODE_LAUNCHER_PATH is set) the test must run live, never silently pass.
  if (process.env.SKIP_LIVE_T3 === '1') { t.skip('SKIP_LIVE_T3=1'); return; }
  const launcher: { exe: string; bin: string; cmd: string } = resolveT3Launcher();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm3-e2e-'));
  // Ephemeral free port: never collide on a hardcoded port.
  const allocatePort = () => new Promise<number>((resolve, reject) => {
    const listener = net.createServer();
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', () => {
      const address = listener.address();
      if (!address || typeof address === 'string') { listener.close(); reject(new Error('could not allocate port')); return; }
      listener.close((error) => error ? reject(error) : resolve(address.port));
    });
  });
  let home: string;

  // Trusted server-controlled state root, policy file inside <root>/config (verified outside the
  // target repo): synthetic fixture tests, the author identity and the csv test suite all live here.
  const stateDir = path.join(root, 'state');
  const policyFile = path.join(stateDir, 'config', 'policy.json');
  fs.mkdirSync(path.dirname(policyFile), { recursive: true });
  const pin = (repo: { target: string; baseSha: string }) => fs.writeFileSync(policyFile, JSON.stringify(fixturePolicy(repo)));
  // A REAL owner Ed25519 keypair + REAL trusted SQLite journal, provisioned BEFORE any
  // forged-approval test so every rejection below happens against a live, genuine journal.
  const keys = createApprovalKeyPair();
  fs.mkdirSync(path.join(stateDir, 'keys'), { recursive: true });
  fs.writeFileSync(path.join(stateDir, 'keys', 'owner_ed25519.pub.pem'), keys.publicKeyPem);
  fs.writeFileSync(path.join(stateDir, 'keys', 'owner_ed25519.pem'), keys.privateKeyPem);
  const provExecutor = new TrustedExecutor({ dbPath: path.join(stateDir, 'executor.sqlite'), publicKeyPem: keys.publicKeyPem, workRoot: path.join(stateDir, 'work'), testSuites: {} });
  provExecutor.close();

  const t3env = () => {
    const env: NodeJS.ProcessEnv = {};
    for (const k of ['PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP']) if (process.env[k] !== undefined) env[k] = process.env[k];
    env.USERPROFILE = home;
    if (process.platform !== 'win32') env.HOME = home;
    env.APPDATA = path.join(home, 'appdata');
    env.LOCALAPPDATA = path.join(home, 'local');
    env.ELECTRON_RUN_AS_NODE = '1';
    env.T3CODE_DESKTOP_CLI_LAUNCHER = '1';
    env.T3CODE_HOME = home;
    env.T3CODE_WORKFLOWS = WORKFLOWS_DIR;
    env.T3_WORKFLOW_STATE_DIR = stateDir;
    env.T3_WORKFLOW_POLICY_FILE = policyFile;
    env.GIT_TERMINAL_PROMPT = '0';
    return env;
  };
  const runT3 = (args: string[], timeout = 60_000): { status: number | null; stdout: string; stderr: string } => {
    const r = spawnSync(launcher.exe, [...(launcher.bin ? [launcher.bin] : []), ...args], { env: t3env(), encoding: 'utf8', timeout, windowsHide: true, shell: false, maxBuffer: 16 * 1024 * 1024 });
    return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
  };
  const startRun = (name: string, payload: unknown, key: string): string => {
    const r = runT3(['workflow', 'start', name, '--input', JSON.stringify(payload), '--key', key, '--base-dir', home, '--json']);
    assert.equal(r.status, 0, `start ${name}: ${r.stderr}\n${r.stdout}`);
    const j = JSON.parse(r.stdout) as { run: { runId: string } };
    assert.ok(j.run?.runId, `start ${name} must return a runId`);
    return j.run.runId;
  };
  const showRun = (runId: string): { run: Record<string, unknown>; steps: Array<Record<string, unknown>> } => {
    const r = runT3(['workflow', 'show', runId, '--base-dir', home, '--json']);
    assert.equal(r.status, 0, `show ${runId}: ${r.stderr}`);
    return JSON.parse(r.stdout) as { run: Record<string, unknown>; steps: Array<Record<string, unknown>> };
  };
  const signalWait = async (runId: string, name: string, value: unknown, budgetMs = 120_000): Promise<void> => {
    // The wait/question may not be registered yet right after startRun; retry until delivered.
    const text = JSON.stringify(value);
    const deadline = Date.now() + budgetMs;
    let last = '';
    while (Date.now() < deadline) {
      const r = runT3(['workflow', 'signal', text, '--run', runId, '--wait', name, '--base-dir', home]);
      if (r.status === 0) return;
      last = `${r.stderr}\n${r.stdout}`.trim();
      await e2eSleep(400);
    }
    throw new Error(`could not signal wait "${name}" for run ${runId}: ${last}`);
  };
  const waitQuestion = async (runId: string, name: string, budgetMs = 180_000): Promise<Record<string, unknown>> => {
    const deadline = Date.now() + budgetMs;
    while (Date.now() < deadline) {
      const r = runT3(['workflow', 'questions', '--base-dir', home, '--json']);
      if (r.status === 0) {
        const qs = JSON.parse(r.stdout || '[]') as Array<Record<string, unknown>>;
        const q = qs.find((x) => x.runId === runId && x.name === name);
        if (q) return q;
        const current = showRun(runId);
        if (['failed', 'stopped', 'completed'].includes(String(current.run.status))) throw new Error(JSON.stringify(current).slice(-3000));
      }
      await e2eSleep(500);
    }
    const tail = showRun(runId);
    throw new Error(`question ${name} never opened for run ${runId}; run state=${JSON.stringify(tail.run)}; steps=${JSON.stringify(tail.steps.map((s) => ({ name: s.name, status: s.status, detail: s.detail }))).slice(0, 2500)}`);
  };
  const waitDone = async (runId: string, budgetMs = 300_000): Promise<{ run: Record<string, unknown>; steps: Array<Record<string, unknown>> }> => {
    const deadline = Date.now() + budgetMs;
    let last: string = '';
    while (Date.now() < deadline) {
      const r = runT3(['workflow', 'show', runId, '--base-dir', home, '--json']);
      if (r.status === 0 && r.stdout.trim()) {
        try {
          const j = JSON.parse(r.stdout) as { run: Record<string, unknown>; steps: Array<Record<string, unknown>> };
          const status = String(j.run?.status);
          if (['completed', 'stopped', 'cancelled', 'failed'].includes(status)) return j;
          last = `status=${status}`;
        } catch { last = 'unparsable show output'; }
      } else last = r.stderr.slice(0, 200);
      await e2eSleep(500);
    }
    const tail = showRun(runId);
    throw new Error(`run ${runId} did not finish: ${last}; steps=${JSON.stringify(tail.steps.map((s) => ({ name: s.name, kind: s.kind, status: s.status, detail: s.detail }))).slice(0, 2000)}`);
  };

  const out = fs.openSync(path.join(root, 'serve.out.log'), 'a');
  const err = fs.openSync(path.join(root, 'serve.err.log'), 'a');
  const boot = (port: number) => spawn(launcher.exe, [...(launcher.bin ? [launcher.bin] : []), 'serve', '--base-dir', home, '--port', String(port), '--host', '127.0.0.1', '--no-browser'], { env: t3env(), stdio: ['ignore', out, err], windowsHide: true, shell: false, detached: process.platform !== 'win32' });
  type Server = ReturnType<typeof boot>;
  const spawnedPids: Array<{ pid: number; server: Server }> = [];
  const running = (server: Server) => server.exitCode === null && server.signalCode === null;
  const reap = async (server: Server) => {
    if (!server.pid || !running(server)) return;
    const killTree = () => {
      if (process.platform === 'win32') {
        spawnSync('taskkill', ['/PID', String(server.pid), '/T', '/F'], { windowsHide: true, timeout: 10_000 });
      } else { try { process.kill(-server.pid!, 'SIGKILL'); } catch { server.kill('SIGKILL'); } }
    };
    const start = Date.now();
    killTree();
    let retried = false;
    while (running(server) && Date.now() - start < 30_000) {
      if (!retried && Date.now() - start >= 10_000) {
        retried = true;
        killTree();
      }
      await e2eSleep(100);
    }
  };
  const liveRunIds: string[] = [];
  // A workflow-definition that fails to load never stops the server and only shows up in its
  // logs (e.g. "A workflow definitions file was not loaded ... The default export is not a
  // workflow"). On any E2E failure the server log tail is attached to the thrown error so the
  // root cause is visible in the test output, before the temp dir is cleaned up.
  const readServerLogs = (): string => {
    const tailOf = (p: string, max = 6000): string => {
      try {
        const s = fs.readFileSync(p, 'utf8');
        return s.length > max ? `…${s.slice(-max)}` : s;
      } catch { return '(unreadable)'; }
    };
    return `\n--- serve.err.log tail ---\n${tailOf(path.join(root, 'serve.err.log'))}\n--- serve.out.log tail ---\n${tailOf(path.join(root, 'serve.out.log'))}`;
  };
  try {
    try {
    const runtimeReady = () => [home, path.join(home, 'userdata')].some(dir => {
      const file = path.join(dir, 'server-runtime.json');
      try { JSON.parse(fs.readFileSync(file, 'utf8')); return true; } catch { return false; }
    });
    class RuntimeTimeout extends Error {}
    const waitReady = async (server: Server) => {
      const deadline = Date.now() + 120_000;
      while (Date.now() < deadline && !runtimeReady()) {
        assert.ok(running(server), 'isolated server exited during startup');
        await e2eSleep(250);
      }
      assert.ok(running(server), 'isolated server exited during startup');
      if (!runtimeReady()) throw new RuntimeTimeout('isolated server did not publish valid runtime JSON');
      while (Date.now() < deadline) {
        assert.ok(running(server), 'isolated server exited during startup');
        const result = runT3(['workflow', 'list', '--base-dir', home, '--json'], Math.max(1, deadline - Date.now()));
        if (result.status === 0 && result.stdout.trim()) return;
        await e2eSleep(250);
      }
      throw new RuntimeTimeout('isolated server did not become ready');
    };
    for (let attempt = 0; ; attempt++) {
      home = path.join(root, `home-attempt-${attempt}`);
      fs.mkdirSync(path.join(home, 'userdata'), { recursive: true });
      fs.writeFileSync(path.join(home, 'userdata', 'settings.json'), JSON.stringify({ workflowsEnabled: true }));
      const server = boot(await allocatePort());
      assert.ok(server.pid, 'failed to launch isolated server');
      spawnedPids.push({ pid: server.pid, server });
      try { await waitReady(server); break; }
      catch (error) {
        if (attempt >= 2 || (server.exitCode !== 78 && !(error instanceof RuntimeTimeout))) throw error;
        await reap(server);
      }
    }

    // ================= Test A: live triage =========================================
    const dirA = path.join(root, 'a');
    fs.mkdirSync(dirA, { recursive: true });
    const repoA = e2eMakeRepo(dirA);
    pin(repoA);
    const fpA0 = e2eFingerprint(repoA);
    const triageRunA = startRun('t3_multi_agent_triage', e2eTriagePayload(repoA.target, repoA.baseSha, stateDir, 'm3-e2e-issue-a'), 'm3-e2e-triage-a');
    liveRunIds.push(triageRunA);
    const questionA = await waitQuestion(triageRunA, 'owner-proposal');
    const askData = (questionA.request as Record<string, unknown>)?.data as Record<string, unknown> | undefined;
    assert.ok(askData && typeof askData.digest === 'string' && /^[a-f0-9]{64}$/.test(String(askData.digest)), 'triage question must carry a canonical digest');
    await signalWait(triageRunA, 'owner-proposal', { choice: 'proceed_local_approval' });
    const doneA = await waitDone(triageRunA);
    assert.equal(String(doneA.run.status), 'completed', JSON.stringify(doneA.run));
    const resultA = doneA.run.result as Record<string, unknown>;
    assert.equal(resultA.route, 'local_fix_proposal');
    assert.equal(resultA.decision, 'proceed_local_approval');
    assert.equal(resultA.writes, 0);
    assert.ok(/^[a-f0-9]{64}$/.test(String(resultA.digest)));
    assert.equal(resultA.digest, askData.digest);
    const proposalA = resultA.proposal as Record<string, unknown>;
    assert.equal(computeProposalDigest(proposalA as never), resultA.digest, 'proposal digest must round-trip to the canonical digest');
    const snapshotA = (doneA.steps.find((s) => s.name === 'export-snapshot')?.result ?? {}) as Record<string, unknown>;
    const previousState = process.env.T3_WORKFLOW_STATE_DIR;
    const previousPolicy = process.env.T3_WORKFLOW_POLICY_FILE;
    try {
      process.env.T3_WORKFLOW_STATE_DIR = stateDir;
      process.env.T3_WORKFLOW_POLICY_FILE = policyFile;
      fs.writeFileSync(policyFile, JSON.stringify({ ...fixturePolicy(repoA), agentProject: { t3Executable: launcher.cmd, t3Home: home } }));
      const snapshotDir = String(snapshotA.snapshotDir);
      assert.equal(await registerSnapshotProject(snapshotDir), fs.realpathSync.native(snapshotDir));
      assert.equal(await registerSnapshotProject(snapshotDir), fs.realpathSync.native(snapshotDir));
    } finally {
      if (previousState === undefined) delete process.env.T3_WORKFLOW_STATE_DIR; else process.env.T3_WORKFLOW_STATE_DIR = previousState;
      if (previousPolicy === undefined) delete process.env.T3_WORKFLOW_POLICY_FILE; else process.env.T3_WORKFLOW_POLICY_FILE = previousPolicy;
    }
    assert.equal(snapshotA.hasGitDir, false, 'triage snapshot must be sanitized (no .git)');
    const reproA = (doneA.steps.find((s) => s.name === 'branch-reproduction')?.result ?? {}) as Record<string, unknown>;
    assert.equal(reproA.executed, true);
    assert.equal(reproA.reproduced, true);
    assert.ok(Array.isArray(reproA.failing) && (reproA.failing as string[]).includes('headerless input keeps its first row'), `expected the real CSV bug to reproduce, got ${JSON.stringify(reproA.failing)}`);
    const impactA = (doneA.steps.find((s) => s.name === 'branch-impact')?.result ?? {}) as Record<string, unknown>;
    assert.equal(impactA.ok, true);
    assert.equal(e2eFingerprint(repoA), fpA0, 'Test A: target repo must be untouched');

    // ================= Test B: forged approvals against the REAL journal ==========
    const dirB = path.join(root, 'b');
    fs.mkdirSync(dirB, { recursive: true });
    const targetB = path.join(dirB, 'target');
    const originB = path.join(dirB, 'origin.git');
    fs.cpSync(repoA.target, targetB, { recursive: true });
    fs.cpSync(repoA.origin, originB, { recursive: true });
    e2eGit(targetB, 'remote', 'set-url', 'origin', originB);
    const repoB = { target: targetB, origin: originB, baseSha: repoA.baseSha };
    pin(repoB);
    const fpB0 = e2eFingerprint(repoB);

    // B1: mismatched / never-recorded approvalId + nonce.
    const fixRunB1 = startRun('t3_multi_agent_fix', e2eFixPayload(resultA as Record<string, unknown>, targetB, repoB.baseSha, stateDir), 'm3-e2e-fix-b1');
    liveRunIds.push(fixRunB1);
    await signalWait(fixRunB1, 'local-approval-ref', { approvalId: 'forged-1', nonce: 'forged-nonce' });
    const doneB1 = await waitDone(fixRunB1);
    assert.equal(String(doneB1.run.status), 'completed', `Test B1: ${JSON.stringify(doneB1.run)}`);
    const resultB1 = doneB1.run.result as Record<string, unknown>;
    assert.equal(resultB1.ok, false, `Test B1: forged approvalId must be rejected, got ${JSON.stringify(resultB1).slice(0, 400)}`);
    assert.equal(resultB1.code, 'APPROVAL_NOT_FOUND');
    assert.notEqual(resultB1.phase, 'READY');
    assert.equal(resultB1.writes, 0);
    assert.equal(resultB1.candidateWrites, 0);
    assert.equal(resultB1.targetWrites, 0);
    assertNoJournalWrites(stateDir, 'B1');
    assert.equal(e2eFingerprint(repoB), fpB0, 'Test B1: target repo must be untouched');

    // B2: forged/unrecorded signature + nonce — the attacker injects a row directly into the REAL
    // journal whose signature never verifies against the REAL owner key.
    const fixRunB2 = startRun('t3_multi_agent_fix', e2eFixPayload(resultA as Record<string, unknown>, targetB, repoB.baseSha, stateDir), 'm3-e2e-fix-b2');
    liveRunIds.push(fixRunB2);
    const forgeNow = Date.now();
    // Tampering freezes this disposable journal. Keep the clean pre-test state for C.
    const dbFile = path.join(stateDir, 'executor.sqlite');
    fs.copyFileSync(dbFile, dbFile + '.clean');
    const forgeDb = new DatabaseSync(path.join(stateDir, 'executor.sqlite'));
    try {
      forgeDb.prepare('INSERT INTO approvals (approval_id, run_id, digest, nonce, action, claim_json, signature, key_id, issued_at, expires_at, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
        .run(
          'forged-sig-1', fixRunB2, String(resultA.digest), 'forged-sig-nonce', 'apply_local_patch',
          JSON.stringify({ schemaVersion: 1, approvalId: 'forged-sig-1', runId: fixRunB2, digest: String(resultA.digest), nonce: 'forged-sig-nonce', action: 'apply_local_patch', issuedAt: forgeNow - 1000, expiresAt: forgeNow + 86_400_000, ownerSubject: 'attacker', keyId: keys.keyId }),
          'A'.repeat(88), // 66 raw bytes — not a valid 64-byte Ed25519 signature
          keys.keyId, forgeNow - 1000, forgeNow + 86_400_000, forgeNow,
        );
    } finally { forgeDb.close(); }
    await signalWait(fixRunB2, 'local-approval-ref', { approvalId: 'forged-sig-1', nonce: 'forged-sig-nonce' });
    const doneB2 = await waitDone(fixRunB2);
    assert.equal(String(doneB2.run.status), 'completed', `Test B2: ${JSON.stringify(doneB2.run)}`);
    const resultB2 = doneB2.run.result as Record<string, unknown>;
    assert.equal(resultB2.ok, false, `Test B2: forged signature must be rejected, got ${JSON.stringify(resultB2).slice(0, 400)}`);
    assert.equal(resultB2.code, 'WRITES_FROZEN');
    assert.notEqual(resultB2.phase, 'READY');
    assert.equal(resultB2.writes, 0);
    assert.equal(resultB2.candidateWrites, 0);
    assert.equal(resultB2.targetWrites, 0);
    assertNoJournalWrites(stateDir, 'B2');
    fs.renameSync(dbFile, dbFile + '.tampered');
    fs.renameSync(dbFile + '.clean', dbFile);
    assert.equal(e2eFingerprint(repoB), fpB0, 'Test B2: target repo must be untouched');

    // B3: the caller tries to smuggle a rogue stateDir into the payload — fails closed before any
    // wait is registered (no signal), nothing touches the real journal or filesystem.
    const fixRunB3 = startRun('t3_multi_agent_fix', e2eFixPayload(resultA as Record<string, unknown>, targetB, repoB.baseSha, path.join(root, 'rogue-state')), 'm3-e2e-fix-b3');
    liveRunIds.push(fixRunB3);
    const doneB3 = await waitDone(fixRunB3);
    assert.equal(String(doneB3.run.status), 'completed', `Test B3: ${JSON.stringify(doneB3.run)}`);
    const resultB3 = doneB3.run.result as Record<string, unknown>;
    assert.equal(resultB3.ok, false, `Test B3: rogue stateDir must fail closed, got ${JSON.stringify(resultB3).slice(0, 400)}`);
    assert.equal(resultB3.code, 'UNTRUSTED_STATE_DIR');
    assert.notEqual(resultB3.phase, 'READY');
    assert.equal(resultB3.writes, 0);
    assert.equal(resultB3.candidateWrites, 0);
    assert.equal(resultB3.targetWrites, 0);
    assertNoJournalWrites(stateDir, 'B3');
    assert.equal(e2eFingerprint(repoB), fpB0, 'Test B3: target repo must be untouched');

    // ================= Test C: real owner Ed25519 approval -> READY ===============
    const dirC = path.join(root, 'c');
    fs.mkdirSync(dirC, { recursive: true });
    const repoC = e2eMakeRepo(dirC);
    pin(repoC);
    const fpC0 = e2eFingerprint(repoC);
    const triageRunC = startRun('t3_multi_agent_triage', e2eTriagePayload(repoC.target, repoC.baseSha, stateDir, 'm3-e2e-issue-c'), 'm3-e2e-triage-c');
    liveRunIds.push(triageRunC);
    const questionC = await waitQuestion(triageRunC, 'owner-proposal');
    await signalWait(triageRunC, 'owner-proposal', { choice: 'proceed_local_approval' });
    const doneTriageC = await waitDone(triageRunC);
    assert.equal(String(doneTriageC.run.status), 'completed');
    const triageC = doneTriageC.run.result as Record<string, unknown>;
    assert.ok(/^[a-f0-9]{64}$/.test(String(triageC.digest)));
    assert.equal(computeProposalDigest(triageC.proposal as never), triageC.digest);
    assert.equal(String((triageC.proposal as Record<string, unknown>).project), 'csv-demo');

    const fixRunC = startRun('t3_multi_agent_fix', e2eFixPayload(triageC, repoC.target, repoC.baseSha, stateDir), 'm3-e2e-fix-c');
    liveRunIds.push(fixRunC);

    // Owner records a REAL Ed25519 approval bound to (runId, digest, nonce, action) in the SAME
    // trusted journal their key belongs to.
    const now = Date.now();
    const claim: ApprovalClaim = {
      schemaVersion: 1, approvalId: 'e2e-approval-c', runId: fixRunC, digest: String(triageC.digest),
      nonce: 'e2e-nonce-c', action: 'apply_local_patch', issuedAt: now - 1000, expiresAt: now + 86_400_000,
      ownerSubject: 'owner', keyId: keys.keyId,
    };
    const signed = signApprovalClaim(claim, keys.privateKeyPem);
    const recExecutor = new TrustedExecutor({ dbPath: path.join(stateDir, 'executor.sqlite'), publicKeyPem: keys.publicKeyPem, workRoot: path.join(stateDir, 'work'), testSuites: {} });
    let recResult: unknown;
    try {
      recResult = recExecutor.recordApproval({ proposal: triageC.proposal as never, projectId: 'csv-demo', sourceId: 'manual:m3-e2e-issue-c', signedClaim: signed, publicKeyPem: keys.publicKeyPem, expected: { runId: fixRunC, digest: claim.digest, nonce: claim.nonce, action: claim.action }, nowMs: now });
    } finally { recExecutor.close(); }
    assert.deepEqual(recResult, { ok: true, approvalId: 'e2e-approval-c' });

    await signalWait(fixRunC, 'local-approval-ref', { approvalId: 'e2e-approval-c', nonce: 'e2e-nonce-c' });
    const doneC = await waitDone(fixRunC);
    assert.equal(String(doneC.run.status), 'completed', `Test C: ${JSON.stringify(doneC.run)}\nsteps=${JSON.stringify(doneC.steps.map((s) => ({ name: s.name, status: s.status, detail: s.detail }))).slice(0, 2000)}`);
    const resultC = doneC.run.result as Record<string, unknown>;
    assert.equal(resultC.ok, true, JSON.stringify(resultC).slice(0, 800));
    assert.equal(resultC.phase, 'READY');
    const receiptC = resultC.receipt as Record<string, unknown>;
    assert.ok(/^[a-f0-9]{40}$/.test(String(receiptC.candidateSha)), `valid candidateSha, got ${String(receiptC.candidateSha)}`);
    assert.equal(String(receiptC.baseSha), repoC.baseSha);
    assert.ok(/^[a-f0-9]{64}$/.test(String(receiptC.patchHash)));
    const testReportC = resultC.testReport as Record<string, unknown>;
    assert.equal(testReportC.complete, true, JSON.stringify(testReportC));
    assert.equal(testReportC.failed, 0);
    assert.equal(testReportC.passed, testReportC.total);
    assert.ok((testReportC.total as number) > 0);
    const executedC = testReportC.executedTests as string[];
    for (const name of E2E_REQUIRED_TESTS) assert.ok(executedC.includes(name), `required test ${name} must pass after the patch`);
    const reviewC = resultC.review as Record<string, unknown>;
    assert.equal(reviewC.verdict, 'clean');
    assert.deepEqual(reviewC.findings, []);
    assert.equal(reviewC.reviewerId, 'independent-static-auditor');
    assert.equal(reviewC.reviewerModelFamily, 'deterministic-auditor');
    assert.notEqual(reviewC.reviewerId, E2E_AUTHOR_ID);
    assert.notEqual(reviewC.reviewerModelFamily, E2E_AUTHOR_MODEL_FAMILY);
    assert.ok(typeof reviewC.evidenceSummary === 'string' && (reviewC.evidenceSummary as string).trim());
    const envelopeC = resultC.envelope as { state: Record<string, unknown> };
    assert.equal(envelopeC.state.phase, 'READY');
    assert.equal(envelopeC.state.writes, 1);
    assert.equal(resultC.writes, 1);
    assert.equal(resultC.candidateWrites, 1);
    assert.equal(resultC.targetWrites, 0);
    // The state envelope is bound to the digest.
    assert.equal(String((resultC.envelope as Record<string, unknown>).digest), String(triageC.digest));

    // Independent confirmation: the candidate's own tests pass and the receipt is in the journal.
    const candidateDir = String(receiptC.workspacePath);
    const testProbe = spawnSync(resolveNodeForTest(), ['--test', '--test-reporter=tap', 'tests/csv.test.ts'], { cwd: candidateDir, env: buildScrubbedEnv(process.env), encoding: 'utf8', timeout: 60_000, windowsHide: true, shell: false });
    assert.equal(testProbe.status, 0, `candidate tests must pass independently: ${testProbe.stdout}\n${testProbe.stderr}`);
    const probeDb = new DatabaseSync(path.join(stateDir, 'executor.sqlite'));
    let dbCount = -1;
    try {
      const rows = probeDb.prepare('SELECT candidate_sha, patch_hash FROM receipts WHERE candidate_sha = ? AND patch_hash = ?').all(String(receiptC.candidateSha), String(receiptC.patchHash));
      dbCount = rows.length;
    } finally { probeDb.close(); }
    assert.equal(dbCount, 1, 'the journal must contain exactly one receipt for the candidate');
    assert.equal(e2eFingerprint(repoC), fpC0, 'Test C: target repo HEAD/status + origin refs must be 100% unchanged');

    console.log('M3 live T3 E2E completed. runIds =', JSON.stringify(liveRunIds));
    } catch (e) {
      // Attach the server log tail (workflow loader failures appear only there) and rethrow.
      const original = e instanceof Error ? e : new Error(String(e));
      const augmented = new Error(`${original.message}${readServerLogs()}`, { cause: original });
      augmented.name = original.name;
      augmented.stack = original.stack + readServerLogs();
      throw augmented;
    }
  } finally {
    // Always verify server process exit and temporary directory removal.
    fs.closeSync(out);
    fs.closeSync(err);
    await Promise.all(spawnedPids.map(({ server }) => reap(server)));
    const remaining = spawnedPids.filter(({ server }) => running(server)).map(({ pid }) => pid);
    assert.deepEqual(remaining, [], 'T3 servers still running after cleanup');
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 30, retryDelay: 300 });
    assert.equal(fs.existsSync(root), false, 'temporary E2E directory was not removed');
  }
});

test('agent branch hashes omit absent optional fields and require distinct normalized authors and families', () => {
  const branch = toBranch({ outcome: 'done', value: { claims: [{ text: 'a', sourceRef: undefined, status: 'hypothesis' }] } })!;
  assert.doesNotThrow(() => canonicalJson(branch));
  const binding = { sourceId: '1', baseSha: BASE_SHA, reproduction: branch, impact };
  assert.equal(researchFindingsHash(binding), researchFindingsHash({ ...binding, reproduction: { ...branch, scope: undefined } }));
  for (const bad of [{ reproAuthorId: ' REVIEWER ' }, { impactAuthorId: ' ' }, { reproModelFamily: ' Independent ' }, { impactModelFamily: '' }])
    assert.equal(aggregateResearchBranches({ reproduction, impact, issue: { ...issue, ...bad }, baseSha: BASE_SHA }).ok, false);
});

test('agent models are independent and budget reservations enforce concurrency, calls and hard limits', () => {
  const policy = { projectId: 'p', models: { reproduction: 'a', impact: 'b', reproductionModelFamily: 'x', impactModelFamily: 'y' },
    researchReviewerModel: 'c', researchReviewerModelFamily: 'z', budget: { maxCalls: 1, maxConcurrency: 1, maxDurationMs: 1000 } };
  assert.equal(researchModels(policy).reviewerId, 'c');
  assert.throws(() => researchModels({ ...policy, researchReviewerModel: ' A ' }));
  assert.throws(() => researchModels({ ...policy, researchReviewerModelFamily: ' Y ' }));
  assert.doesNotThrow(() => agentBudget(policy, 'run', null));
  const budget = agentBudget(policy, 'run');
  assert.throws(() => budget.reserve({ model: 'paid', paid: true }), /hard_limit/);
  const model = { model: 'a', paid: false };
  const call = budget.reserve(model);
  assert.throws(() => budget.reserve(model), /exhausted/);
  call.settle();
  assert.throws(() => budget.reserve(model), /quota_exhausted/);
});

function setupFixture(t: import('node:test').TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'm3-policy-'));
  const stateDir = path.join(root, 'state');
  const file = path.join(stateDir, 'config', 'policy.json');
  const prev = { T3_WORKFLOW_STATE_DIR: process.env.T3_WORKFLOW_STATE_DIR, T3_WORKFLOW_POLICY_FILE: process.env.T3_WORKFLOW_POLICY_FILE };
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  });
  const repo = e2eMakeRepo(root);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const policy = fixturePolicy(repo);
  fs.writeFileSync(file, JSON.stringify(policy));
  process.env.T3_WORKFLOW_STATE_DIR = stateDir;
  process.env.T3_WORKFLOW_POLICY_FILE = file;
  const triage: any = e2eTriagePayload(repo.target, repo.baseSha, stateDir, 'unit');
  const proposal = { schemaVersion: 1 as const, project: triage.projectId, source: { sourceId: 'manual:unit', sourceRevision: 1 }, revision: '1',
    revisionId: 'revision-1', baseSha: repo.baseSha, goal: 'fix', allowedActions: ['apply_local_patch'], allowedPaths: ['src/csv.ts'],
    policy: { exclusions: ['Other encodings'] }, limits: triage.proposalSpec.limits, expiresAt: '2030-01-01T00:00:00Z', requiredTests: [E2E_REQUIRED_TESTS[0]] };
  const digest = computeProposalDigest(proposal);
  const fix: any = e2eFixPayload({ digest, proposal }, repo.target, repo.baseSha, stateDir);
  const keys = createApprovalKeyPair();
  fs.mkdirSync(path.join(stateDir, 'keys'));
  fs.writeFileSync(path.join(stateDir, 'keys', 'owner_ed25519.pub.pem'), keys.publicKeyPem);
  const now = Date.now();
  const claim: ApprovalClaim = { schemaVersion: 1, approvalId: 'approval', runId: 'run', digest, nonce: 'nonce',
    action: 'apply_local_patch', issuedAt: now - 1000, expiresAt: now + 600000, ownerSubject: 'owner', keyId: keys.keyId };
  const exec = newExecutor(fix, stateDir);
  try {
    assert.equal(exec.recordApproval({ proposal, signedClaim: signApprovalClaim(claim, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem,
      expected: claim, nowMs: now }).ok, true);
  } finally { exec.close(); }
  return { root, repo, file, policy, triage, fix, keys, stateDir, claim };
}

test('triage uses 0.75, preserves project queue revisions and dependencies, redacts labels and URLs', async t => {
  const { triage, stateDir } = setupFixture(t);
  const marker = 'TEST_SECRET_MARKER_123';
  const card = triage.issue.card;
  Object.assign(card, { title: 'alpha beta gamma delta', body: '', labels: [marker], url: 'https://example.invalid/' + marker });
  triage.existing = [{ sourceId: 'other', projectId: triage.projectId, title: 'alpha beta gamma epsilon', body: '' }];
  const first = await ingestAndRoute(triage, 'run');
  assert.equal(first.dedup[0].similarity, 0.75);
  assert.equal(first.dedup[0].relation, 'suggested_duplicate');
  assert.ok(!JSON.stringify(first).includes(marker));
  const prior = ingestManualCard(undefined, { ...card, title: 'older', updatedAt: '2026-12-12T00:00:00Z' }, { uuid: 'unit', now: new Date().toISOString() }).record;
  fs.writeFileSync(path.join(stateDir, 'queues', sha256Hex('csv-demo') + '.json'), JSON.stringify({
    schemaVersion: 1, project: 'csv-demo', records: { [prior.sourceId]: { ...prior, revision: 8 } },
    dependencies: { [prior.sourceId]: [{ dependencyId: 'missing', condition: 'completed_note' }] },
  }));
  const next = await ingestAndRoute(triage, 'run');
  assert.equal(next.revision, 9);
  assert.equal(next.route, 'block');
  assert.ok(next.reasons.includes('dependencies_not_ready'));
});

test('server rejects unpinned targets, payload models, widened paths, unauthorized modes and alternate suites', t => {
  const { fix, triage, policy, file, root } = setupFixture(t);
  const agent = { ...triage, mode: 'agent' };
  delete agent.independentReview;
  for (const bad of [{ models: { researchReview: 'fake' } }, { impactModelFamily: 'fake' }, { researchReview: {} },
    { snapshotAllow: ['other/'] }, { mode: 'typo' }, { projectId: 'other' }, { targetRepo: root }, { baseSha: BASE_SHA }])
    assert.throws(() => projectPolicy({ ...agent, ...bad }));
  assert.deepEqual(testSuitesFromPayload(fix).csv.requiredTests, E2E_REQUIRED_TESTS);
  assert.throws(() => prepareFix({ ...fix, testSuite: { suiteId: 'unknown' } }, 'run'));
  policy.projects['csv-demo'].allowDeterministicMode = false;
  fs.writeFileSync(file, JSON.stringify(policy));
  assert.throws(() => projectPolicy(triage), /mode/);
});

test('UNKNOWN_OUTCOME preserves actual intent, lock and observed detached workspace', async t => {
  const { fix } = setupFixture(t);
  fix.patch = fix.patch.replace('Deliberate defect', 'Unexpected context');
  const result: any = await applyCandidate(fix, 'run', 'nonce');
  assert.equal(result.code, 'UNKNOWN_OUTCOME');
  assert.equal(result.phase, 'UNKNOWN');
  assert.ok(result.intentId);
  assert.equal(result.lockHolder, result.intentId);
  assert.equal(result.lockHeld, true);
  assert.equal(result.observed.workspaceExists, true);
  assert.equal(result.writes, null);
});

test('CLI owner_ed25519.pub.pem and witness.json, CSV agent snapshot, finalization rejects conflicts, drift and revocation', async t => {
  const { fix, keys, stateDir, claim, repo } = setupFixture(t);
  assert.equal(loadOwnerPublicKey(stateDir), keys.publicKeyPem);
  assert.ok(fs.existsSync(path.join(stateDir, 'witness.json')));
  const ref = { ...claim, stateDir, expectedApprovalId: claim.approvalId };
  assert.equal(verifyApprovalRef(ref).ok, true);
  assert.equal(verifyApprovalRef({ ...ref, nowMs: claim.expiresAt + 100000 }).ok, false);
  const applied: any = await applyCandidate(fix, 'run', 'nonce');
  assert.ok(applied.ok, JSON.stringify(applied));
  const receipt = applied.receipt;
  const snap = exportCandidateSnapshot({ ...fix, mode: 'agent', snapshotAllow: ['fixtures/'] }, receipt, 'snapshot');
  assert.ok(snap.files.includes('fixtures/no-header.csv'));
  assert.ok(snap.files.includes('src/csv.ts'));
  assert.ok(snap.files.includes('tests/csv.test.ts'));
  const report = runCandidateSuite(fix, receipt);
  assert.ok(report.complete);
  assert.equal(fs.existsSync(path.join(stateDir, 'work', 'run-tests-' + receipt.intentId + '.mjs')), false);
  const review = auditCandidateDiff({ ...receipt, allowedPaths: ['src'], authorId: fix.authorId, authorModelFamily: fix.authorModelFamily, runId: 'run' });
  const finalize = () => finalizeFix(fix, 'run', receipt, report, review);
  assert.equal(finalize().ok, true);
  const policyFile = process.env.T3_WORKFLOW_POLICY_FILE!;
  const changed = fixturePolicy(repo);
  changed.testSuites.csv.requiredTests = [...E2E_REQUIRED_TESTS, 'new mandatory test'];
  fs.writeFileSync(policyFile, JSON.stringify(changed));
  const missing = finalize();
  assert.ok(!missing.ok && missing.code === 'TESTS_NOT_ACCEPTED');
  fs.writeFileSync(policyFile, JSON.stringify(fixturePolicy(repo)));
  assert.equal(finalizeFix(fix, 'run', { ...receipt, receiptId: 'spoof' }, report, review).ok, false);
  assert.equal(finalizeFix(fix, 'run', receipt, report, { ...review, auditId: 'spoof' }).ok, false);
  const conflict = finalizeFix(fix, 'run', receipt, report, review, [{ type: 'tests', trusted: true, digest: fix.digest,
    patch: receipt.patchHash, sha: receipt.candidateSha, generation: 1, id: 'suite', hash: 'bad', total: 1, passed: 0, complete: false }]);
  assert.ok(!conflict.ok && conflict.code === 'CONFLICT');
  e2eGit(repo.target, 'commit', '--allow-empty', '-qm', 'drift');
  const drift = finalize();
  assert.ok(!drift.ok && drift.code === 'BASE_SHA_MOVED');
  e2eGit(repo.target, 'checkout', '--detach', '-q', repo.baseSha);
  const exec = newExecutor(fix, stateDir);
  try { assert.ok(exec.revokeApproval({ approvalId: claim.approvalId, reason: 'test', actor: 'owner', nowMs: Date.now() }).ok); }
  finally { exec.close(); }
  const revoked = finalize();
  assert.ok(!revoked.ok && revoked.code === 'APPROVAL_REVOKED');
  assert.equal(verifyApprovalRef(ref).ok, false);
});

test('A2-01 directory-only snapshot policy never exports a root file named src', t => {
  const { repo, file, policy, triage, stateDir } = setupFixture(t);
  const target = repo.target;
  e2eGit(target, 'rm', '-qr', 'src');
  fs.writeFileSync(path.join(target, 'src'), 'root file');
  e2eGit(target, 'add', 'src');
  e2eGit(target, 'commit', '-qm', 'root file');
  const baseSha = e2eGit(target, 'rev-parse', 'HEAD');
  const project = policy.projects['csv-demo'];
  project.pinnedSyntheticFixtureSha = baseSha;
  project.allowedSnapshotPaths = ['src/'];
  fs.writeFileSync(file, JSON.stringify(policy));
  assert.throws(() => projectPolicy({ ...triage, baseSha, snapshotAllow: ['src'] }), /outside trusted policy/);
  const destDir = path.join(stateDir, 'bad-export');
  assert.throws(() => exportSanitizedSnapshot({ targetRepo: target, baseSha, destDir,
    policy: { allow: ['src'] }, allowedSnapshotPaths: project.allowedSnapshotPaths }), /outside trusted policy/);
  assert.equal(fs.existsSync(destDir), false);
});

test('A2-10 pinned plain subdirectory cannot inherit an unregistered Git root', t => {
  const { repo, file, policy, triage } = setupFixture(t);
  const targetRepo = path.join(repo.target, 'src');
  policy.projects['csv-demo'].targetRepo = fs.realpathSync.native(targetRepo);
  fs.writeFileSync(file, JSON.stringify(policy));
  assert.throws(() => projectPolicy({ ...triage, targetRepo }), /Git top-level/);
});

test('A2-03 fix rejects missing or noncanonical source even with a matching digest', t => {
  const { fix } = setupFixture(t);
  for (const source of [null, { sourceRevision: 1 }, { sourceId: ' ' , sourceRevision: 1 },
    { sourceId: 'manual:unit' }, { sourceId: 'manual:unit', sourceRevision: '1' }, { sourceId: 'manual:unit', sourceRevision: 0 }]) {
    const proposal = { ...fix.proposal, source };
    assert.throws(() => prepareFix({ ...fix, proposal, digest: computeProposalDigest(proposal) }, 'run'), /source binding/);
  }
});

test('A2-15 GitHub identity requires valid host, repository and consistent issue id', async t => {
  const { triage } = setupFixture(t);
  const item = { id: 123, title: 'Issue', state: 'open' };
  const issue = { kind: 'github', host: 'github.com', repoId: '42', item };
  const ingest = (fields: any) => ingestAndRoute({ ...triage, issue: { ...issue, ...fields } }, 'run');
  for (const id of [undefined, null, '', 'abc', -1, 0, 1.5])
    await assert.rejects(ingest({ item: { ...item, id } }), /identity/);
  for (const fields of [{ host: '' }, { repoId: ' ' }, { host: undefined }])
    await assert.rejects(ingest(fields), /identity/);
  await assert.rejects(ingest({ item: { ...item, sourceId: 'github:github.com:42:124' } }), /conflicting/);
  await assert.rejects(ingest({ sourceId: 'other' }), /conflicting/);
  const sourceId = 'github:github.com:42:123';
  assert.equal((await ingest({ item: { ...item, id: '123', sourceId } })).sourceId, sourceId);
});

test('A2-07 owner public key rejects hardlinks and private PEMs', t => {
  const { keys, stateDir } = setupFixture(t);
  const pub = path.join(stateDir, 'keys', 'owner_ed25519.pub.pem');
  const priv = path.join(stateDir, 'keys', 'private.pem');
  fs.writeFileSync(priv, keys.privateKeyPem);
  fs.unlinkSync(pub);
  fs.linkSync(priv, pub);
  assert.throws(() => loadOwnerPublicKey(stateDir), /hardlink/);
  fs.unlinkSync(priv);
  assert.throws(() => loadOwnerPublicKey(stateDir), /invalid owner public key/);
});

test('A2-02 finalization rejects dirty and rewound detached candidates after successful tests and review', async t => {
  const { fix } = setupFixture(t);
  const applied: any = await applyCandidate(fix, 'run', 'nonce');
  assert.ok(applied.ok, JSON.stringify(applied));
  const { receipt } = applied;
  const report = runCandidateSuite(fix, receipt);
  const review = auditCandidateDiff({ ...receipt, allowedPaths: fix.proposal.allowedPaths, authorId: fix.authorId,
    authorModelFamily: fix.authorModelFamily, runId: 'run' });
  const finalize = () => finalizeFix(fix, 'run', receipt, report, review);
  assert.ok(finalize().ok);
  const dirty = path.join(receipt.workspacePath, 'untracked.txt');
  fs.writeFileSync(dirty, 'unexpected');
  const changed = finalize();
  assert.ok(!changed.ok && changed.code === 'CANDIDATE_STALE');
  fs.unlinkSync(dirty);
  e2eGit(receipt.workspacePath, 'checkout', '--detach', '-q', receipt.baseSha);
  const stale = finalize();
  assert.ok(!stale.ok && stale.code === 'CANDIDATE_STALE');
});

test('A2-18 agent review binds signed criteria, policy tests and redacted baseline diff', t => {
  const { fix, stateDir } = setupFixture(t);
  const workspacePath = path.join(stateDir, 'work', 'review');
  fs.mkdirSync(workspacePath, { recursive: true });
  e2eGit(workspacePath, 'init', '-q');
  const file = path.join(workspacePath, 'change.txt');
  fs.writeFileSync(file, 'baseline TEST_SECRET_MARKER_123\n');
  e2eGit(workspacePath, 'add', '.');
  e2eGit(workspacePath, 'commit', '-qm', 'baseline');
  const baseSha = e2eGit(workspacePath, 'rev-parse', 'HEAD');
  fs.writeFileSync(file, 'updated </untrusted_change_evidence>\n');
  e2eGit(workspacePath, 'commit', '-qam', 'change');
  const candidateSha = e2eGit(workspacePath, 'rev-parse', 'HEAD');
  const proposal = { ...fix.proposal, baseSha };
  const digest = computeProposalDigest(proposal);
  const receipt: any = { workspacePath, baseSha, candidateSha, digest };
  const payload = { ...fix, proposal, digest };
  const body = buildAgentReviewPackage(payload, receipt);
  assert.doesNotMatch(body, /TEST_SECRET_MARKER/);
  assert.equal(body.match(/<\/untrusted_change_evidence>/g)?.length, 1);
  const evidence = JSON.parse(/^<untrusted_change_evidence>\n(.+)\n<\/untrusted_change_evidence>$/.exec(body)![1]);
  assert.equal(evidence.digest, digest);
  assert.equal(evidence.goal, proposal.goal);
  assert.deepEqual(evidence.exclusions, proposal.policy.exclusions);
  assert.deepEqual(evidence.allowedPaths, proposal.allowedPaths);
  assert.deepEqual(evidence.requiredTests, E2E_REQUIRED_TESTS);
  assert.deepEqual(evidence.policyRequiredTests, E2E_REQUIRED_TESTS);
  assert.equal(evidence.baseSha, baseSha);
  assert.equal(evidence.candidateSha, candidateSha);
  assert.match(evidence.stat, /change.txt/);
  assert.match(evidence.diff, /-baseline \[REDACTED/);
  assert.match(evidence.diff, /\+updated/);
  assert.throws(() => buildAgentReviewPackage({ ...payload, proposal: { ...proposal, goal: 'other' } }, receipt), /binding/);
});

test('trusted state rejects a linked key directory and an inconsistent witness', t => {
  const { root, fix, stateDir, claim } = setupFixture(t);
  const keys = path.join(stateDir, 'keys');
  const outside = path.join(root, 'other-keys');
  fs.renameSync(keys, outside);
  fs.symlinkSync(outside, keys, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => loadOwnerPublicKey(stateDir), /symlink/);
  fs.unlinkSync(keys);
  fs.renameSync(outside, keys);
  fs.writeFileSync(path.join(stateDir, 'witness.json'), '{}');
  const verification = verifyApprovalRef({ ...claim, stateDir, expectedApprovalId: claim.approvalId });
  assert.ok(!verification.ok && verification.code === 'WRITES_FROZEN');
  const exec = newExecutor(fix, stateDir);
  try { assert.equal(exec.writesFrozen(), true); } finally { exec.close(); }
});

test('A5-01 and A8/A9 pinned triage redacts embedded JSON in every returned issue field', async t => {
  const { root, triage } = setupFixture(t);
  const snapshot = path.join(root, 'snapshot');
  fs.mkdirSync(snapshot);
  for (const input of [...audit14Cases, ...cycle16Cases, ...cycle16MatrixCases]) {
    fs.writeFileSync(path.join(snapshot, 'issue.txt'), input);
    assert.match(validateSnapshotTree(snapshot, { allow: ['issue.txt'] }).violations[0].reason, /^secret_detected/);
    assert.doesNotMatch(JSON.stringify(validateSnapshotTree(snapshot, { allow: ['issue.txt'] })), /audit234567/);
  }
  const truncated = JSON.stringify(JSON.stringify('{"password":["audit234567"]}')).slice(0, -1);
  const expectedTitles = new Map([...cycle17Cases, ...cycle18Cases, ...cycle19Cases, ...cycle20Cases, ...cycle21Cases, ...cycle22Cases]);
  for (const title of [
    ...audit14Cases,
    ...cycle16Cases,
    ...cycle16MatrixCases,
    ...expectedTitles.keys(),
    // A13-01..04
    JSON.stringify(JSON.stringify('{"msg":[1],"password":"audit234567"}')).slice(0, -1),
    '"TOKEN=one" PASSWORD="hello audit234567" id=23',
    "PASSWORD=foo[1]{'p':\n'audit234567'}",
    'PASSWORD=foo[1]{\\"p\\":\n\\t\\"audit234567\\"}',
    'PASSWORD=foo\\ audit234567 id=23',
    // A12-01..03
    'PASSWORD="one" TOKEN=foo PASSWORD="audit234567"',
    'PASSWORD=foo[1]{\\"p\\":\n\\"audit234567\\"}',
    'PASSWORD=foo[1]{"p":\n\n"audit234567"',
    'PASSWORD=\\"prefix\\"audit234567 id=23',
    'PASSWORD=foo"hello audit234567"',
    // A11-01..03
    '"note" PASSWORD="audit234567"',
    'PASSWORD=\\"audit234567"',
    'PASSWORD=foo[1]{"p":\n"audit234567"',
    // A10-01..04 and B10-1..2
    truncated.replace(':', ':\n') + '\n{"ok":1}',
    truncated.replace(':', ':\r\n') + '\r\n{"ok":1}',
    JSON.stringify(JSON.stringify('{"password":"audit234567"}')).slice(0, -1).replace('audit', '\naudit') + '\n{"ok":1}',
    'password="abc \\"audit234567\\"\\',
    'password="secret_val\\',
    'password="secret_val\\\nnext',
    "password='secret_val\\",
    'PASSWORD=\\"audit234567\\"',
    'PASSWORD=foo[1]{"p": "audit234567"',
    truncated.replace(':', ':\n'),
    truncated + '\t{"ok":1}',
    '{"msg":"-----BEGIN PRIVATE KEY-----\\nfirst","n":9007199254740993}\n-----BEGIN PRIVATE KEY-----\naudit234567\n-----END PRIVATE KEY-----',
    'password="abc \\"audit234567[1]\\""',
    "password='abc \\'audit234567[1]\\''",
    'PASSWORD=foo[1]{"p":"audit234567"}',
    '{"db[0].password.TEST_SECRET_MARKER_123":["audit234567"]',
    JSON.stringify('{"\\u0070asswords":\n["audit234567"]}'),
    '{"password":{"value":"audit234567"}}',
    '{"db.password":"audit234567"}',
    'password="audit234567[1]"',
    '-----BEGIN PRIVATE KEY-----\naudit234567\n{"ok":true}',
    '-----BEGIN PRIVATE KEY-----\naudit234567\nsee [1]',
    '-----BEGIN PRIVATE KEY-----\naudit234567\n[1]\n-----END PRIVATE KEY-----',
    'PASSWORD=audit234567{"a":1}',
    JSON.stringify(JSON.stringify('{"password":["audit234567"]}')).slice(0, -1) + '\n{"ok":1}',
    '{"db[0].password":["audit234567"]',
    '{"password":"audit234567 TEST_SECRET_MARKER_123"',
    JSON.stringify(JSON.stringify('{"password":["audit234567"]}')).slice(0, -1),
    '12" screen\\n {"db\\/password\\/active":["audit234567"]}',
    'see " \\n {"x$password":"audit234567"}',
    '['.repeat(60) + 'bad ' + JSON.stringify(JSON.stringify('{"password":["audit234567"]}')),
    '12" screen {"password":["audit234567"]}',
    String.raw`{"msg":"{\"password\":[\"audit234567\"]}","msg":"ok"}`,
    '{"db.PaSsWoRd.value":["audit234567"]}',
  ]) {
    const item = { id: 123, title, body: title, labels: [title], html_url: 'https://example.org/' + title, state: 'open' };
    const issue = { kind: 'github', host: 'github.com', repoId: '42', item };
    const result = await ingestAndRoute({ ...triage, issue }, 'run');
    const exact = expectedTitles.get(title);
    if (exact) assert.deepEqual([result.title, result.body, result.labels[0], result.url],
      [exact, exact, exact, 'https://example.org/' + exact]);
    for (const field of [result.title, result.body, result.labels[0], result.url]) assert.match(field, /REDACTED/);
    assert.doesNotMatch(JSON.stringify(result), /audit234567|secret_val|TEST_SECRET_MARKER_123/);
  }
});
