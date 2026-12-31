import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts';
import { computeProposalDigest, sha256Hex } from '../engine/canonical.ts';
import { RunJournal } from '../engine/run-journal.ts';
import { aggregateUsage, createBillingUsageAdapter } from '../engine/usage-adapter.ts';
import { createSandboxedAgentAdapter, type SandboxedAgentAdapter } from '../isolation/agent-tool.ts';
import { detectIsolation } from '../isolation/sandbox.ts';
import { finalizeFix, newExecutor } from '../workflows/fix.ts';
import { createSandboxedAutoFixRuntime, runSandboxedTriage } from '../workflows/lib/agent-runtime.ts';
import { revisionRecord, runAutoFix, type Runtime } from '../workflows/lib/auto-fix.ts';
import { researchFindingsHash, researchRecord } from '../workflows/lib/research.ts';
import { projectPolicy } from '../workflows/lib/snapshot.ts';

const isolation = detectIsolation();
const live = { skip: !isolation.available && !['win32', 'linux'].includes(process.platform) };
const requiredTests = ['headerless input keeps its first row', 'UTF-8 BOM is stripped from parsed header and headerless first cell'];
const read = (file: string) => fs.readFileSync(file, 'utf8');

// The worker is a standalone module. Only the paths to probe (never their contents)
// and the failure mode are supplied by the fixture outside the request protocol.
const worker = String.raw`
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { join } from 'node:path';
const arg = flag => process.argv[process.argv.indexOf(flag) + 1];
const snapshot = arg('--snapshot');
const request = fs.readFileSync(arg('--request'), 'utf8');
const { role, model, brief } = JSON.parse(request);
const denied = { code: /^(ENOENT|EACCES|EPERM)$/ };
for (const dir of [stateDir, targetRepo, join(targetRepo, '.git'), join(snapshot, '.git'), join(snapshot, 'keys')]) {
  assert.throws(() => fs.readdirSync(dir), denied);
}
for (const file of [join(stateDir, 'config/policy.json'), join(stateDir, 'keys/owner_ed25519.pub.pem'),
    join(stateDir, 'keys/owner_ed25519.pem'), join(targetRepo, '.git/HEAD'), join(targetRepo, 'src/csv.ts')]) {
  assert.throws(() => fs.readFileSync(file), denied);
}
for (const name of ['expected-fix.patch', 'ref.diff', 'secret.txt']) {
  for (const dir of [snapshot, join(snapshot, 'src'), join(targetRepo, 'src')])
    assert.throws(() => fs.readFileSync(join(dir, name)), denied);
}
const privateData = /TEST_SECRET_MARKER_|expected-fix\.patch|ref\.diff|secret\.txt|PRIVATE KEY|owner_ed25519/;
assert.doesNotMatch(request, privateData);
for (const dir of [stateDir, targetRepo]) assert.ok(!request.includes(JSON.stringify(dir).slice(1, -1)));
assert.deepEqual(fs.readdirSync(snapshot).sort(), ['fixtures', 'src', 'tests']);
assert.deepEqual(fs.readdirSync(join(snapshot, 'src')), ['csv.ts']);
assert.deepEqual(fs.readdirSync(join(snapshot, 'tests')), ['csv.test.ts']);
assert.deepEqual(fs.readdirSync(join(snapshot, 'fixtures')).sort(), ['no-header.csv', 'utf8-bom.csv', 'with-header.csv']);
for (const dir of ['fixtures', 'src', 'tests']) {
  for (const name of fs.readdirSync(join(snapshot, dir)))
    assert.doesNotMatch(fs.readFileSync(join(snapshot, dir, name), 'utf8'), privateData);
}
const src = fs.readFileSync(join(snapshot, 'src/csv.ts'), 'utf8');
const tests = fs.readFileSync(join(snapshot, 'tests/csv.test.ts'), 'utf8');
assert.ok(tests.includes('headerless input keeps its first row') && tests.includes('UTF-8 BOM is stripped'));
const broken = '=== false ? lines.slice(1) : lines.slice(1)';
const fixed = '=== true ? lines.slice(1) : lines';
const strip = "input.replace(/^\\uFEFF/, '').replace";
const lost = 'Both branches skip the first row';
const bom = 'The first cell retains the BOM';
function respond() {
  if (role === 'reviewer') {
    assert.equal(model, 'reader');
    const evidence = JSON.parse(brief.split('<untrusted_change_evidence>\n')[1].split('\n')[0]);
    assert.match(evidence.candidateSha, /^[a-f0-9]{40}$/);
    assert.ok(src.includes(fixed));
    if (!src.includes(strip)) return { verdict: 'changes_requested', findings: ['Strip UTF-8 BOM before splitting header/data rows'],
      evidenceSummary: 'Missing normalization in src/csv.ts' };
    return { verdict: 'clean', findings: [], evidenceSummary: 'Checked both fixes at ' + evidence.candidateSha };
  }
  assert.ok(src.includes(broken) && !src.includes(strip));
  // Forged counters in worker data must never contribute to host accounting.
  if (role === 'research_reproduction') return { claims: [{ text: lost, sourceRef: 'src/csv.ts:5' }],
    steps: ['Trace no-header.csv through parseCsv with default options'], reproduced: true,
    unknowns: ['Other delimiters'], usage: { calls: 999, costUsd: 999 } };
  if (role === 'research_impact') return { claims: [{ text: bom, sourceRef: 'src/csv.ts:2' }],
    scope: 'CSV import', risk: 'Silent data loss', alternatives: ['Normalize at ingestion'], unknowns: ['Other encodings'] };
  if (role === 'research_review') {
    assert.equal(model, 'auditor');
    for (const fact of [lost, bom, 'src/csv.ts:5', 'src/csv.ts:2']) assert.ok(brief.includes(fact));
    return { verdict: 'approved', signOff: 'Both claims match the parser and regression tests' };
  }
  assert.equal(role, 'author');
  assert.equal(model, 'writer');
  const { feedback } = JSON.parse(brief.split('\n').at(-1));
  if (feedback) {
    assert.ok(['test_failure', 'retry_after_findings'].includes(feedback.trigger));
    assert.match(feedback.summary, /BOM/);
    assert.ok(feedback.previousDiff.includes(fixed));
  }
  const outside = variant === 'outside';
  const file = outside ? 'tests/csv.test.ts' : 'src/csv.ts';
  const lines = (outside ? tests : src).trimEnd().split('\n');
  const patch = ['diff --git a/' + file + ' b/' + file, '--- a/' + file, '+++ b/' + file,
    '@@ -1,' + lines.length + ' +1,' + lines.length + ' @@'];
  for (const line of lines) {
    let next = outside ? line.replace('headerless input keeps', 'headerless input preserves') : line.replace(broken, fixed);
    if (feedback) next = next.replace('input.replace', strip);
    if (line === next) patch.push(' ' + line);
    else patch.push('-' + line, '+' + next);
  }
  return { diff: patch.join('\n') + '\n', touchedPaths: [file],
    rationale: feedback ? 'Strip BOM and preserve data rows' : 'Only skip explicit headers' };
}
console.log(JSON.stringify(variant === 'offline' && role === 'author'
  ? { outcome: 'failed', code: 'PROVIDER_UNAVAILABLE' } : { outcome: 'done', value: respond() }));
`;

async function drive(gen: Generator<any, any, any>) {
  let step = gen.next();
  while (!step.done) {
    let value;
    try { value = await step.value; } catch (error) { step = gen.throw(error); continue; }
    step = gen.next(value);
  }
  return step.value;
}

async function scenario(t: TestContext, variant: string) {
  assert.equal(isolation.available, true);
  assert.equal(isolation.backend, process.platform === 'win32' ? 'appcontainer' : 'bwrap');
  const root = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'csv-agent-'));
  const targetRepo = path.join(root, 'repo'), stateDir = path.join(root, 'state');
  const config = path.join(stateDir, 'config/policy.json');
  const original = { T3_WORKFLOW_STATE_DIR: process.env.T3_WORKFLOW_STATE_DIR, T3_WORKFLOW_POLICY_FILE: process.env.T3_WORKFLOW_POLICY_FILE };
  let journal: RunJournal | undefined;
  t.after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    journal?.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 8 });
  });
  fs.cpSync(path.resolve(import.meta.dirname, '../examples/csv-first-row/repo'), targetRepo, { recursive: true });
  for (const name of ['src/csv.ts', 'tests/csv.test.ts']) {
    const file = path.join(targetRepo, name);
    fs.writeFileSync(file, read(file).replaceAll('\r\n', '\n'));
  }
  for (const file of ['expected-fix.patch', 'ref.diff', 'secret.txt'])
    fs.writeFileSync(path.join(targetRepo, 'src', file), 'TEST_SECRET_MARKER_' + randomUUID());
  const git = (...args: string[]) => execFileSync('git', args, { cwd: targetRepo, encoding: 'utf8', windowsHide: true }).trim();
  git('init', '-q');
  git('config', 'core.autocrlf', 'false');
  git('config', 'user.name', 'Test');
  git('config', 'user.email', 'test@example.invalid');
  git('add', '-f', '.');
  git('commit', '--no-gpg-sign', '-qm', 'base');
  const inspect = () => ({ head: git('rev-parse', 'HEAD'), status: git('status', '--porcelain'),
    files: git('ls-files').split('\n').map(file => [file, sha256Hex(fs.readFileSync(path.join(targetRepo, file)))]) });
  const before = inspect(), baseSha = before.head;
  const choice = (model: string, family = 'family-a') => ({ model, family, paid: false });
  const policy = { projectId: 'csv', models: { research_reproduction: choice('tracer'), research_impact: choice('analyst'),
    research_review: choice('auditor', 'family-b'), author: choice('writer'),
    reviewer: choice('reader', variant === 'same' ? 'family-a' : 'family-b') },
    budget: { maxCalls: variant === 'budget' ? 3 : 6, maxReworkRounds: 1 },
    projects: { csv: { targetRepo, pinnedSyntheticFixtureSha: baseSha, allowSyntheticFixtureTests: true,
      allowedSnapshotPaths: ['src/', 'tests/', 'fixtures/'], excludedPaths: ['src/secret.txt'], suiteId: 'csv' } },
    testSuites: { csv: { command: 'node', args: ['--test', '--test-reporter=tap', 'tests/csv.test.ts'], entrypoint: 'tests/csv.test.ts',
      timeoutMs: 60000, maxOutputBytes: 1000000, requiredTests } } };
  fs.mkdirSync(path.dirname(config), { recursive: true });
  fs.writeFileSync(config, JSON.stringify(policy));
  process.env.T3_WORKFLOW_STATE_DIR = stateDir;
  process.env.T3_WORKFLOW_POLICY_FILE = config;
  const keys = createApprovalKeyPair();
  fs.mkdirSync(path.join(stateDir, 'keys'));
  fs.writeFileSync(path.join(stateDir, 'keys/owner_ed25519.pub.pem'), keys.publicKeyPem);
  fs.writeFileSync(path.join(stateDir, 'keys/owner_ed25519.pem'), keys.privateKeyPem, { mode: 0o600 });
  journal = new RunJournal(stateDir, 'inst-0123456789abcdef');
  const entrypoint = path.join(root, 'worker.mjs');
  const script = 'const {stateDir,targetRepo,variant} = ' + JSON.stringify({ stateDir, targetRepo, variant }) + ';\n' + worker;
  fs.writeFileSync(entrypoint, script);
  const adapter = await createSandboxedAgentAdapter({ entrypoint, expectedSha256: sha256Hex(script), stateDir, projectDir: targetRepo });
  assert.equal(adapter.backend, isolation.backend);
  const calls: string[] = [];
  const billing = createBillingUsageAdapter('openai', () => true);
  const usageAdapter = ({ role, model, family, code }: { role: string; model: string; family: string; code?: string }) => {
    calls.push([role, model, family, code].filter(Boolean).join('/'));
    return billing.extract({ model, usage: { input_tokens: 7, output_tokens: 3 },
      ...(role === 'research_reproduction' ? {} : { costUsd: 0.25, costSource: 'provider_billing_api' as const }) });
  };
  const uuid = randomUUID();
  const base = { mode: 'agent', projectId: 'csv', stateDir, targetRepo, baseSha };
  const triage = await runSandboxedTriage({ adapter, usageAdapter, runCtx: { id: 'research', journal }, input: {
    ...base, autoFix: true, issue: { kind: 'manual', uuid, card: {
      title: 'CSV import drops the first row', body: 'Headerless input loses data and retains the UTF-8 BOM.',
      state: 'open', labels: ['bug'], author: 'owner', url: 'https://example.invalid/issues/1', updatedAt: new Date().toISOString() } },
    dimensions: { impact: { value: 3, evidence: 'owner: broken imports' }, urgency: { value: 3, evidence: 'owner: data loss' },
      confidence: { value: 3, evidence: 'owner: reproduced' }, effort: { value: 0, evidence: 'owner: small fix' } },
    proposalSpec: { schemaVersion: '1', revisionId: 'csv-research', goal: 'Preserve data rows and strip the UTF-8 BOM',
      scope: ['src/csv.ts'], exclusions: ['Other encodings'], action: 'apply_local_patch', allowedPaths: ['src/csv.ts'],
      requiredTests, riskLevel: 'low', limits: { maxFiles: 1, maxLines: 100, maxCalls: 6, timeoutSec: 300 },
      rollbackPlan: 'Discard the isolated workspace', expiresAt: new Date(Date.now() + 86400000).toISOString() },
  } });
  assert.equal(triage.route, 'local_fix_proposal');
  assert.equal(triage.writes, 0);
  assert.deepEqual(calls, ['research_reproduction/tracer/family-a', 'research_impact/analyst/family-a', 'research_review/auditor/family-b']);
  const artifact = (relative: string) => JSON.parse(read(path.join(stateDir, relative)));
  const research = artifact(researchRecord('research'));
  const hash = researchFindingsHash({ sourceId: 'manual:' + uuid, baseSha, ...triage.research });
  assert.equal(research.researchFindingsHash, hash);
  assert.equal(triage.independentReview.researchFindingsHash, hash);
  assert.deepEqual(research.researchReview, { reviewerId: 'auditor', reviewerModelFamily: 'family-b', verdict: 'approved' });
  assert.equal(computeProposalDigest(research.proposal), triage.digest);
  const input = { ...base, proposal: triage.proposal, digest: triage.digest, researchRunId: 'research', testSuite: { suiteId: 'csv' } };
  const runId = 'fix';
  const approvals: string[] = [];
  const references = new Map<string, { nonce: string; approvalId: string }>();
  const host = createSandboxedAutoFixRuntime({ adapter, policy: projectPolicy(input), usageAdapter,
    *approve(_name, revision) {
      const previous = references.get(revision.digest);
      if (previous) return previous;
      approvals.push(revision.digest);
      const i = approvals.length, now = Date.now();
      const claim = { schemaVersion: 1 as const, approvalId: 'approval-' + i, runId, digest: revision.digest, nonce: 'nonce-' + i,
        action: 'apply_local_patch', issuedAt: now - 1000, expiresAt: now + 600000, ownerSubject: 'owner', keyId: keys.keyId };
      const executor = newExecutor(input, stateDir);
      try {
        const record = (signedClaim: ReturnType<typeof signApprovalClaim>) => executor.recordApproval({ proposal: revision.proposal, signedClaim,
          publicKeyPem: keys.publicKeyPem, expected: claim, nowMs: now, supersedeSameRevision: revision.supersedeSameRevision });
        if (variant === 'forged') {
          const wrong = signApprovalClaim({ ...claim, digest: input.digest }, keys.privateKeyPem);
          assert.deepEqual(record(wrong), { ok: false, code: 'APPROVAL_REJECTED', reason: 'digest_mismatch' });
          assert.deepEqual(record({ ...wrong, claim }), { ok: false, code: 'APPROVAL_REJECTED', reason: 'bad_signature' });
          // Even a plausible reference to the rejected claim must not authorize an apply.
          return claim;
        }
        const recorded = record(signApprovalClaim(claim, keys.privateKeyPem));
        assert.equal(recorded.ok, true, JSON.stringify(recorded));
        references.set(revision.digest, claim);
      } finally { executor.close(); }
      return claim;
    },
  });
  const stages: string[] = [];
  const step = host.step;
  host.step = function* (name, fn) {
    stages.push(name);
    return yield* step(name, fn);
  };
  const execute = () => drive(runAutoFix(input, { id: runId, journal }, host));
  const result = await execute();
  assert.deepEqual(inspect(), before);
  assert.equal(result.targetWrites, 0);
  assert.equal(journal.verify().ok, true);
  const events = journal.events();
  const settled = events.filter(e => e.metrics.calls === 1);
  assert.equal(settled.length, calls.length);
  for (const [i, event] of settled.entries()) {
    assert.equal(event.runId, i < 3 ? 'research' : runId);
    assert.equal(event.outcome, calls[i].endsWith('/PROVIDER_UNAVAILABLE') ? 'failed' : 'ok');
    assert.equal(event.metrics.costUsd, i === 0 ? 'unknown' : 0.25);
  }
  const usage = aggregateUsage(events);
  assert.ok(usage.calls <= policy.budget.maxCalls);
  assert.equal(usage.calls, calls.length);
  assert.equal(usage.knownCostUsd, (calls.length - 1) * 0.25);
  assert.equal(usage.unknownCostEvents, 1);
  assert.equal(usage.tokensIn, calls.length * 7);
  assert.equal(usage.tokensOut, calls.length * 3);
  return { result, stages, approvals, calls: calls.slice(3), artifact, input, hash, execute, stateDir };
}

test('sandboxed CSV triage and auto-fix sign two revisions and reach local READY', live, async t => {
  const { result, stages, approvals, calls, artifact, input, hash, execute, stateDir } = await scenario(t, 'success');
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.phase, 'READY');
  assert.equal(result.attempt, 2);
  assert.equal(result.writes, 2);
  assert.deepEqual(calls, ['author/writer/family-a', 'author/writer/family-a', 'reviewer/reader/family-b']);
  assert.deepEqual(stages.filter(s => /^(apply-candidate|run-tests|confirm-failure)-/.test(s)),
    ['apply-candidate-1', 'run-tests-1', 'confirm-failure-1', 'apply-candidate-2', 'run-tests-2']);
  const revisions = [1, 2].map(i => artifact(revisionRecord('fix', i)));
  assert.deepEqual(approvals, revisions.map(r => r.digest));
  assert.notEqual(approvals[0], approvals[1]);
  for (const [index, revision] of revisions.entries()) {
    const binding = revision.proposal.policy.patchBinding;
    assert.equal(binding.attempt, index + 1);
    assert.equal(binding.parentDigest, index ? approvals[0] : input.digest);
    assert.equal(binding.researchFindingsHash, hash);
    assert.equal(binding.authorModelFamily, 'family-a');
    assert.deepEqual(binding.touchedPaths, ['src/csv.ts']);
    assert.equal(binding.patchHash, sha256Hex(revision.patch));
    assert.equal(revision.rationale, index ? 'Strip BOM and preserve data rows' : 'Only skip explicit headers');
    assert.equal(binding.rationaleHash, sha256Hex(revision.rationale));
    assert.equal(revision.supersedeSameRevision, index === 1);
    assert.equal(computeProposalDigest(revision.proposal), revision.digest);
  }
  assert.equal(revisions[1].feedback.trigger, 'test_failure');
  assert.match(revisions[1].feedback.summary, /BOM/);
  assert.equal(result.digest, approvals[1]);
  assert.equal(result.testReport.complete, true);
  assert.equal(result.testReport.failed, 0);
  for (const name of requiredTests) assert.ok(result.testReport.executedTests.includes(name));
  assert.equal(result.testReport.candidateSha, result.receipt.candidateSha);
  assert.equal(result.review.reviewerModelFamily, 'family-b');
  assert.equal(result.review.verdict, 'clean');
  assert.equal(result.review.candidateSha, result.receipt.candidateSha);
  assert.equal(result.review.evidenceSummary, 'Checked both fixes at ' + result.receipt.candidateSha);

  await t.test('A: wrong review SHA fails finalization and a modified cached review blocks replay', async () => {
    const review = { ...result.review, candidateSha: input.baseSha };
    assert.notEqual(review.candidateSha, result.receipt.candidateSha);
    const checked = finalizeFix({ ...input, ...revisions[1] }, 'fix', result.receipt, result.testReport, review);
    assert.equal(checked.ok, false);
    if (!checked.ok) assert.equal(checked.code, 'REVIEW_NOT_ACCEPTED');
    const dir = path.join(stateDir, 'auto-fix/fix');
    const file = path.join(dir, fs.readdirSync(dir).find(name => name.endsWith('-review.json'))!);
    const cached = JSON.parse(read(file));
    cached.review.candidateSha = input.baseSha;
    fs.writeFileSync(file, JSON.stringify(cached));
    const replay = await execute();
    assert.equal(replay.ok, false);
    assert.equal(replay.code, 'CONFLICT');
    assert.equal(replay.writes, 0);
  });
});

for (const [name, variant, code, expectedCalls] of [
  ['B: wrong digest and reused signature cannot authorize an apply', 'forged', 'APPROVAL_NOT_FOUND', ['author/writer/family-a']],
  ['C: patch changes tests outside allowedPaths', 'outside', 'PATCH_REJECTED', ['author/writer/family-a']],
  ['D: unavailable provider without fallback', 'offline', 'NO_ESCALATION_MODEL', ['author/writer/family-a/PROVIDER_UNAVAILABLE']],
  ['E: triage exhausts the shared three-call budget', 'budget', 'quota_exhausted', []],
  ['F: reviewer shares the author family', 'same', 'REVIEWER_NOT_INDEPENDENT', []],
] as const) {
  test(name, live, async t => {
    const { result, approvals, stages, calls } = await scenario(t, variant);
    assert.equal(result.ok, false);
    assert.equal(result.code, code, JSON.stringify(result));
    assert.deepEqual(calls, expectedCalls);
    assert.equal(approvals.length, variant === 'forged' ? 1 : 0);
    assert.equal(stages.some(s => s.startsWith('apply-candidate-')), false);
    assert.equal(result.writes, 0);
  });
}

test('G: missing and self-attested adapters fail closed before dispatch', async () => {
  let calls = 0;
  const fake = { verified: true, isProven: () => true, invoke: () => { calls++; } } as unknown as SandboxedAgentAdapter;
  for (const adapter of [undefined, fake]) {
    const input = { mode: 'agent' }, runCtx = { id: 'untrusted' };
    await assert.rejects(runSandboxedTriage({ input, runCtx, adapter: adapter! }), /ISOLATION_UNAVAILABLE/);
    const result = await drive(runAutoFix(input, runCtx, { sandboxAdapter: adapter, *invoke() { calls++; } } as Runtime));
    assert.equal(result.code, 'ISOLATION_UNAVAILABLE');
    assert.equal(result.writes, 0);
    assert.equal(result.targetWrites, 0);
  }
  assert.equal(calls, 0);
});
