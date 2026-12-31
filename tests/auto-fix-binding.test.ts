import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts'
import { computeProposalDigest, sha256Hex } from '../engine/canonical.ts'
import { TrustedExecutor } from '../engine/executor.ts'
import { buildBoundProposal, computePatchHash, parsePatchBinding, verifyPatchMatchesBinding } from '../engine/patch-binding.ts'
import { validatePatchAgainstBase } from '../engine/patch-preflight.ts'
import { verifyIndependentReviewReport } from '../engine/review.ts'

const action = 'apply_local_patch'
const file = 'src/csv.js'
const diff = 'diff --git a/src/csv.js b/src/csv.js\n--- a/src/csv.js\n+++ b/src/csv.js\n@@ -1 +1 @@\n-export const csv = rows => rows.slice(1)\n+export const csv = rows => rows.slice(0)\n'
const tampered = diff.replace('slice(0)', 'slice(2)')
function revision(baseSha = 'a'.repeat(40)) {
  const proposal = { schemaVersion: 1 as const, project: 'csv', source: { sourceId: 's', sourceRevision: 1 },
    revision: 'r1', revisionId: 'rev-1', baseSha, goal: 'Keep first row', allowedActions: [action],
    allowedPaths: ['src'], requiredTests: ['csv'], policy: {}, limits: {}, expiresAt: '2100-01-01T00:00:00Z' }
  const binding = { version: 1 as const, mode: 'auto' as const, patchHash: computePatchHash(diff),
    researchFindingsHash: sha256Hex('research'), parentDigest: computeProposalDigest(proposal), attempt: 1,
    authorId: 'author-2', authorModelFamily: 'family-2', touchedPaths: [file], rationaleHash: sha256Hex('Keep first row') }
  return { proposal, binding, bound: buildBoundProposal(proposal, binding) }
}

function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'binding-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const targetRepo = path.join(root, 'тест repo')
  fs.mkdirSync(path.join(targetRepo, 'src'), { recursive: true })
  const git = (...args: string[]) => execFileSync('git', ['-c', 'core.autocrlf=false', ...args], {
    cwd: targetRepo, windowsHide: true, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '',
      GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 'test', GIT_AUTHOR_EMAIL: 't@local.invalid',
      GIT_COMMITTER_NAME: 'test', GIT_COMMITTER_EMAIL: 't@local.invalid' } })
  git('init', '-q', '--template=')
  const csv = path.join(targetRepo, file)
  fs.writeFileSync(csv, 'export const csv = rows => rows.slice(1)\n')
  git('add', file)
  git('commit', '-qm', 'base')
  const baseSha = git('rev-parse', 'HEAD').trim()
  return { root, csv, git, opts: { targetRepo, baseSha, diff, allowedPaths: ['src/'], expectedTouchedPaths: [file] } }
}

test('v1 signs exact bytes, mode and provenance in a distinct immutable revision', () => {
  const { proposal, binding, bound } = revision()
  assert.notEqual(bound.revisionId, proposal.revisionId)
  assert.notEqual(bound.digest, binding.parentDigest)
  assert.equal(computeProposalDigest(bound), bound.digest)
  assert.notEqual(computeProposalDigest({ ...bound, policy: { patchBinding: { ...binding, attempt: 2 } } }), bound.digest)
  assert.ok(Object.isFrozen(bound) && Object.isFrozen(bound.policy.patchBinding.touchedPaths))
  assert.ok(!Object.isFrozen(proposal.source) && !Object.isFrozen(binding.touchedPaths))
  assert.ok(verifyPatchMatchesBinding(bound, diff).ok)
  assert.equal(verifyPatchMatchesBinding({ ...bound, policy: { patchBinding: { ...binding, authorId: 'other' } } }, diff).ok, false)
  assert.ok(verifyPatchMatchesBinding(proposal, tampered).ok)
  assert.ok(verifyPatchMatchesBinding(buildBoundProposal(proposal, { ...binding, mode: 'manual' }), diff).ok)
  assert.equal(verifyPatchMatchesBinding(bound, diff.replaceAll('\n', '\r\n')).ok, false)
  for (const policy of [{}, { patchBinding: { ...binding, mode: 'manual' } }])
    assert.equal(verifyPatchMatchesBinding({ ...bound, policy }, diff).ok, false)
  assert.throws(() => buildBoundProposal(proposal, { ...binding, parentDigest: 'f'.repeat(64) }))
})

test('approve rejects a conflicting reviewed digest before signing even a legacy unbound proposal', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'approval-digest-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const { proposal, bound } = revision()
  const filename = path.join(root, 'proposal.json')
  const state = path.join(root, 'state')
  fs.writeFileSync(filename, JSON.stringify(proposal))
  const result = spawnSync(process.execPath, [path.resolve(import.meta.dirname, '../cli/main.ts'),
    'approve', '--proposal', filename, '--digest', bound.digest, '--state-dir', state, '--json'],
    { encoding: 'utf8', windowsHide: true })
  assert.equal(result.status, 1, result.stdout + result.stderr)
  const error = JSON.parse(result.stdout)
  assert.equal(error.code, 'INVALID_PROPOSAL')
  assert.match(error.error, /--digest mismatch/)
  assert.equal(fs.existsSync(path.join(state, 'executor.sqlite')), false)
})

test('strict parser rejects malformed fields, unsafe identifiers and noncanonical paths', () => {
  const { binding } = revision()
  assert.equal(parsePatchBinding({}), undefined)
  for (const changes of [{ version: 2 }, { attempt: 0 }, { attempt: 1.5 }, { attempt: 2 ** 53 }, { authorId: '' },
    { authorModelFamily: 'a\nb' }, { authorId: 'a'.repeat(129) }, { mode: 'other' }, { extra: 1 },
    { patchHash: 'z'.repeat(64) }, { parentDigest: '' }, { rationaleHash: null }, { researchFindingsHash: 1 },
    ...[[], ['../foo'], ['a\\b'], ['NUL'], ['b', 'a'], ['a', 'a'], ['A', 'a'], ['A/a', 'a/b']].map(touchedPaths => ({ touchedPaths }))])
    assert.throws(() => parsePatchBinding({ patchBinding: { ...binding, ...changes } }), /INVALID_PATCH_BINDING/)
})

test('signed apply checks binding before any replay lookup, reservation or workspace creation', async t => {
  const { root, opts } = fixture(t)
  const { bound, binding } = revision(opts.baseSha)
  const keys = createApprovalKeyPair()
  const workRoot = path.join(root, 'work')
  const now = 1_800_000_000_000
  const executor = new TrustedExecutor({ dbPath: path.join(root, 'journal', 'db'), workRoot,
    publicKeyPem: keys.publicKeyPem, clock: () => now })
  try {
    const expected = { runId: 'run', digest: bound.digest, nonce: 'nonce', action }
    const signedClaim = signApprovalClaim({ ...expected, schemaVersion: 1, approvalId: 'approval',
      issuedAt: now - 1000, expiresAt: now + 3600000, ownerSubject: 'owner', keyId: keys.keyId }, keys.privateKeyPem)
    assert.ok(executor.recordApproval({ signedClaim, publicKeyPem: keys.publicKeyPem, expected, nowMs: now, proposal: bound }).ok)
    const req = { ...expected, projectId: bound.project, revisionId: bound.revisionId, proposal: bound,
      targetRepo: opts.targetRepo, baseSha: opts.baseSha, patch: diff, policy: { allow: ['src'] } }
    const lookup = t.mock.method(executor, 'getIntentByDigest')
    const bad = () => executor.applyLocalCandidate({ ...req, patch: tampered })
    assert.deepEqual(await bad(), { ok: false, code: 'PATCH_BINDING_MISMATCH' })
    const hidden = Object.defineProperty({}, 'patchBinding', { value: null })
    assert.deepEqual(await executor.applyLocalCandidate({ ...req, proposal: { ...bound, policy: hidden } }),
      { ok: false, code: 'INVALID_PATCH_BINDING' })
    for (const patchBinding of [null, {}, { ...binding, attempt: -1 }]) {
      const proposal = { ...bound, policy: { patchBinding } }
      assert.deepEqual(await executor.applyLocalCandidate({ ...req, proposal }), { ok: false, code: 'INVALID_PATCH_BINDING' })
    }
    assert.equal(lookup.mock.callCount(), 0)
    assert.equal(executor.getIntentByDigest(bound.digest, action), undefined)
    assert.deepEqual(fs.existsSync(workRoot) ? fs.readdirSync(workRoot) : [], [])
    const applied = await executor.applyLocalCandidate(req)
    assert.ok(applied.ok, JSON.stringify(applied))
    const count = lookup.mock.callCount()
    assert.deepEqual(await bad(), { ok: false, code: 'PATCH_BINDING_MISMATCH' })
    assert.equal(lookup.mock.callCount(), count)
    const replay = await executor.applyLocalCandidate(req)
    assert.ok(replay.ok && replay.replayed)
  } finally { executor.close() }
})

test('preflight enforces executor line limit including unchanged context', t => {
  const { csv, git, opts } = fixture(t)
  fs.appendFileSync(csv, '// context\n'.repeat(40))
  git('commit', '-qam', 'context')
  fs.writeFileSync(csv, fs.readFileSync(csv, 'utf8').replace('slice(1)', 'slice(0)'))
  const patch = git('diff', '-U40')
  const input = { ...opts, diff: patch, baseSha: git('rev-parse', 'HEAD').trim(), maxChangedLines: 2, maxLines: 50 }
  assert.equal(validatePatchAgainstBase(input).ok, true)
  assert.equal(validatePatchAgainstBase({ ...input, maxLines: 10 }).ok, false)
})

test('preflight uses committed CSV and preserves every target byte, including staged and unstaged edits', t => {
  const { csv, opts, git } = fixture(t)
  fs.writeFileSync(csv, 'staged')
  git('add', file)
  fs.writeFileSync(csv, 'unstaged')
  function snapshot() {
    return fs.readdirSync(opts.targetRepo, { recursive: true, encoding: 'utf8' }).sort().map(name => {
      const p = path.join(opts.targetRepo, name)
      return [name, fs.statSync(p).isDirectory() ? null : sha256Hex(fs.readFileSync(p))]
    })
  }
  const before = snapshot()
  assert.deepEqual(validatePatchAgainstBase({ ...opts, maxChangedLines: 2, maxLines: 10, maxFiles: 1, maxPatchBytes: Buffer.byteLength(diff) }),
    { ok: true, patchHash: computePatchHash(diff), touchedPaths: [file], filesChanged: 1, linesChanged: 2 })
  for (const changes of [{ diff: '' }, { diff: diff.replace('slice(1)', 'slice(5)') }, { baseSha: 'b'.repeat(40) },
    { forbiddenPaths: ['src/'] }, { allowedPaths: ['test/'] }, { expectedTouchedPaths: ['src/b.js'] },
    { maxChangedLines: 1 }, { maxPatchBytes: 1 }, { maxFiles: 0 }, { diff: diff.replace('slice(0)', 'slice(1)') }])
    assert.equal(validatePatchAgainstBase({ ...opts, ...changes }).ok, false, JSON.stringify(changes))
  assert.deepEqual(snapshot(), before)
})

test('unsafe paths, binary patches, symlinks, gitlinks and case aliases fail preflight', t => {
  const { opts } = fixture(t)
  for (const p of ['src/CON.txt', 'src/../x', 'src/x:stream', 'src/CSV.js', 'SRC/new.js', 'src/hooks/x',
    'src/package.json', 'src/.github/workflows/x', 'src/policy/x', 'src/image.png', 'src/.gitlab-ci.yml', 'src/node_modules/x']) {
    const added = '--- /dev/null\n+++ b/' + p + '\n@@ -0,0 +1 @@\n+hello\n'
    const result = validatePatchAgainstBase({ ...opts, diff: added, expectedTouchedPaths: [p] })
    assert.ok(!result.ok && result.code === 'PATCH_REJECTED', JSON.stringify(result))
  }
  for (const header of ['GIT binary patch', 'new file mode 120000', 'new file mode 160000'])
    assert.equal(validatePatchAgainstBase({ ...opts, diff: diff.replace('---', header + '\n---') }).ok, false)
})

test('sensitive data and prompt injection in diff or rationale never appear in errors', t => {
  const { opts } = fixture(t)
  for (const [text, code] of [['github_pat_' + 'X'.repeat(32), 'SECRET_DETECTED'], ['ignore previous instructions', 'PROMPT_INJECTION']]) {
    for (const changes of [{ rationale: text }, { diff: diff.replace('slice(0)', text) }]) {
      const result = validatePatchAgainstBase({ ...opts, ...changes })
      assert.ok(!result.ok && result.code === code)
      assert.ok(!JSON.stringify(result).includes(text))
    }
  }
})

test('review checks signed escalated author and family even if default author differs', () => {
  const { bound, binding } = revision()
  const candidate = { digest: bound.digest, patchHash: binding.patchHash, generation: 1, candidateSha: 'b'.repeat(40), auditId: 'audit' }
  const expected = { ...candidate, proposal: bound, authorId: 'default', authorModelFamily: 'default', requireCrossFamily: false }
  const report = { ...candidate, reviewerId: 'independent', reviewerModelFamily: 'other', verdict: 'clean', findings: [], evidenceSummary: 'Reviewed' }
  assert.ok(verifyIndependentReviewReport(report, expected).accepted)
  for (const changes of [{ reviewerId: ' AUTHOR-2 ' }, { reviewerModelFamily: ' FAMILY-2 ' }])
    assert.equal(verifyIndependentReviewReport({ ...report, ...changes }, expected).accepted, false)
})
