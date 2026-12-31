// tests/v11-team.test.ts — v1.1 Team Foundation: pure policy, schema, version, journal and pin checks.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { validateTeamDeclaration, teamRulesHash, flowVersionSatisfies, TeamSchemaError } from '../shared/team-schema.ts'
import type { TeamDeclaration } from '../shared/team-schema.ts'
import { computeEffectivePolicy, intersectPrefixes, unionPrefixes } from '../engine/team-policy.ts'
import type { LocalProject } from '../engine/team-policy.ts'
import { RunJournal, stableEventId } from '../engine/run-journal.ts'
import { pinTeamRules, loadPinnedRules, verifyTeamRulesAt, readTeamRulesAtSha } from '../engine/team-rules.ts'
import { tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { DatabaseSync } from 'node:sqlite'

const SHA = 'a'.repeat(40)
function team(over: Partial<TeamDeclaration> = {}): TeamDeclaration {
  return { ...structuredClone(tutorialTeamDeclaration('1.1.0')), ...over } as TeamDeclaration
}
function local(over: Partial<LocalProject> = {}): LocalProject {
  return {
    projectId: 'csv-demo', mode: 'team', targetRepo: '/x', baseSha: SHA, allowedPaths: ['src/', 'docs/'], blockedPaths: ['src/generated'],
    allowedActions: ['propose', 'research_note', 'apply_local_patch'], snapshotPaths: ['src/', 'tests/'], testSuites: ['csv'],
    executionModes: ['deterministic'], syntheticFixture: true, models: {}, review: { independent: true, distinctModelFamily: true, minReviewers: 1 },
    limits: { maxCalls: 10, maxDurationMs: 100000, maxConcurrency: 4, approvalTtlSec: 7200, maxCostUsd: 5 }, team: { rulesHash: 'f'.repeat(64), acceptedAt: '', acceptedFromSha: SHA, flowVersion: '^1.1.0' }, ...over,
  }
}
const ctx = (t: TeamDeclaration | null, extra: Record<string, unknown> = {}) => ({ installedFlowVersion: '1.1.0', team: t, definedSuites: ['csv', 'lint'], ...extra })

test('v1.1 team schema rejects unknown fields, commands, disabled review and unknown versions', () => {
  const ok = validateTeamDeclaration(team())
  assert.equal(teamRulesHash(ok), teamRulesHash(validateTeamDeclaration(JSON.parse(JSON.stringify(team())))))
  for (const bad of [
    { ...team(), schemaVersion: 2 },
    { ...team(), commands: ['rm -rf /'] },
    { ...team(), tests: { required: ['csv'], command: 'node evil.js' } },
    { ...team(), review: { independent: false, distinctModelFamily: false, minReviewers: 1 } },
    { ...team(), paths: { allowed: ['../outside'], blocked: [] } },
    { ...team(), paths: { allowed: ['/etc'], blocked: [] } },
    { ...team(), journal: { local: 'optional', delivery: 'none', retentionDays: 30 } },
    { ...team(), roles: { required: ['author'] } },
    { ...team(), models: { reviewer: { allowed: ['has space'] } } },
    { ...team(), actions: { allowed: ['push'] } },
    { ...team(), flowVersion: 'latest' },
  ]) assert.throws(() => validateTeamDeclaration(bad), TeamSchemaError, JSON.stringify(bad).slice(0, 80))
})

test('v1.1 flow version ranges', () => {
  assert.equal(flowVersionSatisfies('1.1.0', '^1.1.0'), true)
  assert.equal(flowVersionSatisfies('1.4.2', '^1.1.0'), true)
  assert.equal(flowVersionSatisfies('2.0.0', '^1.1.0'), false)
  assert.equal(flowVersionSatisfies('1.0.9', '^1.1.0'), false)
  assert.equal(flowVersionSatisfies('1.2.0', '~1.1.0'), false)
  assert.equal(flowVersionSatisfies('1.1.3', '~1.1.0'), true)
  assert.equal(flowVersionSatisfies('1.1.0', '=1.1.0'), true)
  assert.equal(flowVersionSatisfies('1.1.0-dev', '^1.1.0'), false, 'pre-release only if named')
  assert.equal(flowVersionSatisfies('1.1.0-dev', '^1.1.0-dev'), true)
})

test('v1.1 prefix intersection and union are minimal and never widen', () => {
  assert.deepEqual(intersectPrefixes(['src/', 'docs'], ['src/csv.ts', 'tests']), ['src/csv.ts'])
  assert.deepEqual(intersectPrefixes(['src'], ['src/a', 'src/b/c']), ['src/a', 'src/b/c'])
  assert.deepEqual(intersectPrefixes(['src'], ['srcx']), [])
  assert.deepEqual(unionPrefixes(['a/b', 'c'], ['a']), ['a', 'c'])
})

test('v1.1 effective Team policy: intersection of permissions, union of prohibitions and checks, strictest limits, provenance', () => {
  const t = team({ limits: { maxCalls: 4, maxDurationMs: 300000, maxConcurrency: 2, approvalTtlSec: 3600, maxCostUsd: 1 } })
  const r = computeEffectivePolicy(local(), ctx(t))
  assert.equal(r.ok, true, JSON.stringify(r))
  if (!r.ok) return
  assert.deepEqual(r.effective.allowedPaths, ['src'])
  assert.deepEqual(r.effective.blockedPaths, ['secrets', 'src/generated'])
  assert.deepEqual(r.effective.requiredTestSuites, ['csv'])
  assert.deepEqual(r.effective.limits, { maxCalls: 4, maxDurationMs: 100000, maxConcurrency: 2, approvalTtlSec: 3600, maxCostUsd: 1 })
  assert.deepEqual(r.effective.review, { independent: true, distinctModelFamily: true, minReviewers: 1 }, 'strictest review wins')
  assert.equal(r.provenance.allowedPaths, 'team∩local')
  assert.equal(r.provenance.blockedPaths, 'team∪local')
  assert.equal(r.provenance.limits, 'min(team,local)')
})

test('v1.1 conflicts stop instead of falling back to Solo', () => {
  const codes = (lp: Partial<LocalProject>, t: TeamDeclaration | null = team(), extra = {}) => { const r = computeEffectivePolicy(local(lp), ctx(t, extra)); return r.ok ? [] : r.conflicts.map(c => c.code) }
  assert.deepEqual(codes({ allowedPaths: ['docs/'] }), ['PATHS_EMPTY'])
  assert.deepEqual(codes({ allowedActions: ['propose'] }, team({ actions: { allowed: ['apply_local_patch'] } })), ['ACTIONS_EMPTY'])
  assert.ok(codes({ review: { independent: false, distinctModelFamily: true, minReviewers: 1 } }).includes('REVIEW_DISABLED'))
  assert.deepEqual(codes({ review: { independent: true, distinctModelFamily: false, minReviewers: 1 } }), ['REVIEW_WEAKENED'])
  assert.ok(codes({}, team({ tests: { required: ['integration-suite'] } })).includes('TEST_SUITE_UNDEFINED'))
  assert.ok(codes({ models: { reviewer: { model: 'm-x', family: 'fam-a' } } }, team({ models: { reviewer: { allowed: ['m-y'] } } })).includes('MODEL_NOT_ALLOWED'))
  assert.ok(codes({ executionModes: ['agent'] }).includes('ROLE_UNASSIGNED'))
  assert.ok(codes({}, team({ flowVersion: '^2.0.0' })).includes('FLOW_VERSION_MISMATCH'))
  assert.ok(codes({ models: { reviewer: { model: 'm-x', family: 'fam' }, author: { model: 'm-y', family: 'fam' } } }).includes('REVIEWER_NOT_INDEPENDENT'))
  // A1-07: values the executor cannot enforce are conflicts, not advice (union of suites, several reviewers).
  assert.deepEqual(codes({ testSuites: ['lint'] }), ['TEST_SUITES_MULTIPLE'])
  assert.deepEqual(codes({ review: { independent: true, distinctModelFamily: true, minReviewers: 3 } }), ['REVIEWERS_UNSUPPORTED'])
  assert.deepEqual(codes({ mode: 'solo', testSuites: ['csv', 'lint'] }, null), ['TEST_SUITES_MULTIPLE'])
  const missing = computeEffectivePolicy(local(), ctx(null))
  assert.equal(missing.ok, false); assert.equal(!missing.ok && missing.conflicts[0].code, 'TEAM_RULES_MISSING')
  assert.ok(codes({ models: { reviewer: { model: 'gone', family: 'f' } }, mode: 'solo' }, null, { modelCatalog: ['other'] }).includes('MODEL_UNAVAILABLE'))
})

test('v1.1 Solo ignores team rules and keeps local values', () => {
  const r = computeEffectivePolicy(local({ mode: 'solo' }), ctx(team()))
  assert.equal(r.ok, true)
  if (r.ok) { assert.equal(r.effective.mode, 'solo'); assert.deepEqual(r.effective.allowedPaths, ['docs', 'src']); assert.equal(r.effective.rulesHash, null); assert.ok(r.warnings.some(w => /ignored/.test(w))) }
})

test('v1.1 run journal: stable IDs, hash chain, tamper detection, unknown cost kept separate', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'Журнал v11 '))
  try {
    const j = new RunJournal(dir, 'inst-0123456789abcdef')
    j.createRun({ runId: 'local-' + 'a'.repeat(24), projectId: 'p', projectMode: 'solo', execMode: 'deterministic', via: 'local', sourceId: null, baseSha: SHA, flowVersion: '1.1.0', rulesHash: null })
    const e1 = j.append({ runId: 'local-' + 'a'.repeat(24), stage: 'preflight', outcome: 'ok', durationMs: 5, metrics: { costUsd: 0.25 } })
    j.append({ runId: 'local-' + 'a'.repeat(24), stage: 'branch-impact', outcome: 'ok', durationMs: 7, metrics: { costUsd: 'unknown' } })
    assert.equal(e1.eventId, stableEventId('inst-0123456789abcdef', 'local-' + 'a'.repeat(24), 1))
    assert.throws(() => j.append({ runId: 'local-' + 'a'.repeat(24), stage: 'x', outcome: 'ok', metrics: { note: 'free text' as any } }), /finite number/)
    assert.throws(() => j.append({ runId: 'local-' + 'a'.repeat(24), stage: 'Bad Stage', outcome: 'ok' }), /stage/)
    const st = j.stats()
    assert.equal(st.knownCostUsd, 0.25); assert.equal(st.unknownCostEvents, 1); assert.equal(st.totalDurationMs, 12)
    assert.equal(j.verify().ok, true)
    j.close()
    const db = new DatabaseSync(path.join(dir, 'journal', 'runs.sqlite'))
    db.prepare("UPDATE events SET outcome = 'failed' WHERE run_seq = 1").run(); db.close()
    const j2 = new RunJournal(dir, 'inst-0123456789abcdef')
    const v = j2.verify(); j2.close()
    assert.equal(v.ok, false)
    // Unavailable journal: the directory is a file.
    const bad = fs.mkdtempSync(path.join(os.tmpdir(), 'bad-journal-')); fs.writeFileSync(path.join(bad, 'journal'), 'x')
    assert.throws(() => new RunJournal(bad, 'inst-0123456789abcdef'), /run journal unavailable/)
    fs.rmSync(bad, { recursive: true, force: true })
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('v1.1 team rules are read from the commit, pinned write-once and tamper-checked', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'Правила команды '))
  try {
    const repo = path.join(root, 'repo'); fs.mkdirSync(path.join(repo, '.orchestration'), { recursive: true })
    const g = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@invalid', ...a], { cwd: repo, encoding: 'utf8' }).trim()
    g('init', '-q', '-b', 'main')
    fs.writeFileSync(path.join(repo, '.orchestration', 'team.json'), JSON.stringify(team()))
    g('add', '-A'); g('commit', '-q', '-m', 'rules'); const sha1 = g('rev-parse', 'HEAD')
    const at = readTeamRulesAtSha(repo, sha1)
    assert.equal(at.present, true)
    if (!at.present) return
    // Working-tree edits do not change what the commit says.
    fs.writeFileSync(path.join(repo, '.orchestration', 'team.json'), JSON.stringify(team({ paths: { allowed: ['src/', 'secrets/'], blocked: [] } })))
    assert.equal(verifyTeamRulesAt(repo, sha1, at.hash).ok, true)
    g('commit', '-qam', 'widen'); const sha2 = g('rev-parse', 'HEAD')
    assert.throws(() => verifyTeamRulesAt(repo, sha2, at.hash), (e: any) => e.code === 'TEAM_RULES_CHANGED')
    fs.rmSync(path.join(repo, '.orchestration'), { recursive: true }); g('commit', '-qam', 'drop'); const sha3 = g('rev-parse', 'HEAD')
    assert.throws(() => verifyTeamRulesAt(repo, sha3, at.hash), (e: any) => e.code === 'TEAM_RULES_MISSING_AT_SHA')
    const teamDir = path.join(root, 'state', 'config', 'team')
    const pin = pinTeamRules(teamDir, 'csv-demo', at.decl)
    assert.equal(pin.hash, at.hash)
    assert.equal(pinTeamRules(teamDir, 'csv-demo', at.decl).file, pin.file, 're-pin is a no-op')
    assert.deepEqual(loadPinnedRules(teamDir, 'csv-demo', at.hash), at.decl)
    fs.chmodSync(pin.file, 0o600)
    fs.writeFileSync(pin.file, JSON.stringify({ ...JSON.parse(fs.readFileSync(pin.file, 'utf8')), limits: { maxCalls: 9999 } }))
    assert.throws(() => loadPinnedRules(teamDir, 'csv-demo', at.hash), (e: any) => e.code === 'TEAM_PIN_CORRUPT')
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
})

test('A3-05 replay cannot replace a missing journal anchor', t => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'journal-replay-'))
  t.after(() => fs.rmSync(state, { recursive: true, force: true }))
  const j = new RunJournal(state, 'inst-0123456789abcdef')
  const runId = 'local-' + 'a'.repeat(24)
  try {
    j.createRun({ runId, projectId: 'p', projectMode: 'solo', execMode: 'deterministic', via: 'local', sourceId: null, baseSha: SHA, flowVersion: '1.4.0', rulesHash: null })
    const event = { runId, stage: 'preflight', outcome: 'ok' as const, idempotencyKey: 'preflight' }
    const stored = j.append(event)
    assert.deepEqual(j.append(event), stored)
    fs.unlinkSync(j.headFile)
    assert.throws(() => j.append(event), { code: 'JOURNAL_DIVERGED' })
    assert.equal(fs.existsSync(j.headFile), false)
    assert.equal(j.verify().ok, false)
  } finally { j.close() }
})
