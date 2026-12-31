import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import * as os from 'node:os'
import { buildLocalProject, tutorialTeamDeclaration, parseEscalationModeSpec, parseEscalationTriggersSpec } from '../cli/project-builder.ts'
import { dispatchFixReview } from '../workflows/fix.ts'
import { agentBudget, dispatchRole } from '../workflows/lib/research.ts'
import { renderServerPolicy, validateProfile } from '../engine/profile.ts'
import { computeEffectivePolicy } from '../engine/team-policy.ts'
import type { ModelChoice } from '../engine/team-policy.ts'
import { ESCALATION_TRIGGERS, recordModelEscalation, resolveRoleModel } from '../engine/model-escalation.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { projectEvent } from '../telemetry/event-schema.ts'

const base = { model: 'base', family: 'a' }
const fallback = { model: 'backup', family: 'b' }
const escalation = { model: 'gpt-6', family: 'c' }
const reviewer = { model: 'review', family: 'd' }
const choice: ModelChoice = { ...base, fallback, escalation, escalationMode: 'auto' }
const sha = 'a'.repeat(40)
const project = buildLocalProject({ id: 'csv-demo', repo: process.cwd(), sha, testSuites: ['csv'] })
const input = { role: 'author', choice, trigger: 'model_failure' } as const

test('invalid runtime role, mode or trigger blocks even approved model selection', () => {
  for (const value of ['invalid', null, 42, {}]) {
    for (const invalid of [{ role: value }, { choice: { ...choice, escalationMode: value } }, { trigger: value }]) {
      const result = resolveRoleModel({ ...input, manualApproval: true, ...invalid } as Parameters<typeof resolveRoleModel>[0])
      assert.ok(!result.ok && !result.escalated)
      assert.deepEqual(result.selected, base)
    }
  }
  assert.equal(resolveRoleModel({ ...input, trigger: 'primary', role: 'unknown' as never }).ok, false)
})

test('profile accepts legacy and extended choices and rejects malformed or nested options', () => {
  const profile = (author: unknown) => validateProfile({
    schemaVersion: 1, kind: 't3-flow-profile', installationId: 'inst-0123456789abcdef',
    createdAt: 'now', updatedAt: 'now', setupMethod: 'tutorial', flow: { version: '1.1.0' },
    paths: { stateDir: process.cwd(), installRoot: process.cwd(), t3Home: process.cwd() },
    testSuites: {}, modelCatalog: [], projects: { 'csv-demo': { ...project, models: { author } } },
  })
  profile(base)
  profile({ ...choice, escalationTriggers: [...ESCALATION_TRIGGERS] })
  for (const invalid of [
    null, [], {}, { ...base, model: ' ' }, { ...base, family: 3 }, { ...base, extra: true },
    { ...base, fallback: null }, { ...base, fallback: choice }, { ...base, escalation: { ...base, extra: 1 } },
    { ...base, escalation: { model: 'missing-family' } }, { ...base, escalationMode: 'always' },
    ...[[], null, 'test_failure', ['invalid'], ['high_risk', 'high_risk']].map(escalationTriggers => ({ ...base, escalationTriggers })),
  ]) assert.throws(() => profile(invalid), { code: 'PROFILE_INVALID' })
})

for (const mode of ['solo', 'team'] as const) test(`${mode} checks every candidate and copies the policy`, () => {
  const team = mode === 'team' ? tutorialTeamDeclaration('1.1.0') : null
  const models = { author: { ...choice, escalationTriggers: [...ESCALATION_TRIGGERS] }, reviewer }
  const catalog = ['base', 'backup', 'gpt-6', 'review']
  const policy = (author: ModelChoice, review: ModelChoice, modelCatalog = catalog) =>
    computeEffectivePolicy({ ...project, mode, models: { author, reviewer: review } },
      { installedFlowVersion: '1.1.0', definedSuites: ['csv'], team, modelCatalog })
  const result = policy(models.author, reviewer)
  assert.ok(result.ok)
  assert.deepEqual(result.effective.models, models)
  for (const key of ['fallback', 'escalation', 'escalationTriggers'] as const)
    assert.notEqual(result.effective.models.author![key], models.author[key])
  function codes(...args: Parameters<typeof policy>) {
    const r = policy(...args)
    assert.ok(!r.ok)
    return r.conflicts.map(c => c.code)
  }
  for (const id of catalog) assert.deepEqual(codes(choice, reviewer, catalog.filter(m => m !== id)), ['MODEL_UNAVAILABLE'])
  assert.deepEqual(codes({ ...choice, escalation: { ...escalation, family: 'D' } }, reviewer), ['REVIEWER_NOT_INDEPENDENT'])
  assert.deepEqual(codes(choice, { ...reviewer, fallback: { ...fallback, family: 'C' } }), ['MODEL_FAMILY_CONFLICT', 'REVIEWER_NOT_INDEPENDENT'])
  if (team) {
    team.models.author = { allowed: ['base', 'backup'], families: ['a', 'b'] }
    assert.deepEqual(codes(choice, reviewer), ['MODEL_NOT_ALLOWED', 'MODEL_FAMILY_NOT_ALLOWED'])
    team.models.author = { allowed: ['base', 'gpt-6'], families: ['a', 'c'] }
    assert.deepEqual(codes(choice, reviewer), ['MODEL_NOT_ALLOWED', 'MODEL_FAMILY_NOT_ALLOWED'])
  }
})

test('primary and automatic selection honor trigger filters and fallback precedence', () => {
  const primary = resolveRoleModel({ ...input, trigger: 'primary' })
  assert.equal(primary.code, 'PRIMARY_MODEL')
  assert.deepEqual(primary.selected, base)
  for (const trigger of ESCALATION_TRIGGERS) {
    const d = resolveRoleModel({ ...input, trigger })
    assert.ok(d.ok && d.escalated)
    assert.equal(d.code, 'ESCALATION_' + trigger.toUpperCase())
    assert.equal(d.kind, trigger === 'model_failure' ? 'fallback' : 'escalation')
    assert.deepEqual(d.selected, trigger === 'model_failure' ? fallback : escalation)
  }
  assert.equal(resolveRoleModel({ ...input, choice: { ...choice, fallback: undefined } }).kind, 'escalation')
  assert.equal(resolveRoleModel({ ...input, choice: { ...choice, escalationTriggers: ['high_risk'] } }).code, 'ESCALATION_TRIGGER_DISABLED')
  assert.equal(resolveRoleModel({ ...input, trigger: 'high_risk', choice: { ...base, fallback } }).code, 'NO_ESCALATION_MODEL')
})

test('approval never bypasses budget or independence', () => {
  const manual = { ...input, choice: { ...base, fallback } }
  const d = resolveRoleModel(manual)
  assert.equal(d.mode, 'manual')
  assert.equal(d.code, 'ESCALATION_MANUAL_REQUIRED')
  assert.deepEqual(d.selected, base)
  assert.ok(!d.ok && !d.escalated && d.kind === 'primary')
  const approved = { ...manual, manualApproval: true }
  assert.ok(resolveRoleModel({ ...approved, budgetRemaining: { estimatedCostUsd: 1, costUsdRemaining: 1 } }).ok)
  for (const budgetRemaining of [{ callsRemaining: 0 }, { estimatedCostUsd: 2, costUsdRemaining: 1 }])
    assert.equal(resolveRoleModel({ ...approved, budgetRemaining }).code, 'ESCALATION_BUDGET_EXCEEDED')
  assert.equal(resolveRoleModel({ ...approved, distinctModelFamily: true, otherRoleFamilies: ['B'], otherRoleModels: ['review'] }).code, 'REVIEWER_NOT_INDEPENDENT')
})

test('independence requires complete family and model context', () => {
  const context = { ...input, distinctModelFamily: true, otherRoleFamilies: ['d'], otherRoleModels: ['review'] }
  assert.ok(resolveRoleModel(context).ok)
  for (const key of ['otherRoleFamilies', 'otherRoleModels'])
    for (const value of [undefined, [], [' ']])
      assert.equal(resolveRoleModel({ ...context, [key]: value }).code, 'REVIEWER_NOT_INDEPENDENT')
})

test('fix reviews use primary by default and audit only bound manual escalation or enabled automatic retries', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fix-review-'))
  const installationId = 'inst-0123456789abcdef'
  const journal = new RunJournal(dir, installationId)
  t.after(() => { journal.close(); fs.rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + 'c'.repeat(24)
  journal.createRun({ runId, projectId: 'demo', projectMode: 'solo', execMode: 'agent', via: 'local',
    sourceId: null, baseSha: sha, flowVersion: '1.1.0', rulesHash: null })
  const manualApproval = { runId, role: 'reviewer' as const, model: escalation.model }
  function review(options: Partial<Parameters<typeof dispatchFixReview>[0]> = {}) {
    const invoked: string[] = []
    const step = dispatchFixReview({
      choice: { ...reviewer, escalation }, independentOf: [base], highRisk: true, failed: 0,
      budget: agentBudget({ projectId: 'demo', modelProfiles: { review: { paid: false }, 'gpt-6': { paid: false } } }, runId),
      stateDir: dir, installationId,
      invoke: function* (model) { invoked.push(model); return { outcome: 'done' } }, ...options,
    }).next()
    assert.ok(step.done)
    return { invoked, outcome: step.value.raw.outcome }
  }
  for (const failed of [0, 1]) assert.deepEqual(review({ failed }), { invoked: ['review'], outcome: 'done' })
  assert.deepEqual(review({ manualApproval }), { invoked: ['gpt-6'], outcome: 'done' })
  review({ journal, manualApproval })
  assert.deepEqual(journal.events().map(e => e.code), ['ESCALATION_HIGH_RISK'])
  for (const mismatch of [{ runId: 'other' }, { role: 'author' as const }, { model: 'other' }])
    assert.deepEqual(review({ manualApproval: { ...manualApproval, ...mismatch } }), { invoked: [], outcome: 'blocked' })
  assert.equal(journal.events().at(-1)?.code, 'ESCALATION_MANUAL_REQUIRED')
  for (const retry of [{ retryAfterFindings: true }, { priorReviewFindings: ['finding'] }])
    assert.deepEqual(review({ ...retry, highRisk: false, choice: { ...reviewer, escalation, escalationMode: 'auto' } }),
      { invoked: ['gpt-6'], outcome: 'done' })
  assert.equal(journal.events().at(-1)?.code, 'ESCALATION_RETRY_AFTER_FINDINGS')
  assert.ok(journal.verify().ok)
})

test('journal restricts local fields, deduplicates events and projects only catalog values', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'journal-'))
  const journal = new RunJournal(dir, 'inst-0123456789abcdef')
  t.after(() => { journal.close(); fs.rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + 'a'.repeat(24)
  journal.createRun({ runId, projectId: 'demo', projectMode: 'solo', execMode: 'agent', via: 'local',
    sourceId: null, baseSha: sha, flowVersion: '1.1.0', rulesHash: null })
  const params = { runId, role: input.role, decision: resolveRoleModel(input), provider: 'custom', idempotencyKey: 'attempt-1' }
  const row = recordModelEscalation(journal, params)
  assert.equal(recordModelEscalation(journal, params).eventId, row.eventId)
  assert.deepEqual(row.metrics, { model: 'other', provider: 'other', escalationRole: 'author', escalationKind: 'fallback',
    escalationTrigger: 'model_failure', escalationMode: 'auto' })
  const ctx = { installationAlias: 'alias-01' }
  const wire = projectEvent(row, ctx)
  assert.equal(wire.stage, 'model-escalation')
  assert.equal(wire.code, 'ESCALATION_MODEL_FAILURE')
  assert.deepEqual(wire.metrics, { model: 'other', provider: 'other' })
  const blocked = recordModelEscalation(journal, { runId, role: input.role,
    decision: resolveRoleModel({ ...input, budgetRemaining: { callsRemaining: 0 } }) })
  assert.equal(blocked.outcome, 'blocked')
  assert.equal(projectEvent(blocked, ctx).code, 'ESCALATION_BUDGET_EXCEEDED')
  const known = recordModelEscalation(journal, { runId, role: input.role, provider: 'openai',
    decision: resolveRoleModel({ ...input, trigger: 'high_risk' }) })
  assert.deepEqual(projectEvent(known, ctx).metrics, { model: 'gpt-6', provider: 'openai' })
  for (const [key, value] of Object.entries(row.metrics)) if (key.startsWith('escalation')) {
    assert.throws(() => journal.append({ runId, stage: 'test', outcome: 'ok', metrics: { [key]: value } }))
    for (const invalid of ['arbitrary', 'unknown', 1])
      assert.throws(() => journal.append({ runId, stage: row.stage, outcome: 'ok', metrics: { [key]: invalid } }))
  }
  assert.throws(() => journal.append({ runId, stage: row.stage, outcome: 'ok', code: 'UNEXPECTED' }))
  assert.ok(journal.verify().ok)
})

test('configure saves catalog and choices together, refuses conflicts and supports rollback', t => {
  assert.throws(() => parseEscalationModeSpec('author=always'))
  assert.throws(() => parseEscalationTriggersSpec('author=high_risk+high_risk'))
  assert.throws(() => parseEscalationTriggersSpec('unknown=test_failure'))
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'flow-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const cli = (args: string[], status = 0) => {
    const r = spawnSync(process.execPath, [path.resolve(import.meta.dirname, '../cli/main.ts'), ...args,
      '--profile', root, '--yes', '--json'], { encoding: 'utf8', windowsHide: true })
    assert.equal(r.status, status, r.stdout + r.stderr)
    return JSON.parse(r.stdout)
  }
  cli(['setup', '--method', 'tutorial', '--mode', 'solo', '--model', 'author=base:a,reviewer=review:d'])
  const configure = ['configure', '--project', 'csv-demo', '--no-active-t3-runs']
  const read = () => JSON.parse(fs.readFileSync(path.join(root, 'profile.json'), 'utf8'))
  const before = read()
  cli([...configure, '--model-fallback', 'author=backup:b', '--model-escalation', 'author=gpt-6:c',
    '--escalation-mode', 'author=auto', '--escalation-triggers', 'author=model_failure+test_failure'])
  const saved = read()
  assert.deepEqual(saved.projects['csv-demo'].models.author, { ...choice, escalationTriggers: ['model_failure', 'test_failure'] })
  assert.ok(['backup', 'gpt-6'].every(id => saved.modelCatalog.includes(id)))
  assert.equal(cli([...configure, '--model-fallback', 'reviewer=invalid:C'], 1).code, 'POLICY_CONFLICT')
  assert.deepEqual(read(), saved)
  cli(['configure', '--rollback', '--no-active-t3-runs'])
  assert.deepEqual(read().projects, before.projects)
  assert.deepEqual(read().modelCatalog, before.modelCatalog)
})

test('normalized IDs cannot be relabeled and budgets fail closed', () => {
  const result = computeEffectivePolicy({ ...project, models: { research_impact: choice,
    reviewer: { ...reviewer, escalation: { model: ' BACKUP ', family: 'new' } } } },
    { installedFlowVersion: '1.1.0', definedSuites: ['csv'], team: null })
  assert.ok(!result.ok)
  assert.deepEqual(result.conflicts.map(c => c.code), ['MODEL_FAMILY_CONFLICT', 'REVIEWER_NOT_INDEPENDENT'])
  for (const key of ['callsRemaining', 'costUsdRemaining', 'estimatedCostUsd'])
    for (const value of [-1, NaN, Infinity])
      assert.equal(resolveRoleModel({ ...input, budgetRemaining: { [key]: value } }).code, 'ESCALATION_BUDGET_EXCEEDED')
  assert.equal(resolveRoleModel({ ...input, budgetRemaining: { costUsdRemaining: 2 } }).code, 'ESCALATION_BUDGET_EXCEEDED')
  assert.equal(resolveRoleModel({ ...input, distinctModelFamily: true }).code, 'REVIEWER_NOT_INDEPENDENT')
})

test('rendered policy drives budgeted dispatch, independent selection and sanitized journal audit', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'model-dispatch-'))
  const journal = new RunJournal(dir, 'inst-0123456789abcdef')
  t.after(() => { journal.close(); fs.rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + 'b'.repeat(24)
  journal.createRun({ runId, projectId: 'csv-demo', projectMode: 'solo', execMode: 'agent', via: 'local',
    sourceId: null, baseSha: sha, flowVersion: '1.1.0', rulesHash: null })
  function dispatch(mode: 'auto' | 'manual', peer = reviewer, maxCalls = 2) {
    const research_reproduction = { ...choice, escalationMode: mode, escalationTriggers: [...ESCALATION_TRIGGERS] }
    const local = { ...project, models: { research_reproduction, reviewer }, limits: { ...project.limits, maxCalls } }
    const effective = computeEffectivePolicy(local, { installedFlowVersion: '1.1.0', definedSuites: ['csv'], team: null })
    assert.ok(effective.ok)
    const profile = validateProfile({
      schemaVersion: 1, kind: 't3-flow-profile', installationId: 'inst-0123456789abcdef',
      createdAt: 'now', updatedAt: 'now', setupMethod: 'tutorial', flow: { version: '1.1.0' },
      paths: { stateDir: dir, installRoot: dir, t3Home: dir }, testSuites: {}, modelCatalog: [], projects: { 'csv-demo': local },
    })
    const policy = renderServerPolicy(profile, { 'csv-demo': effective.effective }, null).projects['csv-demo']
    assert.deepEqual(policy.models.research_reproduction, research_reproduction)
    const budget = agentBudget({ ...policy, projectId: 'csv-demo', modelProfiles: { base: { paid: false }, backup: { paid: false } } }, runId)
    const invoked: string[] = []
    const step = dispatchRole({ role: 'research_reproduction', choice: policy.models.research_reproduction, budget, journal,
      distinctModelFamily: policy.review.distinctModelFamily, independentOf: [peer],
      invoke: function* (model) {
        invoked.push(model)
        assert.equal(budget.remainingFor().callsRemaining, maxCalls - invoked.length)
        return model === 'base' ? { outcome: 'failed', reason: 'private failure' } : { outcome: 'done' }
      },
    }).next()
    assert.ok(step.done)
    const event = journal.events().at(-1)!
    assert.equal(event.stage, 'model-escalation')
    assert.deepEqual(event.metrics, step.value.audit!.metrics)
    assert.equal(event.outcome, step.value.audit!.outcome)
    assert.equal(JSON.stringify(step.value.audit).includes('private'), false)
    return { invoked, code: event.code, outcome: event.outcome }
  }
  assert.deepEqual(dispatch('auto'), { invoked: ['base', 'backup'], code: 'ESCALATION_MODEL_FAILURE', outcome: 'ok' })
  assert.deepEqual(dispatch('manual'), { invoked: ['base'], code: 'ESCALATION_MANUAL_REQUIRED', outcome: 'blocked' })
  assert.equal(dispatch('auto', { ...reviewer, model: ' BACKUP ' }).code, 'REVIEWER_NOT_INDEPENDENT')
  assert.equal(dispatch('auto', { ...reviewer, family: ' B ' }).code, 'REVIEWER_NOT_INDEPENDENT')
  assert.equal(dispatch('auto', reviewer, 1).code, 'ESCALATION_BUDGET_EXCEEDED')
  assert.equal(journal.events().length, 4) // Both conflicts yield the same blocked decision.
  assert.ok(journal.verify().ok)
})

test('an escalation with a journal missing the run fails closed before invoking any model', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-closed-'))
  const installationId = 'inst-0123456789abcdef'
  const journal = new RunJournal(dir, installationId)
  t.after(() => { journal.close(); fs.rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + 'd'.repeat(24)
  const invoked: string[] = []
  const step = dispatchFixReview({
    choice: { ...reviewer, escalation }, independentOf: [base], highRisk: true, failed: 0, journal,
    manualApproval: { runId, role: 'reviewer', model: escalation.model },
    budget: agentBudget({ projectId: 'demo', modelProfiles: { review: { paid: false }, 'gpt-6': { paid: false } } }, runId),
    invoke: function* (model) { invoked.push(model); return { outcome: 'done' } },
  })
  assert.throws(() => step.next(), (e: any) => e.code === 'ESCALATION_AUDIT_UNAVAILABLE')
  assert.deepEqual(invoked, [])
  assert.deepEqual(journal.events(), [])
})

test('an escalation whose locally opened journal lacks the run fails closed before invoking any model', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-local-closed-'))
  const installationId = 'inst-0123456789abcdef'
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  new RunJournal(dir, installationId).close() // The database exists, but holds no run.
  const runId = 'local-' + 'e'.repeat(24)
  const invoked: string[] = []
  const step = dispatchFixReview({
    choice: { ...reviewer, escalation }, independentOf: [base], highRisk: true, failed: 0, stateDir: dir, installationId,
    manualApproval: { runId, role: 'reviewer', model: escalation.model },
    budget: agentBudget({ projectId: 'demo', modelProfiles: { review: { paid: false }, 'gpt-6': { paid: false } } }, runId),
    invoke: function* (model) { invoked.push(model); return { outcome: 'done' } },
  })
  assert.throws(() => step.next(), (e: any) => e.code === 'ESCALATION_AUDIT_UNAVAILABLE' && e.message === 'ESCALATION_AUDIT_UNAVAILABLE')
  assert.deepEqual(invoked, [])
})

test('a journal persistence failure is normalized to ESCALATION_AUDIT_UNAVAILABLE with its cause and no escalated call', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-append-fail-'))
  const journal = new RunJournal(dir, 'inst-0123456789abcdef')
  t.after(() => { journal.close(); fs.rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + 'f'.repeat(24)
  journal.createRun({ runId, projectId: 'demo', projectMode: 'solo', execMode: 'agent', via: 'local',
    sourceId: null, baseSha: sha, flowVersion: '1.1.0', rulesHash: null })
  const cause = new Error('disk full')
  t.mock.method(journal, 'append', () => { throw cause })
  const invoked: string[] = []
  const step = dispatchFixReview({
    choice: { ...reviewer, escalation }, independentOf: [base], highRisk: true, failed: 0, journal,
    manualApproval: { runId, role: 'reviewer', model: escalation.model },
    budget: agentBudget({ projectId: 'demo', modelProfiles: { review: { paid: false }, 'gpt-6': { paid: false } } }, runId),
    invoke: function* (model) { invoked.push(model); return { outcome: 'done' } },
  })
  assert.throws(() => step.next(), (e: any) => e.code === 'ESCALATION_AUDIT_UNAVAILABLE' && e.message === 'ESCALATION_AUDIT_UNAVAILABLE' && e.cause === cause)
  assert.deepEqual(invoked, [])
})
