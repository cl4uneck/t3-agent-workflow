import { coordinateUsage } from '../cli/coordinate.ts'
import { CliCommandError } from '../cli/errors.ts'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { BudgetLedger } from '../engine/budget.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { projectEvent } from '../telemetry/event-schema.ts'
import { createBillingUsageAdapter, extractUntrustedUsage, aggregateUsage, anthropicUsageAdapter, deterministicUsageAdapter, googleUsageAdapter, openaiUsageAdapter, recordTrustedUsage, UsageAdapterRegistry, validateUsage } from '../engine/usage-adapter.ts'

const billed = createBillingUsageAdapter('openai', (_, provider) => provider === 'openai')
const raw = { provider: 'openai', model: 'gpt-5.3-codex-2026-01', source: 'provider_api' as const, tokensIn: 10, tokensOut: 4 }
test('structured provider adapters canonicalize and validate usage', () => {
  assert.deepEqual(billed.extract({ model: raw.model, usage: { input_tokens: 10, output_tokens: 4 }, costUsd: 0.2, costSource: 'provider_billing_api' }), { ...raw, source: 'provider_billing_api', model: 'gpt-5.3-codex', calls: 1, retries: 0, costUsd: 0.2, unknownCost: false })
  assert.equal(openaiUsageAdapter.extract({ model: 'gpt-5', usage: { prompt_tokens: 2, completion_tokens: 3 } }).tokensOut, 3)
  assert.equal(anthropicUsageAdapter.extract({ model: 'claude-sonnet-5-5', usage: { input_tokens: 1, output_tokens: 2 } }).model, 'claude-sonnet')
  assert.equal(googleUsageAdapter.extract({ model: 'gemini-4-neon', usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 2 } }).model, 'gemini-pro')
  assert.equal(googleUsageAdapter.extract({ model: 'gemini-2.5-pro', usageMetadata: {} }).model, 'gemini-pro')
  assert.equal(googleUsageAdapter.extract({ model: 'gemini-flash', usageMetadata: {} }).model, 'gemini-flash')
  assert.deepEqual(deterministicUsageAdapter.extract(undefined), { provider: 'none', model: 'deterministic', tokensIn: 0, tokensOut: 0, calls: 0, retries: 0, costUsd: 0, unknownCost: false, source: 'deterministic' })
})
test('cost requires billing provenance and cannot be estimated', () => {
  for (const extra of [{ costUsd: 2 }, { costUsd: 2, costSource: 'provider_billing_api' as const, estimated: true }, { costUsd: 2, costSource: 'none' as const }]) {
    const usage = validateUsage({ ...raw, ...extra }); assert.equal(usage.costUsd, 'unknown'); assert.equal(usage.unknownCost, true)
  }
  assert.equal(validateUsage({ ...raw, costUsd: 0.4, costSource: 'provider_billing_api' }).costUsd, 'unknown')
})
test('untrusted sources, counters, secrets and unknown adapters fail closed', () => {
  const hasCode = (code: string) => (e: unknown) => (e as {code: string}).code === code
  assert.throws(() => validateUsage({ ...raw, rawLogPath: undefined }), hasCode('UNTRUSTED_USAGE_SOURCE'))
  for (const value of [-1, 1.5, NaN, '42']) assert.throws(() => validateUsage({ ...raw, tokensIn: value }), hasCode('INVALID_USAGE_COUNTER'))
  assert.throws(() => validateUsage({ ...raw, model: 'sk-proj-abcdefghijklmnopqrstuvwxyz123456' }), hasCode('SECRET_DETECTED'))
  assert.throws(() => validateUsage({ ...raw, provider: 'sk-proj-abcdefghijklmnopqrstuvwxyz123456' }), hasCode('SECRET_DETECTED'))
  assert.throws(() => openaiUsageAdapter.extract({ model: 'gpt-5', usage: { input_tokens: 1, log: 'private' } }), hasCode('UNTRUSTED_USAGE_SOURCE'))
  assert.throws(() => validateUsage(Object.assign(new Date(), raw)), hasCode('UNTRUSTED_USAGE_SOURCE'))
  const registry = new UsageAdapterRegistry(); registry.register('openai', openaiUsageAdapter)
  assert.equal(registry.extract('openai', { model: 'gpt-5', usage: {} }).provider, 'openai')
  assert.throws(() => registry.extract('missing', {}), hasCode('UNTRUSTED_USAGE_SOURCE'))
})
test('journal, projection, budget and aggregation retain unknown cost', t => {
  const dir = mkdtempSync(join(tmpdir(), 'usage-adapter-'))
  const journal = new RunJournal(dir, 'inst-' + '1'.repeat(32))
  t.after(() => { journal.close(); rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + '1'.repeat(24)
  journal.createRun({ runId, projectId: 'fixture', projectMode: 'team', execMode: 'deterministic', via: 'local', sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1.6.0', rulesHash: '2'.repeat(64) })
  const paid = { id: 'gpt-5', paid: true, providerHardLimitEnforced: true, costPerCallUsd: 0.5 }
  const ledger = new BudgetLedger({ maxCalls: 10, maxCostUsd: 1 })
  const first = ledger.reserve(runId, 'fixture', paid); assert.ok(first.ok)
  const known = billed.extract({ model: raw.model, usage: { input_tokens: 10, output_tokens: 4 }, costSource: 'provider_billing_api', costUsd: 1 })
  const event = recordTrustedUsage(journal, ledger, { runId, stage: 'agent-result', usage: known, reservationId: first.reservationId, durationMs: 2 })
  assert.equal(projectEvent(event, { installationAlias: 'alias' }).metrics.costUsd, 1)
  assert.equal(ledger.reserve(runId, 'fixture', paid).ok, false)
  const other = new BudgetLedger({ maxCalls: 10, maxCostUsd: 10 })
  const reservation = other.reserve(runId, 'fixture', paid); assert.ok(reservation.ok)
  recordTrustedUsage(journal, other, { runId, stage: 'agent-result', usage: openaiUsageAdapter.extract({ model: raw.model, usage: {} }), reservationId: reservation.reservationId })
  assert.equal(other.reserve(runId, 'fixture', paid).ok, false)
  assert.ok(journal.verify().ok)
  const totals = aggregateUsage(journal.events())
  assert.equal(totals.knownCostUsd, 1); assert.equal(totals.unknownCostEvents, 1); assert.equal(totals.calls, 2)
  assert.equal(totals.byProvider.openai.unknownCostEvents, 1); assert.equal(totals.byModel['gpt-5.3-codex'].knownCostUsd, 1)
})

test('only issued usage can settle a reservation and a replay cannot settle another', t => {
  const dir = mkdtempSync(join(tmpdir(), 'usage-replay-'))
  const journal = new RunJournal(dir, 'inst-' + '1'.repeat(32))
  t.after(() => { journal.close(); rmSync(dir, { recursive: true, force: true }) })
  const runId = 'local-' + '2'.repeat(24)
  journal.createRun({ runId, projectId: 'fixture', projectMode: 'solo', execMode: 'agent', via: 'local', sourceId: null,
    baseSha: 'a'.repeat(40), flowVersion: '1.6.0', rulesHash: null })
  const ledger = new BudgetLedger({ maxCalls: 3 })
  const reserve = () => {
    const r = ledger.reserve(runId, 'fixture', { id: 'local', paid: false })
    assert.ok(r.ok)
    return r.reservationId
  }
  const opts = { runId, stage: 'agent-result', idempotencyKey: 'one', reservationId: reserve(), usage: validateUsage(raw) }
  assert.throws(() => recordTrustedUsage(journal, ledger, opts), { code: 'UNTRUSTED_USAGE_SOURCE' })
  const registry = new UsageAdapterRegistry()
  registry.registerTrusted('fixture', () => raw)
  opts.usage = registry.extract('fixture', {})
  const foreign = ledger.reserve('foreign', 'fixture', { id: 'local', paid: false })
  assert.ok(foreign.ok)
  assert.throws(() => recordTrustedUsage(journal, ledger, { ...opts, reservationId: foreign.reservationId }), { code: 'INVALID_USAGE_COUNTER' })
  assert.equal(journal.events().length, 0)
  const first = recordTrustedUsage(journal, ledger, opts)
  assert.equal(ledger.hasPendingReservation(opts.reservationId), false)
  assert.equal(recordTrustedUsage(journal, ledger, opts).eventId, first.eventId)
  opts.reservationId = reserve()
  assert.equal(recordTrustedUsage(journal, ledger, opts).eventId, first.eventId)
  assert.equal(ledger.totals().calls, 1)
  assert.throws(() => recordTrustedUsage(journal, ledger, { ...opts, usage: deterministicUsageAdapter.extract(undefined) }), { code: 'INVALID_USAGE_COUNTER' })
  assert.equal(journal.events().length, 1)
  assert.throws(() => recordTrustedUsage(journal, ledger, { ...opts, idempotencyKey: 'two', reservationId: 'missing' }), { code: 'INVALID_USAGE_COUNTER' })
  assert.equal(ledger.totals().calls, 1)
  assert.equal(ledger.hasPendingReservation(opts.reservationId, runId), true)
  assert.equal(journal.events().length, 1)
  const second = new RunJournal(dir, 'inst-' + '1'.repeat(32))
  try {
    const input = { runId, stage: 'agent-result', outcome: 'ok' as const, idempotencyKey: 'two' }
    assert.equal(second.appendWithReplay(input).replay, false)
    assert.equal(journal.appendWithReplay(input, () => assert.fail('replay attempted insertion')).replay, true)
  } finally { second.close() }
  const coordinate = extractUntrustedUsage({ provider: 'local', model: 'other', outcome: 'ok', durationMs: 1, costUsd: 12, checks: 3 })
  const event = recordTrustedUsage(journal, null, { runId, stage: 'agent-result', ...coordinate })
  assert.deepEqual(event.metrics, { provider: 'local', model: 'other', usageSource: 'unverified_coordinate', costUsd: 'unknown', checks: 3 })
})

test('untrusted billing flags and deterministic claims cannot grant a paid cost', () => {
  assert.throws(() => validateUsage({ ...raw, source: 'deterministic', calls: 0, tokensIn: 0, tokensOut: 0, retries: 0, costUsd: 0 }),
    { code: 'UNTRUSTED_USAGE_SOURCE' })
  const billing = { model: 'gpt-5', usage: {}, costSource: 'provider_billing_api' as const, costUsd: 4 }
  for (const adapter of [openaiUsageAdapter, anthropicUsageAdapter, googleUsageAdapter])
    assert.equal('extractBilled' in adapter, false)
  assert.throws(() => createBillingUsageAdapter('openai', () => false).extract(billing), { code: 'UNTRUSTED_USAGE_SOURCE' })
  for (const source of ['provider_api', 'provider_billing_api'] as const) {
    for (const fields of [{ provider: 'none', model: 'gpt-5' }, { provider: 'local', model: 'deterministic' }]) {
      for (const key of ['tokensIn', 'tokensOut', 'calls', 'retries', 'costUsd']) {
        const payload = { ...fields, calls: 0, [key]: 1 }
        assert.throws(() => validateUsage({ ...payload, source }), { code: 'UNTRUSTED_USAGE_SOURCE' })
        assert.throws(() => coordinateUsage({ ...payload, outcome: 'ok', durationMs: 2 }), { code: 'INVALID_USAGE' })
      }
    }
  }
  assert.equal(openaiUsageAdapter.extract(billing).costUsd, 'unknown')
  assert.equal(billed.extract({ ...billing, estimated: true }).costUsd, 'unknown')
  const usage = { provider: 'openai', model: 'gpt-5', tokensIn: 4, tokensOut: 3, calls: 2, retries: 1, costUsd: 12 }
  assert.deepEqual(coordinateUsage({ ...usage, outcome: 'ok', durationMs: 2 }).metrics, { ...usage, costUsd: 'unknown' })
})

test('inherited usage and billing fields are ignored', () => {
  const pollution = { costSource: 'provider_billing_api', costUsd: 7, calls: 9, retries: 4, input_tokens: 99 }
  try {
    Object.assign(Object.prototype, pollution)
    const u = billed.extract({ model: 'gpt-5', usage: {} })
    assert.deepEqual([u.calls, u.retries, u.tokensIn, u.costUsd], [1, 0, 'unknown', 'unknown'])
  } finally {
    for (const key of Object.keys(pollution)) Reflect.deleteProperty(Object.prototype, key)
  }
})

test('coordinateUsage preserves the INVALID_USAGE code for untrusted fields and bad counters', () => {
  const good = { outcome: 'ok', provider: 'openai', model: 'gpt-6', calls: 2, retries: 1, durationMs: 20, tokensIn: 5, tokensOut: 3, costUsd: 0 }
  for (const bad of [{ ...good, prompt: 'SECRET' }, { ...good, tokensIn: -1 }])
    assert.throws(() => coordinateUsage(bad), (e: any) => e instanceof CliCommandError && e.code === 'INVALID_USAGE' && !e.message.includes('SECRET'))
})

test('coordinateUsage maps every invalid top-level usage field to INVALID_USAGE', () => {
  const good = { outcome: 'ok', durationMs: 2, provider: 'local', model: 'other', tokensIn: 1, tokensOut: 1 }
  const bad: Record<string, unknown>[] = [
    { ...good, outcome: 'unknown' }, { ...good, durationMs: -1 }, { ...good, durationMs: 1.5 },
    { ...good, provider: 'evil' }, { ...good, model: 'unlisted' }, { ...good, costUsd: -1 },
  ]
  for (const input of bad)
    assert.throws(() => coordinateUsage(input), (e: any) => e instanceof CliCommandError && e.code === 'INVALID_USAGE', JSON.stringify(input))
  assert.throws(() => extractUntrustedUsage({ ...good, outcome: 'nope' }), { name: 'UsageAdapterError', code: 'INVALID_USAGE' })
})