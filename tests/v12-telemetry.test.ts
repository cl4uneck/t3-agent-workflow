import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { sha256Hex } from '../engine/canonical.ts'
import { RunJournal, stableEventId } from '../engine/run-journal.ts'
import { copyReceiverDatabase, startReceiver } from '../server/telemetry-receiver.ts'
import { EVENT_FIELDS, TelemetryError, canonicalEvent, contentHash, projectEvent, validateEvent } from '../telemetry/event-schema.ts'
import { TelemetryOutbox, type OutboxOptions, type Projects } from '../telemetry/outbox.ts'
import { createTransport, type Transport } from '../telemetry/transport.ts'
import { sendTestEvent } from '../telemetry/self-test.ts'

const installationId = 'inst-0123456789abcdef'
const flowVersion = '1.2.0-dev', rulesHash = 'c'.repeat(64)
const projects: Projects = { alpha: { mode: 'team' }, beta: { mode: 'team' }, solo: { mode: 'solo' } }
const token = 'ALPHA_PRIVATE_TOKEN', otherToken = 'BETA_PRIVATE_TOKEN'
const hashes = { alpha: sha256Hex(token), beta: sha256Hex(otherToken) }
const forbidden = { code: 'TELEMETRY_SOLO_FORBIDDEN' }
const invalid = { code: 'TELEMETRY_INVALID_EVENT' }

function fixture(t: TestContext, options: OutboxOptions = {}) {
  const dir = fs.mkdtempSync(join(tmpdir(), 't3 телеметрия '))
  const dbPath = join(dir, 'receiver', 'events.sqlite')
  const journal = new RunJournal(dir, installationId)
  const open = () => new TelemetryOutbox(dir, { projects, clock: () => 1000, random: () => 0, ...options })
  let receiver: Awaited<ReturnType<typeof startReceiver>> | undefined
  const state = {
    dir, dbPath, journal, box: open(),
    reopen(damage?: 'delete' | 'corrupt') {
      const file = state.box.file
      state.box.close()
      if (damage === 'delete') fs.unlinkSync(file)
      if (damage === 'corrupt') fs.writeFileSync(file, 'corrupt database contents')
      state.box = open()
      return state.box
    },
    run(runId = 'run-1', projectId = 'alpha', projectMode = projects[projectId].mode) {
      journal.createRun({ runId, projectId, projectMode, execMode: 'deterministic', via: 'local', sourceId: null,
        baseSha: 'f'.repeat(40), flowVersion, rulesHash })
      return journal.append({ runId, stage: 'preflight', outcome: 'ok', durationMs: 13, metrics: { calls: 2, costUsd: 'unknown' } })
    },
    async start(maxBodyBytes?: number) {
      receiver = await startReceiver({ dbPath, projects: hashes, port: 0, host: '127.0.0.1', maxBodyBytes })
      const endpoint = receiver.url
      return { endpoint, client: createTransport({ endpoint, token }), other: createTransport({ endpoint, token: otherToken }) }
    },
    async stop() { await receiver?.close(); receiver = undefined },
  }
  t.after(async () => {
    await state.stop()
    state.box.close()
    journal.close()
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return state
}

function loseResponse(client: Transport): Transport {
  return {
    ...client,
    async post(events) {
      await client.post(events)
      throw new Error('simulated lost response')
    },
  }
}

test('projection preserves stable identity and unknown cost and strips paths, code, prompts, secrets and logs', t => {
  const f = fixture(t)
  const row = f.run()
  const ctx = { installationAlias: f.box.installationAlias(installationId, 'alpha') }
  assert.notEqual(ctx.installationAlias, f.box.installationAlias(installationId, 'beta'))
  const markers = ['/home/private/source', 'C:\\repo\\private', 'TEST_SECRET_MARKER_ZYX', 'write a secret prompt', 'ghp_' + 'a'.repeat(30)]
  for (const marker of markers) {
    const unsafe = { ...row, code: marker, prompt: marker, errorMessage: marker, rawLog: marker, issue: marker,
      metrics: { ...row.metrics, tokensOut: marker, tokensIn: 45, prompt: marker, unknownMetric: 42, [marker]: 1 } }
    const event = projectEvent(unsafe, ctx)
    const payload = canonicalEvent(event)
    assert.deepEqual(Object.keys(event).sort(), [...EVENT_FIELDS].sort())
    assert.deepEqual(event.metrics, { calls: 2, costUsd: 'unknown', tokensIn: 45 })
    assert.equal(event.code, null)
    assert.equal(event.eventId, stableEventId(installationId, row.runId, row.runSeq))
    assert.equal(event.eventSeq, row.runSeq)
    for (const text of [...markers, installationId, row.entryHash, row.prevHash, 'prompt', 'rawLog', 'unknownMetric'])
      assert.ok(!payload.includes(text), text)
    assert.equal(contentHash(event), sha256Hex(payload))
    assert.equal(contentHash({ ...event, metrics: { tokensIn: 45, costUsd: 'unknown', calls: 2 } }), contentHash(event))
    assert.throws(() => validateEvent({ ...event, runId: marker }), invalid)
  }
  assert.equal(projectEvent({ ...row, code: 'STEP_FAILED' }, ctx).code, 'STEP_FAILED')
})

test('strict schema rejects additions, non-JSON values, invalid fields and unsafe strings', t => {
  const f = fixture(t)
  const e = projectEvent(f.run(), { installationAlias: 'alias-01' })
  for (const patch of [
    { schemaVersion: 3 }, { installationAlias: installationId }, { stage: 'stage with spaces' }, { code: 'bad_code' },
    { metrics: { costUsd: NaN } }, { metrics: { costUsd: Infinity } }, { metrics: { calls: true } }, { metrics: { notes: 1 } },
    { metrics: { calls: -1 } }, { metrics: { costUsd: '0' } }, { metrics: [] }, { outcome: 'arbitrary' }, { code: 'A' },
    { eventSeq: 0 }, { durationMs: -1 }, { ts: '2025-02-30T01:00:00.000Z' }, { ts: 'now' }, { projectId: ['alpha'] },
    { eventId: 'other' }, { runId: 'run_TEST_SECRET_MARKER_KEY' }, { runId: 'x'.repeat(4097) }, { rulesHash: 'v2' },
    { text: 'raw issue' }, { [Symbol('x')]: 1 }, { toJSON: () => ({ extra: 'secret' }) },
  ]) assert.throws(() => validateEvent({ ...e, ...patch }), invalid)
  for (const key of EVENT_FIELDS) {
    const copy: Partial<typeof e> = { ...e }
    delete copy[key]
    assert.throws(() => validateEvent(copy), invalid)
  }
})

test('lost ack, client and receiver restart, retry and journal rescan count one durable event', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const row = f.run()
  assert.equal(f.box.enqueueFromJournal(f.journal, { projects }), 1)
  assert.equal(f.box.enqueueFromJournal(f.journal, { projects }), 0)
  assert.deepEqual(await f.box.deliverOnce(loseResponse(client)), { attempted: 1, delivered: 0, conflicts: 0, pending: 1 })
  const saved = await client.getEvent('alpha', row.eventId)
  assert.equal(saved?.eventId, row.eventId)
  assert.equal(saved?.metrics.costUsd, 'unknown')
  assert.equal(f.box.stats('alpha', 1500).oldestPendingAgeMs, 500)
  assert.equal(f.box.stats().lastDeliveredAt, null)
  await f.stop()
  const box = f.reopen()
  const restarted = (await f.start()).client
  assert.deepEqual(await restarted.getEvent('alpha', row.eventId), saved)
  assert.equal(box.entry(row.eventId)?.attempts, 1)
  assert.equal(box.entry(row.eventId)?.nextAttemptAt, 2000)
  assert.equal((await box.deliverOnce(restarted, 1999)).attempted, 0)
  assert.deepEqual(await box.deliverOnce(restarted, 2000), { attempted: 1, delivered: 1, conflicts: 0, pending: 0 })
  assert.equal(box.entry(row.eventId)?.attempts, 2)
  assert.equal(box.stats('alpha', 2025).lastDeliveryAgeMs, 25)
  assert.equal(box.stats().oldestPendingAgeMs, null)
  assert.equal(f.reopen().enqueueFromJournal(f.journal, { projects }), 0)
  assert.equal(f.box.stats().delivered, 1)
  assert.equal(f.box.stats().queued, 0)
  assert.equal((await restarted.post([saved!]))[0].status, 'duplicate')
  assert.deepEqual(await restarted.stats('alpha'), {
    count: 1, runs: 1, probes: 0, totalDurationMs: 13, failures: 0, knownCostUsd: 0, unknownCostEvents: 1, conflicts: 0,
  })
})

test('refused connection persists exponential backoff with injected jitter across process restarts', async t => {
  const f = fixture(t, { random: () => 0.5 })
  const { client } = await f.start()
  await f.stop()
  const row = f.run()
  f.box.enqueueFromJournal(f.journal, { projects })
  assert.equal((await f.box.deliverOnce(client)).pending, 1)
  assert.equal(f.reopen().stats().nextAttemptAt, 2250)
  assert.equal((await f.box.deliverOnce(client, 2250)).pending, 1)
  assert.equal(f.reopen().entry(row.eventId)?.attempts, 2)
  assert.equal(f.box.stats().nextAttemptAt, 4750)
  const live = (await f.start()).client
  assert.equal((await f.box.deliverOnce(live, 4749)).attempted, 0)
  assert.equal((await f.box.deliverOnce(live, 4750)).delivered, 1)
  assert.equal((await live.stats('alpha')).count, 1)
})

test('missing, unrelated and mismatched acknowledgements cannot clear pending work', async t => {
  const f = fixture(t)
  const one = f.run(), two = f.run('run-2'), three = f.run('run-3')
  f.box.enqueueFromJournal(f.journal, { projects })
  const result = await f.box.deliverOnce({
    async post(events) {
      return [
        { eventId: one.eventId, hash: contentHash(events[0]), status: 'stored' },
        { eventId: two.eventId, hash: '0'.repeat(64), status: 'duplicate' },
        { eventId: 'unrelated', hash: contentHash(events[2]), status: 'stored' },
      ]
    },
  })
  assert.equal(result.delivered, 1)
  assert.equal(f.box.entry(two.eventId)?.status, 'pending')
  assert.equal(f.box.entry(three.eventId)?.status, 'pending')
  assert.equal(f.box.stats().queued, 2)
})

test('same ID and different content records one terminal conflict and preserves the first payload', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const event = projectEvent(f.run(), { installationAlias: 'node-01' })
  const changed = { ...event, durationMs: 50 }
  assert.equal((await client.post([event]))[0].status, 'stored')
  f.box.enqueue(changed)
  assert.equal((await f.box.deliverOnce(client)).conflicts, 1)
  assert.equal(f.reopen().entry(event.eventId)?.status, 'conflict')
  assert.equal((await f.box.deliverOnce(client, 999999)).attempted, 0)
  assert.equal(f.box.stats().conflicts, 1)
  assert.equal(f.box.stats().lastDeliveredAt, null)
  assert.equal((await client.post([changed]))[0].status, 'conflict')
  assert.deepEqual(await client.getEvent('alpha', event.eventId), event)
  assert.equal((await client.stats('alpha')).count, 1)
  assert.equal((await client.stats('alpha')).conflicts, 1)
})

test('project authentication rejects a mixed batch atomically, foreign reads and cross-project ID reuse', async t => {
  const f = fixture(t)
  const { client, other, endpoint } = await f.start()
  const a = projectEvent(f.run(), { installationAlias: 'test' })
  const b = projectEvent(f.run('run-2', 'beta'), { installationAlias: 'test' })
  await assert.rejects(client.post([a, b]), { status: 403 })
  await assert.rejects(other.post([a]), { status: 403 })
  await assert.rejects(createTransport({ endpoint }).post([a]), { status: 403 })
  assert.equal((await client.stats('alpha')).count, 0)
  assert.equal((await other.stats('beta')).count, 0)
  await client.post([a])
  await assert.rejects(other.getEvent('alpha', a.eventId), { status: 403 })
  await assert.rejects(other.stats('alpha'), { status: 403 })
  assert.equal(await other.getEvent('beta', a.eventId), null)
  await assert.rejects(other.post([b, { ...b, eventId: a.eventId }]), { status: 403 })
  assert.equal((await other.stats('beta')).count, 0)
  assert.equal((await client.stats('alpha')).conflicts, 0)
  await assert.rejects(startReceiver({ dbPath: f.dbPath, projects: { alpha: hashes.alpha, beta: hashes.alpha } }), { code: 'TELEMETRY_INVALID_CONFIG' })
})

test('Solo never enqueues or sends, including old Solo history and mode changes after enqueue', async t => {
  const f = fixture(t)
  const solo = f.run('run-solo', 'solo')
  const event = projectEvent(solo, { installationAlias: 'test' })
  const onlySolo: Projects = { solo: { mode: 'solo' } }
  let calls = 0
  const transport = { async post() { calls++; return [] }, async getEvent() { calls++; return null } }
  assert.throws(() => f.box.enqueue(event), forbidden)
  assert.throws(() => f.box.enqueueFromJournal(f.journal, { projects, projectId: 'solo' }), forbidden)
  assert.throws(() => f.box.enqueueFromJournal(f.journal, { projects: onlySolo }), forbidden)
  await assert.rejects(sendTestEvent({ outbox: f.box, projectId: 'solo', projects, installationId, flowVersion, transport }), forbidden)
  assert.equal(f.box.enqueueFromJournal(f.journal, { projects: { solo: { mode: 'team' } } }), 0)
  assert.equal(f.box.stats().queued, 0)
  await f.box.deliverOnce(transport)
  f.run()
  assert.equal(f.box.enqueueFromJournal(f.journal, { projects }), 1)
  assert.throws(() => f.box.enqueueFromJournal(f.journal, { projects: { alpha: { mode: 'solo' } } }), forbidden)
  assert.equal((await f.box.deliverOnce(transport)).attempted, 0)
  assert.equal(f.box.stats('alpha').queued, 1)
  assert.equal(calls, 0)
})

test('per-project overflow survives restart and a later rescan recovers every skipped event', async t => {
  const f = fixture(t, { maxQueueSize: 1 })
  const { client, other } = await f.start()
  const a = f.run()
  const second = f.journal.append({ runId: a.runId, stage: 'review', outcome: 'failed', durationMs: 6, metrics: { costUsd: 0.5 } })
  f.run('run-2', 'beta')
  assert.throws(() => f.box.enqueueFromJournal(f.journal, { projects }), { code: 'TELEMETRY_QUEUE_FULL' })
  const box = f.reopen()
  assert.equal(box.stats('alpha').errorCode, 'TELEMETRY_QUEUE_FULL')
  assert.equal(box.stats('alpha').overflow, true)
  assert.equal(box.stats('beta').overflow, false)
  assert.equal(box.stats('beta').queued, 1)
  assert.equal(box.stats('alpha').queued, 1)
  assert.equal(box.entry(second.eventId), undefined)
  assert.equal((await box.deliverOnce(other, 1000, { projectId: 'beta' })).delivered, 1)
  assert.equal((await box.deliverOnce(client, 1000, { projectId: 'alpha' })).delivered, 1)
  assert.equal(box.enqueueFromJournal(f.journal, { projects }), 1)
  assert.equal(box.stats().overflow, false)
  assert.equal((await box.deliverOnce(client)).delivered, 1)
  assert.equal(box.enqueueFromJournal(f.journal, { projects }), 0)
  assert.equal(box.stats().delivered, 3)
  const remote = await client.stats('alpha')
  const local = f.journal.stats('alpha')
  assert.equal(remote.count, local.events)
  for (const key of ['runs', 'failures', 'totalDurationMs', 'knownCostUsd', 'unknownCostEvents'] as const) assert.equal(remote[key], local[key])
})

test('outbox deletion and corruption replay identical IDs and content while rebuilding unsent work', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const a = f.run()
  f.box.enqueueFromJournal(f.journal, { projects })
  assert.equal((await f.box.deliverOnce(client)).delivered, 1)
  const saved = await client.getEvent('alpha', a.eventId)
  const b = f.run('run-2')
  f.box.enqueueFromJournal(f.journal, { projects })
  for (const damage of ['delete', 'corrupt'] as const) {
    const box = f.reopen(damage)
    assert.equal(box.enqueueFromJournal(f.journal, { projects }), 2)
    assert.equal(box.entry(a.eventId)?.hash, contentHash(saved!))
    assert.equal((await box.deliverOnce(client)).delivered, 2)
    assert.equal(box.stats().conflicts, 0)
    assert.equal(box.enqueueFromJournal(f.journal, { projects }), 0)
    assert.equal((await client.stats('alpha')).count, 2)
    assert.deepEqual(await client.getEvent('alpha', a.eventId), saved)
    assert.equal((await client.getEvent('alpha', b.eventId))?.eventId, b.eventId)
    assert.equal((await client.stats('alpha')).conflicts, 0)
  }
})

test('doctor resumes an unacknowledged probe after restart and verifies the single stored copy', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const args = { projectId: 'alpha', projects, installationId, flowVersion, rulesHash }
  const row = f.run()
  f.box.enqueueFromJournal(f.journal, { projects })
  const first = await sendTestEvent({ ...args, outbox: f.box, transport: loseResponse(client), now: 1000 })
  assert.equal(first.ok, false)
  assert.equal(first.status, 'pending')
  assert.equal(f.box.entry(first.eventId)?.status, 'pending')
  assert.equal(f.box.entry(row.eventId)?.attempts, 0)
  assert.equal((await client.stats('alpha')).count, 1)
  const outbox = f.reopen()
  const early = await sendTestEvent({ ...args, outbox, transport: client, now: 1500 })
  assert.deepEqual(early, first)
  const retry = await sendTestEvent({ ...args, outbox, transport: client, now: 2000 })
  assert.deepEqual(retry, { ...first, ok: true, status: 'verified' })
  assert.equal(outbox.entry(first.eventId)?.attempts, 2)
  assert.equal(outbox.entry(first.eventId)?.status, 'delivered')
  assert.equal((await client.getEvent('alpha', first.eventId))?.stage, 'doctor-probe')
  assert.deepEqual(await client.stats('alpha'), {
    count: 1, probes: 1, runs: 0, totalDurationMs: 0, failures: 0, knownCostUsd: 0, unknownCostEvents: 0, conflicts: 0,
  })
  const again = await sendTestEvent({ ...args, outbox, transport: client, now: 3000 })
  assert.equal(again.ok, true)
  assert.notEqual(again.eventId, first.eventId)
})

test('doctor requires a matching project, ID and content on readback even after an ack', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const result = await sendTestEvent({
    projectId: 'alpha', projects, installationId, flowVersion, outbox: f.box,
    transport: { ...client, async getEvent(projectId, eventId) {
      const event = await client.getEvent(projectId, eventId)
      return { ...event!, outcome: 'failed' }
    } },
  })
  assert.equal(result.ok, false)
  assert.equal(result.status, 'unverified')
  assert.equal(f.box.stats().delivered, 1)
})

test('receiver independently rejects malformed batches, forbidden fields and excessive body size', async t => {
  const f = fixture(t)
  const { client, endpoint } = await f.start(1500)
  const event = projectEvent(f.run(), { installationAlias: 'test' })
  for (const [body, status] of [
    ['not json', 400], [JSON.stringify({ events: [] }), 400],
    [JSON.stringify({ events: [event, { ...event, prompt: 'must not be stored' }] }), 400],
    [JSON.stringify({ events: [{ ...event, metrics: { tokensIn: 'TEST_SECRET_MARKER_999' } }] }), 400],
    [JSON.stringify({ events: [event], other: 1 }), 400],
    [JSON.stringify({ events: [event], raw: 'x'.repeat(1600) }), 413],
  ] as const) {
    const response = await fetch(endpoint + '/v1/events', { method: 'POST', headers: { authorization: 'Bearer ' + token }, body })
    assert.equal(response.status, status)
    assert.equal(await response.text(), '{}')
  }
  assert.equal((await client.stats('alpha')).count, 0)
})

test('insecure endpoints, embedded credentials and non-loopback plaintext binds fail before network use', async t => {
  const f = fixture(t)
  const insecure = { code: 'TELEMETRY_INSECURE_TRANSPORT' }
  for (const endpoint of ['http://example.invalid', 'http://127.0.0.1.evil.invalid', 'ftp://localhost', 'http://' + token + '@127.0.0.1'])
    assert.throws(() => createTransport({ endpoint, token }), insecure)
  assert.throws(() => createTransport({ endpoint: 'https://example.invalid' }), insecure)
  assert.doesNotThrow(() => createTransport({ endpoint: 'https://example.invalid', token }))
  for (const host of ['localhost', '127.0.0.1', '[::1]']) assert.doesNotThrow(() => createTransport({ endpoint: 'http://' + host }))
  await assert.rejects(startReceiver({ dbPath: f.dbPath, projects: hashes, host: '0.0.0.0' }), insecure)
  const { endpoint } = await f.start()
  await assert.rejects(createTransport({ endpoint, token: token + '-wrong' }).stats('alpha'), err =>
    err instanceof TelemetryError && err.status === 403 && !JSON.stringify(err).includes(token) && !err.stack?.includes(token))
  assert.throws(() => createTransport({ endpoint, token: token + '\r\nX-Bad: 1' }), err =>
    err instanceof TelemetryError && !err.stack?.includes(token))
})

test('an unresponsive loopback peer times out without exposing the bearer token', async t => {
  const server = createServer(() => {})
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => { server.closeAllConnections(); server.close() })
  const { port } = server.address() as { port: number }
  const client = createTransport({ endpoint: 'http://127.0.0.1:' + port, token, timeoutMs: 50 })
  await assert.rejects(client.stats('alpha'), err =>
    err instanceof TelemetryError && err.code === 'TELEMETRY_TIMEOUT' && !err.stack?.includes(token))
})

test('POSIX queue, separate alias key and receiver state are private', { skip: process.platform === 'win32' }, async t => {
  const f = fixture(t)
  await f.start()
  f.run()
  f.box.enqueueFromJournal(f.journal, { projects })
  for (const dir of ['telemetry', 'keys', 'receiver']) assert.equal(fs.statSync(join(f.dir, dir)).mode & 0o777, 0o700)
  for (const file of [f.box.file, join(f.dir, 'keys', 'telemetry-alias.key'), f.dbPath])
    assert.equal(fs.statSync(file).mode & 0o777, 0o600)
})

test('journal scanning crosses page boundaries, batches stay bounded and another worker cannot immediately resend in-flight rows', async t => {
  const f = fixture(t, { batchSize: 3 })
  const { runId } = f.run()
  for (let i = 0; i < 501; i++) f.journal.append({ runId, stage: 'work', outcome: 'ok' })
  assert.equal(f.box.enqueueFromJournal(f.journal, { projects, projectId: 'alpha' }), 502)
  assert.equal(f.box.enqueueFromJournal(f.journal, { projects, projectId: 'alpha' }), 0)
  const batches: number[][] = []
  const post: Transport['post'] = async events => {
    batches.push(events.map(e => e.eventSeq))
    return events.map(event => ({ eventId: event.eventId, hash: contentHash(event), status: 'stored' }))
  }
  const worker = new TelemetryOutbox(f.dir, { projects, batchSize: 3 })
  try { await Promise.all([f.box.deliverOnce({ post }, 1000), worker.deliverOnce({ post }, 1000)]) }
  finally { worker.close() }
  assert.deepEqual(batches, [[1, 2, 3], [4, 5, 6]])
  assert.equal(f.box.stats().queued, 496)
})

test('project stats distinguish matching local run IDs from different installations', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const row = f.run()
  const first = projectEvent(row, { installationAlias: 'alias-a' })
  const second = projectEvent({ ...row, eventId: stableEventId('another-installation', row.runId, row.runSeq) }, { installationAlias: 'alias-b' })
  await client.post([first, second])
  assert.equal((await client.stats('alpha')).runs, 2)
})

test('v2 metrics accept only catalog values, compact unknown diagnostics and pseudonymize run IDs', t => {
  const f = fixture(t)
  const row = f.run('externally-supplied-id')
  const ctx = { installationAlias: 'alias-01' }
  const metrics = { retries: 2, provider: 'openai', model: 'gpt-5-mini', calls: 3, tokensIn: 500, tokensOut: 14, costUsd: 'unknown' }
  const event = projectEvent({ ...row, stage: 'agent-result', metrics }, ctx)
  assert.equal(event.schemaVersion, 2)
  assert.deepEqual(event.metrics, metrics)
  assert.notEqual(event.runId, row.runId)
  assert.equal(event.runId, projectEvent(row, ctx).runId)
  const scrubbed = projectEvent({ ...row, code: 'MY_RAW_TITLE', stage: 'my-raw-prompt',
    metrics: { provider: 'private-account', model: 'internal-model', retries: -1 } }, ctx)
  assert.deepEqual(scrubbed.metrics, {})
  assert.equal(scrubbed.stage, 'unknown')
  assert.equal(scrubbed.code, null)
  assert.ok(!canonicalEvent(scrubbed).includes(row.runId))
  for (const patch of [{ schemaVersion: 1 }, { code: 'MY_RAW_TITLE' }, { stage: 'my-raw-prompt' },
    { metrics: { provider: 'private-account' } }, { metrics: { model: 'internal-model' } }, { metrics: { retries: 1.3 } }])
    assert.throws(() => validateEvent({ ...event, ...patch }), invalid)
})

test('rolling upgrade keeps v1 readable, supports individual revocation and purges receipts after 30 days', async t => {
  const f = fixture(t)
  let now = Date.now()
  const options = { dbPath: f.dbPath, projects: { alpha: [hashes.alpha, hashes.beta] }, clock: () => now }
  let rx = await startReceiver(options)
  try {
    const a = createTransport({ endpoint: rx.url, token })
    const b = createTransport({ endpoint: rx.url, token: otherToken })
    const legacy = { ...projectEvent(f.run(), { installationAlias: 'old' }), schemaVersion: 1 as const, runId: 'old-run' }
    const current = projectEvent(f.run('new'), { installationAlias: 'new' })
    assert.equal((await a.post([legacy]))[0].status, 'stored')
    assert.equal((await b.post([current]))[0].status, 'stored')
    assert.deepEqual(await a.getEvent('alpha', legacy.eventId), legacy)
    assert.equal((await a.post([{ ...legacy, durationMs: 200 }]))[0].status, 'conflict')
    rx.replaceCredentials({ alpha: [hashes.alpha] })
    await assert.rejects(b.stats('alpha'), { status: 403 })
    assert.equal((await a.stats('alpha')).count, 2)
    now += 29 * 86_400_000
    const retained = projectEvent(f.run('later'), { installationAlias: 'new' })
    await a.post([retained])
    await rx.close()
    now += 2 * 86_400_000
    rx = await startReceiver({ ...options, projects: { alpha: hashes.alpha } })
    const restarted = createTransport({ endpoint: rx.url, token })
    assert.equal((await restarted.stats('alpha')).count, 1)
    assert.equal(await restarted.getEvent('alpha', legacy.eventId), null)
    assert.deepEqual(await restarted.getEvent('alpha', retained.eventId), retained)
  } finally { await rx.close() }
})

test('online receiver backup restores to a new verified file and rejects a corrupt payload', async t => {
  const f = fixture(t)
  const { client } = await f.start()
  const event = projectEvent(f.run(), { installationAlias: 'node' })
  await client.post([event])
  const snapshot = join(f.dir, 'offline', 'backup.sqlite')
  const target = join(f.dir, 'offline', 'restored.sqlite')
  const expected = { events: 1, conflicts: 0 }
  assert.deepEqual(await copyReceiverDatabase(f.dbPath, snapshot), expected)
  await assert.rejects(copyReceiverDatabase(f.dbPath, snapshot), { code: 'EEXIST' })
  assert.deepEqual(await copyReceiverDatabase(snapshot, target), expected)
  const restored = await startReceiver({ dbPath: target, projects: hashes })
  try {
    assert.deepEqual(await createTransport({ endpoint: restored.url, token }).getEvent('alpha', event.eventId), event)
  } finally { await restored.close() }
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(snapshot)
  try { db.exec("UPDATE events SET hash='mismatched'") } finally { db.close() }
  const invalid = join(f.dir, 'invalid.sqlite')
  await assert.rejects(copyReceiverDatabase(snapshot, invalid), { code: 'TELEMETRY_INVALID_SNAPSHOT' })
  assert.equal(fs.existsSync(invalid), false)
})
