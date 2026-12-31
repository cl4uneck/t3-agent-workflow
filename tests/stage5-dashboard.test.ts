import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import { channel } from 'node:diagnostics_channel'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { aggregateTeamEvents, buildReceiverDashboardSnapshot, readSoloDashboardSnapshot } from '../server/dashboard-data.ts'
import { sha256Hex } from '../engine/canonical.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { startDashboard, singleProjectDashboardCredentials, readDashboardCredential } from '../server/dashboard.ts'
import { DASHBOARD_CSP, DASHBOARD_JS } from '../server/dashboard-ui.ts'
import { startReceiver } from '../server/telemetry-receiver.ts'
import { projectEvent, contentHash } from '../telemetry/event-schema.ts'
import { loadPinnedRules, pinTeamRules } from '../engine/team-rules.ts'

const alpha = 'proj-alpha', beta = 'proj-beta'
const receiverA = 'private-alpha-receiver', receiverB = 'private-beta-receiver'
const viewerA = 'private-alpha-viewer', viewerB = 'private-beta-viewer', shared = 'private-shared-viewer'
const usage = { provider: 'openai', model: 'gpt-5', calls: 2, tokensIn: 20, tokensOut: 10, costUsd: 0.25 }
const code = 'ESCALATION_TEST_FAILURE'
const sensitive = /resultRef|t3RunId|private-result|private-run|private-(alpha|beta|shared)-(receiver|viewer)/i

function fixture(t: TestContext) {
  const dir = fs.mkdtempSync(join(tmpdir(), 'flow-dashboard-'))
  const servers: { close(): Promise<void> }[] = []
  t.after(async () => {
    for (const server of servers.reverse()) await server.close()
    fs.rmSync(dir, { recursive: true, force: true })
  })
  const journal = new RunJournal(dir, 'inst-0123456789abcdef')
  try {
    for (const [runId, projectId] of [['a', alpha], ['b', beta]]) {
      journal.createRun({ runId, projectId, projectMode: 'solo', execMode: 'deterministic', via: 'local',
        sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1.2.0', rulesHash: null, t3RunId: 'private-run' })
      journal.setRun(runId, { resultRef: 'private-result' })
    }
    const rows = [
      journal.append({ runId: 'a', stage: 'work', outcome: 'ok', durationMs: 10, metrics: usage }),
      journal.append({ runId: 'a', stage: 'test', outcome: 'failed', durationMs: 30, metrics: {
        provider: usage.provider, model: usage.model, calls: 1, costUsd: 'unknown', usageSource: 'unverified_coordinate' } }),
      journal.append({ runId: 'a', stage: 'model-escalation', outcome: 'ok', code, metrics: {
        escalationRole: 'author', escalationMode: 'auto', escalationTrigger: 'test_failure', escalationKind: 'escalation' } }),
      journal.append({ runId: 'b', stage: 'review', outcome: 'ok', durationMs: 999 }),
    ]
    return { dir, servers, rows, file: join(dir, 'journal', 'runs.sqlite'), head: join(dir, 'journal', 'head.json') }
  } finally { journal.close() }
}

type Headers = Record<string, string>
function client(url: string) {
  return async (path: string, status = 200, headers: Headers = {}, method = 'GET', body?: string) => {
    const response = await fetch(url + path, { method, headers, body })
    const h = response.headers
    const text = await response.text()
    assert.doesNotMatch(text, sensitive)
    assert.equal(response.status, status, path + ' ' + text.slice(0, 120))
    assert.equal(h.get('content-security-policy'), DASHBOARD_CSP)
    assert.equal(h.get('x-content-type-options'), 'nosniff')
    assert.equal(h.get('x-frame-options'), 'DENY')
    assert.equal(h.get('referrer-policy'), 'no-referrer')
    assert.equal(h.get('cache-control'), 'no-store')
    const data = text && h.get('content-type')?.startsWith('application/json') ? JSON.parse(text) : null
    if (status === 405) {
      assert.equal(h.get('allow'), 'GET, HEAD')
      assert.deepEqual(data, { ok: false, error: 'METHOD_NOT_ALLOWED' })
    }
    return { h, text, data }
  }
}

function checkOverview(data: any, team: boolean) {
  assert.equal(data.readOnly, true)
  assert.equal(data.projectId, alpha)
  assert.deepEqual(data.stats, { count: 3, conflicts: team ? 1 : 0, probes: 0, runs: 1, failures: 1,
    totalDurationMs: 40, avgRunDurationMs: 40, escalations: 1, knownCostUsd: 0.25, unknownCostEvents: 1 })
  assert.equal(data.runs.length, 1)
  const [run] = data.runs
  assert.equal(run.eventCount, 3)
  assert.equal(run.failures, 1)
  assert.equal(run.totalDurationMs, 40)
  assert.equal(run.lastStage, 'model-escalation')
  assert.equal(run.escalations, 1)
  assert.deepEqual(run.stages, ['work', 'test', 'model-escalation'])
  assert.deepEqual(data.stages[1], { stage: 'test', count: 1, failures: 1, totalDurationMs: 30, avgDurationMs: 30 })
  assert.deepEqual(data.escalations.byCode, { [code]: 1 })
  assert.equal(data.escalations.total, 1)
  assert.equal(data.usage.length, team ? 1 : 2)
  assert.deepEqual(data.usage[0], { provider: usage.provider, model: usage.model, tokensIn: 20, tokensOut: 10, knownCostUsd: 0.25, calls: team ? 3 : 2,
    events: team ? 2 : 1, verification: team ? 'unknown' : 'verified', retries: 0,
    unknownCallsEvents: 0, unknownInputEvents: team ? 1 : 0, unknownOutputEvents: team ? 1 : 0, unknownRetriesEvents: 0, unknownCostEvents: team ? 1 : 0 })
}

test('Solo project scope cannot be overridden by a query or discovered through the session', async t => {
  const f = fixture(t)
  const server = await startDashboard({ mode: 'solo', journalFile: f.file, projectId: alpha })
  f.servers.push(server)
  const request = client(server.url)
  assert.deepEqual((await request('/api/session')).data.projects, [alpha])
  assert.deepEqual((await request('/api/overview')).data.availableProjects, [alpha])
  for (const path of ['session', 'overview', 'events']) await request('/api/' + path + '?projectId=' + beta, 403)
  assert.deepEqual(readSoloDashboardSnapshot(f.file, { projectId: alpha }).snapshot.availableProjects, [alpha])
})

test('Solo serves local assets, scoped read-only journal, integrity and filtered event pages', async t => {
  const f = fixture(t)
  const clients: string[] = []
  const sockets = channel('net.client.socket')
  const observe = (message: unknown) => {
    const { socket } = message as { socket: Socket }
    const i = clients.push('unconnected') - 1
    socket.once('connect', () => { clients[i] = 'http://' + socket.remoteAddress + ':' + socket.remotePort })
  }
  sockets.subscribe(observe)
  t.after(() => { sockets.unsubscribe(observe) })
  const before = fs.readFileSync(f.file)
  const server = await startDashboard({ mode: 'solo', journalFile: f.file, host: 'localhost', port: 0 })
  f.servers.push(server)
  assert.match(server.url, /^http:\/\/127\.0\.0\.1:\d+$/)
  const request = client(server.url)
  for (const [path, type] of [['/', 'text/html'], ['/assets/style.css', 'text/css'], ['/assets/app.js', 'application/javascript']]) {
    const { h, text } = await request(path)
    assert.equal(h.get('content-type'), type + '; charset=utf-8')
    assert.ok(text.length)
  }
  assert.equal((await request('/', 200, {}, 'HEAD')).text, '')
  assert.deepEqual((await request('/api/health')).data, { ok: true, mode: 'solo', readOnly: true })
  assert.deepEqual((await request('/api/session')).data, { mode: 'solo', readOnly: true, authenticated: true,
    projects: [alpha, beta], selectedProject: alpha })
  const { data } = await request('/api/overview')
  assert.equal(data.integrity.ok, true)
  assert.equal(data.integrity.verifiedEvents, 4)
  assert.equal(data.integrity.headMatched, true)
  checkOverview(data, false)
  assert.deepEqual(data.escalations.byMode, { auto: 1 })
  assert.deepEqual(data.escalations.byTrigger, { test_failure: 1 })
  assert.deepEqual(data.escalations.byRole, { author: 1 })
  assert.equal(data.escalations.recent[0].metrics.escalationKind, 'escalation')
  assert.equal(data.usage[1].verification, 'unverified')
  assert.equal(data.usage[1].unknownCostEvents, 1)
  assert.equal((await request('/api/overview?projectId=' + beta)).data.stats.totalDurationMs, 999)
  const page = (await request('/api/events?stage=test&outcome=failed&runId=a&limit=1')).data
  assert.equal(page.total, 1)
  assert.equal(page.events[0].stage, 'test')
  assert.equal((await request('/api/events?limit=1&offset=1')).data.events[0].stage, 'test')
  assert.equal((await request('/api/events?runId=b')).data.total, 0)
  await request('/api/events?offset=-1', 400)
  await request('/api/events?limit=0', 400)
  await request('/missing', 404)
  for (const path of ['/auth/session', '/auth/logout', '/api/overview', '/v1/events'])
    for (const verb of ['POST', 'PUT', 'PATCH', 'DELETE']) await request(path, 405, {}, verb)
  assert.deepEqual(fs.readFileSync(f.file), before)
  const head = fs.readFileSync(f.head)
  fs.writeFileSync(f.head, '{')
  assert.equal((await request('/api/overview')).data.integrity.ok, false)
  assert.deepEqual(fs.readFileSync(f.file), before)
  fs.writeFileSync(f.head, head)
  const db = new DatabaseSync(f.file)
  try { db.exec('UPDATE events SET duration_ms=500 WHERE seq=1') } finally { db.close() }
  const tampered = fs.readFileSync(f.file)
  assert.equal((await request('/api/overview')).data.integrity.ok, false)
  assert.deepEqual(fs.readFileSync(f.file), tampered)
  assert.deepEqual(fs.readFileSync(f.head), head)
  // Only the test browser connects to the dashboard. No receiver or other TCP destination.
  assert.deepEqual(new Set(clients), new Set([server.url]))
})

test('Solo rejects session and event data when the shared journal verifier reports divergence', async t => {
  const f = fixture(t)
  const server = await startDashboard({ mode: 'solo', journalFile: f.file, projectId: alpha })
  f.servers.push(server)
  const request = client(server.url)
  const db = new DatabaseSync(f.file)
  try { db.exec("INSERT INTO event_keys SELECT run_id, 'added', event_id FROM events WHERE run_id='b' LIMIT 1") }
  finally { db.close() }
  assert.equal((await request('/api/overview')).data.integrity.ok, false)
  for (const url of ['/api/events?runId=a', '/api/session'])
    assert.deepEqual((await request(url, 503)).data, { ok: false, error: 'JOURNAL_INTEGRITY_FAILED' })
})

test('binding and project credential validation fail before listening', async () => {
  for (const host of ['0.0.0.0', '::', '127.0.0.2', 'example.invalid'])
    await assert.rejects(startDashboard({ mode: 'solo', journalFile: 'unused', host }), { code: 'DASHBOARD_SOLO_NON_LOOPBACK' })
  const opts = { mode: 'team' as const, receiverUrl: 'http://127.0.0.1', projects: singleProjectDashboardCredentials(alpha, receiverA) }
  assert.ok(!opts.projects[alpha].viewerHashes.includes(sha256Hex(receiverA)))
  assert.throws(() => singleProjectDashboardCredentials(alpha, receiverA, receiverA), { code: 'DASHBOARD_INVALID_CONFIG' })
  await assert.rejects(startDashboard({ ...opts, projects: {
    [alpha]: { receiverToken: receiverA, viewerHashes: [sha256Hex(receiverA)] },
  } }), { code: 'DASHBOARD_INVALID_CONFIG' })
  await assert.rejects(startDashboard({ ...opts, host: '0.0.0.0' }), { code: 'DASHBOARD_INSECURE_TRANSPORT' })
  await assert.rejects(startDashboard({ ...opts, receiverUrl: 'http://example.invalid' }), { code: 'DASHBOARD_INSECURE_TRANSPORT' })
  for (const projects of [{}, singleProjectDashboardCredentials('../', receiverA),
    { alpha: { receiverToken: '', viewerHashes: [sha256Hex(viewerA)] } },
    { alpha: { receiverToken: receiverA, viewerHashes: ['abc'] } }])
    await assert.rejects(startDashboard({ ...opts, projects }), { code: 'DASHBOARD_INVALID_CONFIG' })
})

test('Team scopes receiver queries to each viewer, supports shared access, expiry and logout', async t => {
  const f = fixture(t)
  let now = 10_000
  const receiver = await startReceiver({ dbPath: join(f.dir, 'receiver', 'events.sqlite'), clock: () => now,
    projects: { [alpha]: sha256Hex(receiverA), [beta]: sha256Hex(receiverB) } })
  f.servers.push(receiver)
  const events = f.rows.map(row => projectEvent(row, { installationAlias: 'device-a' }))
  const conflict = { ...events[0], durationMs: 44 }
  const bearer = (token: string) => ({ authorization: 'Bearer ' + token })
  for (const token of [receiverA, receiverB]) {
    const batch = token === receiverA ? [...events.slice(0, 3), conflict] : events.slice(3)
    const response = await fetch(receiver.url + '/v1/events', { method: 'POST', headers: bearer(token), body: JSON.stringify({ events: batch }) })
    assert.equal(response.status, 200)
    assert.deepEqual((await response.json()).acks.map((a: any) => a.status),
      token === receiverA ? ['stored', 'stored', 'stored', 'conflict'] : ['stored'])
  }
  const projects = { ...singleProjectDashboardCredentials(alpha, receiverA, viewerA),
    ...singleProjectDashboardCredentials(beta, receiverB, viewerB) }
  for (const entry of Object.values(projects)) entry.viewerHashes.push(sha256Hex(shared))
  const server = await startDashboard({ mode: 'team', projects, receiverUrl: receiver.url.replace('127.0.0.1', 'localhost'), clock: () => now, sessionTtlMs: 5000 })
  f.servers.push(server)
  const request = client(server.url)
  const login = (token: string, status = 200, origin = server.url) =>
    request('/auth/session', status, { origin, 'content-type': 'application/json' }, 'POST', JSON.stringify({ token }))
  assert.deepEqual((await request('/api/session')).data, { mode: 'team', authenticated: false, projects: [], selectedProject: null, readOnly: true })
  await login(viewerA, 403, 'https://example.invalid')
  await login(receiverA, 403)
  await login('x'.repeat(4096), 413)
  await request('/auth/session', 400, {}, 'POST', '{')
  const auth = await login(viewerA)
  assert.deepEqual(auth.data, { ok: true, projects: [alpha] })
  const setCookie = auth.h.get('set-cookie')!
  assert.match(setCookie, /^flow_dashboard_session=[0-9a-f]{64}; HttpOnly; SameSite=Strict; Path=\/; Max-Age=5$/)
  const cookie = { cookie: setCookie.split(';')[0] }
  assert.deepEqual((await request('/api/session', 200, cookie)).data.projects, [alpha])
  for (const path of ['/api/overview', '/api/events']) {
    await request(path, 401)
    for (const headers of [cookie, bearer(viewerA)]) {
      assert.deepEqual((await request(path + '?projectId=' + beta, 403, headers)).data, { ok: false, error: 'FORBIDDEN' })
      assert.doesNotMatch((await request(path, 200, headers)).text, /proj-beta|"durationMs":999/)
    }
    for (const verb of ['POST', 'PUT', 'PATCH', 'DELETE']) await request(path, 405, cookie, verb)
  }
  const { data } = await request('/api/overview?installationAlias=device-a', 200, cookie)
  checkOverview(data, true)
  assert.deepEqual(data.availableProjects, [alpha])
  assert.deepEqual(data.recentConflicts, [{ eventId: conflict.eventId, hash: contentHash(conflict) }])
  assert.equal((await request('/api/overview?installationAlias=other', 200, cookie)).data.stats.count, 0)
  const page = (await request('/api/events?stage=test&outcome=failed&runId=' + events[0].runId, 200, cookie)).data
  assert.equal(page.total, 1)
  assert.equal(page.events[0].eventId, events[1].eventId)
  assert.equal((await request('/api/events?limit=1&offset=1', 200, cookie)).data.events[0].eventId, events[1].eventId)
  assert.deepEqual((await request('/api/session', 200, bearer(shared))).data.projects, [alpha, beta])
  assert.equal((await request('/api/overview?projectId=' + beta, 200, bearer(shared))).data.stats.totalDurationMs, 999)
  assert.deepEqual((await request('/api/session', 200, bearer(viewerB))).data.projects, [beta])
  await request('/auth/logout', 403, { ...cookie, origin: 'https://example.invalid' }, 'POST')
  await request('/api/overview', 200, cookie)
  assert.match((await request('/auth/logout', 200, cookie, 'POST')).h.get('set-cookie')!, /Max-Age=0/)
  await request('/api/overview', 401, cookie)
  const next = (await login(viewerA)).h.get('set-cookie')!.split(';')[0]
  now += 5000
  await request('/api/events', 401, { cookie: next })
})

async function cliSnapshot(values: Record<string, string>) {
  const args = Object.entries(values).flatMap(([key, value]) => ['--' + key, value])
  const { stdout: output } = await promisify(execFile)(process.execPath, ['cli/main.ts', '--json', 'dashboard', ...args, '--snapshot'])
  assert.doesNotMatch(output, sensitive)
  return JSON.parse(output)
}

test('CLI snapshot reports a local journal directly without starting a server or opening a profile', async t => {
  const f = fixture(t)
  const result = await cliSnapshot({ mode: 'solo', journal: f.file })
  assert.equal(result.ok, true)
  assert.equal(result.command, 'dashboard')
  assert.equal(result.snapshot.usage[0].tokensIn, 20)
  assert.equal(result.snapshot.usage[0].tokensOut, 10)
  assert.equal(result.mode, 'solo')
  assert.equal(result.readOnly, true)
  checkOverview(result.snapshot, false)
  assert.throws(() => readDashboardCredential(f.dir), { code: 'DASHBOARD_CREDENTIAL_UNSAFE' })
})

test('CLI resolves a saved Team endpoint and credential and also accepts an explicit private token file', async t => {
  const f = fixture(t)
  const id = 'csv-demo'
  const receiver = await startReceiver({ dbPath: join(f.dir, 'receiver', 'events.sqlite'), projects: { [id]: sha256Hex(receiverA) } })
  f.servers.push(receiver)
  const profile = join(f.dir, 'team')
  const cli = (...args: string[]) => promisify(execFile)(process.execPath, ['cli/main.ts', '--json', '--profile', profile, ...args])
  await cli('setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--yes', '--skip-demo')
  const file = join(profile, 'profile.json')
  const p = JSON.parse(fs.readFileSync(file, 'utf8'))
  const { stateDir } = p.paths
  const team = join(stateDir, 'config', 'team')
  const rules = structuredClone(loadPinnedRules(team, id, p.projects[id].team.rulesHash))
  rules.journal.delivery = 'team-receiver'
  p.projects[id].team.rulesHash = pinTeamRules(team, id, rules).hash
  fs.writeFileSync(file, JSON.stringify(p))
  const source = join(f.dir, 'source')
  fs.writeFileSync(source, receiverA)
  await cli('telemetry', 'enable', '--project', id, '--endpoint', receiver.url, '--token-file', source,
    '--recipient', 'receiver', '--yes', '--accept-data-contract')
  const configFile = join(stateDir, 'config', 'telemetry.json')
  const cfg = JSON.parse(fs.readFileSync(configFile, 'utf8'))
  const tokenFile = join(stateDir, 'keys', cfg.projects[id].credentialId + '.telemetry')
  for (const result of [
    await cliSnapshot({ profile, project: id }),
    await cliSnapshot({ mode: 'team', project: id, 'receiver-url': receiver.url.replace('127.0.0.1', 'localhost'), 'token-file': tokenFile }),
  ]) {
    assert.equal(result.mode, 'team')
    assert.equal(result.readOnly, true)
    assert.equal(result.snapshot.projectId, id)
    assert.equal(result.snapshot.stats.count, 0)
  }
  await assert.rejects(cli('dashboard', '--project', id, '--snapshot', '--viewer-token-file', tokenFile),
    (e: any) => JSON.parse(e.stdout).code === 'DASHBOARD_INVALID_CONFIG')
  // The invalid binding must fail before the now-unsafe token file is opened.
  cfg.projects[id].endpoint += '/other'
  fs.writeFileSync(configFile, JSON.stringify(cfg))
  const hardlink = join(f.dir, 'linked-token')
  fs.linkSync(tokenFile, hardlink)
  await assert.rejects(cliSnapshot({ profile, project: id }), (e: any) => JSON.parse(e.stdout).code === 'TELEMETRY_NOT_AGREED')
  assert.throws(() => readDashboardCredential(hardlink), { code: 'DASHBOARD_CREDENTIAL_UNSAFE' })
})

test('Solo counts decisions, actual switches and blocks separately, without phantom provider usage', t => {
  const f = fixture(t)
  const journal = new RunJournal(f.dir, 'inst-0123456789abcdef')
  try {
    for (const decision of ['PRIMARY_MODEL', 'ESCALATION_MANUAL_REQUIRED', 'ESCALATION_BUDGET_EXCEEDED',
      'ESCALATION_TRIGGER_DISABLED', 'NO_ESCALATION_MODEL', 'REVIEWER_NOT_INDEPENDENT',
      'ESCALATION_HIGH_RISK', 'ESCALATION_RETRY_AFTER_FINDINGS', 'ESCALATION_MODEL_FAILURE']) {
      journal.append({ runId: 'a', stage: 'model-escalation', outcome: 'ok', code: decision,
        metrics: { provider: 'local', model: 'other' } })
    }
    journal.append({ runId: 'a', stage: 'work', outcome: 'ok', metrics: {
      provider: usage.provider, model: usage.model, calls: 'unknown', tokensIn: 'unknown',
      tokensOut: 'unknown', retries: 'unknown', costUsd: 'unknown' } })
  } finally { journal.close() }
  const { snapshot: s, eventsPage } = readSoloDashboardSnapshot(f.file, { maxRecentEvents: 2, limit: 2, offset: 1 })
  assert.equal(s.escalations.decisions, 10)
  assert.equal(s.escalations.blocked, 5)
  assert.equal(s.escalations.total, 4)
  assert.equal(s.stats.escalations, 4)
  assert.equal(s.runs[0].escalations, 4)
  assert.equal(s.usage.length, 2)
  const row = s.usage[0]
  assert.deepEqual([row.calls, row.tokensIn, row.tokensOut, row.retries, row.knownCostUsd], [2, 20, 10, 0, 0.25])
  assert.deepEqual([row.unknownCallsEvents, row.unknownInputEvents, row.unknownOutputEvents,
    row.unknownRetriesEvents, row.unknownCostEvents], [1, 1, 1, 1, 1])
  assert.equal(s.recentEvents.length, 2)
  assert.equal(s.escalations.recent.length, 2)
  assert.deepEqual(eventsPage.events, s.escalations.recent)
})

test('Solo excludes probes, keeps full totals with bounded runs and verifies the entire journal', t => {
  const f = fixture(t)
  const journal = new RunJournal(f.dir, 'inst-0123456789abcdef')
  try {
    for (const runId of ['probe', 'later']) {
      journal.createRun({ runId, projectId: alpha, projectMode: 'solo', execMode: 'deterministic', via: 'local',
        sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1.2.0', rulesHash: null, t3RunId: null })
    }
    journal.append({ runId: 'probe', stage: 'doctor-probe', outcome: 'failed', durationMs: 900, metrics: usage })
    journal.append({ runId: 'later', stage: 'work', outcome: 'ok', ts: '2099-01-01T00:00:00.000Z' })
  } finally { journal.close() }
  const { snapshot: s } = readSoloDashboardSnapshot(f.file)
  assert.equal(s.stats.probes, 1)
  assert.equal(s.stats.runs, 2)
  assert.deepEqual(s.runs.map(r => r.runId), ['later', 'a'])
  assert.equal(s.stats.failures, 1)
  assert.equal(s.stats.totalDurationMs, 40)
  assert.equal(s.stats.knownCostUsd, 0.25)
  assert.equal(s.usage[0].events, 1)
  assert.ok(!s.stages.some(r => r.stage === 'doctor-probe'))
  const bounded = readSoloDashboardSnapshot(f.file, { maxRuns: 1, maxRecentEvents: 0 }).snapshot
  assert.deepEqual(bounded.stats, s.stats)
  assert.deepEqual(bounded.runs, s.runs.slice(0, 1))
  assert.deepEqual(bounded.recentEvents, [])
  assert.equal(bounded.integrity?.verifiedEvents, 6)
  const empty = readSoloDashboardSnapshot(f.file, { maxRuns: 0 }).snapshot
  assert.deepEqual(empty.runs, [])
  assert.deepEqual(empty.stats, s.stats)
})

test('receiver streams history and bounds runs by highest sequence timestamp across aliases', t => {
  const f = fixture(t)
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec(`CREATE TABLE events(project_id, event_id, payload, received_at);
    CREATE TABLE conflicts(project_id, event_id, hash)`)
  const insert = db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)')
  for (const [i, alias] of ['device-a', 'device-b', 'device-a'].entries()) {
    const e = projectEvent(f.rows[0], { installationAlias: alias })
    insert.run(alpha, String(i), JSON.stringify({ ...e, eventSeq: [2, 1, 1][i], ts: '2026-01-0' + [2, 1, 3][i] + 'T00:00:00.000Z' }), i)
  }
  const prepare = db.prepare.bind(db)
  t.mock.method(db, 'prepare', (sql: string) => {
    const stmt = prepare(sql)
    t.mock.method(stmt, 'all', () => assert.fail('snapshot must iterate receiver history'))
    return stmt
  })
  const s = buildReceiverDashboardSnapshot(db, alpha, { maxRuns: 1, maxRecentEvents: 1 })
  assert.equal(s.stats.runs, 2)
  assert.equal(s.runs.length, 1)
  assert.equal(s.runs[0].installationAlias, 'device-a')
  assert.equal(s.runs[0].eventCount, 2)
  assert.equal(s.runs[0].lastTs, '2026-01-02T00:00:00.000Z')
  assert.equal(s.recentEvents.length, 1)
  assert.equal(s.recentEvents[0].ts, '2026-01-03T00:00:00.000Z')
  assert.equal(s.usage[0].events, 3)
  assert.equal(s.usage[0].verification, 'unknown')
})

class ElementStub {
  tag: string
  textContent = ''
  value = ''
  children: ElementStub[] = []
  listeners: Record<string, () => void> = {}
  classList = { add() {} }
  constructor(tag: string) { this.tag = tag }
  setAttribute() {}
  appendChild(child: ElementStub) { this.children.push(child) }
  get firstChild() { return this.children[0] }
  removeChild(child: ElementStub) { this.children.splice(this.children.indexOf(child), 1) }
  addEventListener(event: string, listener: () => void) { this.listeners[event] = listener }
  nodes(): ElementStub[] { return [this, ...this.children.flatMap(c => c.nodes())] }
  find(tag: string, label?: string) {
    const node = this.nodes().find(n => n.tag === tag && (!label || n.textContent === label))
    assert.ok(node, tag + ' ' + label)
    return node
  }
  click(label: string) { this.find('button', label).listeners.click() }
  cells() { return this.nodes().filter(n => n.tag === 'td' || n.tag === 'span').map(n => n.textContent) }
}

const settled = () => new Promise<void>(resolve => setImmediate(resolve))
async function mountDashboard(request: (path: string) => unknown) {
  const root = new ElementStub('app')
  const document = { getElementById: () => root, createElement: (tag: string) => new ElementStub(tag) }
  const fetch = async (path: string) => ({ ok: true, json: () => path === '/api/session'
    ? { authenticated: true, mode: 'team', projects: [alpha, beta], selectedProject: alpha } : request(path) })
  new Function('document', 'Node', 'fetch', DASHBOARD_JS)(document, ElementStub, fetch)
  await settled()
  return root
}

test('dashboard DOM renders decision metrics, usage uncertainty and installation-scoped event costs', async t => {
  const { snapshot, eventsPage } = readSoloDashboardSnapshot(fixture(t).file)
  snapshot.runs[0].installationAlias = 'device-a'
  snapshot.usage[0].verification = 'unknown'
  snapshot.usage[0].events++
  snapshot.usage[0].unknownOutputEvents++
  let url = ''
  const root = await mountDashboard(path => {
    if (path.startsWith('/api/events')) { url = path; return eventsPage }
    return snapshot
  })
  root.click('Escalations')
  for (const text of ['author', 'test_failure', 'auto']) assert.ok(root.cells().includes(text))
  root.find('p', 'Decisions: 1 ? Blocked: 0')
  root.click('Usage & Cost')
  for (const text of ['Unknown', 'Unverified', '10 (+1 unknown)', 'Unknown (1)']) assert.ok(root.cells().includes(text))
  root.click('Overview & Runs')
  root.click('a')
  await settled()
  const query = new URL(url, 'http://localhost').searchParams
  assert.equal(query.get('runId'), 'a')
  assert.equal(query.get('installationAlias'), 'device-a')
  assert.equal(root.find('label', 'Installation alias').firstChild.value, 'device-a')
  const rows = root.find('tbody').children
  assert.deepEqual(rows[2].cells().slice(-2), ['openai / gpt-5', '$0.2500'])
  assert.equal(rows[1].cells().at(-1), 'Unknown')
  assert.equal(rows[0].cells().at(-1), '-')
})

test('project switch clears runs immediately and ignores late or mismatched responses after an error', async () => {
  const snapshot = { projectId: alpha, runs: [{ runId: 'run-alpha' }] }
  const late = Promise.withResolvers<typeof snapshot>()
  let calls = 0
  const root = await mountDashboard(() => {
    calls++
    if (calls === 2) return late.promise
    if (calls === 3) throw Error()
    return snapshot
  })
  root.find('button', 'run-alpha')
  root.click('Refresh')
  await settled()
  const select = root.find('select')
  select.value = beta
  select.listeners.change()
  const cleared = () => assert.ok(!root.nodes().some(n => n.textContent === 'run-alpha'))
  cleared()
  await settled()
  root.find('div', 'Unable to load dashboard data. Please refresh.')
  late.resolve(snapshot)
  await settled()
  cleared()
  root.click('Refresh')
  await settled()
  cleared()
})


test('dashboard accepts valid task IDs and rejects secret-shaped run IDs', t => {
  const f = fixture(t)
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec('CREATE TABLE events(project_id, event_id, payload, received_at); CREATE TABLE conflicts(project_id, event_id, hash)')
  const insert = db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)')
  const event = projectEvent(f.rows[0], { installationAlias: 'device-a' })
  insert.run(alpha, event.eventId, JSON.stringify({ ...event, runId: 'task-0123456789abcdef' }), 1)
  assert.equal(buildReceiverDashboardSnapshot(db, alpha).runs[0].runId, 'task-0123456789abcdef')
  db.prepare('UPDATE events SET payload=?').run(JSON.stringify({ ...event, runId: 'sk-proj-0123456789abcdef' }))
  assert.throws(() => buildReceiverDashboardSnapshot(db, alpha), { code: 'TELEMETRY_INVALID_RESPONSE' })
})

test('dashboard orders timestamps with different fractional precision by instant', t => {
  const f = fixture(t)
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec('CREATE TABLE events(project_id, event_id, payload, received_at); CREATE TABLE conflicts(project_id, event_id, hash)')
  const insert = db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)')
  const base = projectEvent(f.rows[0], { installationAlias: 'device-a' })
  const events = [
    { ...base, eventId: 'event-early', runId: 'early', ts: '2026-12-22T00:00:00Z' },
    { ...base, eventId: 'event-late', runId: 'late', ts: '2026-12-22T00:00:00.999Z' },
  ]
  for (const [i, event] of events.entries()) insert.run(alpha, event.eventId, JSON.stringify(event), i)
  const snapshot = buildReceiverDashboardSnapshot(db, alpha, { maxRuns: 1 })
  assert.equal(snapshot.runs[0].runId, 'late')
  assert.equal(aggregateTeamEvents(alpha, snapshot.stats, events, { maxRuns: 1 }).runs[0].runId, 'late')
})

test('failed pagination preserves displayed rows and range', async () => {
  const rows = Array.from({ length: 25 }, (_, i) => ({ runId: 'row-' + (i + 1), metrics: {} }))
  const root = await mountDashboard(path => {
    if (path.startsWith('/api/events')) {
      if (new URL(path, 'http://localhost').searchParams.get('offset') === '25') throw Error('failed')
      return { projectId: alpha, total: 50, events: rows }
    }
    return { projectId: alpha, runs: [] }
  })
  root.click('Events')
  await settled()
  root.find('span', 'Showing 1\u201325 of 50')
  root.click('Next')
  await settled()
  root.find('div', 'Unable to load events. Please try again.')
  root.find('span', 'Showing 1\u201325 of 50')
  assert.equal(root.find('tbody').children.length, 25)
  assert.ok(root.cells().includes('row-1'))
  assert.ok(root.cells().includes('row-25'))
})
