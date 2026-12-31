import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { CSV_SUITE, ensureTutorialRepo, tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { readFlowVersion } from '../engine/flow-manifest.ts'
import { loadProfile, profilePaths, saveProfile } from '../engine/profile.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { pinTeamRules } from '../engine/team-rules.ts'
import { startReceiver } from '../server/telemetry-receiver.ts'
import { projectEvent } from '../telemetry/event-schema.ts'
import { TelemetryOutbox, type Projects } from '../telemetry/outbox.ts'
import { createTransport } from '../telemetry/transport.ts'

const repo = resolve(import.meta.dirname, '..')
const id = 'csv-demo'
const secret = () => randomBytes(24).toString('hex')
const read = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'))
const write = (file: string, data: unknown) => fs.writeFileSync(file, JSON.stringify(data), { mode: 0o600 })
type Result = { exit: number; json: any; output: string }

async function fixture(t: TestContext) {
  const root = fs.mkdtempSync(join(tmpdir(), 'v12 audit '))
  const receivers: Array<{ close: () => Promise<void> }> = []
  t.after(async () => {
    try { for (const receiver of receivers.reverse()) await receiver.close() }
    finally { fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) }
  })
  const profile = join(root, 'profile')
  const rules = tutorialTeamDeclaration(readFlowVersion(repo))
  rules.journal.delivery = 'team-receiver'
  const fixture = ensureTutorialRepo(join(root, 'fixture'), repo, { team: rules })
  const answers = join(root, 'answers.json')
  write(answers, { method: 'manual', project: { id, mode: 'team', repo: fixture.repo, testSuites: ['csv'] }, testSuites: { csv: CSV_SUITE } })
  const cli = (...args: string[]) => new Promise<Result>((resolve, reject) => {
    execFile(process.execPath, [join(repo, 'cli', 'main.ts'), ...args, '--profile', profile, '--json'],
      { timeout: 60_000, env: { ...process.env, T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '' } },
      (err, stdout, stderr) => {
        try { resolve({ exit: err ? Number(err.code) : 0, json: JSON.parse(stdout), output: stdout + stderr }) }
        catch { reject(new Error('Expected CLI JSON: ' + stdout + stderr)) }
      })
  })
  const setup = await cli('setup', '--answers', answers, '--accept-team-rules', '--yes')
  assert.equal(setup.exit, 0, setup.output)
  const p = loadProfile(profile)!
  const paths = profilePaths(profile, p)
  const config = join(paths.configDir, 'telemetry.json'), keys = join(paths.stateDir, 'keys')
  const tokens: Record<string, string> = { [id]: secret(), 'p:a': secret(), p_a: secret() }
  const rx = await startReceiver({ dbPath: join(root, 'receiver.sqlite'),
    projects: Object.fromEntries(Object.entries(tokens).map(([k, v]) => [k, sha256Hex(v)])) })
  receivers.push(rx)
  const tokenFile = join(root, 'input')
  function enableArgs(project = id, token = tokens[project], endpoint = rx.url, recipient = 'test receiver') {
    fs.writeFileSync(tokenFile, token, { mode: 0o600 })
    return ['telemetry', 'enable', '--project', project, '--endpoint', endpoint, '--token-file', tokenFile, '--recipient', recipient]
  }
  async function enable(project = id) {
    const r = await cli(...enableArgs(project), '--yes', '--accept-data-contract')
    assert.equal(r.exit, 0, r.output)
    assert.ok(!r.output.includes(tokens[project]))
    return read(config).projects[project]
  }
  function pin(decl: typeof rules) {
    const projectId = decl.projectId
    const { hash } = pinTeamRules(paths.teamDir, projectId, decl)
    const pr = p.projects[id]
    p.projects[projectId] = { ...pr, projectId, team: { ...pr.team!, rulesHash: hash } }
    saveProfile(profile, p)
  }
  function repositoryHash() {
    const project = p.projects[id]
    return sha256Hex(canonicalJson({ targetRepo: project.targetRepo, repository: project.repository ?? null }))
  }
  function scope(): Projects {
    const { consentHash, afterSeq } = read(config).projects[id]
    return { [id]: { mode: 'team', consent: {
      hash: consentHash, afterSeq, rulesHash: p.projects[id].team!.rulesHash, repositoryHash: repositoryHash(),
    } } }
  }
  function append() {
    const journal = new RunJournal(paths.stateDir, p.installationId)
    const runId = 'run-' + randomUUID()
    try {
      journal.createRun({ runId, projectId: id, projectMode: 'team', execMode: 'deterministic', via: 'local',
        sourceId: null, baseSha: p.projects[id].baseSha, flowVersion: p.flow.version, rulesHash: p.projects[id].team!.rulesHash })
      return journal.append({ runId, stage: 'preflight', outcome: 'ok', durationMs: 7, metrics: { costUsd: 'unknown', repositoryHash: repositoryHash() } })
    } finally { journal.close() }
  }
  const client = (project = id) => createTransport({ endpoint: rx.url, token: tokens[project] })
  const probe = (project = id) => cli('telemetry', 'test', '--project', project)
  const disable = (...args: string[]) => cli('telemetry', 'disable', '--project', id, '--yes', ...args)
  const key = (entry: any) => entry.tokenFile ?? join(keys, entry.credentialId + '.telemetry')
  return { root, profile, paths, p, config, keys, key, rules, pin, append, scope, tokens, rx, receivers, client, enableArgs, enable, cli, probe, disable }
}

function failed(r: Result, code?: string) {
  assert.equal(r.exit, 1, r.output)
  assert.equal(r.json.ok, false, r.output)
  if (code) { assert.equal(r.json.code, code, r.output); assert.ok(r.json.fix) }
}

test('A2-04 enable and disable --dry-run never create, rotate or delete state, even with --yes', async t => {
  const f = await fixture(t)
  const preview = () => f.cli(...f.enableArgs(), '--yes', '--accept-data-contract', '--dry-run')
  const before = fs.existsSync(f.keys) ? fs.readdirSync(f.keys) : null
  assert.equal((await preview()).json.changed, false)
  assert.equal(fs.existsSync(f.config), false)
  assert.deepEqual(fs.existsSync(f.keys) ? fs.readdirSync(f.keys) : null, before)
  const entry = await f.enable()
  assert.equal((await preview()).json.changed, false)
  assert.equal((await f.disable('--dry-run')).json.changed, false)
  assert.deepEqual(read(f.config).projects[id], entry)
  assert.equal(fs.readFileSync(f.key(entry), 'utf8').trim(), f.tokens[id])
  assert.equal(fs.existsSync(f.config + '.bak'), false)
})

test('A2-04 withdrawn delivery suspends ingestion, pending sends, test and doctor', async t => {
  const f = await fixture(t)
  await f.enable()
  f.append()
  const projects = f.scope()
  const box = new TelemetryOutbox(f.paths.stateDir, { projects })
  const journal = new RunJournal(f.paths.stateDir, f.p.installationId)
  try { assert.equal(box.enqueueFromJournal(journal, { projects }), 1) }
  finally { box.close(); journal.close() }
  f.pin({ ...f.rules, journal: { ...f.rules.journal, delivery: 'none' } })
  f.append()
  const flush = await f.cli('telemetry', 'flush')
  failed(flush)
  assert.equal(flush.json.projects[id].error, 'TELEMETRY_NOT_AGREED')
  failed(await f.probe(), 'TELEMETRY_NOT_AGREED')
  const status = (await f.cli('telemetry', 'status')).json.projects[0]
  assert.equal(status.enabled, false)
  assert.equal(status.teamRequiresDelivery, false)
  assert.equal(status.queue.queued, 1)
  assert.match(status.fix, /telemetry enable/)
  const doctor = await f.cli('doctor')
  assert.ok(doctor.json.checks.some((c: any) => c.id === 'telemetry.' + id && c.status === 'fail'))
  assert.equal((await f.client().stats(id)).count, 0)
})

test('A2-04 consent binds the current contract, destination, rules and repository, and can be renewed', async t => {
  const f = await fixture(t)
  const original = await f.enable()
  const cfg = read(f.config)
  for (const patch of [{ consentedAt: undefined }, { consentFields: undefined }, { consentMetrics: [] },
    { retentionDays: 31 }, { recipient: 'changed' }, { endpoint: f.rx.url + '/changed' }]) {
    cfg.projects[id] = { ...original, ...patch }
    write(f.config, cfg)
    failed(await f.probe(), 'TELEMETRY_NOT_AGREED')
  }
  await f.enable()
  f.pin({ ...f.rules, limits: { ...f.rules.limits, maxCalls: 3 } })
  failed(await f.probe(), 'TELEMETRY_NOT_AGREED')
  await f.enable()
  f.p.projects[id].targetRepo = join(f.root, 'another-repo')
  saveProfile(f.profile, f.p)
  failed(await f.probe(), 'TELEMETRY_NOT_AGREED')
  assert.equal((await f.client().stats(id)).count, 0)
  await f.enable()
  assert.equal((await f.probe()).json.status, 'verified')
})

test('A2-05 colliding project names retain independent credentials and can probe both receivers', async t => {
  const f = await fixture(t)
  for (const projectId of ['p:a', 'p_a']) f.pin({ ...f.rules, projectId })
  const a = await f.enable('p:a'), b = await f.enable('p_a')
  assert.notEqual(f.key(a), f.key(b))
  assert.ok(!('tokenFile' in a) && !('tokenFile' in b))
  for (const project of ['p:a', 'p_a']) assert.equal((await f.probe(project)).json.status, 'verified')
})

test('A2-05 failed replacement and concurrent writer leave the old endpoint and key usable', async t => {
  const f = await fixture(t)
  const first = await f.enable(), original = f.key(first)
  const before = fs.existsSync(f.keys) ? fs.readdirSync(f.keys) : null
  const rotate = () => f.cli(...f.enableArgs(id, secret(), 'http://127.0.0.1:9'), '--yes', '--accept-data-contract')
  fs.mkdirSync(f.config + '.bak')
  failed(await rotate())
  assert.equal(fs.readFileSync(original, 'utf8').trim(), f.tokens[id])
  assert.deepEqual(read(f.config).projects[id], first)
  assert.deepEqual(fs.existsSync(f.keys) ? fs.readdirSync(f.keys) : null, before)
  fs.rmdirSync(f.config + '.bak')
  fs.writeFileSync(f.config + '.lock', '', { mode: 0o600 })
  failed(await rotate(), 'TELEMETRY_CONFIG_BUSY')
  failed(await f.disable(), 'TELEMETRY_CONFIG_BUSY')
  fs.unlinkSync(f.config + '.lock')
  assert.equal((await f.probe()).json.status, 'verified')
  const next = await f.enable()
  assert.notEqual(next.credentialId, first.credentialId)
  assert.equal(fs.existsSync(original), false)
  assert.equal((await f.disable()).json.changed, true)
  assert.equal(fs.existsSync(f.key(next)), false)
})

test('A2-06 linked files, linked directories and public stored credentials are refused', async t => {
  const f = await fixture(t)
  const key = f.key(await f.enable())
  if (process.platform !== 'win32') {
    fs.chmodSync(key, 0o644)
    failed(await f.probe())
    fs.chmodSync(key, 0o600)
  }
  for (const file of [key, f.config]) {
    const other = join(f.root, 'outside')
    fs.linkSync(file, other)
    failed(await f.probe())
    failed(await f.disable())
    fs.unlinkSync(other)
    if (process.platform !== 'win32') {
      fs.renameSync(file, other)
      fs.symlinkSync(other, file)
      failed(await f.probe())
      failed(await f.disable())
      fs.unlinkSync(file)
      fs.renameSync(other, file)
    }
  }
  const moved = join(f.root, 'elsewhere')
  fs.renameSync(f.keys, moved)
  fs.symlinkSync(moved, f.keys, 'junction')
  failed(await f.probe())
  failed(await f.disable())
  assert.equal((await f.client().stats(id)).count, 0)
})

test('A2-06 validate every config entry before reading or deleting any credential', async t => {
  const f = await fixture(t)
  const original = await f.enable()
  const outside = join(f.root, 'unrelated')
  fs.writeFileSync(outside, f.tokens[id], { mode: 0o600 })
  const malformed = [{ ...original, tokenFile: outside }, { ...original, credentialId: '../unrelated' }, { ...original, typo: 1 }]
  for (const bad of malformed) {
    write(f.config, { ...read(f.config), projects: { [id]: original, other: bad } })
    failed(await f.probe(), 'TELEMETRY_CONFIG_INVALID')
    failed(await f.disable(), 'TELEMETRY_CONFIG_INVALID')
  }
  write(f.config, { ...read(f.config), projects: { [id]: malformed[0] } })
  failed(await f.disable(), 'TELEMETRY_CONFIG_INVALID')
  assert.ok(fs.existsSync(outside) && fs.existsSync(f.key(original)))
  assert.equal((await f.client().stats(id)).count, 0)
})

test('A2-15 full queue drains a bounded batch and resumes at the blocked journal event', async t => {
  const f = await fixture(t)
  await f.enable()
  const row = f.append()
  const projects = f.scope()
  const box = new TelemetryOutbox(f.paths.stateDir, { projects })
  const bulk = {
    installationId: f.p.installationId, getRun: () => ({ projectMode: 'team' }),
    events: ({ afterSeq = 0, limit }: { afterSeq?: number; limit: number }) =>
      Array.from({ length: Math.min(limit, 10_000 - afterSeq) }, (_, i) => {
        const seq = afterSeq + i + 1
        return { ...row, runId: 'bulk', seq, runSeq: seq, eventId: 'evt-' + sha256Hex('bulk-' + seq).slice(0, 32) }
      }),
  }
  try { assert.equal(box.enqueueFromJournal(bulk as unknown as RunJournal, { projects }), 10_000) }
  finally { box.close() }
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(box.file)
  try { db.exec('UPDATE sync SET cursor=0') } finally { db.close() }
  const r = await f.cli('telemetry', 'flush')
  const progress = r.json.projects[id]
  assert.equal(progress.delivered, 50)
  assert.equal(progress.overflow, true)
  assert.equal(progress.error, 'TELEMETRY_QUEUE_FULL')
  failed(r)
  assert.equal(progress.enqueued, 1)
  assert.equal(progress.stats.queued, 9_951)
  assert.equal(progress.stats.overflow, false)
  assert.equal((await f.client().stats(id)).count, 50)
  const again = await f.cli('telemetry', 'flush')
  assert.equal(again.exit, 0)
  assert.equal(again.json.projects[id].enqueued, 0)
  assert.equal((await f.client().stats(id)).count, 100)
})

test('A2-16 new and existing conflicts fail flush, probe, status and doctor, including offline', async t => {
  const f = await fixture(t)
  await f.enable()
  const row = f.append()
  const projects = f.scope()
  const box = new TelemetryOutbox(f.paths.stateDir, { projects })
  try {
    const event = projectEvent(row, { installationAlias: box.installationAlias(f.p.installationId, id) })
    await f.client().post([{ ...event, outcome: 'failed' }])
  } finally { box.close() }
  for (const expected of [1, 0]) {
    const r = await f.cli('telemetry', 'flush')
    assert.equal(r.json.projects[id].conflicts, expected)
    assert.equal(r.json.projects[id].stats.conflicts, 1)
    failed(r)
  }
  failed(await f.probe())
  failed(await f.cli('telemetry', 'status'))
  failed(await f.cli('status'))
  for (const args of [[], ['--offline']]) {
    const d = await f.cli('doctor', ...args)
    failed(d)
    assert.ok(d.json.checks.some((c: any) => c.id === 'telemetry.' + id && c.status === 'fail' && /conflict/i.test(c.message)))
  }
  assert.equal((await f.client().stats(id)).probes, 0)
})

test('A2-30 no credential in recipient or endpoint during preview or save', async t => {
  const f = await fixture(t)
  const token = f.tokens[id]
  for (const [endpoint, recipient] of [[f.rx.url, token], [f.rx.url, 'label ' + token + ' here'], ['https://' + token + '.invalid', 'ok']]) {
    for (const flags of [[], ['--yes', '--accept-data-contract']]) {
      const r = await f.cli(...f.enableArgs(id, token, endpoint, recipient), ...flags)
      assert.ok(!r.output.includes(token), 'token never appears in output')
      failed(r)
      assert.equal(fs.existsSync(f.config), false)
    }
  }
})

test('A2-16 doctor compares Team totals for this installation and detects conflicts surviving only on the receiver', async t => {
  const f = await fixture(t)
  await f.enable()
  const row = f.append()
  const journal = new RunJournal(f.paths.stateDir, f.p.installationId)
  try {
    journal.append({ runId: row.runId, stage: 'test', outcome: 'failed', durationMs: 5, metrics: { costUsd: 0.25 } })
    journal.createRun({ runId: 'historical-solo', projectId: id, projectMode: 'solo', execMode: 'deterministic',
      via: 'local', sourceId: null, baseSha: f.p.projects[id].baseSha, flowVersion: row.flowVersion, rulesHash: null })
    journal.append({ runId: 'historical-solo', stage: 'test', outcome: 'failed', durationMs: 1 })
  } finally { journal.close() }
  const flush = await f.cli('telemetry', 'flush')
  assert.equal(flush.json.projects[id].delivered, 2)
  const client = f.client()
  const first = (await client.getEvent(id, row.eventId))!
  const foreign = { ...first, eventId: 'evt-' + 'e'.repeat(32), installationAlias: 'alias-other' }
  await client.post([foreign, { ...foreign, outcome: 'failed' }])
  const same = await f.probe()
  assert.equal(same.exit, 0)
  assert.equal(same.json.comparison.matches, true)
  assert.deepEqual(same.json.comparison.local, { runs: 1, totalDurationMs: 12, failures: 1, knownCostUsd: 0.25, unknownCostEvents: 1 })
  await client.post([{ ...first, outcome: 'failed' }])
  const doctor = await f.cli('doctor')
  failed(doctor)
  assert.ok(doctor.json.checks.some((c: any) => c.id === 'telemetry.' + id && c.status === 'fail' && /conflict/i.test(c.message)))
})

test('A2-04 / A2-06 legacy absolute token paths stay suspended and are never followed by renewal or disable', async t => {
  const f = await fixture(t)
  const tokenFile = join(f.root, 'legacy')
  fs.writeFileSync(tokenFile, f.tokens[id], { mode: 0o600 })
  const legacy = { schemaVersion: 1, projects: { [id]: { tokenFile, endpoint: f.rx.url, recipient: 'legacy' } } }
  write(f.config, legacy)
  failed(await f.probe(), 'TELEMETRY_NOT_AGREED')
  assert.equal((await f.disable()).json.changed, true)
  assert.equal(fs.readFileSync(tokenFile, 'utf8'), f.tokens[id])
  write(f.config, legacy)
  await f.enable()
  assert.equal(fs.readFileSync(tokenFile, 'utf8'), f.tokens[id])
  assert.ok(!fs.readFileSync(f.config, 'utf8').includes(tokenFile))
  assert.equal((await f.probe()).json.status, 'verified')
})

test('A2-04 restoring delivery excludes runs started under other rules or another repository', async t => {
  const f = await fixture(t)
  await f.enable()
  f.pin({ ...f.rules, journal: { ...f.rules.journal, delivery: 'none' } })
  const privateRow = f.append()
  failed(await f.cli('telemetry', 'flush'))
  f.pin(f.rules)
  const pr = f.p.projects[id]
  const previous = pr.targetRepo
  pr.targetRepo = join(f.root, 'different-checkout')
  saveProfile(f.profile, f.p)
  const other = f.append()
  pr.targetRepo = previous
  saveProfile(f.profile, f.p)
  const allowed = f.append()
  const progress = await f.cli('telemetry', 'flush')
  assert.equal(progress.json.projects[id].delivered, 1, progress.output)
  const client = f.client()
  assert.equal((await client.stats(id)).count, 1)
  const event = await client.getEvent(id, allowed.eventId)
  assert.equal(event?.eventId, allowed.eventId)
  assert.deepEqual(event?.metrics, { costUsd: 'unknown' })
  assert.notEqual(event?.eventId, privateRow.eventId)
  assert.notEqual(event?.eventId, other.eventId)
  assert.equal((await f.probe()).json.comparison.matches, true)
})

test('A2-04 a new recipient cannot inherit pending rows, probes or pre-consent runs even after outbox loss', async t => {
  const f = await fixture(t)
  await f.enable()
  const old = f.append()
  const projects = f.scope()
  const box = new TelemetryOutbox(f.paths.stateDir, { projects })
  const journal = new RunJournal(f.paths.stateDir, f.p.installationId)
  const alias = box.installationAlias(f.p.installationId, id)
  try {
    assert.equal(box.enqueueFromJournal(journal, { projects }), 1)
    const event = projectEvent(old, { installationAlias: alias })
    box.enqueue({ ...event, stage: 'doctor-probe', eventId: 'evt-' + '1'.repeat(32) })
  } finally { box.close(); journal.close() }
  f.append() // Not yet queued.
  const token = secret()
  const next = await startReceiver({ dbPath: join(f.root, 'next.sqlite'), projects: { [id]: sha256Hex(token) } })
  f.receivers.push(next)
  const enabled = await f.cli(...f.enableArgs(id, token, next.url, 'another receiver'), '--accept-data-contract', '--yes')
  assert.equal(enabled.exit, 0, enabled.output)
  const later = new RunJournal(f.paths.stateDir, f.p.installationId)
  try { later.append({ runId: old.runId, stage: 'close', outcome: 'ok' }) } finally { later.close() }
  const allowed = f.append()
  const client = createTransport({ endpoint: next.url, token })
  for (const replay of [false, true]) {
    if (replay) fs.unlinkSync(box.file)
    const sent = await f.cli('telemetry', 'flush')
    assert.equal(sent.json.projects[id].delivered, 1, sent.output)
    assert.equal((await client.stats(id)).count, 1)
    const received = await client.getEvent(id, allowed.eventId)
    assert.equal(received?.eventId, allowed.eventId)
    assert.notEqual(received?.installationAlias, alias)
  }
  const probe = await f.probe()
  assert.equal(probe.json.comparison.matches, true, probe.output)
  assert.notEqual(probe.json.eventId, 'evt-' + '1'.repeat(32))
})
