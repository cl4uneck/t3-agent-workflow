import assert from 'node:assert/strict'
import { once } from 'node:events'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads'
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { createEncryptedBackup, generateBackupKeyFile, restoreEncryptedBackup } from '../engine/backup-crypto.ts'
import { TrustedExecutor } from '../engine/executor.ts'
import { GENESIS, JournalDivergedError, RunJournal } from '../engine/run-journal.ts'
import { readSoloDashboardSnapshot } from '../server/dashboard-data.ts'

const run = { runId: 'run-1', projectId: 'project', projectMode: 'solo', execMode: 'local', via: 'local',
  sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1', rulesHash: null }
const event = { runId: run.runId, stage: 'preflight', outcome: 'ok' as const, idempotencyKey: 'first' }
const keys = createApprovalKeyPair()
const json = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'))
const dashboard = (j: RunJournal) => readSoloDashboardSnapshot(j.file).snapshot.integrity!
const externalHead = (j: RunJournal) => ({ ...json(j.headFile), statusChainEnforced: true })
const removeKeyMarkers = "DROP TABLE journal_meta; DELETE FROM meta WHERE key='event_keys_committed'"

function fixture(t: TestContext, custom = false) {
  const state = fs.mkdtempSync(join(tmpdir(), 'stage7-bl29-'))
  const witnessPath = join(state, custom ? 'custom.json' : 'witness.json')
  const options = { dbPath: join(state, 'executor.sqlite'), workRoot: join(state, 'work'), publicKeyPem: keys.publicKeyPem,
    ...(custom ? { witnessPath } : {}) }
  const opened: (RunJournal | TrustedExecutor)[] = []
  function track<T extends RunJournal | TrustedExecutor>(instance: T): T { opened.push(instance); return instance }
  t.after(() => {
    for (const instance of opened.reverse()) instance.close()
    fs.rmSync(state, { recursive: true, force: true, maxRetries: 5 })
  })
  return { state, witnessPath, fallback: join(state, 'run-journal-witness.json'), witness: () => json(witnessPath),
    executor: () => track(new TrustedExecutor(options)),
    journal: () => track(new RunJournal(state, 'inst', custom ? { witnessPath } : {})) }
}

function backupFixture(t: TestContext, custom = false) {
  const f = fixture(t, custom)
  const root = fs.mkdtempSync(join(tmpdir(), 'stage7-backup-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }))
  const keyFile = join(root, 'key'), destFile = join(root, 'backup'), witnessOutFile = join(root, 'backup-witness')
  generateBackupKeyFile(keyFile)
  const exec = f.executor()
  return { ...f, destFile, restoreDir: join(root, 'restore'),
    backup: () => createEncryptedBackup({ stateDir: f.state, exec, keyFile, destFile, witnessOutFile }),
    restore: () => restoreEncryptedBackup({ bundleFile: destFile, keyFile, restoreDir: join(root, 'restore'), witness: json(witnessOutFile) }) }
}

function checkpoint(ex: TrustedExecutor, id: string) {
  const nowMs = Date.now()
  const expected = { runId: 'run-' + id, digest: '1'.repeat(64), nonce: 'nonce-' + id, action: 'apply_local_patch' }
  const claim = { ...expected, approvalId: id, schemaVersion: 1 as const, issuedAt: nowMs - 1, expiresAt: nowMs + 60000,
    ownerSubject: 'owner', keyId: keys.keyId }
  const result = ex.recordApproval({ signedClaim: signApprovalClaim(claim, keys.privateKeyPem),
    publicKeyPem: keys.publicKeyPem, expected, nowMs, projectId: id, sourceId: id })
  assert.ok(result.ok, JSON.stringify(result))
}

function sql(j: RunJournal, statement: string) {
  const db = new DatabaseSync(j.file)
  try { db.exec(statement) } finally { db.close() }
}

function refused(j: RunJournal, reason: RegExp) {
  const result = j.verify()
  assert.ok(!result.ok)
  assert.match(result.reason, reason)
  assert.equal(dashboard(j).ok, false)
  assert.throws(() => j.append(event), JournalDivergedError)
  assert.throws(() => j.append({ ...event, idempotencyKey: 'new' }), JournalDivergedError)
  assert.throws(() => j.setRun(run.runId, { status: 'failed' }), JournalDivergedError)
  assert.throws(() => j.setRun(run.runId, { currentStage: 'close' }), JournalDivergedError)
  assert.throws(() => j.createRun({ ...run, runId: 'run-2' }), JournalDivergedError)
}

if (!isMainThread) {
  const j = new RunJournal(workerData.state, 'inst')
  parentPort!.postMessage('ready')
  parentPort!.once('message', () => {
    try {
      for (let i = 0; i < (workerData.rounds ?? 12); i++) {
        j.setRun(run.runId, { status: i % 2 ? 'running' : 'waiting_owner' })
        j.append({ ...event, idempotencyKey: 'peer-' + i })
      }
    } finally { j.close() }
  })
} else {
  for (const merged of [false, true]) test('established journal requires its ' + (merged ? 'merged' : 'standalone') + ' external witness', t => {
    const f = fixture(t)
    if (merged) f.executor()
    const j = f.journal()
    assert.ok(j.verify().ok)
    j.createRun(run)
    if (merged) {
      j.append(event)
      const w = f.witness()
      delete w.runJournalHead
      fs.writeFileSync(f.witnessPath, JSON.stringify(w))
    } else fs.unlinkSync(f.fallback)
    refused(j, /witness missing/)
    assert.throws(() => j.anchorRestoredSnapshot(), JournalDivergedError)
  })

  test('authorization metadata and event key references are checked for writes and dashboard reads', t => {
    const j = fixture(t).journal()
    j.createRun(run)
    j.setRun(run.runId, { sourceId: 'issue' })
    j.setRun(run.runId, { t3RunId: 'worker' })
    j.append(event)
    assert.equal(j.statusEvents().length, 3)
    assert.ok(j.verify().ok)
    const db = new DatabaseSync(j.file)
    try {
      for (const field of ['project_id', 'project_mode', 'exec_mode', 'via', 'source_id', 'base_sha', 'flow_version', 'rules_hash', 't3_run_id']) {
        const old = db.prepare('SELECT * FROM runs').get()![field]
        db.exec(`UPDATE runs SET ${field}='tampered'`)
        refused(j, /metadata mismatch/)
        db.prepare(`UPDATE runs SET ${field}=?`).run(old)
      }
      db.exec("UPDATE event_keys SET run_id='different'")
      refused(j, /event_keys/)
      db.exec("UPDATE event_keys SET run_id='run-1', event_id='missing'")
      refused(j, /event_keys/)
      db.exec("UPDATE status_events SET meta_json='{}' WHERE seq=1")
      refused(j, /status_events hash/)
    } finally { db.close() }
  })

  for (const statement of [
    'DELETE FROM event_keys',
    "UPDATE event_keys SET event_id=(SELECT event_id FROM events WHERE seq=2)",
    "INSERT INTO event_keys SELECT run_id, 'extra', event_id FROM events WHERE seq=1",
    'DROP TABLE event_keys',
    'DELETE FROM journal_meta',
    'DROP TABLE journal_meta',
    "UPDATE meta SET value='0' WHERE key='event_keys_committed'",
  ]) test('event key integrity survives reopening after ' + statement, t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    j.append(event)
    j.append({ ...event, idempotencyKey: undefined })
    sql(j, statement)
    j.close()
    refused(f.journal(), /event_keys/)
  })

  for (const [statement, rows] of [
    ['DELETE FROM event_keys', []],
    ["UPDATE event_keys SET idem_key='other'", [{ run_id: run.runId, idem_key: 'other', seq: 1 }]],
    ['UPDATE event_keys SET event_id=(SELECT event_id FROM events WHERE seq=2)', [{ run_id: run.runId, idem_key: 'first', seq: 2 }]],
  ] as const) test('external anchors detect a recomputed SQLite commitment after ' + statement, t => {
    const f = fixture(t)
    f.executor()
    const j = f.journal()
    j.createRun(run)
    j.append(event)
    j.append({ ...event, idempotencyKey: undefined })
    const digest = sha256Hex(canonicalJson(rows))
    assert.notEqual(json(j.headFile).eventKeysSha256, digest)
    sql(j, `${statement}; UPDATE journal_meta SET value='${digest}' WHERE key='event_keys_sha256'`)
    j.close()
    refused(f.journal(), /event_keys/)
  })

  for (const merged of [false, true]) test('removing both SQLite commitment markers cannot downgrade the ' +
      (merged ? 'merged' : 'standalone') + ' witness', t => {
    const f = fixture(t)
    if (merged) f.executor()
    const j = f.journal()
    j.createRun(run)
    j.append(event)
    sql(j, removeKeyMarkers + '; DELETE FROM event_keys')
    j.close()
    refused(f.journal(), /event_keys/)
  })

  test('both external key commitments must be present, lowercase and equal to the database digest', t => {
    const f = fixture(t)
    f.executor()
    const j = f.journal()
    j.createRun(run)
    j.append(event)
    const head = json(j.headFile), witness = f.witness()
    for (const value of [undefined, null, 'A'.repeat(64), 'a'.repeat(63), GENESIS]) {
      fs.writeFileSync(j.headFile, JSON.stringify({ ...head, eventKeysSha256: value }))
      refused(j, /event_keys/)
      fs.writeFileSync(f.witnessPath, JSON.stringify({ ...witness, runJournalHead: { ...witness.runJournalHead, eventKeysSha256: value } }))
      refused(j, /event_keys|invalid witness/)
      fs.writeFileSync(j.headFile, JSON.stringify(head))
      refused(j, /witness/)
      fs.writeFileSync(f.witnessPath, JSON.stringify(witness))
    }
    assert.ok(j.verify().ok)
  })

  test('a lagging two-field head cannot bless a modified key mapping during crash recovery', t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    const first = j.append(event)
    j.append({ ...event, idempotencyKey: undefined })
    const current = json(j.headFile)
    const lagging = JSON.stringify({ seq: first.seq, hash: first.entryHash })
    fs.writeFileSync(j.headFile, lagging)
    assert.equal(j.verify().ok, false)
    assert.equal(dashboard(j).ok, false)
    assert.deepEqual(j.appendWithReplay(event), { event: first, replay: true })
    assert.deepEqual(json(j.headFile), current)
    assert.ok(j.verify().ok)
    fs.writeFileSync(j.headFile, lagging)
    sql(j, `DELETE FROM event_keys; UPDATE journal_meta SET value='${sha256Hex('[]')}'`)
    refused(j, /event_keys/)
    sql(j, removeKeyMarkers)
    refused(j, /event_keys/)
    assert.equal(fs.readFileSync(j.headFile, 'utf8'), lagging)
  })

  test('pre-commitment event keys acquire a baseline only on the first successful verified mutation', t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    const first = j.append(event)
    const head = json(j.headFile)
    const digest = head.eventKeysSha256
    delete head.eventKeysSha256
    fs.writeFileSync(j.headFile, JSON.stringify(head))
    fs.writeFileSync(f.fallback, JSON.stringify(externalHead(j)))
    sql(j, removeKeyMarkers)
    j.close()
    const upgraded = f.journal()
    const db = new DatabaseSync(j.file, { readOnly: true })
    try {
      assert.ok(upgraded.verify().ok && dashboard(upgraded).ok)
      assert.throws(() => upgraded.setRun('missing', { currentStage: 'work' }), /unknown run/)
      assert.equal(db.prepare("SELECT 1 FROM sqlite_master WHERE name='journal_meta'").get(), undefined)
      assert.deepEqual(json(j.headFile), head)
      assert.deepEqual(json(f.fallback), externalHead(j))
      upgraded.setRun(run.runId, { currentStage: 'work' })
      assert.match(digest, /^[a-f0-9]{64}$/)
      assert.equal(db.prepare("SELECT value FROM journal_meta WHERE key='event_keys_sha256'").get()?.value, digest)
      assert.deepEqual(json(j.headFile), { ...head, eventKeysSha256: digest })
      assert.deepEqual(json(f.fallback), externalHead(j))
      assert.ok(upgraded.verify().ok && dashboard(upgraded).ok)
      assert.deepEqual(upgraded.appendWithReplay(event), { event: first, replay: true })
      sql(upgraded, 'DELETE FROM event_keys')
      refused(upgraded, /event_keys/)
    } finally { db.close() }
  })

  test('pre-metadata status chains retain their original hashes and acquire one baseline', t => {
    const f = fixture(t), old = f.journal()
    old.createRun(run)
    const { prevHash, entryHash, ...body } = old.statusEvents()[0]
    const statusHash = sha256Hex(prevHash + '\n' + canonicalJson(body))
    sql(old, `ALTER TABLE status_events DROP COLUMN meta_json; UPDATE status_events SET entry_hash='${statusHash}'`)
    fs.writeFileSync(old.headFile, JSON.stringify({ ...json(old.headFile), statusHash }))
    fs.writeFileSync(f.fallback, JSON.stringify(externalHead(old)))
    old.close()
    const j = f.journal()
    assert.ok(j.verify().ok && dashboard(j).ok)
    j.append(event)
    j.append(event)
    assert.equal(j.statusEvents().length, 2)
    assert.equal(j.statusEvents()[1].prevHash, statusHash)
    assert.ok(j.verify().ok)
    sql(j, "UPDATE runs SET via='elsewhere'")
    refused(j, /metadata mismatch/)
  })

  test('BL-29 status chain, stable event stream and bidirectional witness merge', t => {
    const f = fixture(t), ex = f.executor(), j = f.journal()
    const original = f.witness()
    j.createRun(run)
    assert.equal(j.verify().ok, true)
    assert.equal(dashboard(j).ok, true)
    assert.deepEqual(json(j.headFile), { seq: 0, hash: GENESIS, statusSeq: 1, statusHash: j.statusEvents()[0].entryHash,
      eventKeysSha256: sha256Hex('[]') })
    assert.deepEqual(f.witness(), { ...original, runJournalHead: externalHead(j) })
    const ev = j.append(event)
    assert.equal(ev.runSeq, 1)
    assert.deepEqual(f.witness(), { ...original, runJournalHead: externalHead(j) })
    checkpoint(ex, 'one')
    const after = f.witness()
    assert.equal(after.checkpointSeq, 1)
    assert.deepEqual(after.runJournalHead, externalHead(j))
    j.setRun(run.runId, { status: 'waiting_owner' })
    j.setRun(run.runId, { status: 'completed' })
    const rows = j.statusEvents()
    assert.deepEqual(rows.map(r => [r.seq, r.prevStatus, r.status, r.prevHash]), [
      [1, null, 'running', GENESIS], [2, 'running', 'waiting_owner', rows[0].entryHash],
      [3, 'waiting_owner', 'completed', rows[1].entryHash],
    ])
    assert.deepEqual(j.statusEvents({ runId: run.runId, afterSeq: 1, limit: 1 }), [rows[1]])
    assert.deepEqual(j.events(), [ev])
    assert.deepEqual(j.verify(), { ok: true, count: 1, head: ev.entryHash })
    assert.deepEqual(json(j.headFile), { seq: 1, hash: ev.entryHash, statusSeq: 3, statusHash: rows[2].entryHash,
      eventKeysSha256: sha256Hex(canonicalJson([{ run_id: run.runId, idem_key: event.idempotencyKey, seq: ev.seq }])) })
    assert.deepEqual(f.witness(), { ...after, runJournalHead: externalHead(j) })
    assert.equal(dashboard(j).ok, true)
    assert.equal(f.executor().writesFrozen(), false)
    assert.throws(() => j.setRun(run.runId, { status: 'bogus' as never }), /invalid run status/)
    assert.throws(() => j.setRun('missing', { status: 'failed' }), /unknown run/)
    assert.deepEqual(j.statusEvents(), rows)
  })

  for (const [statement, reason] of [
    ["UPDATE runs SET status = 'completed'", /status mismatch/],
    ["UPDATE status_events SET status = 'completed'", /status_events hash/],
    ['DELETE FROM status_events', /status chain head/],
    ['DELETE FROM runs', /missing run/],
  ] as const) test('BL-29 rejects SQL tampering: ' + statement, t => {
    const j = fixture(t).journal()
    j.createRun(run)
    j.append(event)
    sql(j, statement)
    refused(j, reason)
  })

  for (const advance of ['status', 'event'] as const) test('BL-29 rejects paired DB + head rollback after ' + advance, t => {
    const f = fixture(t)
    f.executor()
    const j = f.journal()
    j.createRun(run)
    j.append(event)
    j.setRun(run.runId, { status: 'waiting_owner' })
    const db = fs.readFileSync(j.file), head = fs.readFileSync(j.headFile)
    if (advance === 'status') j.setRun(run.runId, { status: 'completed' })
    else j.append({ ...event, idempotencyKey: 'next' })
    const trusted = f.witness()
    j.close()
    fs.writeFileSync(j.file, db)
    fs.writeFileSync(j.headFile, head)
    refused(f.journal(), /witness/)
    assert.deepEqual(f.witness(), trusted)
    assert.deepEqual(fs.readFileSync(j.headFile), head)
  })

  test('BL-29 refuses legacy downgrade before executor initialization, even with zero events', t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    assert.equal(fs.existsSync(f.witnessPath), false)
    assert.deepEqual(json(f.fallback), externalHead(j))
    sql(j, "DELETE FROM status_events; DELETE FROM meta WHERE key='status_chain'; UPDATE runs SET status='completed'")
    fs.unlinkSync(j.headFile)
    j.close()
    refused(f.journal(), /witness/)
    assert.equal(fs.existsSync(j.headFile), false)
  })

  test('BL-29 opening a cleared database with an external tip does not recreate meta entries', t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    sql(j, "DELETE FROM status_events; DELETE FROM runs; DELETE FROM meta")
    j.close()
    assert.equal(f.journal().verify().ok, false)
    const db = new DatabaseSync(j.file, { readOnly: true })
    try { assert.equal(db.prepare("SELECT 1 FROM meta").get(), undefined) }
    finally { db.close() }
  })

  test('BL-29 executor absorbs standalone anchor and a conflicting second copy blocks publication', t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    const previous = json(f.fallback)
    j.appendWithReplay(event, () => {
      assert.equal(f.executor().writesFrozen(), false)
      assert.deepEqual(f.witness().runJournalHead, previous)
      assert.equal(fs.existsSync(f.fallback), false)
    })
    assert.deepEqual(f.witness().runJournalHead, externalHead(j))
    fs.writeFileSync(f.fallback, JSON.stringify(previous))
    refused(j, /witness/)
  })

  test('BL-29 rejects hard-linked locks and sidecars before modifying the journal', t => {
    const f = fixture(t), j = f.journal()
    j.createRun(run)
    const sentinel = join(f.state, 'sentinel')
    fs.writeFileSync(sentinel, 'keep')
    for (const file of [j.headFile, f.witnessPath]) {
      for (const suffix of ['-journal', '-wal', '-shm', '']) {
        const name = file + '.lock' + suffix
        if (!suffix) fs.unlinkSync(name)
        fs.linkSync(sentinel, name)
        try {
          assert.equal(j.verify().ok, false)
          assert.throws(() => j.append(event), JournalDivergedError)
          assert.equal(fs.readFileSync(sentinel, 'utf8'), 'keep')
        } finally { fs.unlinkSync(name) }
      }
    }
    assert.equal(j.verify().ok, true)
    assert.equal(j.events().length, 0)
  })

  for (const advance of ['status', 'event'] as const) test('BL-29 encrypted backup rejects paired rollback after ' + advance, async t => {
    const f = backupFixture(t, advance === 'event'), j = f.journal()
    j.createRun(run)
    const db = fs.readFileSync(j.file), head = fs.readFileSync(j.headFile)
    if (advance === 'status') j.setRun(run.runId, { status: 'completed' })
    else j.append(event)
    j.close()
    fs.writeFileSync(j.file, db)
    fs.writeFileSync(j.headFile, head)
    await assert.rejects(f.backup(), /BACKUP_INTEGRITY_FAILED/)
    assert.equal(fs.existsSync(f.destFile), false)
  })

  test('BL-29 restored witness immediately detects rollback of both journal files', async t => {
    const f = backupFixture(t), j = f.journal()
    j.createRun(run)
    j.append(event)
    const db = fs.readFileSync(j.file), head = fs.readFileSync(j.headFile)
    j.setRun(run.runId, { status: 'completed' })
    await f.backup()
    const result = f.restore()
    assert.deepEqual(json(result.witnessPath).runJournalHead, externalHead(j))
    fs.writeFileSync(join(f.restoreDir, 'journal', 'runs.sqlite'), db)
    fs.writeFileSync(join(f.restoreDir, 'journal', 'head.json'), head)
    const restored = new RunJournal(f.restoreDir, 'inst')
    try { refused(restored, /witness/) } finally { restored.close() }
  })

  test('BL-29 backup also checks the standalone anchor when it is the only run witness', async t => {
    const f = backupFixture(t), j = f.journal()
    const executorOnly = f.witness()
    j.createRun(run)
    const head = externalHead(j)
    fs.writeFileSync(f.fallback, JSON.stringify({ ...head, statusSeq: head.statusSeq + 1 }))
    fs.writeFileSync(f.witnessPath, JSON.stringify(executorOnly))
    await assert.rejects(f.backup(), /BACKUP_INTEGRITY_FAILED/)
    assert.equal(fs.existsSync(f.destFile), false)
  })

  test('BL-29 preserves a custom witness and refuses a malformed run anchor', t => {
    const f = fixture(t, true), ex = f.executor(), j = f.journal()
    j.createRun(run)
    checkpoint(ex, 'two')
    assert.deepEqual(f.witness().runJournalHead, externalHead(j))
    fs.unlinkSync(j.headFile + '.lock')
    fs.unlinkSync(f.witnessPath + '.lock')
    fs.writeFileSync(f.witnessPath, JSON.stringify({ ...f.witness(), runJournalHead: null }))
    assert.equal(readSoloDashboardSnapshot(j.file, { witnessPath: f.witnessPath }).snapshot.integrity!.ok, false)
    assert.equal(fs.existsSync(j.headFile + '.lock'), false)
    assert.equal(fs.existsSync(f.witnessPath + '.lock'), false)
    assert.equal(j.verify().ok, false)
    assert.throws(() => j.append(event), JournalDivergedError)
  })

  test('BL-29 re-reads an interleaved checkpoint and never replaces an advanced witness', t => {
    const f = fixture(t), ex = f.executor(), j = f.journal()
    j.createRun(run)
    j.appendWithReplay(event, () => checkpoint(ex, 'inside'))
    assert.equal(f.witness().checkpointSeq, 1)
    assert.deepEqual(f.witness().runJournalHead, externalHead(j))
    assert.equal(f.executor().writesFrozen(), false)
    const head = json(j.headFile)
    const advanced = { ...f.witness(), runJournalHead: { ...head, statusSeq: head.statusSeq + 1 } }
    assert.throws(() => j.appendWithReplay({ ...event, idempotencyKey: 'next' }, () => {
      fs.writeFileSync(f.witnessPath, JSON.stringify(advanced))
    }), JournalDivergedError)
    assert.deepEqual(f.witness(), advanced)
    assert.deepEqual(json(j.headFile), head)
    assert.equal(j.events().length, 1)
  })

  test('BL-29 refuses a linked witness directory before any mutation', t => {
    const f = fixture(t)
    f.executor()
    const dir = join(f.state, 'linked')
    const target = join(f.state, 'private')
    fs.mkdirSync(target)
    const witness = join(target, 'witness.json')
    fs.copyFileSync(f.witnessPath, witness)
    fs.symlinkSync(target, dir, 'junction')
    const j = new RunJournal(f.state, 'inst', { witnessPath: join(dir, 'witness.json') })
    try {
      assert.equal(j.verify().ok, false)
      assert.throws(() => j.createRun(run), JournalDivergedError)
      assert.deepEqual(j.listRuns(), [])
      assert.deepEqual(json(witness), f.witness())
    } finally { j.close() }
  })

  test('BL-29 legacy read-only snapshot and one-time baseline on upgrade', t => {
    const f = fixture(t), old = f.journal()
    old.createRun(run)
    const ev = old.append(event)
    old.setRun(run.runId, { status: 'waiting_owner' })
    sql(old, removeKeyMarkers + "; DROP TABLE status_events; DELETE FROM meta WHERE key='status_chain'")
    fs.unlinkSync(f.fallback) // A genuine pre-upgrade journal never had an external anchor.
    fs.writeFileSync(old.headFile, JSON.stringify({ seq: ev.seq, hash: ev.entryHash }))
    old.close()
    const before = fs.readFileSync(old.file)
    assert.equal(dashboard(old).ok, true)
    assert.deepEqual(fs.readFileSync(old.file), before)
    const j = f.journal()
    assert.equal(j.verify().ok, true)
    assert.deepEqual(j.statusEvents(), [])
    j.createRun({ ...run, runId: 'new' })
    assert.deepEqual(j.statusEvents().map(r => [r.runId, r.status]), [[run.runId, 'waiting_owner'], ['new', 'running']])
    assert.deepEqual(j.events(), [ev])
    assert.equal(j.verify().ok, true)
    sql(j, "UPDATE runs SET status='completed' WHERE run_id='run-1'")
    refused(j, /status mismatch/)
  })

  test('BL-29 verify and read-only Solo dashboard stay consistent during publication', async t => {
    const f = fixture(t), j = f.journal()
    f.executor()
    j.createRun(run)
    const peer = new Worker(new URL(import.meta.url), { workerData: { state: f.state, rounds: 32 } })
    t.after(async () => { await peer.terminate() })
    await once(peer, 'message')
    const exit = once(peer, 'exit')
    peer.postMessage('go')
    try {
      for (let i = 0; i < 50; i++) {
        const integrity = dashboard(j)
        assert.equal(integrity.ok, true, JSON.stringify(integrity))
        const verified = j.verify()
        assert.equal(verified.ok, true, JSON.stringify(verified))
      }
    } finally { assert.deepEqual(await exit, [0]) }
    assert.equal(dashboard(j).verifiedEvents, 32)
  })

  test('BL-29 concurrent executor and journal writers retain both latest anchors', async t => {
    const f = fixture(t), ex = f.executor(), j = f.journal()
    j.createRun(run)
    const peer = new Worker(new URL(import.meta.url), { workerData: { state: f.state } })
    t.after(async () => { await peer.terminate() })
    await once(peer, 'message')
    const exit = once(peer, 'exit')
    peer.postMessage('go')
    try {
      for (let i = 0; i < 12; i++) checkpoint(ex, 'checkpoint-' + i)
    } finally { assert.deepEqual(await exit, [0]) }
    assert.equal(f.witness().checkpointSeq, 12)
    assert.equal(f.witness().runJournalHead.statusSeq, 13)
    assert.equal(f.witness().runJournalHead.seq, 12)
    assert.deepEqual(f.witness().runJournalHead, externalHead(j))
    assert.equal(f.executor().writesFrozen(), false)
    assert.equal(ex.verifyAudit(), true)
    assert.equal(j.verify().ok, true)
    assert.equal(dashboard(j).ok, true)
  })
}
