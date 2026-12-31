import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto'
import { canonicalJson, computeProposalDigest } from '../engine/canonical.ts'
import { createApprovalKeyPair, signApprovalClaim } from '../engine/approval.ts'
import { execFileSync, spawnSync } from 'node:child_process'
import fsDefault, * as fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { DatabaseSync, StatementSync } from 'node:sqlite'
import * as os from 'node:os'
import * as path from 'node:path'
import { TrustedExecutor } from '../engine/executor.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { createEncryptedBackup, generateBackupKeyFile, readBackupKeyFile, restoreEncryptedBackup } from '../engine/backup-crypto.ts'

const cli = path.resolve(import.meta.dirname, '../cli/main.ts')

function backupFixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-rotation-'))
  const stateDir = path.join(root, 'state'), keyFile = path.join(root, 'key')
  const remote = path.join(root, 'remote'), destFile = path.join(remote, 'bundle')
  const witnessOutFile = path.join(root, 'independent', 'witness')
  fs.mkdirSync(remote)
  generateBackupKeyFile(keyFile)
  const keys = createApprovalKeyPair()
  const exec = new TrustedExecutor({ dbPath: path.join(stateDir, 'executor.sqlite'),
    workRoot: path.join(stateDir, 'work'), publicKeyPem: keys.publicKeyPem })
  const journal = new RunJournal(stateDir, 'inst')
  t.after(() => {
    journal.close()
    exec.close()
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 })
  })
  journal.createRun({ runId: 'run', projectId: 'project', projectMode: 'solo', execMode: 'local', via: 'local',
    sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1', rulesHash: null })
  function advance() {
    const nowMs = Date.now()
    const expected = { runId: 'run', digest: 'a'.repeat(64), nonce: 'nonce', action: 'apply_local_patch' }
    const claim = { ...expected, schemaVersion: 1 as const, approvalId: 'approval', issuedAt: nowMs - 1,
      expiresAt: nowMs + 60000, ownerSubject: 'owner', keyId: keys.keyId }
    assert.ok(exec.recordApproval({ signedClaim: signApprovalClaim(claim, keys.privateKeyPem), publicKeyPem: keys.publicKeyPem,
      expected, nowMs, projectId: 'project', sourceId: 'issue' }).ok)
  }
  const restoreDir = path.join(root, 'restore')
  return { remote, destFile, keyFile, witnessOutFile, advance, journal, exec, restoreDir, backups: path.join(stateDir, 'backups'),
    backup: () => createEncryptedBackup({ exec, stateDir, keyFile, destFile, witnessOutFile }),
    restore: (target = restoreDir) => restoreEncryptedBackup({ bundleFile: destFile, keyFile, restoreDir: target,
      witness: JSON.parse(fs.readFileSync(witnessOutFile, 'utf8')) }) }
}

test('both SQLite snapshots stay in private state and retry advances of either journal', async t => {
  const f = backupFixture(t)
  let attempts = 0
  const original = StatementSync.prototype.run
  t.mock.method(StatementSync.prototype, 'run', function (this: StatementSync, ...args: Parameters<typeof original>) {
    const result = original.apply(this, args)
    if (this.sourceSQL === 'VACUUM INTO ?') {
      const [stage] = path.relative(f.backups, String(args[0])).split(path.sep)
      assert.match(stage, /^\.staging-[0-9a-f-]{36}$/)
      const st = fs.lstatSync(path.join(f.backups, stage))
      assert.ok(st.isDirectory() && !st.isSymbolicLink())
      if (process.platform !== 'win32') assert.equal(st.mode & 0o777, 0o700)
      assert.deepEqual(fs.readdirSync(f.remote), [])
      if (path.basename(String(args[0])) === 'runs.sqlite') {
        attempts++
        if (attempts === 1) f.advance()
        if (attempts === 2) f.journal.setRun('run', { t3RunId: 'new' })
      }
    }
    return result
  })
  const result = await f.backup()
  assert.equal(attempts, 3)
  assert.equal(result.checkpointSeq, 1)
  assert.deepEqual(fs.readdirSync(f.backups), [])
  assert.deepEqual(fs.readdirSync(f.remote).sort(), ['bundle', 'bundle.publish.lock'])
  assert.equal(f.restore().checkpointSeq, 1)
  const j = new RunJournal(f.restoreDir, 'inst')
  try { assert.equal(j.getRun('run')?.t3RunId, 'new') } finally { j.close() }
})

test('bounded snapshot retries cover both VACUUMs even with an unchanged witness', async t => {
  const f = backupFixture(t)
  const original = DatabaseSync.prototype.prepare
  let runs = 0, executor = 0
  t.mock.method(DatabaseSync.prototype, 'prepare', function (this: DatabaseSync, sql: string) {
    if (sql === 'VACUUM INTO ?') {
      const timeout = original.call(this, 'PRAGMA busy_timeout').get()?.timeout
      if (this.location() === f.journal.file) {
        assert.equal(timeout, 5000)
        if (++runs === 1) {
          // Compress the timeout, then provoke a real SQLITE_BUSY on the reader.
          this.exec('PRAGMA busy_timeout = 1')
          const writer = new DatabaseSync(f.journal.file)
          try {
            writer.exec("BEGIN EXCLUSIVE; UPDATE runs SET current_stage='work'")
            original.call(this, 'SELECT * FROM runs').all()
            assert.fail('reader unexpectedly acquired the lock')
          } finally { writer.close() }
        }
      } else {
        assert.ok(Number(timeout) >= 5000)
        if (++executor === 1) throw Object.assign(new Error('database is locked'), { code: 'SQLITE_BUSY' })
      }
    }
    return original.call(this, sql)
  })
  await f.backup()
  assert.equal(executor, 3)
  assert.equal(runs, 2)
  assert.deepEqual(fs.readdirSync(f.backups), [])
  assert.ok(f.restore().runJournalOk)
})

test('a linked staging root and continuous status changes fail without publishing', async t => {
  const f = backupFixture(t)
  fs.symlinkSync(f.remote, f.backups, 'junction')
  await assert.rejects(f.backup(), /symlink or junction/)
  fs.unlinkSync(f.backups)
  const backup = f.exec.backupJournal.bind(f.exec)
  let attempts = 0
  t.mock.method(f.exec, 'backupJournal', async (file: string) => {
    const result = await backup(file)
    f.journal.setRun('run', { sourceId: String(++attempts) })
    return result
  })
  await assert.rejects(f.backup(), { code: 'BACKUP_CONCURRENT_WRITE' })
  assert.equal(attempts, 3)
  assert.deepEqual(fs.readdirSync(f.backups), [])
  assert.deepEqual(fs.readdirSync(f.remote), [])
  assert.equal(fs.existsSync(f.witnessOutFile), false)
})

test('encrypted backup binds the event key mapping and restores both external anchors', async t => {
  const f = backupFixture(t)
  const event = { runId: 'run', stage: 'check', outcome: 'ok' as const, idempotencyKey: 'key' }
  const first = f.journal.append(event)
  const head = JSON.parse(fs.readFileSync(f.journal.headFile, 'utf8'))
  const digest = createHash('sha256').update(canonicalJson([{ run_id: 'run', idem_key: 'key', seq: first.seq }])).digest('hex')
  assert.equal(head.eventKeysSha256, digest)
  await f.backup()
  const backup = fs.readFileSync(f.destFile)
  const db = new DatabaseSync(f.journal.file)
  try {
    db.exec('DELETE FROM event_keys')
    db.prepare("UPDATE journal_meta SET value=? WHERE key='event_keys_sha256'").run(createHash('sha256').update('[]').digest('hex'))
    await assert.rejects(f.backup(), /BACKUP_INTEGRITY_FAILED/)
    db.exec("DROP TABLE journal_meta; DELETE FROM meta WHERE key='event_keys_committed'")
    await assert.rejects(f.backup(), /BACKUP_INTEGRITY_FAILED/)
  } finally { db.close() }
  assert.deepEqual(fs.readFileSync(f.destFile), backup)
  assert.ok(f.restore().runJournalOk)
  const restored = new RunJournal(f.restoreDir, 'inst')
  try {
    assert.deepEqual(JSON.parse(fs.readFileSync(restored.headFile, 'utf8')), head)
    assert.deepEqual(JSON.parse(fs.readFileSync(restored.witnessPath, 'utf8')).runJournalHead, { ...head, statusChainEnforced: true })
    assert.ok(restored.verify().ok)
    assert.deepEqual(restored.appendWithReplay(event), { event: first, replay: true })
  } finally { restored.close() }
})

test('failed witness rename rolls back rotation and the old pair still restores', async t => {
  const f = backupFixture(t)
  const event = { runId: 'run', stage: 'check', outcome: 'ok' as const }
  const first = f.journal.append(event)
  f.journal.append(event)
  // A genuine lagging v1 head predates key commitments in both the DB and witness.
  const db = new DatabaseSync(f.journal.file)
  try { db.exec("DROP TABLE journal_meta; DELETE FROM meta WHERE key='event_keys_committed'") } finally { db.close() }
  const legacyWitness = JSON.parse(fs.readFileSync(f.journal.witnessPath, 'utf8'))
  delete legacyWitness.runJournalHead.eventKeysSha256
  fs.writeFileSync(f.journal.witnessPath, JSON.stringify(legacyWitness))
  fs.writeFileSync(f.journal.headFile, JSON.stringify({ seq: first.seq, hash: first.entryHash }))
  await f.backup()
  const previous = fs.readFileSync(f.destFile), witness = fs.readFileSync(f.witnessOutFile)
  f.advance()
  const rename = fsDefault.renameSync
  let transient = process.platform === 'win32'
  try {
    fsDefault.renameSync = (from, to) => {
      if (to === f.witnessOutFile) {
        if (transient) {
          transient = false
          throw Object.assign(new Error('sharing violation'), { code: 'EBUSY' })
        }
        for (const file of [f.destFile, f.witnessOutFile]) {
          const contender = new DatabaseSync(file + '.publish.lock')
          try { assert.throws(() => contender.exec('BEGIN IMMEDIATE'), { errcode: 5 }) }
          finally { contender.close() }
        }
        assert.notDeepEqual(fs.readFileSync(f.destFile), previous)
        // Simulate a reader observing the interval between the two renames.
        assert.equal(f.restore(f.restoreDir + '-during-rotation').checkpointSeq, 0)
        throw Error('witness publication failed')
      }
      rename(from, to)
    }
    syncBuiltinESMExports()
    await assert.rejects(f.backup(), /witness publication failed/)
  } finally { fsDefault.renameSync = rename; syncBuiltinESMExports() }
  assert.deepEqual(fs.readFileSync(f.destFile), previous)
  assert.deepEqual(fs.readFileSync(f.witnessOutFile), witness)
  assert.deepEqual(fs.readdirSync(f.remote).sort(), ['bundle', 'bundle.publish.lock'])
  assert.deepEqual(fs.readdirSync(path.dirname(f.witnessOutFile)).sort(), ['witness', 'witness.publish.lock'])
  assert.deepEqual(fs.readdirSync(f.backups), [])
  assert.equal(f.restore().checkpointSeq, 0)
  assert.equal((await f.backup()).checkpointSeq, 1)
})

test('interrupted rotation reuses only verified generations and reconciles the committed witness', async t => {
  const f = backupFixture(t)
  const first = await f.backup()
  const old = fs.readFileSync(f.destFile), witness = fs.readFileSync(f.witnessOutFile)
  const previous = f.destFile + '.previous.' + first.sha256, pending = f.witnessOutFile + '.pending'
  fs.writeFileSync(pending, witness)
  fs.writeFileSync(previous, 'corrupt')
  await assert.rejects(f.backup(), /BACKUP_INTEGRITY_FAILED/)
  assert.deepEqual(fs.readFileSync(f.destFile), old)
  assert.deepEqual(fs.readFileSync(f.witnessOutFile), witness)
  assert.equal(fs.readFileSync(previous, 'utf8'), 'corrupt')
  fs.writeFileSync(previous, old)
  fs.writeFileSync(pending, '{')
  f.advance()
  await f.backup()
  assert.equal(fs.existsSync(pending), false)
  const quarantined = fs.readdirSync(path.dirname(pending)).find(file => file.startsWith('witness.pending.abandoned.'))
  assert.ok(quarantined)
  assert.equal(fs.readFileSync(path.join(path.dirname(pending), quarantined), 'utf8'), '{')
  assert.deepEqual(fs.readFileSync(previous), old)
  // The new ciphertext was renamed, but its witness rename never committed.
  fs.renameSync(f.witnessOutFile, pending)
  fs.writeFileSync(f.witnessOutFile, witness)
  assert.equal(f.restore(f.restoreDir + '-before').checkpointSeq, 0)
  await f.backup()
  assert.equal(fs.existsSync(pending), false)
  assert.deepEqual(fs.readFileSync(previous), old)
  assert.equal(f.restore().checkpointSeq, 1)
})

test('authenticated restore normalizes a lagging v1 head only after scanning both chains', async t => {
  const f = backupFixture(t)
  const event = { runId: 'run', stage: 'check', outcome: 'ok' as const }
  const first = f.journal.append({ ...event, idempotencyKey: 'first' })
  f.journal.append(event)
  f.journal.setRun('run', { status: 'completed' })
  const full = JSON.parse(fs.readFileSync(f.journal.headFile, 'utf8'))
  await f.backup()
  const key = Buffer.from(fs.readFileSync(f.keyFile, 'utf8'), 'hex')
  const { ivBase64, authTagBase64, ciphertextBase64, ...meta } = JSON.parse(fs.readFileSync(f.destFile, 'utf8'))
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivBase64, 'base64'))
  decipher.setAAD(Buffer.from(canonicalJson(meta)))
  decipher.setAuthTag(Buffer.from(authTagBase64, 'base64'))
  const payload = JSON.parse(Buffer.concat([decipher.update(Buffer.from(ciphertextBase64, 'base64')), decipher.final()]).toString())
  assert.match(full.eventKeysSha256, /^[0-9a-f]{64}$/)
  assert.deepEqual(JSON.parse(Buffer.from(payload.runJournalHead, 'base64').toString()), full)
  const digest = (data: Buffer | string) => createHash('sha256').update(data).digest('hex')
  const original = Buffer.from(payload.runJournalDbBase64, 'base64')
  function rewriteBundle(anchor: object, db: Buffer) {
    const head = Buffer.from(JSON.stringify(anchor))
    payload.runJournalHead = head.toString('base64')
    payload.runJournalDbBase64 = db.toString('base64')
    for (const [name, data] of [['head.json', head], ['runs.sqlite', db]] as const) {
      const file = payload.manifest.files.find((entry: { name: string }) => entry.name === name)
      Object.assign(file, { bytes: data.length, sha256: digest(data) })
    }
    const plaintext = Buffer.from(JSON.stringify(payload))
    meta.payloadSha256 = digest(plaintext)
    const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv)
    cipher.setAAD(Buffer.from(canonicalJson(meta)))
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
    const envelope = JSON.stringify({ ...meta, ivBase64: iv.toString('base64'), authTagBase64: cipher.getAuthTag().toString('base64'),
      ciphertextBase64: ciphertext.toString('base64') })
    fs.writeFileSync(f.destFile, envelope)
    const witness = JSON.parse(fs.readFileSync(f.witnessOutFile, 'utf8'))
    fs.writeFileSync(f.witnessOutFile, JSON.stringify({ ...witness, bundleSha256: digest(envelope) }))
  }
  const legacy = { seq: first.seq, hash: first.entryHash }
  rewriteBundle({ ...full, eventKeysSha256: 'f'.repeat(64) }, original)
  assert.throws(() => f.restore(), /BACKUP_INTEGRITY_FAILED/)
  rewriteBundle({ ...legacy, hash: 'f'.repeat(64) }, original)
  assert.throws(() => f.restore(), /BACKUP_INTEGRITY_FAILED/)
  for (const sql of ["UPDATE status_events SET ts='changed' WHERE seq=1", "UPDATE events SET ts='changed' WHERE seq=2", 'DELETE FROM event_keys']) {
    const file = path.join(f.remote, 'fixture.sqlite')
    fs.writeFileSync(file, original)
    const db = new DatabaseSync(file)
    try { db.exec(sql) } finally { db.close() }
    rewriteBundle(legacy, fs.readFileSync(file))
    assert.throws(() => f.restore(), /BACKUP_INTEGRITY_FAILED/)
    assert.equal(fs.existsSync(f.restoreDir), false)
  }
  rewriteBundle(legacy, original)
  assert.ok(f.restore().runJournalOk)
  const restored = new RunJournal(f.restoreDir, 'inst')
  try {
    assert.deepEqual(JSON.parse(fs.readFileSync(restored.headFile, 'utf8')), full)
    const witness = JSON.parse(fs.readFileSync(restored.witnessPath, 'utf8'))
    assert.deepEqual(witness.runJournalHead, { ...full, statusChainEnforced: true })
    assert.ok(restored.verify().ok)
    delete witness.runJournalHead
    fs.writeFileSync(restored.witnessPath, JSON.stringify(witness))
    fs.writeFileSync(restored.headFile, JSON.stringify({ seq: first.seq, hash: first.entryHash }))
    assert.equal(restored.verify().ok, false)
  } finally { restored.close() }
})

function run(args: string[]) { const r = spawnSync(process.execPath, [cli, ...args, '--json'], { encoding: 'utf8' }); return { status: r.status, data: JSON.parse(r.stdout), stderr: r.stderr } }
test('encrypted full-host-loss drill and authentication failures', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3-drill-'))
  try {
    const host = path.join(root, 'hostA'), state = path.join(host, 'state'), key = path.join(root, 'backup.key'), witnessFile = path.join(root, 'witness.json'), bundle = path.join(root, 'backup.json')
    const approval = run(['approve', '--digest', 'a'.repeat(64), '--unsafe-raw-digest', '--state-dir', state])
    assert.equal(approval.status, 0, JSON.stringify(approval))
    const privateKey = fs.readFileSync(path.join(state, 'keys', 'owner_ed25519.pem'), 'utf8')
    const publicKeyPem = fs.readFileSync(path.join(state, 'keys', 'owner_ed25519.pub.pem'), 'utf8')
    const repo = path.join(host, 'repo')
    fs.mkdirSync(path.join(repo, 'src'), { recursive: true })
    const git = (...args: string[]) => execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'user.name=drill', '-c', 'user.email=drill@example.invalid', ...args],
      { cwd: repo, encoding: 'utf8', windowsHide: true, env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '' } })
    git('init', '-q')
    const file = path.join(repo, 'src', 'value.txt')
    fs.writeFileSync(file, 'before\n')
    git('add', '.')
    git('commit', '-qm', 'seed')
    const baseSha = git('rev-parse', 'HEAD').trim()
    fs.writeFileSync(file, 'after\n')
    const patch = git('diff')
    git('checkout', '--', 'src/value.txt')
    const proposal = { schemaVersion: 1 as const, project: 'project1', source: { sourceId: 'manual:drill', sourceRevision: 1 },
      revision: '1', baseSha, goal: 'fix value', revisionId: 'rev1', allowedActions: ['apply_local_patch'],
      allowedPaths: ['src'], requiredTests: [], policy: {}, limits: {}, expiresAt: '2100-01-01T00:00:00Z' }
    const nowMs = Date.now()
    const expected = { runId: 'run1', digest: computeProposalDigest(proposal), nonce: 'drill-nonce', action: 'apply_local_patch' }
    const claim = { ...expected, schemaVersion: 1 as const, approvalId: 'drill-approval', issuedAt: nowMs - 1,
      expiresAt: nowMs + 60000, ownerSubject: 'owner', keyId: approval.data.keyId }
    const executor = new TrustedExecutor({ dbPath: path.join(state, 'executor.sqlite'), publicKeyPem, workRoot: path.join(state, 'work') })
    let intentId: string
    try {
      const recorded = executor.recordApproval({ signedClaim: signApprovalClaim(claim, privateKey), publicKeyPem, expected, nowMs, proposal, projectId: proposal.project })
      assert.ok(recorded.ok, JSON.stringify(recorded))
      const applied = await executor.applyLocalCandidate({ ...expected, projectId: proposal.project, revisionId: proposal.revisionId,
        targetRepo: repo, baseSha, patch, policy: { allow: ['src'] }, proposal, nowMs })
      assert.ok(applied.ok, JSON.stringify(applied))
      intentId = applied.receipt.intentId
    } finally { executor.close() }
    const journal = new RunJournal(state, 'inst-0000000000000000')
    journal.createRun({ runId: 'run1', projectId: 'project1', projectMode: 'solo', execMode: 'local', via: 'local', sourceId: null, baseSha, flowVersion: '1', rulesHash: null })
    journal.append({ runId: 'run1', stage: 'preflight', outcome: 'ok' }); journal.close()
    const backup = run(['reconcile', '--encrypted-backup', bundle, '--backup-key-file', key, '--generate-backup-key', '--witness-out', witnessFile, '--state-dir', state])
    assert.equal(backup.status, 0, JSON.stringify(backup))
    const text = fs.readFileSync(bundle, 'utf8'); assert.ok(!text.includes('SQLite format 3')); assert.ok(!text.includes(privateKey))
    const witness = JSON.parse(fs.readFileSync(witnessFile, 'utf8'))
    const emptyOutput = run(['reconcile', '--encrypted-backup', bundle, '--backup-key-file', key, '--witness-out=', '--state-dir', state])
    assert.equal(emptyOutput.data.code, 'INVALID_WITNESS')
    const explicitArgs = ['reconcile', '--restore-encrypted', bundle, '--restore-dir', path.join(root, 'incomplete'), '--backup-key-file', key,
      '--witness-seq', String(witness.checkpointSeq), '--witness-hash', witness.auditHeadHash, '--witness-state-hash', witness.stateCommitmentHash]
    assert.equal(run([...explicitArgs, '--witness-bundle-sha256', witness.bundleSha256]).data.code, 'INVALID_WITNESS')
    assert.equal(run([...explicitArgs, '--witness-run-head', String(witness.runJournalHeadHash)]).data.code, 'INVALID_WITNESS')
    for (const invalidWitness of [
      { ...witness, bundleSha256: undefined }, { ...witness, runJournalHeadHash: undefined },
      JSON.parse(text), { ...witness, ciphertextBase64: '' }, { ...witness, ivBase64: '' }, { ...witness, authTagBase64: '' },
    ]) {
      assert.throws(() => restoreEncryptedBackup({ bundleFile: bundle, restoreDir: path.join(root, 'incomplete'), keyFile: key, witness: invalidWitness }), /INVALID_WITNESS/)
    }
    const { ivBase64, authTagBase64, ciphertextBase64, ...metadata } = JSON.parse(text)
    const decipher = createDecipheriv('aes-256-gcm', Buffer.from(fs.readFileSync(key, 'utf8'), 'hex'), Buffer.from(ivBase64, 'base64'))
    decipher.setAAD(Buffer.from(canonicalJson(metadata)))
    decipher.setAuthTag(Buffer.from(authTagBase64, 'base64'))
    const plaintext = Buffer.concat([decipher.update(Buffer.from(ciphertextBase64, 'base64')), decipher.final()])
    const payload = JSON.parse(plaintext.toString())
    assert.deepEqual(Object.keys(payload).sort(), ['executorDbBase64', 'manifest', 'runJournalDbBase64', 'runJournalHead'])
    assert.deepEqual(payload.manifest.files.map((f: { name: string }) => f.name), ['executor.sqlite', 'runs.sqlite', 'head.json'])
    for (const bytes of [plaintext, ...[payload.executorDbBase64, payload.runJournalDbBase64, payload.runJournalHead].map(v => Buffer.from(v, 'base64'))]) {
      for (const forbidden of ['owner_ed25519.pem', 'BEGIN PRIVATE KEY', privateKey]) assert.equal(bytes.includes(forbidden), false)
    }
    assert.equal(witness.kind, 't3-flow-backup-witness')
    assert.equal(witness.bundleSha256, createHash('sha256').update(text).digest('hex'))
    assert.equal(witness.runJournalHeadHash, metadata.runJournalHeadHash)
    const newer = new RunJournal(state, 'inst-0000000000000000')
    newer.append({ runId: 'run1', stage: 'preflight', outcome: 'ok' })
    newer.close()
    const apiWitnessFile = path.join(root, 'api-witness.json')
    const exec = new TrustedExecutor({ dbPath: path.join(state, 'executor.sqlite'), publicKeyPem: fs.readFileSync(path.join(state, 'keys', 'owner_ed25519.pub.pem'), 'utf8'), workRoot: path.join(state, 'work'), witnessPath: path.join(state, 'witness.json') })
    try {
      await assert.rejects(createEncryptedBackup({ stateDir: state, exec, destFile: path.join(root, 'bad'), keyFile: path.join(state, 'inside.key') }), /BACKUP_KEY_INSIDE_STATE/)
      const api = await createEncryptedBackup({ stateDir: state, exec, destFile: path.join(root, 'api.json'), keyFile: key, witnessOutFile: apiWitnessFile })
      assert.equal(api.includesRunJournal, true)
    } finally { exec.close() }
    fs.rmSync(host, { recursive: true, force: true })
    const hostB = path.join(root, 'hostB')
    const restore = (file: string) => run(['reconcile', '--restore-encrypted', bundle, '--restore-dir', hostB, '--backup-key-file', key, '--witness-file', file])
    const apiWitness = JSON.parse(fs.readFileSync(apiWitnessFile, 'utf8'))
    assert.equal(apiWitness.stateCommitmentHash, witness.stateCommitmentHash)
    assert.notEqual(apiWitness.runJournalHeadHash, witness.runJournalHeadHash)
    const invalid = path.join(root, 'invalid.json')
    for (const [value, code] of [
      [JSON.parse(text), 'INVALID_WITNESS'], [{ ...witness, ivBase64 }, 'INVALID_WITNESS'],
      [{ ...witness, bundleSha256: apiWitness.bundleSha256 }, 'WITNESS_MISMATCH'],
      [{ ...witness, runJournalHeadHash: apiWitness.runJournalHeadHash }, 'WITNESS_MISMATCH'],
      [{ ...witness, runJournalHeadHash: null }, 'WITNESS_MISMATCH'],
    ]) {
      fs.writeFileSync(invalid, JSON.stringify(value))
      assert.equal(restore(invalid).data.code, code)
      assert.equal(fs.existsSync(hostB), false)
      assert.ok(!fs.readdirSync(root).some(name => name.startsWith('.t3-restore-stage-')))
    }
    assert.equal(restore(bundle).data.code, 'INVALID_WITNESS')
    assert.equal(restore(key).data.code, 'INVALID_WITNESS')
    const restored = restore(witnessFile)
    assert.equal(restored.status, 0, JSON.stringify(restored)); assert.equal(restored.data.witnessComplete, true); assert.equal(restored.data.writesFrozen, false); assert.equal(restored.data.auditChainOk, true); assert.equal(restored.data.runJournalOk, true)
    assert.equal(restored.data.dbPath, path.join(hostB, 'executor.sqlite'))
    assert.equal(restored.data.witnessPath, path.join(hostB, 'witness.json'))
    assert.equal(fs.existsSync(path.join(hostB, 'keys')), false)
    fs.mkdirSync(path.join(hostB, 'keys'))
    fs.writeFileSync(path.join(hostB, 'keys', 'owner_ed25519.pub.pem'), publicKeyPem)
    const status = run(['status', '--state-dir', hostB])
    assert.equal(status.status, 0, JSON.stringify(status))
    assert.equal(status.data.writesFrozen, false)
    assert.equal(status.data.auditChainOk, true)
    assert.ok(status.data.approvals.some((a: { approvalId: string }) => a.approvalId === claim.approvalId))
    assert.equal(status.data.intentRows[0].intentId, intentId)
    assert.equal(restore(witnessFile).data.code, 'RESTORE_TARGET_EXISTS')
    const explicit = run(['reconcile', '--restore-encrypted', bundle, '--restore-dir', path.join(root, 'explicit'), '--backup-key-file', key,
      '--witness-seq', String(witness.checkpointSeq), '--witness-hash', witness.auditHeadHash, '--witness-state-hash', witness.stateCommitmentHash,
      '--witness-run-head', witness.runJournalHeadHash, '--witness-bundle-sha256', witness.bundleSha256])
    assert.equal(explicit.status, 0, JSON.stringify(explicit))
    const sidecarTarget = path.join(root, 'occupied')
    fs.mkdirSync(path.join(sidecarTarget, 'journal'), { recursive: true })
    const sidecar = path.join(sidecarTarget, 'journal', 'runs.sqlite-journal')
    fs.writeFileSync(sidecar, 'preserve')
    assert.throws(() => restoreEncryptedBackup({ bundleFile: bundle, restoreDir: sidecarTarget, keyFile: key, witness }), /RESTORE_TARGET_EXISTS/)
    assert.equal(fs.readFileSync(sidecar, 'utf8'), 'preserve')
    fs.mkdirSync(path.join(root, 'api-restore'))
    const apiRestore = restoreEncryptedBackup({ bundleFile: path.join(root, 'api.json'), restoreDir: path.join(root, 'api-restore'), keyFile: key, witness: apiWitness })
    assert.equal(apiRestore.writesFrozen, false); assert.equal(apiRestore.runJournalOk, true)
    assert.ok(intentId)
    const restoredJournal = new RunJournal(hostB, 'inst-0000000000000000')
    try { assert.deepEqual(restoredJournal.verify(), { ok: true, count: 1, head: witness.runJournalHeadHash }) }
    finally { restoredJournal.close() }
    const wrong = path.join(root, 'wrong.key'); generateBackupKeyFile(wrong)
    assert.throws(() => restoreEncryptedBackup({ bundleFile: bundle, restoreDir: path.join(root, 'wrong'), keyFile: wrong, witness }), /BACKUP_INTEGRITY_FAILED/)
    for (const field of ['checkpointSeq', 'runJournalHeadHash', 'ciphertextBase64']) {
      const e = JSON.parse(text)
      if (field === 'checkpointSeq') e.checkpointSeq++
      else if (field === 'runJournalHeadHash') e.runJournalHeadHash = null
      else { const bytes = Buffer.from(e.ciphertextBase64, 'base64'); bytes[0] ^= 1; e.ciphertextBase64 = bytes.toString('base64') }
      const modified = path.join(root, field + '.json'); fs.writeFileSync(modified, JSON.stringify(e))
      assert.throws(() => restoreEncryptedBackup({ bundleFile: modified, restoreDir: path.join(root, field), keyFile: key, witness }), /BACKUP_INTEGRITY_FAILED/)
    }
    const stale = path.join(root, 'stale.json'); fs.writeFileSync(stale, JSON.stringify({ ...witness, checkpointSeq: witness.checkpointSeq + 1 }))
    const bad = run(['reconcile', '--restore-encrypted', bundle, '--restore-dir', path.join(root, 'stale'), '--backup-key-file', key, '--witness-file', stale])
    assert.equal(bad.status, 1); assert.equal(bad.data.code, 'WITNESS_MISMATCH'); assert.equal(bad.data.rollbackDetected, true); assert.equal(bad.data.writesFrozen, true)
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
})

test('backup key aliases are rejected before generation or replacement', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3-key-'))
  try {
    const key = path.join(root, 'Key.bin')
    const dest = process.platform === 'win32' ? path.join(root, 'KEY.BIN') : key
    const args = ['reconcile', '--encrypted-backup', dest, '--backup-key-file', key, '--state-dir', path.join(root, 'state')]
    assert.equal(run([...args, '--generate-backup-key']).data.code, 'UNSAFE_DESTINATION')
    assert.equal(fs.existsSync(key), false)
    const original = 'f'.repeat(64)
    fs.writeFileSync(key, original, { mode: 0o600 })
    assert.equal(run(args).data.code, 'UNSAFE_DESTINATION')
    assert.equal(fs.readFileSync(key, 'utf8'), original)
    if (process.platform !== 'win32') {
      fs.chmodSync(key, 0o644)
      assert.throws(() => readBackupKeyFile(key), /BACKUP_KEY_INVALID/)
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
})

test('Windows backup key rejects broad DACL grants', { skip: process.platform !== 'win32' }, () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3-key-acl-'))
  try {
    const key = path.join(root, 'key')
    generateBackupKeyFile(key)
    assert.equal(readBackupKeyFile(key).length, 32)
    execFileSync('icacls', [key, '/grant', '*S-1-5-32-545:(R)'], { windowsHide: true })
    assert.throws(() => readBackupKeyFile(key), /BACKUP_KEY_INVALID/)
  } finally { fs.rmSync(root, { recursive: true, force: true }) }
})
