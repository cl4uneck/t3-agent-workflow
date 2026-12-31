import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import * as os from 'node:os'
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { DatabaseSync } from 'node:sqlite'
import { canonicalJson } from './canonical.ts'
import { assertSafePathNoSymlinks, verifyAndRestoreJournal } from './executor.ts'
import type { TrustedExecutor } from './executor.ts'
import { authenticatedLegacyHead, backupCommitments, retryWindows, RunJournal, withAnchorLock } from './run-journal.ts'

const hash = (b: Uint8Array) => createHash('sha256').update(b).digest('hex')
const fail = (code: string): never => { throw new Error(code) }
function canonical(file: string): string {
  const full = path.resolve(file)
  if (process.platform === 'win32') {
    const root = path.parse(full).root
    if (root.startsWith('\\\\') || full.slice(root.length).split(path.sep).some(part =>
      /[. ]$|:|^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|$)/i.test(part))) fail('UNSAFE_DESTINATION')
  }
  assertSafePathNoSymlinks(full)
  let parent = full
  while (!fs.existsSync(parent) && parent !== path.dirname(parent)) parent = path.dirname(parent)
  const resolved = path.join(fs.realpathSync.native(parent), path.relative(parent, full))
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}
function outsideState(file: string, state: string): void {
  const rel = path.relative(canonical(state), canonical(file))
  if (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep)) fail('BACKUP_KEY_INSIDE_STATE')
}
function safeFile(file: string) {
  const name = canonical(file)
  const st = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false })
  if (st && (!st.isFile() || st.nlink !== 1n)) fail('UNSAFE_DESTINATION')
  return { name, st }
}
function distinct(files: string[]): void {
  const paths = files.map(safeFile)
  for (const [i, a] of paths.entries()) {
    if (paths.slice(0, i).some(b => a.name === b.name || (a.st && b.st && a.st.dev === b.st.dev && a.st.ino === b.st.ino))) fail('UNSAFE_DESTINATION')
  }
}
function readSafe(file: string, secret = false): Buffer {
  const { st } = safeFile(file)
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0))
  try {
    const opened = fs.fstatSync(fd, { bigint: true })
    if (!st || !opened.isFile() || opened.nlink !== 1n || opened.ino !== st.ino || opened.dev !== st.dev ||
        (secret && process.platform !== 'win32' && (opened.mode & 0o077n) !== 0n)) fail('UNSAFE_DESTINATION')
    return fs.readFileSync(fd)
  } finally { fs.closeSync(fd) }
}
function privateAcl(file: string, directory = false): void {
  if (process.platform !== 'win32') return
  const grant = os.userInfo().username + (directory ? ':(OI)(CI)F' : ':F')
  execFileSync('icacls', [path.resolve(file), '/inheritance:r', '/grant:r', grant], { windowsHide: true, stdio: 'ignore' })
}
export function generateBackupKeyFile(keyFile: string): void {
  safeFile(keyFile)
  const fd = fs.openSync(keyFile, 'wx', 0o600)
  try {
    try {
      privateAcl(keyFile)
      fs.writeFileSync(fd, randomBytes(32).toString('hex'))
    } finally { fs.closeSync(fd) }
  } catch (e) { fs.unlinkSync(keyFile); throw e }
}
export function assertPrivateKeyFileAcl(keyFile: string): void {
  if (process.platform !== 'win32') {
    if ((fs.lstatSync(keyFile).mode & 0o077) !== 0) throw new Error('private key file must be readable by its owner only (chmod 600)')
    return
  }
  try {
    const script = `$ErrorActionPreference = 'Stop'
$allowed = @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')
$acl = Get-Acl -LiteralPath $env:T3_BACKUP_KEY_PATH -ErrorAction Stop
if (@($acl.Access).Count -eq 0) { exit 1 }
foreach ($entry in $acl.Access) {
  if ($entry.AccessControlType -eq 'Allow') {
    $sid = $entry.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if ($sid -notin $allowed) { exit 1 }
  }
}`
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true, stdio: 'ignore', env: { ...process.env, T3_BACKUP_KEY_PATH: path.resolve(keyFile) },
    })
  } catch { throw new Error('private key file ACL allows non-owner access on Windows') }
}
export function readBackupKeyFile(keyFile: string): Buffer {
  try {
    assertPrivateKeyFileAcl(keyFile)
    const data = readSafe(keyFile, true)
    if (data.length === 32) return data
    const text = data.toString('latin1').trim()
    if (/^[0-9a-fA-F]{64}$/.test(text)) return Buffer.from(text, 'hex')
    return fail('BACKUP_KEY_INVALID')
  } catch { return fail('BACKUP_KEY_INVALID') }
}
type Witness = { checkpointSeq: number; auditHeadHash: string; stateCommitmentHash: string; bundleSha256: string; runJournalHeadHash: string | null }
const isHash = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
export function readBackupWitness(file: string, bundle: string, key: string): Witness {
  try {
    distinct([file, bundle, key])
    const w = JSON.parse(readSafe(file).toString('utf8'))
    const fields = ['schemaVersion', 'kind', 'checkpointSeq', 'auditHeadHash', 'stateCommitmentHash', 'bundleSha256', 'runJournalHeadHash']
    if (w.schemaVersion !== 1 || w.kind !== 't3-flow-backup-witness' || Object.keys(w).some(k => !fields.includes(k)) ||
        !Number.isSafeInteger(w.checkpointSeq) || w.checkpointSeq < 0 || ![w.auditHeadHash, w.stateCommitmentHash, w.bundleSha256].every(isHash) ||
        (w.runJournalHeadHash !== null && !isHash(w.runJournalHeadHash))) fail('INVALID_WITNESS')
    return w
  } catch { return fail('INVALID_WITNESS') }
}
function verifiedHead(dir: string, opts: { witnessPath: string } | { restore: true; installationId?: string }): string {
  try {
    const journal = new RunJournal(dir, ('restore' in opts && opts.installationId) || 'inst-0000000000000000',
      'witnessPath' in opts ? opts : {})
    try {
      if ('restore' in opts) journal.anchorRestoredSnapshot()
      const result = journal.verify()
      if (!result.ok) return fail('BACKUP_INTEGRITY_FAILED')
      return result.head
    } finally { journal.close() }
  } catch { return fail('BACKUP_INTEGRITY_FAILED') }
}
type Entry = { name: string; sha256: string; bytes: number }
export function validateBackupPaths(a: { stateDir: string; destFile: string; keyFile: string; witnessOutFile?: string }): void {
  outsideState(a.keyFile, a.stateDir)
  if (a.witnessOutFile) outsideState(a.witnessOutFile, a.stateDir)
  distinct([a.destFile, a.keyFile, ...(a.witnessOutFile ? [a.witnessOutFile] : [])])
  const rel = path.relative(canonical(a.stateDir), canonical(a.destFile))
  if (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep) && !rel.startsWith('backups' + path.sep)) fail('UNSAFE_DESTINATION')
}
type BackupRequest = { stateDir: string; exec: TrustedExecutor; destFile: string; keyFile: string; witnessOutFile?: string }

function sqliteBusy(err: unknown) {
  // node:sqlite exposes the numeric result, including extended SQLITE_BUSY codes.
  const e = err as { code?: string; errcode?: number } | null
  return e?.code === 'SQLITE_BUSY' || ((e?.errcode ?? 0) & 0xff) === 5
}

function commitments(a: BackupRequest) {
  try { return backupCommitments(a.exec.witnessPath) }
  catch (err) {
    if (sqliteBusy(err)) throw err
    return fail('BACKUP_INTEGRITY_FAILED')
  }
}

async function snapshotPair(a: BackupRequest, tmpDir: string) {
  const before = commitments(a)
  const advanced = () => canonicalJson(before) !== canonicalJson(commitments(a))
  const snapshot = path.join(tmpDir, 'executor-snapshot.sqlite')
  const result = await a.exec.backupJournal(snapshot)
  if (result.checkpointSeq !== before.checkpointSeq || result.auditHeadHash !== before.auditHeadHash ||
      result.stateCommitmentHash !== before.stateCommitmentHash) {
    if (advanced()) return
    return fail('BACKUP_INTEGRITY_FAILED')
  }
  const entries: Record<string, Buffer> = { 'executor.sqlite': readSafe(snapshot) }
  const runFile = path.join(a.stateDir, 'journal', 'runs.sqlite')
  const headFile = path.join(a.stateDir, 'journal', 'head.json')
  let runJournalHeadHash: string | null = null
  safeFile(runFile); safeFile(headFile)
  for (const suffix of ['-wal', '-shm', '-journal']) safeFile(runFile + suffix)
  try {
    if (fs.existsSync(runFile)) {
      const runDir = path.join(tmpDir, 'journal')
      fs.mkdirSync(runDir, { mode: 0o700 })
      const copy = path.join(runDir, 'runs.sqlite')
      assertSafePathNoSymlinks(copy)
      const db = new DatabaseSync(runFile, { readOnly: true })
      try {
        db.exec('PRAGMA busy_timeout = 5000;')
        db.prepare('VACUUM INTO ?').run(copy)
      } finally { db.close() }
      entries['runs.sqlite'] = readSafe(copy)
      if (fs.existsSync(headFile)) {
        const head = readSafe(headFile)
        fs.writeFileSync(path.join(runDir, 'head.json'), head, { flag: 'wx', mode: 0o600 })
        entries['head.json'] = head
      }
      runJournalHeadHash = verifiedHead(tmpDir, { witnessPath: a.exec.witnessPath })
      // A verified two-field v1 head may lag by one event after a crash.
      // The manifest hashes the complete head, including the key commitment.
      // The envelope authenticates that manifest via payloadSha256.
      if (before.runHead) {
        const { seq, hash, statusSeq, statusHash, eventKeysSha256 } = before.runHead
        entries['head.json'] = Buffer.from(JSON.stringify({ seq, hash, statusSeq, statusHash, eventKeysSha256 }))
      }
    } else if (fs.existsSync(headFile) || before.runHead) fail('BACKUP_INTEGRITY_FAILED')
  } catch (err) {
    // The run DB, colocated head and external witness are published in sequence.
    if (advanced()) return
    throw err
  }
  if (advanced()) return
  return { result, entries, runJournalHeadHash }
}

function generation(file: string, digest: string) {
  return file + '.previous.' + digest
}

function publish(a: BackupRequest, envelope: string, witness: Witness) {
  // Lock both names in a stable order. SQLite releases the reservations even
  // after process death. Never unlink a lock another publisher may have open.
  const targets = [a.destFile, ...(a.witnessOutFile ? [a.witnessOutFile] : [])]
  const locks = targets.map(file => canonical(file) + '.publish').sort()
  distinct([...targets, a.keyFile, ...(a.witnessOutFile ? [a.witnessOutFile + '.pending'] : []),
    ...locks.flatMap(file => ['', '-wal', '-shm', '-journal'].map(s => file + '.lock' + s))])
  withAnchorLock(locks[0], () => {
    if (locks.length === 1) publishLocked(a, envelope, witness)
    else withAnchorLock(locks[1], () => publishLocked(a, envelope, witness))
  })
}

function publishLocked(a: BackupRequest, envelope: string, witness: Witness) {
  const dest = a.destFile, external = a.witnessOutFile
  const bundleTmp = dest + '.tmp.' + randomUUID()
  const witnessTmp = external && external + '.pending'
  let previous: { file: string; digest: string } | undefined
  const owned = new Set<string>()
  function stage(file: string, data: string | Buffer) {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true })
    safeFile(file)
    const fd = fs.openSync(file, 'wx', 0o600)
    owned.add(file)
    try { fs.writeFileSync(fd, data); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
  }
  function replace(from: string, to: string) {
    retryWindows(() => { safeFile(from); safeFile(to); fs.renameSync(from, to) })
    owned.delete(from)
  }
  function restorePrevious(file: string, digest: string) {
    // Reused generations belong to earlier publishers and must survive rollback.
    if (!safeFile(file).st) fail('BACKUP_INTEGRITY_FAILED')
    const bytes = readSafe(file)
    if (hash(bytes) !== digest) fail('BACKUP_INTEGRITY_FAILED')
    const tmp = dest + '.tmp.' + randomUUID()
    stage(tmp, bytes)
    replace(tmp, dest)
  }
  try {
    if (external && witnessTmp) {
      distinct([dest, a.keyFile, external, witnessTmp])
      if (safeFile(external).st) {
        const committed = readBackupWitness(external, dest, a.keyFile)
        if (!safeFile(dest).st || hash(readSafe(dest)) !== committed.bundleSha256) {
          const saved = generation(dest, committed.bundleSha256)
          distinct([dest, a.keyFile, external, witnessTmp, saved])
          restorePrevious(saved, committed.bundleSha256)
        }
      }
      if (safeFile(witnessTmp).st) {
        // A crash can interrupt even the first write. Preserve partial or
        // unrecognized contents instead of deleting an unrelated file.
        try { readBackupWitness(witnessTmp, dest, a.keyFile) }
        catch { replace(witnessTmp, witnessTmp + '.abandoned.' + randomUUID()) }
        if (safeFile(witnessTmp).st) retryWindows(() => fs.unlinkSync(witnessTmp))
      }
      stage(witnessTmp, JSON.stringify(witness))
    }
    stage(bundleTmp, envelope)
    validateBackupPaths(a)
    if (hash(readSafe(bundleTmp)) !== witness.bundleSha256 ||
        (witnessTmp && canonicalJson(readBackupWitness(witnessTmp, bundleTmp, a.keyFile)) !== canonicalJson(witness)))
      fail('BACKUP_INTEGRITY_FAILED')
    // The witness rename is the commit point, even on separate volumes.
    // Readers holding the old witness can still locate its exact generation.
    if (external && safeFile(dest).st) {
      const old = readSafe(dest), digest = hash(old)
      const file = generation(dest, digest)
      distinct([dest, a.keyFile, external, external + '.pending', file])
      if (!safeFile(file).st) stage(file, old)
      if (hash(readSafe(file)) !== digest) fail('BACKUP_INTEGRITY_FAILED')
      previous = { file, digest }
    }
    replace(bundleTmp, dest)
    if (external && witnessTmp) {
      try {
        replace(witnessTmp, external)
      } catch (err) {
        // Leave the recovery generation intact even if rollback itself fails.
        if (previous && owned.delete(previous.file)) replace(previous.file, dest)
        else if (previous) restorePrevious(previous.file, previous.digest)
        else retryWindows(() => fs.unlinkSync(dest))
        throw err
      }
    }
  } finally {
    for (const file of owned) fs.rmSync(file, { force: true, maxRetries: 3 })
  }
}

async function coherentSnapshot(a: BackupRequest) {
  const backups = path.resolve(a.stateDir, 'backups')
  canonical(backups)
  fs.mkdirSync(backups, { recursive: true, mode: 0o700 })
  privateAcl(backups, true)
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await delay(10)
    const tmpDir = path.join(backups, '.staging-' + randomUUID())
    assertSafePathNoSymlinks(tmpDir)
    fs.mkdirSync(tmpDir, { mode: 0o700 })
    try {
      assertSafePathNoSymlinks(tmpDir)
      privateAcl(tmpDir, true)
      const result = await snapshotPair(a, tmpDir)
      if (result) return result
    } catch (err) {
      if (!sqliteBusy(err)) throw err
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 3 })
    }
  }
  throw Object.assign(new Error('BACKUP_CONCURRENT_WRITE'), { code: 'BACKUP_CONCURRENT_WRITE' })
}

export async function createEncryptedBackup(a: BackupRequest) {
  a = { ...a }
  validateBackupPaths(a)
  const key = readBackupKeyFile(a.keyFile)
  const { result, entries, runJournalHeadHash } = await coherentSnapshot(a)
  const manifest = { files: Object.entries(entries).map(([name, data]) => ({ name, sha256: hash(data), bytes: data.length })) }
  const payload = Buffer.from(JSON.stringify({ executorDbBase64: entries['executor.sqlite'].toString('base64'), ...(entries['runs.sqlite'] ? { runJournalDbBase64: entries['runs.sqlite'].toString('base64') } : {}), ...(entries['head.json'] ? { runJournalHead: entries['head.json'].toString('base64') } : {}), manifest }))
  const metadata = { schemaVersion: 1, kind: 't3-flow-encrypted-backup', algorithm: 'aes-256-gcm', createdAt: new Date().toISOString(), checkpointSeq: result.checkpointSeq, auditHeadHash: result.auditHeadHash, stateCommitmentHash: result.stateCommitmentHash, runJournalHeadHash, payloadSha256: hash(payload) }
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(Buffer.from(canonicalJson(metadata)))
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()])
  const envelope = JSON.stringify({ ...metadata, ivBase64: iv.toString('base64'), authTagBase64: cipher.getAuthTag().toString('base64'), ciphertextBase64: ciphertext.toString('base64') })
  validateBackupPaths(a)
  const bundleSha256 = hash(Buffer.from(envelope))
  const witness = {
    schemaVersion: 1, kind: 't3-flow-backup-witness', bundleSha256, runJournalHeadHash,
    checkpointSeq: result.checkpointSeq, auditHeadHash: result.auditHeadHash, stateCommitmentHash: result.stateCommitmentHash,
  }
  publish(a, envelope, witness)
  return { path: path.resolve(a.destFile), sha256: bundleSha256, runJournalHeadHash, checkpointSeq: result.checkpointSeq, auditHeadHash: result.auditHeadHash, stateCommitmentHash: result.stateCommitmentHash, includesRunJournal: !!entries['runs.sqlite'], ...(a.witnessOutFile ? { witnessFile: path.resolve(a.witnessOutFile) } : {}) }
}
export function restoreEncryptedBackup(a: { bundleFile: string; restoreDir: string; keyFile: string; witness: Witness; installationId?: string }) {
  const w = a.witness
  if (!w || typeof w !== 'object' || (w as Witness & { kind?: unknown }).kind === 't3-flow-encrypted-backup' ||
      'ciphertextBase64' in w || 'ivBase64' in w || 'authTagBase64' in w ||
      !Number.isSafeInteger(w.checkpointSeq) || w.checkpointSeq < 0 ||
      ![w.auditHeadHash, w.stateCommitmentHash, w.bundleSha256].every(isHash) ||
      (w.runJournalHeadHash !== null && !isHash(w.runJournalHeadHash))) fail('INVALID_WITNESS')
  outsideState(a.keyFile, a.restoreDir)
  const key = readBackupKeyFile(a.keyFile)
  const restoreDir = path.resolve(a.restoreDir)
  canonical(restoreDir)
  const target = fs.lstatSync(restoreDir, { bigint: true, throwIfNoEntry: false })
  if (target && (!target.isDirectory() || fs.readdirSync(restoreDir).length)) fail('RESTORE_TARGET_EXISTS')
  let metadata: any, entries: Record<string, Buffer>, bundleSha256: string
  try {
    distinct([a.bundleFile, a.keyFile])
    let bundle = readSafe(a.bundleFile)
    bundleSha256 = hash(bundle)
    // During rotation (or a crash between renames) only the exact ciphertext
    // committed by the independent witness is eligible for recovery.
    if (bundleSha256 !== w.bundleSha256) {
      const previous = generation(a.bundleFile, w.bundleSha256)
      if (fs.existsSync(previous)) {
        distinct([a.bundleFile, a.keyFile, previous])
        bundle = readSafe(previous)
        bundleSha256 = hash(bundle)
        if (bundleSha256 !== w.bundleSha256) fail('BACKUP_INTEGRITY_FAILED')
      }
    }
    const e = JSON.parse(bundle.toString('utf8'))
    const { schemaVersion, kind, algorithm, createdAt, checkpointSeq, auditHeadHash, stateCommitmentHash, runJournalHeadHash, payloadSha256 } = e
    metadata = { schemaVersion, kind, algorithm, createdAt, checkpointSeq, auditHeadHash, stateCommitmentHash, runJournalHeadHash, payloadSha256 }
    if ((runJournalHeadHash !== null && !isHash(runJournalHeadHash)) || schemaVersion !== 1 || kind !== 't3-flow-encrypted-backup' || algorithm !== 'aes-256-gcm' || typeof createdAt !== 'string' || !Number.isSafeInteger(checkpointSeq) || checkpointSeq < 0 || ![auditHeadHash, stateCommitmentHash, payloadSha256].every((h: unknown) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h))) throw new Error()
    const decode = (s: unknown) => { if (typeof s !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) throw new Error(); return Buffer.from(s, 'base64') }
    const iv = decode(e.ivBase64), tag = decode(e.authTagBase64)
    if (iv.length !== 12 || tag.length !== 16) throw new Error()
    const decipher = createDecipheriv('aes-256-gcm', key, iv); decipher.setAAD(Buffer.from(canonicalJson(metadata))); decipher.setAuthTag(tag)
    const plaintext = Buffer.concat([decipher.update(decode(e.ciphertextBase64)), decipher.final()])
    if (hash(plaintext) !== payloadSha256) throw new Error()
    const p = JSON.parse(plaintext.toString('utf8'))
    entries = { 'executor.sqlite': decode(p.executorDbBase64) }
    if (p.runJournalDbBase64 !== undefined) entries['runs.sqlite'] = decode(p.runJournalDbBase64)
    if (p.runJournalHead !== undefined) { if (!entries['runs.sqlite']) throw new Error(); entries['head.json'] = decode(p.runJournalHead) }
    const files: Entry[] = p.manifest.files
    if (!Array.isArray(files) || files.length !== Object.keys(entries).length || new Set(files.map(x => x.name)).size !== files.length || files.some(x => !entries[x.name] || x.bytes !== entries[x.name].length || x.sha256 !== hash(entries[x.name]))) throw new Error()
  } catch { return fail('BACKUP_INTEGRITY_FAILED') }
  const parent = path.dirname(restoreDir)
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 })
  canonical(restoreDir)
  const stage = path.join(parent, '.t3-restore-stage-' + randomBytes(8).toString('hex'))
  fs.mkdirSync(stage, { mode: 0o700 })
  let published = false
  try {
    privateAcl(stage, true)
    const snapshot = path.join(stage, 'snapshot.sqlite')
    const options = { flag: 'wx', mode: 0o600 }
    fs.writeFileSync(snapshot, entries['executor.sqlite'], options)
    const { checkpointSeq, auditHeadHash, stateCommitmentHash } = a.witness
    const r = verifyAndRestoreJournal({
      snapshotPath: snapshot, restoreDir: stage, witnessSeq: checkpointSeq,
      witnessAuditHeadHash: auditHeadHash, witnessStateCommitmentHash: stateCommitmentHash,
    })
    fs.unlinkSync(snapshot)
    if (r.integrity !== 'ok' || !r.auditChainOk) fail('BACKUP_INTEGRITY_FAILED')
    if (r.rollbackDetected || r.writesFrozen || !r.witnessComplete || r.witnessMismatch ||
        metadata.checkpointSeq !== checkpointSeq || metadata.auditHeadHash !== auditHeadHash ||
        metadata.stateCommitmentHash !== stateCommitmentHash ||
        a.witness.bundleSha256 !== bundleSha256) {
      throw Object.assign(new Error('WITNESS_MISMATCH'), { rollbackDetected: r.rollbackDetected, writesFrozen: r.writesFrozen })
    }
    fs.renameSync(r.dbPath, path.join(stage, 'executor.sqlite'))
    // Only the authenticated payload may supply a missing external anchor. Seed
    // the staged witness before opening a current journal, then verify both chains.
    let savedHead
    if (entries['runs.sqlite']) {
      const dir = path.join(stage, 'journal')
      fs.mkdirSync(dir, { mode: 0o700 })
      const file = path.join(dir, 'runs.sqlite')
      fs.writeFileSync(file, entries['runs.sqlite'], options)
      if (entries['head.json']) {
        try {
          savedHead = JSON.parse(entries['head.json'].toString('utf8'))
          if (!savedHead || typeof savedHead !== 'object' || Array.isArray(savedHead)) fail('BACKUP_INTEGRITY_FAILED')
          if (!('statusSeq' in savedHead || 'statusHash' in savedHead)) {
            // Older authenticated bundles can carry a one-event-late v1 head
            // alongside a complete status chain. Check both before seeding it.
            const db = new DatabaseSync(file, { readOnly: true })
            try { savedHead = authenticatedLegacyHead(db, savedHead, metadata.runJournalHeadHash) ?? savedHead }
            finally { db.close() }
          }
        } catch { return fail('BACKUP_INTEGRITY_FAILED') }
        fs.writeFileSync(path.join(dir, 'head.json'), JSON.stringify(savedHead), options)
      }
    }
    const runJournalHead = savedHead && 'statusSeq' in savedHead ? { ...savedHead, statusChainEnforced: true } : undefined
    fs.writeFileSync(path.join(stage, 'witness.json'), JSON.stringify({ checkpointSeq, auditHeadHash, stateCommitmentHash, runJournalHead }), options)
    let head: string | null = null
    if (entries['runs.sqlite']) {
      // Legacy snapshots get their first status baseline here.
      head = verifiedHead(stage, { restore: true, installationId: a.installationId })
    }
    if (a.witness.runJournalHeadHash !== head) fail('WITNESS_MISMATCH')
    if (metadata.runJournalHeadHash !== head) fail('BACKUP_INTEGRITY_FAILED')

    canonical(restoreDir)
    const current = fs.lstatSync(restoreDir, { bigint: true, throwIfNoEntry: false })
    if (current) {
      if (!target || current.dev !== target.dev || current.ino !== target.ino || fs.readdirSync(restoreDir).length) fail('RESTORE_TARGET_EXISTS')
      if (process.platform === 'win32') fs.rmdirSync(restoreDir)
    }
    fs.renameSync(stage, restoreDir)
    published = true
    return { ...r, dbPath: path.join(restoreDir, 'executor.sqlite'), witnessPath: path.join(restoreDir, 'witness.json'),
      witnessHashMatch: true, runJournalIncluded: !!entries['runs.sqlite'], runJournalOk: true }
  } finally {
    if (!published) fs.rmSync(stage, { recursive: true, force: true, maxRetries: 3 })
  }
}
