// engine/run-journal.ts — v1.1 local run journal: the source of facts about Flow runs.
//
// One SQLite file per profile state (<state>/journal/runs.sqlite), append-only events with a hash
// chain, stable event IDs and a per-run monotonic sequence. Event `data` is sanitized and limited to
// identifiers, stages, outcomes, numbers and short codes; code, prompts, issue text, secrets and
// absolute paths never enter it (absolute paths live only in the local `runs.result_ref`).
// The executor journal (executor.sqlite) remains the source of truth for write authority.
import { createRequire } from 'node:module'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { canonicalJson, sha256Hex } from './canonical.ts'
import { redactStructured, scanForSecrets } from './sanitize.ts'

export const RUN_JOURNAL_SCHEMA = 1
export const GENESIS = '0'.repeat(64)
const STATUSES = ['running', 'waiting_owner', 'awaiting_fix_prepare', 'awaiting_approval', 'completed', 'failed', 'blocked', 'canceled'] as const
export type RunStatus = typeof STATUSES[number]
export type StatusEventRow = {
  seq: number; runId: string; prevStatus: RunStatus | null; status: RunStatus; ts: string; prevHash: string; entryHash: string
}
type JournalHead = { seq: number; hash: string; statusSeq: number; statusHash: string; eventKeysSha256?: string }
type ExternalHead = JournalHead & { statusChainEnforced: true }
type Checkpoint = { checkpointSeq: number; auditHeadHash: string; stateCommitmentHash: string }
export const TERMINAL: RunStatus[] = ['completed', 'failed', 'blocked', 'canceled']
export type Outcome = 'started' | 'ok' | 'failed' | 'blocked' | 'waiting' | 'skipped' | 'decided'
export type RunRow = {
  runId: string; projectId: string; projectMode: string; execMode: string; via: string; sourceId: string | null; baseSha: string
  flowVersion: string; rulesHash: string | null; status: RunStatus; currentStage: string | null; createdAt: string; updatedAt: string; resultRef: string | null; t3RunId: string | null
}
export type EventRow = {
  seq: number; eventId: string; runId: string; runSeq: number; projectId: string; stage: string; outcome: Outcome; ts: string
  durationMs: number | null; flowVersion: string; rulesHash: string | null; metrics: Record<string, number | string>; code: string | null; prevHash: string; entryHash: string
}

export class JournalUnavailableError extends Error {
  code = 'JOURNAL_UNAVAILABLE'
  constructor(message: string) { super(message); this.name = 'JournalUnavailableError' }
}

const STAGE_RE = /^[a-z][a-z0-9-]{0,63}$/
const CODE_RE = /^[A-Za-z0-9_.:-]{1,96}$/
const ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/

export function stableEventId(installationId: string, runId: string, runSeq: number): string {
  return 'evt-' + sha256Hex(`${installationId}\n${runId}\n${runSeq}`).slice(0, 32)
}

function entryHash(prev: string, body: Record<string, unknown>): string { return sha256Hex(prev + '\n' + canonicalJson(body)) }

/** Identifiers allowed as strings only on the local 'claim-bound' event (never in telemetry, which allowlists its own fields). */
const CLAIM_STRING_METRICS = new Set(['githubHost', 'githubRepoId', 'githubIssueId', 'claimId', 'claimRevision', 'claimActor'])
// The standalone executor distribution uses the witness helpers without
// shipping Team or telemetry. Load their allowlists only on journal append.
function loadEventSchema() {
  const require = createRequire(import.meta.url)
  const { ROLES } = require('../shared/team-schema.ts') as typeof import('../shared/team-schema.ts')
  const { ESCALATION_CODES } = require('../telemetry/event-schema.ts') as typeof import('../telemetry/event-schema.ts')
  const { ESCALATION_KINDS, ESCALATION_MODES, ESCALATION_TRIGGERS } = require('./model-escalation.ts') as typeof import('./model-escalation.ts')
  const { MODELS, PROVIDERS } = require('../telemetry/catalog.ts') as typeof import('../telemetry/catalog.ts')
  const ESCALATION_METRICS = new Map<string, readonly string[]>([
    ['escalationRole', ROLES], ['escalationMode', ESCALATION_MODES],
    ['escalationTrigger', ['primary', ...ESCALATION_TRIGGERS]], ['escalationKind', ESCALATION_KINDS],
  ])
  return { ESCALATION_CODES, ESCALATION_METRICS, MODELS, PROVIDERS }
}
let eventSchema: ReturnType<typeof loadEventSchema> | undefined
function cleanMetrics(m: Record<string, unknown> | undefined, stage: string, code?: string | null): Record<string, number | string> {
  const { ESCALATION_CODES, ESCALATION_METRICS, MODELS, PROVIDERS } = eventSchema ??= loadEventSchema()
  if (stage === 'model-escalation' && code != null && !(ESCALATION_CODES as readonly string[]).includes(code)) throw new Error('invalid escalation code')
  const out: Record<string, number | string> = {}
  for (const [k, v] of Object.entries(m ?? {})) {
    if (!/^[a-zA-Z][a-zA-Z0-9]{0,63}$/.test(k)) throw new Error(`invalid metric name ${k.slice(0, 40)}`)
    const allowed = ESCALATION_METRICS.get(k)
    if (allowed) {
      if (stage !== 'model-escalation' || typeof v !== 'string' || !allowed.includes(v)) throw new Error(`invalid metric ${k}`)
      out[k] = v
    } else if (k === 'usageSource' && v === 'unverified_coordinate') out[k] = v
    else if (typeof v === 'number' && Number.isFinite(v)) out[k] = v
    else if (typeof v === 'string' && ((k === 'model' && (MODELS as readonly string[]).includes(v)) ||
      (k === 'provider' && (PROVIDERS as readonly string[]).includes(v)))) out[k] = v
    else if (v === 'unknown') out[k] = 'unknown'
    else if (stage === 'preflight' && k === 'repositoryHash' && typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)) out[k] = v
    else if (stage === 'claim-bound' && CLAIM_STRING_METRICS.has(k) && typeof v === 'string' && /^[a-zA-Z0-9_.:-]{1,253}$/.test(v)) out[k] = v
    else throw new Error(`metric ${k} must be a finite number or "unknown"`)
  }
  return out
}

/** The run journal no longer matches its recorded head; nothing more is appended until it is investigated. */
export class JournalDivergedError extends Error {
  readonly code = 'JOURNAL_DIVERGED'
  readonly seq: number
  readonly reason: string
  constructor(reason = 'events after the recorded chain head are missing or differ (truncated or rolled back)', seq = 0) {
    super('Run journal integrity check failed: ' + reason); this.name = 'JournalDivergedError'
    this.seq = seq; this.reason = reason
  }
}

function regularFile(file: string, retryDeletePending = false): fs.Stats | undefined {
  const absolute = path.resolve(file)
  for (let dir = path.dirname(absolute); ; dir = path.dirname(dir)) {
    const st = fs.lstatSync(dir, { throwIfNoEntry: false })
    if (st && (!st.isDirectory() || st.isSymbolicLink())) throw new JournalDivergedError('unsafe anchor directory')
    if (path.dirname(dir) === dir) break
  }
  const st = fs.lstatSync(absolute, { throwIfNoEntry: false })
  if (st && (!st.isFile() || st.nlink > 1)) throw new JournalDivergedError('unsafe anchor file')
  if (st && st.nlink !== 1) {
    if (process.platform === 'win32' && st.nlink === 0 && retryDeletePending)
      throw Object.assign(new Error('windows delete pending'), { code: 'EBUSY', deletePending: true })
    throw new JournalDivergedError('unsafe anchor file')
  }
  return st
}

export function retryWindows<T>(fn: () => T, deadline = Infinity): T {
  for (let attempt = 1; ; attempt++) {
    try { return fn() }
    catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (process.platform !== 'win32' || attempt > 8 || !['EPERM', 'EBUSY', 'EACCES'].includes(code ?? '') ||
          performance.now() + 5 * attempt > deadline) {
        if ((err as { deletePending?: boolean }).deletePending) throw new JournalDivergedError('unsafe anchor file')
        throw err
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * attempt)
    }
  }
}

function readAnchor(file: string, deadline = Infinity): Record<string, any> | null {
  return retryWindows(() => {
    const st = regularFile(file, true)
    if (!st) return null
    if (st.size <= 4096) {
      const raw = fs.readFileSync(file, 'utf8')
      try {
        const data = JSON.parse(raw)
        if (data && typeof data === 'object' && !Array.isArray(data)) return data
      } catch { /* malformed */ }
    }
    throw new JournalDivergedError('invalid journal head or witness')
  }, deadline)
}

function atomicJson(file: string, value: object, deadline = Infinity): void {
  retryWindows(() => regularFile(file, true), deadline)
  const tmp = `${file}.${randomUUID()}.tmp`
  try {
    fs.writeFileSync(tmp, JSON.stringify(value), { flag: 'wx', mode: 0o600 })
    // On Windows even a brief read handle can deny replacement. Retry the
    // same atomic rename under the lock, never unlink the previous anchor.
    retryWindows(() => { regularFile(file, true); fs.renameSync(tmp, file) }, deadline)
  } finally { fs.rmSync(tmp, { force: true }) }
}

// Separate SQLite reservations protect JSON publication across COMMIT and rename.
// They are released by the OS on exit, including after a crash.
export function withAnchorLock<T>(file: string, fn: (deadline: number) => T, timeoutMs = 8000): T {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 0x7fffffff) throw new RangeError('invalid anchor timeout')
  const deadline = performance.now() + timeoutMs
  const name = file + '.lock'
  retryWindows(() => {
    if (!regularFile(name, true)) {
      fs.mkdirSync(path.dirname(name), { recursive: true, mode: 0o700 })
      try { fs.writeFileSync(name, '', { flag: 'wx', mode: 0o600 }) }
      catch (err) { if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err }
    }
    for (const suffix of ['', '-journal', '-wal', '-shm']) regularFile(name + suffix, true)
  }, deadline)
  const lock = new DatabaseSync(name)
  try {
    lock.exec(`PRAGMA busy_timeout = ${Math.max(0, Math.floor(deadline - performance.now()))}; BEGIN IMMEDIATE`)
    return fn(deadline)
  } finally { lock.close() }
}

function validTip(seq: number, hash: string): boolean {
  return Number.isSafeInteger(seq) && seq >= 0 && typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash) && (seq !== 0 || hash === GENESIS)
}
function validKeyCommitment(h: Record<string, unknown>): boolean {
  return !('eventKeysSha256' in h) || (typeof h.eventKeysSha256 === 'string' && /^[a-f0-9]{64}$/.test(h.eventKeysSha256))
}
function validHead(h: any): h is JournalHead {
  return !!h && validTip(h.seq, h.hash) && validTip(h.statusSeq, h.statusHash) && validKeyCommitment(h)
}
function checkWitness(h: JournalHead | undefined, head: JournalHead, required = false): void {
  if (!h && required) throw new JournalDivergedError('external run journal witness missing', head.seq)
  if (h && (h.seq !== head.seq || h.hash !== head.hash || h.statusSeq !== head.statusSeq || h.statusHash !== head.statusHash))
    throw new JournalDivergedError('witness runJournalHead mismatch: event or status chain head differs (truncated or rolled back)', head.seq)
  if (h && h.eventKeysSha256 !== head.eventKeysSha256)
    throw new JournalDivergedError('witness runJournalHead event_keys commitment mismatch', head.seq)
}

export function runWitnessPath(file: string): string {
  const standalone = path.join(path.dirname(file), 'run-journal-witness.json')
  if (path.relative(file, standalone) === '') throw new JournalDivergedError('executor and run witnesses must be distinct')
  return standalone
}

// One witness lock covers both names, even before the executor exists. During
// handover both copies may exist, but neither one may supersede the other.
function readWitnessPair(file: string, deadline = Infinity) {
  // A lock-free dashboard reader must look at the retiring copy first so
  // it cannot miss both sides of a concurrent handover.
  const fallback = readAnchor(runWitnessPath(file), deadline)
  const witness = readAnchor(file, deadline)
  const primary = witness?.runJournalHead
  // Older four-field executor anchors already enforce the status chain.
  if (witness && 'runJournalHead' in witness && (!validHead(primary) ||
      ('statusChainEnforced' in primary && primary.statusChainEnforced !== true)))
    throw new JournalDivergedError('invalid witness runJournalHead')
  if (fallback && (!validHead(fallback) || fallback.statusChainEnforced !== true))
    throw new JournalDivergedError('invalid run journal witness')
  if (fallback) checkWitness(primary, fallback)
  return { witness, fallback, external: (primary ?? fallback ?? undefined) as JournalHead | undefined }
}

export function readExecutorWitness(file: string, timeoutMs: number): Checkpoint | null {
  return withAnchorLock(file, deadline => readAnchor(file, deadline) as Checkpoint | null, timeoutMs)
}

export function hasRunJournalWitness(file: string): boolean {
  return withAnchorLock(file, deadline => !!readWitnessPair(file, deadline).external)
}

/** Read both commitments under the same lock, including during standalone witness handover. */
export function backupCommitments(file: string) {
  return withAnchorLock(file, deadline => {
    const { witness, external } = readWitnessPair(file, deadline)
    if (!witness) throw new JournalDivergedError('executor witness missing')
    const { checkpointSeq, auditHeadHash, stateCommitmentHash } = witness as Checkpoint
    return { checkpointSeq, auditHeadHash, stateCommitmentHash, runHead: external ?? null }
  })
}

/** Publish the merged witness before retiring the standalone copy, including after a crash. */
export function writeExecutorWitness(file: string, checkpoint: Checkpoint, timeoutMs = 8000): void {
  withAnchorLock(file, deadline => {
    const { witness, fallback } = readWitnessPair(file, deadline)
    atomicJson(file, { ...witness, ...checkpoint, ...(fallback && { runJournalHead: fallback }) }, deadline)
    if (fallback) retryWindows(() => fs.unlinkSync(runWitnessPath(file)), deadline)
  }, timeoutMs)
}

function toStatusEvent(r: Record<string, any>): StatusEventRow {
  return { seq: r.seq, runId: r.run_id, prevStatus: r.prev_status, status: r.status, ts: r.ts, prevHash: r.prev_hash, entryHash: r.entry_hash }
}

function runMetadata(r: RunRow): string {
  const { projectId, projectMode, execMode, via, sourceId, baseSha, flowVersion, rulesHash, t3RunId } = r
  return canonicalJson({ projectId, projectMode, execMode, via, sourceId, baseSha, flowVersion, rulesHash, t3RunId })
}

function scanEvents(db: DatabaseSync) {
  let hash = GENESIS, count = 0, seq = 0
  for (const row of db.prepare('SELECT * FROM events ORDER BY seq').iterate()) {
    const { seq: n, prevHash, entryHash: h, ...body } = toEvent(row)
    if (n <= seq || prevHash !== hash) throw new JournalDivergedError('prev_hash mismatch', n)
    if (entryHash(hash, body) !== h) throw new JournalDivergedError('entry_hash mismatch', n)
    hash = h; seq = n; count++
  }
  return { count, seq, hash }
}

function scanStatuses(db: DatabaseSync, seq: number, hash: string) {
  const head: JournalHead = { seq, hash, statusSeq: 0, statusHash: GENESIS }
  const latest = new Map<string, { status: RunStatus; metadata: unknown }>()
  const hasMetadata = db.prepare("SELECT 1 FROM pragma_table_info('status_events') WHERE name='meta_json'").get() !== undefined
  if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='status_events'").get()) {
    for (const row of db.prepare('SELECT * FROM status_events ORDER BY seq').iterate()) {
      const { prevHash, entryHash: digest, ...body } = toStatusEvent(row)
      // The old prefix is immutable. Migration appends one metadata baseline per run.
      const committed = row.meta_json == null ? body : { ...body, metaJson: row.meta_json }
      if (body.seq !== head.statusSeq + 1 || prevHash !== head.statusHash || entryHash(prevHash, committed) !== digest)
        throw new JournalDivergedError('status_events hash chain mismatch', body.seq)
      if (!STATUSES.includes(body.status) || body.prevStatus !== (latest.get(body.runId)?.status ?? null))
        throw new JournalDivergedError('status transition mismatch', body.seq)
      latest.set(body.runId, { status: body.status, metadata: row.meta_json })
      head.statusSeq = body.seq; head.statusHash = digest
    }
  }
  return { head, latest, hasMetadata }
}

function laggingHead(db: DatabaseSync, anchor: Record<string, unknown>, seq: number) {
  return anchor.seq === seq - 1 && anchor.seq > 0 &&
    db.prepare('SELECT entry_hash FROM events WHERE seq=?').get(anchor.seq)?.entry_hash === anchor.hash
}

/** Only for a decrypted, authenticated snapshot. Never substitutes for a live witness. */
export function authenticatedLegacyHead(db: DatabaseSync, anchor: Record<string, unknown>, expectedHash: string) {
  const { seq, hash } = scanEvents(db)
  const { head } = scanStatuses(db, seq, hash)
  if (!head.statusSeq) return null // Pre-status journals still need the normal baseline.
  if (hash !== expectedHash || Object.keys(anchor).length !== 2 || !laggingHead(db, anchor, seq))
    throw new JournalDivergedError('invalid legacy backup head', seq)
  // The authenticated SQLite image may already contain a key commitment.
  // Verify it before reconstructing either anchor in the restore staging area.
  const { committed, digest } = verifyEventKeys(db, seq)
  if (committed) head.eventKeysSha256 = digest
  return head
}

function eventKeysDigest(db: DatabaseSync, seq: number) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_keys'").get())
    throw new JournalDivergedError('event_keys table missing', seq)
  const rows = db.prepare(`SELECT k.run_id, k.idem_key, e.seq FROM event_keys k
    LEFT JOIN events e ON e.event_id=k.event_id AND e.run_id=k.run_id
    ORDER BY k.run_id COLLATE BINARY, k.idem_key COLLATE BINARY`).iterate()
  // Stream a canonical JSON array so verification stays bounded for long runs.
  const digest = createHash('sha256').update('[')
  let separator = ''
  for (const row of rows) {
    if (row.seq == null) throw new JournalDivergedError('event_keys references missing event', seq)
    digest.update(separator).update(canonicalJson(row))
    separator = ','
  }
  return digest.update(']').digest('hex')
}

function verifyEventKeys(db: DatabaseSync, seq: number) {
  const digest = eventKeysDigest(db, seq)
  const committed = !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='journal_meta'").get()
  const marker = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get() &&
    db.prepare("SELECT value FROM meta WHERE key='event_keys_committed'").get()
  if (committed !== !!marker || (committed && (marker?.value !== '1' ||
      db.prepare("SELECT value FROM journal_meta WHERE key='event_keys_sha256'").get()?.value !== digest)))
    throw new JournalDivergedError('event_keys commitment mismatch', seq)
  return { committed, digest }
}

/** Shared with the read-only Solo dashboard. The caller scans events in this same SQLite snapshot. */
export function verifyRunJournalAnchors(db: DatabaseSync, file: string, seq: number, hash: string,
  witnessPath = path.join(path.dirname(file), '..', 'witness.json'), lockWitness = false) {
  return checkAnchors(db, file, seq, hash, witnessPath, lockWitness ? 'verify' : 'dashboard')
}

function checkAnchors(db: DatabaseSync, file: string, seq: number, hash: string, witnessPath: string,
  mode: 'dashboard' | 'verify' | 'publish') {
  const { head, latest, hasMetadata } = scanStatuses(db, seq, hash)
  const anchor = readAnchor(path.join(path.dirname(file), 'head.json'))
  const { witness, external } = mode !== 'dashboard'
    ? withAnchorLock(witnessPath, deadline => readWitnessPair(witnessPath, deadline))
    : readWitnessPair(witnessPath)
  const legacyHead = anchor && !('statusSeq' in anchor || 'statusHash' in anchor)
  if (anchor && !validKeyCommitment(anchor)) throw new JournalDivergedError('invalid head event_keys commitment', seq)
  const { committed, digest } = verifyEventKeys(db, seq)
  if (committed) head.eventKeysSha256 = digest
  // Only unmarked v1 databases may lack a baseline. Never treat a cleared chain as a migration.
  const legacy = !head.statusSeq && (!anchor || legacyHead) && !external &&
    (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get() ||
      !db.prepare("SELECT 1 FROM meta WHERE key='status_chain'").get())
  checkWitness(external, head, committed || (!legacy && (seq > 0 || head.statusSeq > 0)))
  if (!anchor && (seq || head.statusSeq)) throw new JournalDivergedError('chain head anchor (journal/head.json) is missing')
  // A2-20: only a writer republishing both anchors may repair an exact two-field
  // predecessor. The current witness must already match both chains and the
  // verified DB commitment. This never permits a new baseline for a committed DB.
  const lagging = !!(anchor && legacyHead && Object.keys(anchor).length === 2 && laggingHead(db, anchor, seq))
  if (anchor?.eventKeysSha256 !== head.eventKeysSha256 && !(lagging && mode === 'publish'))
    throw new JournalDivergedError('event_keys commitment mismatch', seq)
  if (anchor) {
    if (!lagging && (anchor.seq !== seq || anchor.hash !== hash)) throw new JournalDivergedError(undefined, seq)
    if (!lagging && !(legacyHead && !head.statusSeq) &&
        (anchor.statusSeq !== head.statusSeq || anchor.statusHash !== head.statusHash))
      throw new JournalDivergedError('status chain head mismatch', head.statusSeq)
  }
  for (const r of db.prepare('SELECT * FROM runs').iterate()) {
    const last = latest.get(String(r.run_id))
    if (!STATUSES.includes(r.status as RunStatus) || (!legacy && last?.status !== r.status))
      throw new JournalDivergedError('runs.status mismatch with status_events', head.statusSeq)
    if (!legacy && hasMetadata && last?.metadata !== runMetadata(toRun(r)))
      throw new JournalDivergedError('runs metadata mismatch with status_events', head.statusSeq)
    latest.delete(String(r.run_id))
  }
  if (latest.size) throw new JournalDivergedError('status_events references missing run', head.statusSeq)
  return { head, legacy, hasMetadata, lagging, keyBaseline: committed ? null : digest,
    headMatched: !!anchor, hasWitness: !!witness, anchored: !!external }
}

export class RunJournal {
  readonly file: string
  readonly installationId: string
  /** Chain head written outside the database after every append: detects tail truncation and rollback of runs.sqlite. */
  readonly headFile: string
  readonly witnessPath: string
  private db: DatabaseSync
  constructor(stateDir: string, installationId: string, opts: { witnessPath?: string } = {}) {
    this.installationId = installationId
    const dir = path.join(stateDir, 'journal')
    this.file = path.join(dir, 'runs.sqlite')
    this.headFile = path.join(dir, 'head.json')
    this.witnessPath = path.resolve(opts.witnessPath ?? path.join(stateDir, 'witness.json'))
    try {
      const st = fs.lstatSync(dir, { throwIfNoEntry: false })
      if (st && (!st.isDirectory() || st.isSymbolicLink())) throw new Error('journal directory is not a regular directory')
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
      fs.accessSync(dir, fs.constants.W_OK)
      const fresh = !fs.lstatSync(this.file, { throwIfNoEntry: false })?.size
      this.db = new DatabaseSync(this.file)
      this.db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = DELETE;')
      // Never silently recreate a dropped mapping on an established journal.
      if (fresh) this.db.exec(`CREATE TABLE IF NOT EXISTS event_keys (run_id TEXT NOT NULL, idem_key TEXT NOT NULL,
        event_id TEXT NOT NULL, PRIMARY KEY (run_id, idem_key))`)
      this.db.exec(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, project_mode TEXT NOT NULL, exec_mode TEXT NOT NULL, via TEXT NOT NULL,
          source_id TEXT, base_sha TEXT NOT NULL, flow_version TEXT NOT NULL, rules_hash TEXT, status TEXT NOT NULL, current_stage TEXT,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL, result_ref TEXT, t3_run_id TEXT);
        CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, run_id TEXT NOT NULL, run_seq INTEGER NOT NULL,
          project_id TEXT NOT NULL, stage TEXT NOT NULL, outcome TEXT NOT NULL, ts TEXT NOT NULL, duration_ms INTEGER, flow_version TEXT NOT NULL, rules_hash TEXT,
          metrics TEXT NOT NULL, code TEXT, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, UNIQUE(run_id, run_seq));
        CREATE TABLE IF NOT EXISTS status_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, prev_status TEXT,
          status TEXT NOT NULL, ts TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, meta_json TEXT);`)
      const v = this.db.prepare("SELECT value FROM meta WHERE key='schema'").get() as { value: string } | undefined
      if (v && Number(v.value) !== RUN_JOURNAL_SCHEMA) throw new Error(`unknown run journal schema ${v.value}`)
      if (fresh && !v && !regularFile(this.headFile)) {
        // Defer initialization to the first verified mutation if the external
        // state cannot be inspected. Opening a damaged journal must not bless it.
        let empty = false
        try { empty = !hasRunJournalWitness(this.witnessPath) } catch { /* verify() reports unsafe anchors */ }
        if (empty) this.db.prepare(`INSERT OR IGNORE INTO meta SELECT * FROM (VALUES ('schema', ?), ('status_chain', '1'))
          WHERE NOT EXISTS (SELECT 1 FROM runs) AND NOT EXISTS (SELECT 1 FROM events)
          AND NOT EXISTS (SELECT 1 FROM status_events)`).run(String(RUN_JOURNAL_SCHEMA))
      }
    } catch (e) {
      throw new JournalUnavailableError(`run journal unavailable: ${e instanceof Error ? e.message.replace(stateDir, '<state>') : String(e)}`)
    }
  }
  close(): void { try { this.db.close() } catch { /* already closed */ } }

  private tx<T>(fn: (head: JournalHead) => T): T {
    return withAnchorLock(this.headFile, () => {
      this.db.exec('BEGIN IMMEDIATE')
      try {
        const { head, legacy, hasMetadata, hasWitness, anchored, lagging, keyBaseline } = this.checkSnapshot('publish')
        const previous = { ...head }
        this.db.prepare("INSERT OR IGNORE INTO meta VALUES ('schema', ?)").run(String(RUN_JOURNAL_SCHEMA))
        if (keyBaseline !== null) {
          this.db.exec(`CREATE TABLE journal_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO meta VALUES ('event_keys_committed', '1')`)
          this.db.prepare("INSERT INTO journal_meta VALUES ('event_keys_sha256', ?)").run(keyBaseline)
          head.eventKeysSha256 = keyBaseline
        }
        if (!hasMetadata) this.db.exec('ALTER TABLE status_events ADD COLUMN meta_json TEXT')
        if (legacy || !hasMetadata) {
          // Baseline previously uncommitted fields once, in the first verified write.
          for (const r of this.db.prepare('SELECT * FROM runs ORDER BY run_id').iterate())
            this.appendStatus(head, toRun(r), legacy ? null : r.status as RunStatus, String(r.updated_at))
          if (legacy) this.db.exec("INSERT INTO meta VALUES ('status_chain', '1')")
        }
        const result = fn(head)
        if (anchored && !lagging && head.seq === previous.seq && head.statusSeq === previous.statusSeq &&
            head.eventKeysSha256 === previous.eventKeysSha256) this.db.exec('COMMIT')
        else {
          // Let the executor advance while we scan the chains or invoke beforeInsert.
          // Lock just the final read/merge, and re-check its journal anchor before committing.
          withAnchorLock(this.witnessPath, deadline => {
            const { witness, fallback, external } = readWitnessPair(this.witnessPath, deadline)
            if ((hasWitness && !witness) || (anchored && !external)) throw new JournalDivergedError('witness missing during publication')
            checkWitness(external, previous)
            const standalone = runWitnessPath(this.witnessPath)
            if (witness && fallback) {
              if (!witness.runJournalHead) atomicJson(this.witnessPath, { ...witness, runJournalHead: fallback }, deadline)
              retryWindows(() => fs.unlinkSync(standalone), deadline)
            }
            const runJournalHead: ExternalHead = { ...head, statusChainEnforced: true }
            this.db.exec('COMMIT')
            if (witness) atomicJson(this.witnessPath, { ...witness, runJournalHead }, deadline)
            else atomicJson(standalone, runJournalHead, deadline)
            atomicJson(this.headFile, head, deadline)
          })
        }
        return result
      } catch (e) {
        if (this.db.isTransaction) this.db.exec('ROLLBACK')
        throw e
      }
    })
  }

  private appendStatus(head: JournalHead, run: RunRow, prevStatus: RunStatus | null, ts: string): void {
    const { runId, status } = run
    const metaJson = runMetadata(run)
    const seq = head.statusSeq + 1
    const digest = entryHash(head.statusHash, { seq, runId, prevStatus, status, ts, metaJson })
    this.db.prepare(`INSERT INTO status_events (seq, run_id, prev_status, status, ts, prev_hash, entry_hash, meta_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(seq, runId, prevStatus, status, ts, head.statusHash, digest, metaJson)
    head.statusSeq = seq; head.statusHash = digest
  }

  createRun(r: Omit<RunRow, 'status' | 'currentStage' | 'createdAt' | 'updatedAt' | 'resultRef' | 't3RunId'> & { t3RunId?: string | null }): RunRow {
    if (!ID_RE.test(r.runId) || !ID_RE.test(r.projectId)) throw new Error('invalid run or project id')
    const now = new Date().toISOString()
    this.tx(head => {
      this.db.prepare(`INSERT INTO runs (run_id, project_id, project_mode, exec_mode, via, source_id, base_sha, flow_version, rules_hash, status, current_stage, created_at, updated_at, result_ref, t3_run_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', NULL, ?, ?, NULL, ?)`).run(r.runId, r.projectId, r.projectMode, r.execMode, r.via, r.sourceId, r.baseSha, r.flowVersion, r.rulesHash, now, now, r.t3RunId ?? null)
      this.appendStatus(head, this.getRun(r.runId)!, null, now)
    })
    return this.getRun(r.runId)!
  }

  setRun(runId: string, patch: Partial<Pick<RunRow, 'status' | 'currentStage' | 'resultRef' | 'sourceId' | 't3RunId'>>): void {
    patch = { ...patch }
    const cols: string[] = [], vals: (string | null)[] = []
    const map: Record<string, string> = { status: 'status', currentStage: 'current_stage', resultRef: 'result_ref', sourceId: 'source_id', t3RunId: 't3_run_id' }
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) continue
      if (!Object.hasOwn(map, k)) throw new Error('invalid run field')
      cols.push(`${map[k]} = ?`); vals.push(v)
    }
    const now = new Date().toISOString()
    cols.push('updated_at = ?'); vals.push(now)
    this.tx(head => {
      if (patch.status !== undefined && !STATUSES.includes(patch.status)) throw new Error('invalid run status')
      const run = this.getRun(runId)
      if (!run) throw new Error('unknown run')
      this.db.prepare(`UPDATE runs SET ${cols.join(', ')} WHERE run_id = ?`).run(...vals, runId)
      if (patch.status !== undefined || (patch.sourceId !== undefined && patch.sourceId !== run.sourceId) ||
          (patch.t3RunId !== undefined && patch.t3RunId !== run.t3RunId))
        this.appendStatus(head, this.getRun(runId)!, run.status, now)
    })
  }

  /**
   * Appends one event. With an idempotencyKey a replayed append (same run and key) returns the stored
   * event instead of adding a second one; without it every call is a new event.
   */
  append(e: { runId: string; stage: string; outcome: Outcome; durationMs?: number | null; metrics?: Record<string, unknown>; code?: string | null; ts?: string; idempotencyKey?: string }): EventRow {
    return this.appendWithReplay(e).event
  }

  appendWithReplay(e: Parameters<RunJournal['append']>[0], beforeInsert?: () => void): { event: EventRow; replay: boolean } {
    if (!STAGE_RE.test(e.stage)) throw new Error('invalid stage name')
    if (e.idempotencyKey !== undefined && !/^[A-Za-z0-9._:-]{1,128}$/.test(e.idempotencyKey)) throw new Error('invalid idempotency key')
    if (e.code != null && !CODE_RE.test(e.code)) throw new Error('invalid event code')
    const metrics = cleanMetrics(e.metrics, e.stage, e.code)
    // The generic scanner treats any JSON key containing "token" as a
    // credential. Scan these two validated counters separately, retaining
    // every unrelated key and value in the standard credential check.
    const {tokensIn, tokensOut, ...other} = metrics
    const counts = [tokensIn, tokensOut].filter(value => value !== undefined)
    if (counts.some(v => v !== 'unknown' && !(typeof v === 'number' && Number.isSafeInteger(v) && v >= 0)))
      throw Error('Invalid usage counter')
    if (scanForSecrets(canonicalJson({ stage: e.stage, code: e.code ?? null, metrics:other, counts })).length) throw new Error('event rejected: secret-like content')
    return this.tx(head => {
      const run = this.db.prepare('SELECT * FROM runs WHERE run_id = ?').get(e.runId) as Record<string, any> | undefined
      if (!run) throw new Error('unknown run')
      if (e.idempotencyKey) {
        const k = this.db.prepare('SELECT event_id FROM event_keys WHERE run_id = ? AND idem_key = ?').get(e.runId, e.idempotencyKey) as { event_id: string } | undefined
        if (k) {
          const row = this.db.prepare('SELECT * FROM events WHERE event_id = ? AND run_id = ?').get(k.event_id, e.runId)
          if (!row) throw new JournalDivergedError('event referenced by idempotency key is missing')
          return { event: toEvent(row), replay: true }
        }
      }
      beforeInsert?.()
      const runSeq = Number((this.db.prepare('SELECT COALESCE(MAX(run_seq), 0) AS m FROM events WHERE run_id = ?').get(e.runId) as { m: number }).m) + 1
      const prev = head.hash
      const body = {
        eventId: stableEventId(this.installationId, e.runId, runSeq), runId: e.runId, runSeq, projectId: String(run.project_id), stage: e.stage, outcome: e.outcome,
        ts: e.ts ?? new Date().toISOString(), durationMs: e.durationMs ?? null, flowVersion: String(run.flow_version), rulesHash: run.rules_hash ?? null, metrics, code: e.code ?? null,
      }
      const hash = entryHash(prev, body)
      this.db.prepare(`INSERT INTO events (event_id, run_id, run_seq, project_id, stage, outcome, ts, duration_ms, flow_version, rules_hash, metrics, code, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(body.eventId, body.runId, runSeq, body.projectId, body.stage, body.outcome, body.ts, body.durationMs, body.flowVersion, body.rulesHash, JSON.stringify(metrics), body.code, prev, hash)
      this.db.prepare('UPDATE runs SET current_stage = ?, updated_at = ? WHERE run_id = ?').run(e.stage, body.ts, e.runId)
      const seq = Number((this.db.prepare('SELECT last_insert_rowid() AS id').get() as { id: number }).id)
      head.seq = seq; head.hash = hash
      if (e.idempotencyKey) {
        this.db.prepare('INSERT INTO event_keys (run_id, idem_key, event_id) VALUES (?, ?, ?)').run(e.runId, e.idempotencyKey, body.eventId)
        head.eventKeysSha256 = eventKeysDigest(this.db, seq)
        this.db.prepare("UPDATE journal_meta SET value=? WHERE key='event_keys_sha256'").run(head.eventKeysSha256)
      }
      return { event: { seq, ...body, prevHash: prev, entryHash: hash } as EventRow, replay: false }
    })
  }

  /** On an authenticated restore, baseline legacy statuses before publishing the staged state. */
  anchorRestoredSnapshot(): string {
    return this.tx(head => head.hash)
  }

  getRun(runId: string): RunRow | null {
    const r = this.db.prepare('SELECT * FROM runs WHERE run_id = ?').get(runId) as Record<string, any> | undefined
    return r ? toRun(r) : null
  }
  listRuns(opts: { projectId?: string; limit?: number } = {}): RunRow[] {
    const rows = (opts.projectId
      ? this.db.prepare('SELECT * FROM runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?').all(opts.projectId, opts.limit ?? 50)
      : this.db.prepare('SELECT * FROM runs ORDER BY created_at DESC LIMIT ?').all(opts.limit ?? 50)) as Record<string, any>[]
    return rows.map(toRun)
  }
  activeRuns(): RunRow[] { return (this.db.prepare(`SELECT * FROM runs WHERE status NOT IN ('completed','failed','blocked','canceled') ORDER BY created_at`).all() as Record<string, any>[]).map(toRun) }
  events(opts: { runId?: string; afterSeq?: number; limit?: number } = {}): EventRow[] {
    const rows = (opts.runId
      ? this.db.prepare('SELECT * FROM events WHERE run_id = ? AND seq > ? ORDER BY seq LIMIT ?').all(opts.runId, opts.afterSeq ?? 0, opts.limit ?? 10000)
      : this.db.prepare('SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?').all(opts.afterSeq ?? 0, opts.limit ?? 10000)) as Record<string, any>[]
    return rows.map(toEvent)
  }
  statusEvents(opts: { runId?: string; afterSeq?: number; limit?: number } = {}): StatusEventRow[] {
    const rows = opts.runId
      ? this.db.prepare('SELECT * FROM status_events WHERE run_id = ? AND seq > ? ORDER BY seq LIMIT ?').all(opts.runId, opts.afterSeq ?? 0, opts.limit ?? 10000)
      : this.db.prepare('SELECT * FROM status_events WHERE seq > ? ORDER BY seq LIMIT ?').all(opts.afterSeq ?? 0, opts.limit ?? 10000)
    return rows.map(toStatusEvent)
  }
  private checkSnapshot(mode: 'verify' | 'publish' = 'verify') {
    try {
      const { count, seq, hash } = scanEvents(this.db)
      return { count, ...checkAnchors(this.db, this.file, seq, hash, this.witnessPath, mode) }
    } catch (err) {
      if (err instanceof JournalDivergedError) throw err
      throw new JournalDivergedError('unreadable journal or anchor')
    }
  }
  /** Preserve the event-only count and digest used by telemetry and encrypted backups. */
  verify(): { ok: true; count: number; head: string } | { ok: false; seq: number; reason: string } {
    try {
      return withAnchorLock(this.headFile, () => {
        this.db.exec('BEGIN')
        try {
          const { count, head } = this.checkSnapshot()
          return { ok: true as const, count, head: head.hash }
        } finally { if (this.db.isTransaction) this.db.exec('ROLLBACK') }
      })
    } catch (err) {
      if (err instanceof JournalDivergedError) return { ok: false, seq: err.seq, reason: err.reason }
      throw err
    }
  }
  stats(projectId?: string): { runs: number; byStatus: Record<string, number>; events: number; failures: number; totalDurationMs: number; knownCostUsd: number; unknownCostEvents: number } {
    const runs = this.listRuns({ projectId, limit: 1_000_000 })
    const byStatus: Record<string, number> = {}
    for (const r of runs) byStatus[r.status] = (byStatus[r.status] ?? 0) + 1
    const evs = this.events({ limit: Number.MAX_SAFE_INTEGER }).filter(e => !projectId || e.projectId === projectId)
    let totalDurationMs = 0, knownCostUsd = 0, unknownCostEvents = 0, failures = 0
    for (const e of evs) {
      if (typeof e.durationMs === 'number') totalDurationMs += e.durationMs
      if (e.outcome === 'failed') failures++
      if (e.metrics.costUsd === 'unknown') unknownCostEvents++
      else if (typeof e.metrics.costUsd === 'number') knownCostUsd += e.metrics.costUsd
    }
    return { runs: runs.length, byStatus, events: evs.length, failures, totalDurationMs, knownCostUsd, unknownCostEvents }
  }
}

function toRun(r: Record<string, any>): RunRow {
  return { runId: r.run_id, projectId: r.project_id, projectMode: r.project_mode, execMode: r.exec_mode, via: r.via, sourceId: r.source_id ?? null, baseSha: r.base_sha, flowVersion: r.flow_version, rulesHash: r.rules_hash ?? null, status: r.status, currentStage: r.current_stage ?? null, createdAt: r.created_at, updatedAt: r.updated_at, resultRef: r.result_ref ?? null, t3RunId: r.t3_run_id ?? null }
}
function toEvent(r: Record<string, any>): EventRow {
  return { seq: Number(r.seq), eventId: r.event_id, runId: r.run_id, runSeq: Number(r.run_seq), projectId: r.project_id, stage: r.stage, outcome: r.outcome, ts: r.ts, durationMs: r.duration_ms === null ? null : Number(r.duration_ms), flowVersion: r.flow_version, rulesHash: r.rules_hash ?? null, metrics: JSON.parse(r.metrics), code: r.code ?? null, prevHash: r.prev_hash, entryHash: r.entry_hash }
}

/** Sanitized summary of a run for local display (never sent anywhere). */
export function sanitizeForDisplay<T>(v: T): T { return redactStructured(v) }
