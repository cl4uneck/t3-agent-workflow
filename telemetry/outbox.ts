import * as fs from 'node:fs'
import * as path from 'node:path'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import type { RunJournal } from '../engine/run-journal.ts'
import { projectEvent, TelemetryError, validateEvent, type TelemetryEvent } from './event-schema.ts'
import { openDatabase, privateDir, privateFile, transaction } from './storage.ts'
import type { Ack, Transport } from './transport.ts'

export type ConsentScope = { hash: string; afterSeq: number; rulesHash: string; repositoryHash: string }
export type Projects = Record<string, { mode: 'team' | 'solo'; projectId?: string; consent?: ConsentScope }>

// A run belongs to the agreement under which it started. Later events of older runs
// must not enter a new queue, even when the project ID and the rules are unchanged.
export function eligibleRun(journal: RunJournal, runId: string, projectId: string, consent?: ConsentScope): boolean {
  if (journal.getRun(runId)?.projectMode !== 'team') return false
  if (!consent) return true
  const first = journal.events({ runId, limit: 1 })[0]
  return !!first && first.seq > consent.afterSeq && first.projectId === projectId && first.stage === 'preflight' &&
    first.rulesHash === consent.rulesHash && first.metrics.repositoryHash === consent.repositoryHash
}

// '#' is outside the project ID alphabet. Legacy unscoped rows stay local.
function scopeKey(id: string, hash?: string) { return hash ? id + '#' + hash : id }

export type OutboxOptions = {
  projects?: Projects; maxQueueSize?: number; batchSize?: number; clock?: () => number; random?: () => number
}
export type Delivery = { attempted: number; delivered: number; conflicts: number; pending: number }
export type QueueEntry = {
  eventId: string; hash: string; status: 'pending' | 'delivered' | 'conflict'; attempts: number; nextAttemptAt: number | null
}
const FULL = 'TELEMETRY_QUEUE_FULL'

function openQueue(file: string): DatabaseSync {
  let db: DatabaseSync | undefined
  try {
    db = openDatabase(file)
    if (db.prepare('PRAGMA quick_check').get()?.quick_check !== 'ok') throw new TelemetryError('TELEMETRY_CORRUPT')
    return db
  } catch (err) {
    db?.close()
    // Quarantine only proven corruption, never a busy, read-only or full database.
    const code = (err as NodeJS.ErrnoException & { errcode?: number }).errcode
    if (!(err instanceof TelemetryError && err.code === 'TELEMETRY_CORRUPT') &&
      (code === undefined || ![11, 26].includes(code & 255))) throw err
    const backup = file + '.corrupt-' + randomUUID()
    fs.renameSync(file, backup)
    if (fs.existsSync(file + '-journal')) fs.renameSync(file + '-journal', backup + '-journal')
    return openDatabase(file)
  }
}

function isTeam(projects: Projects, id: string): boolean {
  return Object.hasOwn(projects, id) && projects[id]?.mode === 'team' &&
    (projects[id].projectId === undefined || projects[id].projectId === id)
}

export class TelemetryOutbox {
  readonly file: string
  private db: DatabaseSync
  private keyFile: string
  private projects: Projects
  private limit: number
  private batchSize: number
  private clock: () => number
  private random: () => number

  constructor(stateDir: string, options: OutboxOptions = {}) {
    this.projects = options.projects ?? {}
    this.limit = options.maxQueueSize ?? 10_000
    this.batchSize = options.batchSize ?? 50
    this.clock = options.clock ?? Date.now
    this.random = options.random ?? Math.random
    if (![this.limit, this.batchSize].every(v => Number.isSafeInteger(v) && v > 0) || this.batchSize > 256)
      throw new TelemetryError('TELEMETRY_INVALID_CONFIG')
    this.file = path.join(stateDir, 'telemetry', 'outbox.sqlite')
    this.keyFile = path.join(stateDir, 'keys', 'telemetry-alias.key')
    this.db = openQueue(this.file)
    try {
      this.db.exec(`CREATE TABLE IF NOT EXISTS sync (
          project_id TEXT PRIMARY KEY, cursor INTEGER NOT NULL DEFAULT 0, error TEXT);
        CREATE TABLE IF NOT EXISTS queue (
          event_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, hash TEXT NOT NULL, payload TEXT,
          status TEXT NOT NULL DEFAULT 'pending', enqueued_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          next_attempt_at INTEGER DEFAULT 0, delivered_at INTEGER);
        CREATE INDEX IF NOT EXISTS due ON queue(project_id, status, next_attempt_at);`)
      transaction(this.db, () => {
        if (!this.db.prepare("SELECT 1 FROM pragma_table_info('queue') WHERE name='last_error'").get())
          this.db.exec('ALTER TABLE queue ADD COLUMN last_error TEXT')
      })
    } catch (err) { this.db.close(); throw err }
  }

  close(): void { if (this.db.isOpen) this.db.close() }

  private scope(id: string) { return scopeKey(id, this.projects[id]?.consent?.hash) }

  private aliasKey(): Buffer {
    privateDir(path.dirname(this.keyFile))
    if (!fs.existsSync(this.keyFile)) {
      try { fs.writeFileSync(this.keyFile, randomBytes(32), { flag: 'wx', mode: 0o600, flush: true }) }
      catch (err) { if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err }
    }
    privateFile(this.keyFile)
    const key = fs.readFileSync(this.keyFile)
    if (key.length !== 32) throw new TelemetryError('TELEMETRY_INVALID_ALIAS_KEY')
    return key
  }

  installationAlias(installationId: string, projectId: string): string {
    return 'alias-' + createHmac('sha256', this.aliasKey()).update(installationId + '\n' + this.scope(projectId)).digest('hex').slice(0, 32)
  }

  private available(projectId: string): number {
    const count = this.db.prepare("SELECT count(*) AS n FROM queue WHERE project_id=? AND status='pending'").get(this.scope(projectId))!
    return this.limit - Number(count.n)
  }

  private insert(event: TelemetryEvent, now: number, available: number): 'added' | 'exists' | 'full' {
    const { projectId, eventId } = event
    const consent = this.projects[projectId]?.consent
    if (consent && event.rulesHash !== consent.rulesHash) throw new TelemetryError('TELEMETRY_NOT_AGREED')
    const payload = canonicalJson(event), hash = sha256Hex(payload)
    const prev = this.db.prepare('SELECT hash FROM queue WHERE event_id=?').get(eventId)
    if (prev) {
      if (prev.hash !== hash) throw new TelemetryError('TELEMETRY_ID_CONFLICT')
      return 'exists'
    }
    if (available <= 0) return 'full'
    this.db.prepare('INSERT INTO queue(event_id,project_id,hash,payload,enqueued_at) VALUES (?,?,?,?,?)').run(eventId, this.scope(projectId), hash, payload, now)
    return 'added'
  }

  enqueue(event: TelemetryEvent, projects: Projects = this.projects): boolean {
    this.projects = projects
    if (!isTeam(projects, event.projectId)) throw new TelemetryError('TELEMETRY_SOLO_FORBIDDEN')
    const result = transaction(this.db, () => {
      const status = this.insert(validateEvent(event), this.clock(), this.available(event.projectId))
      if (status === 'full') this.db.prepare(`INSERT INTO sync(project_id,error) VALUES (?,?)
        ON CONFLICT(project_id) DO UPDATE SET error=excluded.error`).run(this.scope(event.projectId), FULL)
      return status
    })
    if (result === 'full') throw new TelemetryError(FULL)
    return result === 'added'
  }

  enqueueFromJournal(journal: RunJournal, scope: { projects: Projects; projectId?: string }): number {
    const result = this.ingestFromJournal(journal, scope)
    if (result.overflow) throw new TelemetryError(FULL)
    return result.enqueued
  }

  /** Report partial progress so a flush can make room and retry from the committed cursor. */
  ingestFromJournal(journal: RunJournal, { projects, projectId }: { projects: Projects; projectId?: string }) {
    this.projects = projects
    const ids = projectId === undefined ? Object.keys(projects).filter(id => isTeam(projects, id)) : [projectId]
    if (!ids.length || ids.some(id => !isTeam(projects, id))) throw new TelemetryError('TELEMETRY_SOLO_FORBIDDEN')
    let added = 0, full = false
    for (const id of ids) {
      const key = this.scope(id)
      const consent = projects[id].consent
      const runs = new Map<string, boolean>()
      const installationAlias = this.installationAlias(journal.installationId, id)
      const aliasKey = this.aliasKey()
      const now = this.clock()
      // Cursor and rows commit together. On overflow stop BEFORE the unqueued event.
      // If this DB is lost, both reset and the server deduplicates the replay.
      let more = true
      while (more) more = transaction(this.db, () => {
        this.db.prepare('INSERT OR IGNORE INTO sync(project_id) VALUES (?)').run(key)
        let cursor = Math.max(consent?.afterSeq ?? 0, Number(this.db.prepare('SELECT cursor FROM sync WHERE project_id=?').get(key)!.cursor))
        const rows = journal.events({ afterSeq: cursor, limit: 500 })
        let available = this.available(id)
        let blocked = false
        for (const row of rows) {
          const candidate = row.projectId === id && (!consent || row.rulesHash === consent.rulesHash)
          if (candidate && !runs.has(row.runId)) runs.set(row.runId, eligibleRun(journal, row.runId, id, consent))
          if (candidate && runs.get(row.runId)) {
            const result = this.insert(projectEvent(row, { installationAlias, aliasKey }), now, available)
            if (result === 'full') { blocked = full = true; break }
            if (result === 'added') { added++; available-- }
          }
          cursor = row.seq
        }
        this.db.prepare('UPDATE sync SET cursor=?,error=? WHERE project_id=?').run(cursor, blocked ? FULL : null, key)
        return !blocked && rows.length === 500
      })
    }
    return { enqueued: added, overflow: full }
  }

  entry(eventId: string): QueueEntry | undefined {
    return this.db.prepare(`SELECT event_id AS eventId, hash, status, attempts, next_attempt_at AS nextAttemptAt
      FROM queue WHERE event_id=?`).get(eventId) as QueueEntry | undefined
  }

  pendingProbe(projectId: string): TelemetryEvent | undefined {
    const row = this.db.prepare(`SELECT payload FROM queue WHERE project_id=? AND status='pending'
      AND json_extract(payload,'$.stage')='doctor-probe' ORDER BY rowid LIMIT 1`).get(this.scope(projectId))
    return row && validateEvent(JSON.parse(String(row.payload)))
  }

  async deliverOnce(transport: Pick<Transport, 'post'>, now = this.clock(), scope: { projectId?: string; eventId?: string } = {}): Promise<Delivery> {
    const ids = Object.keys(this.projects).filter(id => isTeam(this.projects, id) && (scope.projectId === undefined || id === scope.projectId))
    const rows = transaction(this.db, () => {
      const first = this.db.prepare(`SELECT project_id FROM queue WHERE status='pending' AND next_attempt_at<=?
        AND project_id IN (SELECT value FROM json_each(?)) AND (? IS NULL OR event_id=?) ORDER BY next_attempt_at,rowid LIMIT 1`)
        .get(now, JSON.stringify(ids.map(id => this.scope(id))), scope.eventId ?? null, scope.eventId ?? null)
      if (!first) return []
      const batch = this.db.prepare(`SELECT event_id,hash,payload,attempts FROM queue
        WHERE project_id=? AND status='pending' AND next_attempt_at<=? AND (? IS NULL OR event_id=?)
        ORDER BY next_attempt_at,rowid LIMIT ?`).all(first.project_id, now, scope.eventId ?? null, scope.eventId ?? null, this.batchSize)
      // Reserve before I/O so a crash or a lost response leaves a durable retry.
      const reserve = this.db.prepare('UPDATE queue SET attempts=attempts+1,next_attempt_at=? WHERE event_id=?')
      return batch.map(row => {
        const event = validateEvent(JSON.parse(String(row.payload)))
        if (event.eventId !== row.event_id || this.scope(event.projectId) !== first.project_id || sha256Hex(canonicalJson(event)) !== row.hash)
          throw new TelemetryError('TELEMETRY_CORRUPT')
        const delay = Math.min(1_800_000, 1000 * 2 ** Math.min(11, Number(row.attempts)))
        reserve.run(now + Math.round(delay * (1 + this.random() * 0.5)), event.eventId)
        return { event, id: event.eventId, hash: row.hash }
      })
    })
    const result = { attempted: rows.length, delivered: 0, conflicts: 0, pending: rows.length }
    if (!rows.length) return result
    let acks: Ack[] = []
    let error = 'TELEMETRY_INVALID_ACK'
    try {
      const response = await transport.post(rows.map(row => row.event))
      if (Array.isArray(response)) acks = response
    } catch (e) {
      // Keep only fixed classifications. A transport error can contain tokens or arbitrary text.
      error = e instanceof TelemetryError && [401, 403].includes(e.status ?? 0) ? 'TELEMETRY_ACCESS_DENIED'
        : e instanceof TelemetryError && e.code === 'TELEMETRY_TIMEOUT' ? 'TELEMETRY_TIMEOUT' : 'TELEMETRY_UNAVAILABLE'
    }
    return transaction(this.db, () => {
      const failed = this.db.prepare("UPDATE queue SET last_error=? WHERE event_id=? AND status='pending'")
      const save = this.db.prepare(`UPDATE queue SET status=?,payload=NULL,delivered_at=?,next_attempt_at=NULL,last_error=NULL
        WHERE event_id=? AND hash=? AND status='pending'`)
      for (const { id, hash } of rows) {
        const matches = acks.filter(a => a?.eventId === id)
        const status = matches.length === 1 && matches[0].hash === hash ? matches[0].status : null
        if (status !== 'stored' && status !== 'duplicate' && status !== 'conflict') {
          failed.run(error, id)
          continue
        }
        const conflict = status === 'conflict'
        if (!save.run(conflict ? 'conflict' : 'delivered', conflict ? null : now, id, hash).changes) continue
        if (conflict) result.conflicts++
        else result.delivered++
        result.pending--
      }
      return result
    })
  }

  expiredIds(projectId: string, retentionDays: number) {
    const cutoff = this.clock() - retentionDays * 86_400_000
    const rows = this.db.prepare('SELECT event_id FROM queue WHERE project_id=? AND delivered_at<?').all(this.scope(projectId), cutoff)
    return new Set(rows.map(row => String(row.event_id)))
  }

  stats(projectId?: string, now = this.clock(), consentHash?: string) {
    const id = projectId === undefined ? null : scopeKey(projectId, consentHash ?? this.projects[projectId]?.consent?.hash)
    const row = this.db.prepare(`SELECT count(*) FILTER (WHERE status='pending') AS queued,
      count(*) FILTER (WHERE status='delivered') AS delivered, count(*) FILTER (WHERE status='conflict') AS conflicts,
      min(enqueued_at) FILTER (WHERE status='pending') AS oldest, max(delivered_at) AS lastDeliveredAt,
      min(next_attempt_at) AS nextAttemptAt, sum(max(attempts-1, 0)) AS retries,
      max(last_error) FILTER (WHERE status='pending') AS lastError FROM queue WHERE (? IS NULL OR project_id=?)`).get(id, id)!
    const overflow = !!this.db.prepare('SELECT 1 FROM sync WHERE error=? AND (? IS NULL OR project_id=?)').get(FULL, id, id)
    const age = (ts: unknown) => ts === null ? null : Math.max(0, now - Number(ts))
    return {
      queued: Number(row.queued), delivered: Number(row.delivered), conflicts: Number(row.conflicts), overflow,
      lastError: row.lastError as string | null, retries: Number(row.retries),
      errorCode: overflow ? FULL : null, oldestPendingAgeMs: age(row.oldest), lastDeliveredAt: row.lastDeliveredAt as number | null,
      lastDeliveryAgeMs: age(row.lastDeliveredAt), nextAttemptAt: row.nextAttemptAt as number | null,
    }
  }
}
