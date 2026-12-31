import { dirname } from 'node:path'
import { closeSync, lstatSync, openSync, readFileSync, unlinkSync } from 'node:fs'
import * as http from 'node:http'
import * as https from 'node:https'
import { backup, DatabaseSync } from 'node:sqlite'
import { parseArgs } from 'node:util'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { TelemetryError, validateEvent, type TelemetryEvent } from '../telemetry/event-schema.ts'
import { openDatabase, privateDir, transaction } from '../telemetry/storage.ts'
import type { Ack } from '../telemetry/transport.ts'
import { buildReceiverDashboardSnapshot, queryReceiverEventsPage, receiverStats } from './dashboard-data.ts'

export type ProjectCredentials = Record<string, string | string[]>
export type ReceiverOptions = {
  dbPath: string; projects: ProjectCredentials; clock?: () => number; host?: string; port?: number
  maxBodyBytes?: number; tls?: https.ServerOptions
}

function rejectRequest(status: number): never { throw new TelemetryError('TELEMETRY_REQUEST_REJECTED', status) }

function body(req: http.IncomingMessage, limit: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let bytes = 0
    const tooLarge = () => reject(new TelemetryError('TELEMETRY_BODY_TOO_LARGE', 413))
    if (Number(req.headers['content-length']) > limit) { req.resume(); tooLarge(); return }
    req.on('error', reject)
    req.on('data', (buf: Buffer) => {
      bytes += buf.length
      if (bytes > limit) tooLarge()
      else chunks.push(buf)
    })
    req.on('end', () => {
      if (bytes > limit) return
      try { resolve(JSON.parse(Buffer.concat(chunks).toString())) }
      catch { reject(new TelemetryError('TELEMETRY_INVALID_JSON', 400)) }
    })
  })
}

function store(db: DatabaseSync, events: TelemetryEvent[], now: number): Ack[] {
  const find = db.prepare('SELECT project_id, hash FROM events WHERE event_id=?')
  const insert = db.prepare('INSERT INTO events(event_id, project_id, hash, payload, received_at) VALUES (?,?,?,?,?)')
  const conflict = db.prepare('INSERT OR IGNORE INTO conflicts(event_id, project_id, hash) VALUES (?,?,?)')
  return transaction(db, () => events.map((event): Ack => {
    const { eventId, projectId } = event
    const payload = canonicalJson(event)
    const hash = sha256Hex(payload)
    const prev = find.get(eventId)
    if (!prev) {
      insert.run(eventId, projectId, hash, payload, now)
      return { eventId, hash, status: 'stored' }
    }
    if (prev.project_id !== projectId) rejectRequest(403)
    if (prev.hash === hash) return { eventId, hash, status: 'duplicate' }
    conflict.run(eventId, projectId, hash)
    return { eventId, hash, status: 'conflict' }
  }))
}

function pageNumber(value: string | null, min: number, max = Number.MAX_SAFE_INTEGER) {
  if (value === null) return undefined
  const n = Number(value)
  if (!/^(0|[1-9]\d*)$/.test(value) || !Number.isSafeInteger(n) || n < min || n > max) rejectRequest(400)
  return n
}

function credentials(projects: ProjectCredentials) {
  const invalid = () => new TelemetryError('TELEMETRY_INVALID_CONFIG')
  if (!projects || typeof projects !== 'object' || Array.isArray(projects)) throw invalid()
  const owners = new Map<string, string>()
  for (const [id, value] of Object.entries(projects)) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(id)) throw invalid()
    for (const hash of Array.isArray(value) ? value : [value]) {
      if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/i.test(hash) || owners.has(hash.toLowerCase())) throw invalid()
      owners.set(hash.toLowerCase(), id)
    }
  }
  return owners
}

export async function startReceiver(options: ReceiverOptions) {
  const { dbPath, projects, port = 0, tls, maxBodyBytes = 256 * 1024, clock = Date.now } = options
  const host = !options.host || options.host === 'localhost' ? '127.0.0.1' : options.host
  if (!tls && host !== '127.0.0.1' && host !== '::1') throw new TelemetryError('TELEMETRY_INSECURE_TRANSPORT')
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) throw new TelemetryError('TELEMETRY_INVALID_CONFIG')
  let owners = credentials(projects)
  const db = openDatabase(dbPath)
  async function handle(req: http.IncomingMessage): Promise<unknown> {
    const token = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(req.headers.authorization ?? '')?.[1]
    const owner = token && owners.get(sha256Hex(token))
    if (!token || !owner) rejectRequest(403)
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (req.method === 'POST' && url.pathname === '/v1/events') {
      const data = await body(req, maxBodyBytes) as { events?: unknown }
      if (!Array.isArray(data?.events) || Object.keys(data).length !== 1 || !data.events.length || data.events.length > 256) rejectRequest(400)
      const events = data.events.map(validateEvent)
      // Credentials may be revoked while a client streams the body.
      if (owners.get(sha256Hex(token)) !== owner || events.some(e => e.projectId !== owner)) rejectRequest(403)
      if (canonicalJson(events).includes(token)) rejectRequest(400)
      return { acks: store(db, events, clock()) }
    }
    if (req.method !== 'GET') rejectRequest(404)
    const q = url.searchParams
    if (url.pathname === '/v1/projects') {
      if (q.has('projectId') && q.get('projectId') !== owner) rejectRequest(403)
      if (q.size > Number(q.has('projectId'))) rejectRequest(400)
      return { projects: [owner] }
    }
    if (q.get('projectId') !== owner) rejectRequest(403)
    if (url.pathname === '/v1/stats') return receiverStats(db, owner, q.get('installationAlias'))
    if (url.pathname === '/v1/events' || url.pathname === '/v1/dashboard') {
      const allowed = ['projectId', 'installationAlias']
      if (url.pathname === '/v1/events') allowed.push('runId', 'stage', 'outcome', 'limit', 'offset')
      for (const key of q.keys()) if (!allowed.includes(key) || q.getAll(key).length !== 1) rejectRequest(400)
      const installationAlias = q.get('installationAlias')
      if (url.pathname === '/v1/dashboard') return buildReceiverDashboardSnapshot(db, owner, { installationAlias, clock })
      return queryReceiverEventsPage(db, owner, {
        installationAlias, runId: q.get('runId'), stage: q.get('stage'), outcome: q.get('outcome'),
        limit: pageNumber(q.get('limit'), 1, 200), offset: pageNumber(q.get('offset'), 0),
      })
    }
    const id = /^\/v1\/events\/(evt-[a-f0-9]{32})$/.exec(url.pathname)?.[1]
    if (!id) rejectRequest(404)
    const row = db.prepare('SELECT payload FROM events WHERE project_id=? AND event_id=?').get(owner, id)
    if (!row) rejectRequest(404)
    return JSON.parse(String(row.payload))
  }

  const listener: http.RequestListener = (req, res) => {
    res.setHeader('content-type', 'application/json')
    res.setHeader('cache-control', 'no-store')
    handle(req).then(result => res.end(JSON.stringify(result)), err => {
      res.statusCode = err instanceof TelemetryError ? err.status ?? 400 : 500
      res.end('{}')
    })
  }
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS events (
      event_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, hash TEXT NOT NULL, payload TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS events_project ON events(project_id);
      CREATE TABLE IF NOT EXISTS conflicts (
        event_id TEXT NOT NULL, project_id TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(event_id,hash));`)
    transaction(db, () => {
      if (!db.prepare("SELECT 1 FROM pragma_table_info('events') WHERE name='received_at'").get()) {
        db.exec('ALTER TABLE events ADD COLUMN received_at INTEGER')
        // The old test receiver did not record receipt time. Do not extend its retention on upgrade.
        db.prepare("UPDATE events SET received_at=min(?,coalesce(unixepoch(json_extract(payload,'$.ts'))*1000,0))").run(clock())
      }
      db.exec('CREATE INDEX IF NOT EXISTS events_received ON events(received_at)')
    })
    function prune() {
      const cutoff = clock() - 30 * 86_400_000
      transaction(db, () => {
        db.prepare('DELETE FROM conflicts WHERE event_id IN (SELECT event_id FROM events WHERE received_at<?)').run(cutoff)
        db.prepare('DELETE FROM events WHERE received_at<?').run(cutoff)
      })
    }
    prune()
    const server = tls ? https.createServer(tls, listener) : http.createServer(listener)
    server.requestTimeout = 30_000
    server.headersTimeout = 10_000
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, host, () => { server.off('error', reject); resolve() })
    })
    const cleanup = setInterval(() => {
      try { prune() } catch { console.error('TELEMETRY_RETENTION_FAILED') }
    }, 3600_000).unref()
    const addr = server.address() as { port: number }
    return {
      url: (tls ? 'https://' : 'http://') + (host.includes(':') ? '[' + host + ']' : host) + ':' + addr.port,
      replaceCredentials(projects: ProjectCredentials) { owners = credentials(projects) },
      async close() {
        clearInterval(cleanup)
        await new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections?.() })
        if (db.isOpen) db.close()
      },
    }
  } catch (err) { db.close(); throw err }
}

// Both operations write to a new private path. A restore check never touches a live database.
export async function copyReceiverDatabase(source: string, target: string) {
  const st = lstatSync(source)
  if (!st.isFile() || st.nlink !== 1) throw new TelemetryError('TELEMETRY_UNSAFE_STATE')
  privateDir(dirname(target))
  closeSync(openSync(target, 'wx', 0o600))
  try {
    const db = new DatabaseSync(source, { readOnly: true })
    try {
      db.exec('PRAGMA busy_timeout=5000')
      await backup(db, target)
    } finally { db.close() }
    const copy = new DatabaseSync(target, { readOnly: true })
    try {
      const bad = () => new TelemetryError('TELEMETRY_INVALID_SNAPSHOT')
      if (copy.prepare('PRAGMA integrity_check').get()?.integrity_check !== 'ok') throw bad()
      let events = 0
      for (const row of copy.prepare('SELECT event_id, project_id, hash, payload, received_at FROM events').iterate()) {
        const event = validateEvent(JSON.parse(String(row.payload)))
        if (row.event_id !== event.eventId || row.project_id !== event.projectId ||
            row.hash !== sha256Hex(canonicalJson(event)) || !Number.isSafeInteger(row.received_at)) throw bad()
        events++
      }
      if (copy.prepare('SELECT 1 FROM conflicts c LEFT JOIN events e USING(event_id,project_id) WHERE e.event_id IS NULL LIMIT 1').get()) throw bad()
      return { events, conflicts: Number(copy.prepare('SELECT count(*) AS n FROM conflicts').get()!.n) }
    } finally { copy.close() }
  } catch (err) {
    unlinkSync(target)
    throw err
  }
}

if (import.meta.main) {
  try {
    const { values } = parseArgs({ options: {
      db: { type: 'string' }, tokens: { type: 'string' }, port: { type: 'string' }, backup: { type: 'string' },
      'restore-check': { type: 'string' }, out: { type: 'string' },
    } })
    if (values.backup || values['restore-check']) {
      const source = values['restore-check'] ?? values.db
      const target = values.backup ?? values.out
      if (!source || !target || !!values.backup === !!values['restore-check'] || Object.keys(values).length !== 2) throw new Error()
      const result = await copyReceiverDatabase(source, target)
      console.log(JSON.stringify({ ok: true, operation: values.backup ? 'backup' : 'restore-check', ...result }))
    } else {
      if (!values.db || !values.tokens || values.out) throw new Error()
      const credentialsFile = values.tokens
      const loadCredentials = () => JSON.parse(readFileSync(credentialsFile, 'utf8'))
      const projects = loadCredentials()
      const receiver = await startReceiver({ dbPath: values.db, projects, port: Number(values.port ?? 0) })
      console.log(receiver.url)
      process.on('SIGHUP', () => {
        try { receiver.replaceCredentials(loadCredentials()) }
        catch {
          receiver.replaceCredentials({})
          console.error('TELEMETRY_INVALID_CONFIG: access suspended until a valid reload')
        }
      })
      const shutdown = () => { void receiver.close() }
      process.once('SIGINT', shutdown)
      process.once('SIGTERM', shutdown)
    }
  } catch {
    console.error('Receiver operation failed. Use --db <file> --tokens <project-hashes.json> [--port N], --db <file> --backup <new-file> or --restore-check <backup> --out <new-file>.')
    process.exitCode = 1
  }
}
