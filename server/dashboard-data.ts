import { closeSync, lstatSync, openSync, readSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import * as http from 'node:http'
import * as https from 'node:https'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { GENESIS, JournalDivergedError, verifyRunJournalAnchors } from '../engine/run-journal.ts'
import { scanForSecrets } from '../engine/sanitize.ts'
import { ESCALATION_KINDS, ESCALATION_MODES, ESCALATION_TRIGGERS } from '../engine/model-escalation.ts'
import { ROLES } from '../shared/team-schema.ts'
import { MODELS, PROVIDERS } from '../telemetry/catalog.ts'
import { TelemetryError, type TelemetryEvent } from '../telemetry/event-schema.ts'
import type { ReceiverStats } from '../telemetry/transport.ts'

export type DashboardMode = 'team' | 'solo'
const counters = ['calls', 'tokensIn', 'tokensOut', 'costUsd', 'checks', 'warnings', 'retries'] as const
const labels: Record<'provider' | 'model' | 'escalationRole' | 'escalationMode' | 'escalationTrigger' |
  'escalationKind' | 'usageSource', readonly string[]> = {
  provider: PROVIDERS, model: MODELS, escalationRole: ROLES, escalationMode: ESCALATION_MODES,
  escalationTrigger: ['primary', ...ESCALATION_TRIGGERS], escalationKind: ESCALATION_KINDS,
  usageSource: ['unverified_coordinate'],
}
export type DashboardEventItem = {
  eventId: string; projectId: string; runId: string; eventSeq: number; stage: string; outcome: string
  ts: string; durationMs: number | null; flowVersion: string; rulesHash: string | null; code: string | null
  installationAlias?: string
  metrics: Partial<Record<typeof counters[number], number | 'unknown'> & Record<keyof typeof labels, string>>
}
export type DashboardRunSummary = {
  runId: string; projectId: string; installationAlias?: string; status?: string; projectMode?: string; execMode?: string; baseSha?: string
  firstTs: string; lastTs: string; eventCount: number; failures: number; totalDurationMs: number
  lastStage: string; lastOutcome: string; stages: string[]; escalations: number; knownCostUsd: number; unknownCostEvents: number
}
export type DashboardStageSummary = {
  stage: string; count: number; failures: number; totalDurationMs: number; avgDurationMs: number | null
}
export type DashboardEscalationSummary = {
  total: number; decisions: number; blocked: number; byCode: Record<string, number>; byRole: Record<string, number>
  byTrigger: Record<string, number>; byMode: Record<string, number>; recent: DashboardEventItem[]
}
export type DashboardUsageRow = {
  provider: string; model: string; verification: 'verified' | 'unverified' | 'unknown'; events: number; calls: number; tokensIn: number
  unknownCallsEvents: number; unknownInputEvents: number; unknownOutputEvents: number; unknownRetriesEvents: number
  tokensOut: number; retries: number; knownCostUsd: number; unknownCostEvents: number
}
export type DashboardConflictItem = { eventId: string; hash: string }
export type SoloJournalIntegrity = {
  ok: boolean; verifiedEvents: number; headMatched: boolean; headHash: string | null; reason: string | null
}
export type DashboardSnapshot = {
  schemaVersion: 1; mode: DashboardMode; readOnly: true; generatedAt: string; projectId: string; availableProjects: string[]
  stats: ReceiverStats & { avgRunDurationMs: number | null; escalations: number }
  runs: DashboardRunSummary[]; stages: DashboardStageSummary[]; escalations: DashboardEscalationSummary
  usage: DashboardUsageRow[]; recentEvents: DashboardEventItem[]; recentConflicts: DashboardConflictItem[]
  integrity?: SoloJournalIntegrity
}
export type DashboardEventsPage = {
  projectId: string; total: number; limit: number; offset: number; events: DashboardEventItem[]
}
type Limits = { maxRuns?: number; maxRecentEvents?: number }
type AggregateOptions = Limits & { runCount?: number; conflicts?: DashboardConflictItem[]; availableProjects?: string[]; generatedAt?: string }
type Query = { installationAlias?: string | null; runId?: string | null; stage?: string | null; outcome?: string | null; limit?: number; offset?: number }

const id = /^[A-Za-z0-9_.:-]{1,128}$/
const stageName = /^[a-z][a-z0-9-]{0,63}$/
const outcomeName = /^(started|ok|failed|blocked|waiting|skipped|decided)$/
function safe(s: unknown, pattern = id): s is string {
  return typeof s === 'string' && pattern.test(s) &&
    !/(?:TEST_SECRET_MARKER_|github_pat_|gh[pousr]_|(?:^|[^a-z0-9])sk-(?:proj-|ant-)?[a-z0-9_-]{16,}|GOCSPX-|AIza[\w-]{32,}|ya29\.|eyJ[\w-]+\.eyJ|(?:AKIA|ASIA)[0-9A-Z]{16})/i.test(s) &&
    !scanForSecrets(s).length
}
function invalid(): never { throw new TelemetryError('TELEMETRY_INVALID_RESPONSE') }
function validateQuery(projectId: string, query: Query) {
  const { installationAlias, runId, stage, outcome, limit = 100, offset = 0 } = query
  if (!safe(projectId) || (installationAlias != null && (!safe(installationAlias) || /^inst-/i.test(installationAlias))) ||
      (runId != null && !safe(runId)) || (stage != null && !safe(stage, stageName)) || (outcome != null && !safe(outcome, outcomeName)) ||
      !Number.isSafeInteger(limit) || limit < 1 || !Number.isSafeInteger(offset) || offset < 0)
    throw new TelemetryError('TELEMETRY_REQUEST_REJECTED', 400)
  return { limit: Math.min(limit, 200), offset }
}

// Select values explicitly even for a damaged local journal or an older receiver.
function project(e: DashboardEventItem | TelemetryEvent, projectId: string): DashboardEventItem {
  const { eventId, runId, eventSeq, stage, outcome, ts, durationMs, flowVersion, rulesHash, code, installationAlias } = e
  if (e.projectId !== projectId || !safe(eventId) || !safe(runId) || !Number.isSafeInteger(eventSeq) ||
      !safe(stage, stageName) || !safe(outcome, outcomeName) || (installationAlias !== undefined && !safe(installationAlias))) invalid()
  const metrics: DashboardEventItem['metrics'] = {}
  const source: Record<string, unknown> = e.metrics ?? {}
  for (const key of counters) {
    const v = source[key]
    if (v === 'unknown' || (typeof v === 'number' && v >= 0 && (key === 'costUsd' ? Number.isFinite(v) : Number.isSafeInteger(v)))) metrics[key] = v
  }
  for (const key of Object.keys(labels) as (keyof typeof labels)[]) {
    const v = source[key]
    if (typeof v === 'string' && labels[key].includes(v)) metrics[key] = v
  }
  return {
    eventId, projectId, runId, eventSeq, stage, outcome, metrics,
    ...(installationAlias === undefined ? {} : { installationAlias }),
    ts: safe(ts, /^\d{4}-\d\d-\d\dT[\d:.+-]+Z?$/) ? ts : '',
    durationMs: durationMs !== null && Number.isFinite(durationMs) ? durationMs : null,
    flowVersion: safe(flowVersion, /^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$/) ? flowVersion : 'unknown',
    rulesHash: safe(rulesHash, /^[a-f0-9]{64}$/) ? rulesHash : null,
    code: safe(code, /^[A-Za-z0-9_.:-]{1,96}$/) ? code : null,
  }
}

function increment(group: Record<string, number>, label = 'unknown') {
  group[label] = (group[label] ?? 0) + 1
}
function addCost(row: Pick<ReceiverStats, 'knownCostUsd' | 'unknownCostEvents'>, cost: number | 'unknown' | undefined) {
  if (cost === 'unknown') row.unknownCostEvents++
  else if (typeof cost === 'number') row.knownCostUsd += cost
}
function newRun(projectId: string, runId: string, ts: string): DashboardRunSummary {
  return { projectId, runId, firstTs: ts, lastTs: ts, eventCount: 0, failures: 0, totalDurationMs: 0,
    lastStage: '', lastOutcome: '', stages: [], escalations: 0, knownCostUsd: 0, unknownCostEvents: 0 }
}

const performed = new Set(['ESCALATION_MODEL_FAILURE', 'ESCALATION_RETRY_AFTER_FINDINGS', 'ESCALATION_TEST_FAILURE', 'ESCALATION_HIGH_RISK'])
const blocked = new Set(['ESCALATION_MANUAL_REQUIRED', 'ESCALATION_BUDGET_EXCEEDED', 'ESCALATION_TRIGGER_DISABLED',
  'NO_ESCALATION_MODEL', 'REVIEWER_NOT_INDEPENDENT'])
const unknownFields = {
  calls: 'unknownCallsEvents', tokensIn: 'unknownInputEvents', tokensOut: 'unknownOutputEvents', retries: 'unknownRetriesEvents',
} as const
const teamKey = (alias: string | undefined, runId: string) => JSON.stringify([alias, runId])

// Stream oldest first. SQLite preselects visible runs by the timestamp of their highest sequence.
function aggregate(mode: DashboardMode, projectId: string, events: Iterable<DashboardEventItem>, opts: AggregateOptions,
  receiver?: ReceiverStats, selected?: Map<string, DashboardRunSummary>): DashboardSnapshot {
  const { maxRuns = 100, maxRecentEvents = 100 } = opts
  const runs = selected ?? new Map<string, DashboardRunSummary>()
  const recentEvents: DashboardEventItem[] = []
  function remember(list: DashboardEventItem[], event: DashboardEventItem) {
    if (maxRecentEvents <= 0) return
    if (list.length === maxRecentEvents) list.shift()
    list.push(event)
  }
  const stages = new Map<string, DashboardStageSummary>(), usage = new Map<string, DashboardUsageRow>()
  const durations = new Map<string, number>(), lastSeq = new Map<string, number>()
  const escalations: DashboardEscalationSummary = { total: 0, decisions: 0, blocked: 0, byCode: Object.create(null), byRole: Object.create(null),
    byTrigger: Object.create(null), byMode: Object.create(null), recent: [] }
  const totals = { count: 0, conflicts: 0, probes: 0, runs: 0, totalDurationMs: 0, failures: 0, knownCostUsd: 0, unknownCostEvents: 0 }
  for (const e of events) {
    totals.count++
    remember(recentEvents, e)
    if (e.stage === 'doctor-probe') { totals.probes++; continue }
    const m = e.metrics
    const key = mode === 'solo' ? e.runId : teamKey(e.installationAlias, e.runId)
    const run = runs.get(key) ?? (selected ? undefined : newRun(projectId, e.runId, e.ts))
    if (run) {
      if (e.installationAlias) run.installationAlias = e.installationAlias
      runs.set(key, run)
      if (!run.eventCount || Date.parse(e.ts) < Date.parse(run.firstTs)) run.firstTs = e.ts
      if (e.eventSeq > (lastSeq.get(key) ?? -1)) {
        run.lastTs = e.ts; run.lastStage = e.stage; run.lastOutcome = e.outcome; lastSeq.set(key, e.eventSeq)
      }
      run.eventCount++
      if (!run.stages.includes(e.stage)) run.stages.push(e.stage)
      addCost(run, m.costUsd)
    }
    const stage = stages.get(e.stage) ?? { stage: e.stage, count: 0, failures: 0, totalDurationMs: 0, avgDurationMs: null }
    stages.set(e.stage, stage)
    stage.count++
    if (e.durationMs !== null) durations.set(e.stage, (durations.get(e.stage) ?? 0) + 1)
    for (const row of [run, stage, totals]) {
      if (!row) continue
      if (e.outcome === 'failed') row.failures++
      row.totalDurationMs += e.durationMs ?? 0
    }
    addCost(totals, m.costUsd)
    if (e.stage === 'model-escalation') {
      escalations.decisions++
      if (performed.has(e.code ?? '')) {
        if (run) run.escalations++
        escalations.total++
      } else if (blocked.has(e.code ?? '')) escalations.blocked++
      increment(escalations.byCode, e.code ?? 'unknown')
      increment(escalations.byRole, m.escalationRole)
      increment(escalations.byTrigger, m.escalationTrigger)
      increment(escalations.byMode, m.escalationMode)
      remember(escalations.recent, e)
    }
    if ([m.calls, m.tokensIn, m.tokensOut, m.costUsd, m.retries].every(v => v === undefined)) continue
    const provider = m.provider ?? 'unknown', model = m.model ?? 'unknown'
    const verification = mode === 'team' ? 'unknown' : m.usageSource === 'unverified_coordinate' ? 'unverified' : 'verified'
    const group = JSON.stringify([provider, model, verification])
    const row: DashboardUsageRow = usage.get(group) ?? { provider, model, verification, events: 0, calls: 0, tokensIn: 0, tokensOut: 0,
      retries: 0, knownCostUsd: 0, unknownCostEvents: 0, unknownCallsEvents: 0, unknownInputEvents: 0, unknownOutputEvents: 0, unknownRetriesEvents: 0 }
    row.events++
    for (const k of ['calls', 'tokensIn', 'tokensOut', 'retries'] as const) {
      const value = m[k]
      if (typeof value === 'number') row[k] += value
      else if (value === 'unknown' || k === 'tokensIn' || k === 'tokensOut') row[unknownFields[k]]++
    }
    addCost(row, m.costUsd ?? 'unknown')
    usage.set(group, row)
  }
  for (const s of stages.values()) {
    const n = durations.get(s.stage)
    if (n) s.avgDurationMs = s.totalDurationMs / n
  }
  totals.runs = opts.runCount ?? runs.size
  escalations.recent.reverse()
  const stats = receiver ?? totals
  const recentConflicts = (opts.conflicts ?? []).slice(0, maxRecentEvents).map(({ eventId, hash }) => {
    if (!safe(eventId) || !safe(hash, /^[a-f0-9]{64}$/)) invalid()
    return { eventId, hash }
  })
  return {
    schemaVersion: 1, mode, readOnly: true, generatedAt: opts.generatedAt ?? new Date().toISOString(), projectId,
    availableProjects: (opts.availableProjects ?? [projectId]).filter(p => safe(p)),
    stats: { ...stats, avgRunDurationMs: stats.runs ? stats.totalDurationMs / stats.runs : null, escalations: escalations.total },
    runs: [...runs.values()].sort((a, b) => Date.parse(b.lastTs) - Date.parse(a.lastTs)).slice(0, maxRuns),
    stages: [...stages.values()], usage: [...usage.values()], escalations, recentEvents: recentEvents.reverse(), recentConflicts,
  }
}

export function aggregateTeamEvents(projectId: string, stats: ReceiverStats, events: TelemetryEvent[], opts: AggregateOptions = {}): DashboardSnapshot {
  validateQuery(projectId, {})
  const items = events.filter(e => e.projectId === projectId).map(e => project(e, projectId)).sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts))
  return aggregate('team', projectId, items, opts, checkedStats(stats))
}

export function receiverStats(db: DatabaseSync, projectId: string, alias: string | null): ReceiverStats {
  // Probes count towards delivery, but do not represent runs in the execution journal.
  return db.prepare(`WITH scoped AS (
    SELECT event_id, payload, json_extract(payload,'$.stage')='doctor-probe' AS probe,
      json_extract(payload,'$.metrics.costUsd') AS cost
    FROM events WHERE project_id=? AND (? IS NULL OR json_extract(payload,'$.installationAlias')=?)
  ) SELECT count(*) AS count,
    (SELECT count(*) FROM conflicts JOIN scoped USING(event_id) WHERE conflicts.project_id=?) AS conflicts,
    count(*) FILTER (WHERE probe) AS probes,
    count(DISTINCT json_extract(payload,'$.installationAlias','$.runId')) FILTER (WHERE NOT probe) AS runs,
    total(json_extract(payload,'$.durationMs')) FILTER (WHERE NOT probe) AS totalDurationMs,
    count(*) FILTER (WHERE NOT probe AND json_extract(payload,'$.outcome')='failed') AS failures,
    total(cost) FILTER (WHERE NOT probe AND typeof(cost) IN ('integer','real')) AS knownCostUsd,
    count(*) FILTER (WHERE NOT probe AND cost='unknown') AS unknownCostEvents FROM scoped`).get(projectId, alias, alias, projectId) as ReceiverStats
}

function scope(projectId: string, query: Query) {
  const clauses = ['e.project_id=?'], params = [projectId]
  for (const k of ['installationAlias', 'runId', 'stage', 'outcome'] as const) {
    const value = query[k]
    if (value == null) continue
    clauses.push(`json_extract(e.payload,'$.${k}')=?`)
    params.push(value)
  }
  return { where: clauses.join(' AND '), params }
}
function receiverEvents(db: DatabaseSync, projectId: string, query: Query, limit: number, offset: number) {
  const { where, params } = scope(projectId, query)
  return db.prepare(`SELECT e.payload FROM events e WHERE ${where} ORDER BY e.received_at DESC, e.rowid DESC LIMIT ? OFFSET ?`)
    .all(...params, limit, offset).map(row => project(JSON.parse(String(row.payload)), projectId))
}

export function queryReceiverEventsPage(db: DatabaseSync, projectId: string, query: Query = {}): DashboardEventsPage {
  const { limit, offset } = validateQuery(projectId, query)
  const { where, params } = scope(projectId, query)
  const total = Number(db.prepare(`SELECT count(*) AS n FROM events e WHERE ${where}`).get(...params)!.n)
  return { projectId, total, limit, offset, events: receiverEvents(db, projectId, query, limit, offset) }
}

function snapshotLimits({ maxRuns = 100, maxRecentEvents = 100 }: Limits) {
  if (!Number.isSafeInteger(maxRuns) || maxRuns < 0 || !Number.isSafeInteger(maxRecentEvents) || maxRecentEvents < 0)
    throw new TelemetryError('TELEMETRY_REQUEST_REJECTED', 400)
  return { maxRuns, maxRecentEvents }
}

export function buildReceiverDashboardSnapshot(db: DatabaseSync, projectId: string,
  opts: Limits & { installationAlias?: string | null; clock?: () => number } = {}): DashboardSnapshot {
  const { installationAlias = null, clock = Date.now } = opts
  const { maxRuns, maxRecentEvents } = snapshotLimits(opts)
  const query = { installationAlias }
  validateQuery(projectId, query)
  const { where, params } = scope(projectId, query)
  const conflicts = Array.from(db.prepare(`SELECT c.event_id AS eventId, c.hash FROM conflicts c
    JOIN events e USING(project_id,event_id) WHERE ${where} ORDER BY c.rowid DESC LIMIT ?`).iterate(...params, maxRecentEvents)) as DashboardConflictItem[]
  const runs = new Map<string, DashboardRunSummary>()
  // SQLite takes bare columns from the row that supplied the single MAX().
  const latest = db.prepare(`SELECT json_extract(payload,'$.installationAlias') AS alias,
    json_extract(payload,'$.runId') AS runId, json_extract(payload,'$.ts') AS ts,
    max(json_extract(payload,'$.eventSeq')) FROM events e WHERE ${where}
    AND json_extract(payload,'$.stage') <> 'doctor-probe' GROUP BY alias, runId ORDER BY julianday(ts) DESC LIMIT ?`)
  for (const r of latest.iterate(...params, maxRuns)) {
    const runId = String(r.runId)
    runs.set(teamKey(r.alias == null ? undefined : String(r.alias), runId), newRun(projectId, runId, ''))
  }
  function* history() {
    const stmt = db.prepare(`SELECT payload FROM events e WHERE ${where} ORDER BY received_at, e.rowid`)
    for (const row of stmt.iterate(...params)) yield project(JSON.parse(String(row.payload)), projectId)
  }
  return aggregate('team', projectId, history(),
    { maxRecentEvents, maxRuns, conflicts, generatedAt: new Date(clock()).toISOString() }, receiverStats(db, projectId, installationAlias), runs)
}

function unsafe(): never { throw new TelemetryError('TELEMETRY_UNSAFE_STATE') }
function journalPath(input: string) {
  if (!input || /^(:memory:|file:|[\\/]{2})/i.test(input) || input.includes('\0')) unsafe()
  const file = resolve(input)
  for (let dir = dirname(file); ; dir = dirname(dir)) {
    const st = lstatSync(dir)
    if (st.isSymbolicLink() || !st.isDirectory()) unsafe()
    if (dirname(dir) === dir) break
  }
  const st = lstatSync(file)
  if (!st.isFile() || st.nlink !== 1) unsafe()
  // RunJournal uses DELETE. Opening a WAL file even read-only can create shared-memory sidecars.
  const fd = openSync(file, 'r')
  try {
    const header = Buffer.alloc(20)
    if (readSync(fd, header, 0, 20, 0) !== 20 || header[18] !== 1 || header[19] !== 1) unsafe()
  } finally { closeSync(fd) }
  return file
}

function* journalEvents(db: DatabaseSync, file: string, projectId: string, integrity: SoloJournalIntegrity, witnessPath?: string) {
  let prev = GENESIS, verifiedEvents = 0, seq = 0, reason: string | null = null
  for (const r of db.prepare(`SELECT seq, event_id, run_id, run_seq, project_id, stage, outcome, ts, duration_ms,
      flow_version, rules_hash, metrics, code, prev_hash, entry_hash FROM events ORDER BY seq`).iterate()) {
    if (!reason && (Number(r.seq) <= seq || r.prev_hash !== prev)) reason = 'prev_hash mismatch'
    let metrics
    try { metrics = JSON.parse(String(r.metrics)) } catch { reason ??= 'entry_hash mismatch'; metrics = {} }
    const body = {
      eventId: String(r.event_id), runId: String(r.run_id), runSeq: Number(r.run_seq), projectId: String(r.project_id),
      stage: String(r.stage), outcome: String(r.outcome), ts: String(r.ts), durationMs: r.duration_ms === null ? null : Number(r.duration_ms),
      flowVersion: String(r.flow_version), rulesHash: r.rules_hash as string | null, metrics, code: r.code as string | null,
    }
    if (!reason) {
      if (sha256Hex(prev + '\n' + canonicalJson(body)) !== r.entry_hash) reason = 'entry_hash mismatch'
      else { prev = String(r.entry_hash); seq = Number(r.seq); verifiedEvents++ }
    }
    if (body.projectId === projectId) {
      try { yield project({ ...body, eventSeq: body.runSeq }, projectId) }
      catch (err) { if (!reason) throw err } // Skip malformed rows, preserving the first integrity failure.
    }
  }
  let headMatched = false
  if (!reason) {
    // DELETE mode pins this snapshot against a later COMMIT. A publisher
    // that already committed can still finish both renames. Never open locks.
    for (let attempt = 0; ; attempt++) {
      try {
        headMatched = verifyRunJournalAnchors(db, file, seq, prev, witnessPath).headMatched
        break
      } catch (err) {
        if (attempt === 4) {
          reason = err instanceof JournalDivergedError ? err.reason : 'unreadable journal or anchor'
          break
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15)
      }
    }
  }
  Object.assign(integrity, { ok: !reason, verifiedEvents, headMatched, headHash: prev, reason })
}

type SoloOptions = Limits & Omit<Query, 'installationAlias'> & { projectId?: string; selectedProject?: string; witnessPath?: string }
export function readSoloDashboardSnapshot(journalFile: string, opts: SoloOptions = {}):
  { snapshot: DashboardSnapshot & { integrity: SoloJournalIntegrity }; eventsPage: DashboardEventsPage } {
  try {
    const file = journalPath(journalFile)
    const db = new DatabaseSync(file, { readOnly: true })
    try {
      db.exec('PRAGMA busy_timeout = 250; BEGIN')
      const projects = db.prepare('SELECT project_id FROM runs UNION SELECT project_id FROM events ORDER BY project_id')
      const availableProjects = opts.projectId !== undefined ? [opts.projectId]
        : Array.from(projects.iterate(), r => String(r.project_id)).filter(p => safe(p))
      const projectId = opts.projectId ?? opts.selectedProject ?? availableProjects[0] ?? 'all'
      const { limit, offset } = validateQuery(projectId, opts)
      const runs = new Map<string, DashboardRunSummary>()
      const { maxRuns, maxRecentEvents } = snapshotLimits(opts)
      let runCount = 0
      // Keep empty journal runs, but omit those whose only activity is a probe.
      const latest = db.prepare(`SELECT r.run_id, r.status, r.project_mode, r.exec_mode, r.base_sha, r.created_at, r.updated_at,
          coalesce(e.ts, r.updated_at) AS last_ts, max(e.run_seq), count(*) OVER () AS run_count
        FROM runs r LEFT JOIN events e ON e.run_id=r.run_id AND e.project_id=r.project_id AND e.seq>0
        WHERE r.project_id=? AND (e.stage IS NULL OR e.stage <> 'doctor-probe')
        GROUP BY r.run_id ORDER BY julianday(last_ts) DESC LIMIT ?`)
      for (const r of latest.iterate(projectId, Math.max(1, maxRuns))) {
        runCount = Number(r.run_count)
        if (!maxRuns || !safe(r.run_id)) continue
        const run = newRun(projectId, r.run_id, safe(r.created_at, /^[\dT:.+-]+Z$/) ? r.created_at : '')
        if (safe(r.updated_at, /^[\dT:.+-]+Z$/)) run.lastTs = r.updated_at
        if (safe(r.status, /^[a-z_]{1,32}$/)) run.status = r.status
        if (safe(r.project_mode, /^[a-z_-]{1,32}$/)) run.projectMode = r.project_mode
        if (safe(r.exec_mode, /^[a-z_-]{1,32}$/)) run.execMode = r.exec_mode
        if (safe(r.base_sha, /^[a-f0-9]{7,64}$/i)) run.baseSha = r.base_sha
        runs.set(run.runId, run)
      }
      const integrity: SoloJournalIntegrity = { ok: false, verifiedEvents: 0, headMatched: false, headHash: null, reason: null }
      const eventsPage: DashboardEventsPage = { projectId, total: 0, limit, offset, events: [] }
      const filters = ['project_id=?', 'seq>0'], params = [projectId]
      for (const key of ['runId', 'stage', 'outcome'] as const) {
        const value = opts[key]
        if (value == null) continue
        filters.push((key === 'runId' ? 'run_id' : key) + '=?')
        params.push(value)
      }
      // The hash chain runs forward, while page offsets count from the newest event.
      const count = db.prepare('SELECT count(*) AS n FROM events WHERE ' + filters.join(' AND ')).get(...params)!
      const end = Number(count.n) - offset
      function* history() {
        for (const e of journalEvents(db, file, projectId, integrity, opts.witnessPath)) {
          if ((!opts.runId || e.runId === opts.runId) && (!opts.stage || e.stage === opts.stage) && (!opts.outcome || e.outcome === opts.outcome)) {
            const index = eventsPage.total++
            if (index >= end - limit && index < end) eventsPage.events.push(e)
          }
          yield e
        }
      }
      const snapshot = aggregate('solo', projectId, history(), { availableProjects, maxRuns, maxRecentEvents, runCount }, undefined, runs)
      eventsPage.events.reverse()
      return { snapshot: { ...snapshot, integrity }, eventsPage }
    } finally { db.close() }
  } catch (err) {
    if (err instanceof TelemetryError) throw err
    throw new TelemetryError('DASHBOARD_JOURNAL_UNAVAILABLE')
  }
}

type Remote = {
  receiverUrl: string; token: string; projectId: string; installationAlias?: string
  limit?: number; timeoutMs?: number; tls?: { ca?: string }
}
type RemoteEvents = Remote & { runId?: string; stage?: string; outcome?: string; offset?: number }
function checkedStats(input: ReceiverStats): ReceiverStats {
  const stats = { count: 0, conflicts: 0, probes: 0, runs: 0, totalDurationMs: 0, failures: 0, knownCostUsd: 0, unknownCostEvents: 0 }
  for (const key of Object.keys(stats) as (keyof ReceiverStats)[]) {
    const v = input?.[key]
    if (v < 0 || !(key === 'knownCostUsd' ? Number.isFinite(v) : Number.isSafeInteger(v))) invalid()
    stats[key] = v
  }
  return stats
}

function get(opts: Remote, route: string, query: URLSearchParams): Promise<unknown> {
  const { token, timeoutMs = 5000 } = opts
  const insecure = () => new TelemetryError('TELEMETRY_INSECURE_TRANSPORT')
  let url: URL
  try { url = new URL(opts.receiverUrl) } catch { throw insecure() }
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1'
  if (url.username || url.password || url.search || url.hash || typeof token !== 'string' || !/^[A-Za-z0-9._~+/-]+=*$/.test(token) ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)))) throw insecure()
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647) throw new TelemetryError('TELEMETRY_TIMEOUT_INVALID')
  const client = url.protocol === 'https:' ? https : http
  url.pathname = url.pathname.replace(/\/$/, '') + '/v1/' + route
  url.search = query.toString()
  return new Promise((resolve, reject) => {
    const fail = () => reject(new TelemetryError('TELEMETRY_NETWORK_ERROR'))
    try {
      const options: https.RequestOptions = { agent: false, rejectUnauthorized: true, ca: opts.tls?.ca, headers: { authorization: 'Bearer ' + token } }
      const req = client.get(url, options, res => {
        res.on('error', fail)
        if (res.statusCode !== 200) {
          reject(new TelemetryError('TELEMETRY_HTTP_ERROR', res.statusCode))
          res.destroy()
          return
        }
        const chunks: Buffer[] = []
        let size = 0
        res.on('data', (chunk: Buffer) => {
          size += chunk.length
          if (size > 4 * 1024 * 1024) { fail(); res.destroy(); return }
          chunks.push(chunk)
        })
        res.on('end', () => {
          try { resolve(JSON.parse(Buffer.concat(chunks).toString())) }
          catch { reject(new TelemetryError('TELEMETRY_INVALID_RESPONSE')) }
        })
      })
      const timer = setTimeout(() => { reject(new TelemetryError('TELEMETRY_TIMEOUT')); req.destroy() }, timeoutMs)
      req.on('close', () => clearTimeout(timer))
      req.on('error', fail)
    } catch { fail() }
  })
}

function remoteQuery(opts: Remote) {
  const query = new URLSearchParams({ projectId: opts.projectId })
  if (opts.installationAlias !== undefined) query.set('installationAlias', opts.installationAlias)
  return query
}

export async function fetchTeamEventsFromReceiver(opts: RemoteEvents): Promise<DashboardEventsPage> {
  const { projectId } = opts
  const { limit, offset } = validateQuery(projectId, opts)
  const query = remoteQuery(opts)
  for (const k of ['runId', 'stage', 'outcome'] as const) if (opts[k] !== undefined) query.set(k, opts[k])
  query.set('limit', String(limit))
  if (offset) query.set('offset', String(offset))
  const page = await get(opts, 'events', query) as DashboardEventsPage
  if (page?.projectId !== projectId || !Number.isSafeInteger(page.total) || page.total < 0 || page.offset !== offset ||
      !Number.isSafeInteger(page.limit) || page.limit < 1 || page.limit > limit || !Array.isArray(page.events) || page.events.length > page.limit) invalid()
  const events = page.events.map(raw => {
    const e = project(raw, projectId)
    for (const k of ['installationAlias', 'runId', 'stage', 'outcome'] as const) if (opts[k] !== undefined && opts[k] !== e[k]) invalid()
    return e
  })
  return { projectId, total: page.total, limit: page.limit, offset, events }
}

type DashboardRemote = Remote & { availableProjects?: string[] }

// Reconstruct the response rather than passing arbitrary receiver fields through to the browser.
function remoteSnapshot(raw: DashboardSnapshot, opts: DashboardRemote, limit: number): DashboardSnapshot {
  const { projectId, installationAlias } = opts
  if (raw?.schemaVersion !== 1 || raw.mode !== 'team' || raw.projectId !== projectId || raw.readOnly !== true ||
      !safe(raw.generatedAt, /^[\dT:.+-]+Z$/)) invalid()
  function number(n: number) { return Number.isFinite(n) && n >= 0 ? n : invalid() }
  function name(s: string, pattern = id) { return safe(s, pattern) ? s : invalid() }
  function alias(s?: string) {
    if (installationAlias !== undefined && s !== installationAlias) invalid()
    return s === undefined ? {} : { installationAlias: name(s) }
  }
  function item(e: DashboardEventItem) {
    alias(e.installationAlias)
    return project(e, projectId)
  }
  function counts(group: Record<string, number>) {
    return Object.fromEntries(Object.entries(group).map(([k, n]) => [name(k), number(n)]))
  }
  const stats = checkedStats(raw.stats), esc = raw.escalations
  const snapshot = aggregate('team', projectId, [], {
    availableProjects: opts.availableProjects, generatedAt: raw.generatedAt,
    maxRecentEvents: limit, conflicts: raw.recentConflicts,
  }, stats)
  snapshot.stats.escalations = number(esc.total)
  snapshot.escalations = {
    total: esc.total, decisions: number(esc.decisions), blocked: number(esc.blocked), byCode: counts(esc.byCode), byRole: counts(esc.byRole), byTrigger: counts(esc.byTrigger),
    byMode: counts(esc.byMode), recent: esc.recent.slice(0, limit).map(item),
  }
  snapshot.recentEvents = raw.recentEvents.slice(0, limit).map(item)
  snapshot.runs = raw.runs.map(r => {
    if (r.projectId !== projectId) invalid()
    return {
      projectId, runId: name(r.runId), ...alias(r.installationAlias),
      firstTs: name(r.firstTs, /^[\dT:.+-]+Z$/), lastTs: name(r.lastTs, /^[\dT:.+-]+Z$/),
      eventCount: number(r.eventCount), failures: number(r.failures), totalDurationMs: number(r.totalDurationMs),
      lastStage: name(r.lastStage, stageName), lastOutcome: name(r.lastOutcome, outcomeName),
      stages: r.stages.map(s => name(s, stageName)), escalations: number(r.escalations),
      knownCostUsd: number(r.knownCostUsd), unknownCostEvents: number(r.unknownCostEvents),
    }
  })
  snapshot.stages = raw.stages.map(s => ({
    stage: name(s.stage, stageName), count: number(s.count), failures: number(s.failures),
    totalDurationMs: number(s.totalDurationMs), avgDurationMs: s.avgDurationMs === null ? null : number(s.avgDurationMs),
  }))
  snapshot.usage = raw.usage.map(u => ({
    provider: labels.provider.includes(u.provider) ? u.provider : invalid(),
    model: labels.model.includes(u.model) ? u.model : invalid(), verification: 'unknown',
    unknownCallsEvents: number(u.unknownCallsEvents), unknownRetriesEvents: number(u.unknownRetriesEvents),
    unknownInputEvents: number(u.unknownInputEvents), unknownOutputEvents: number(u.unknownOutputEvents),
    events: number(u.events), calls: number(u.calls), tokensIn: number(u.tokensIn), tokensOut: number(u.tokensOut),
    retries: number(u.retries), knownCostUsd: number(u.knownCostUsd), unknownCostEvents: number(u.unknownCostEvents),
  }))
  return snapshot
}

export async function fetchTeamDashboardFromReceiver(opts: DashboardRemote): Promise<DashboardSnapshot> {
  const { projectId, availableProjects } = opts
  const { limit } = validateQuery(projectId, opts)
  try {
    const raw = await get(opts, 'dashboard', remoteQuery(opts)) as DashboardSnapshot
    try { return remoteSnapshot(raw, opts, limit) } catch { invalid() }
  } catch (err) {
    if (!(err instanceof TelemetryError) || ![404, 405, 501].includes(err.status ?? 0)) throw err
  }
  const stats = checkedStats(await get(opts, 'stats', remoteQuery(opts)) as ReceiverStats)
  const events: DashboardEventItem[] = []
  // Keep the number of pages bounded by the original count while the receiver is live.
  do {
    const page = await fetchTeamEventsFromReceiver({ ...opts, limit, offset: events.length })
    events.push(...page.events)
    if (!page.events.length || events.length >= page.total) break
  } while (events.length < stats.count)
  return aggregate('team', projectId, events.reverse(), { availableProjects, maxRecentEvents: limit }, stats)
}
