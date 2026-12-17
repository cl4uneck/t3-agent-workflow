// cli/ingest.ts — ingest -> dedup -> score -> dependencies -> route, persisting the queue
// in <state-dir>/queue.json. Duplicate pairs and priorities are advisory only: distinct
// identities are never auto-merged.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { scanForSecrets } from '../engine/sanitize.ts'
import { DatabaseSync } from 'node:sqlite'
import { createHash, randomUUID, randomBytes } from 'node:crypto'
import {
  githubSourceId,
  isGitHubLocation,
  isGitHubIssueId,
  manualSourceId,
  snapshotFromGitHubItem,
  ingestSnapshot,
  ingestManualCard,
} from '../engine/ingestion.ts'
import type { IssueRecord, IssueSnapshot, GitHubIssueItem } from '../engine/ingestion.ts'
import { tokens, DEFAULT_DEDUP_THRESHOLD } from '../engine/dedup.ts'
import type { CardInput } from '../engine/dedup.ts'
import { scorePriority } from '../engine/scoring.ts'
import type { ScoreOutcome } from '../engine/scoring.ts'
import { resolveDependencies } from '../engine/dependencies.ts'
import type { DependencyEdge, DependencyTask, ReadinessState } from '../engine/dependencies.ts'
import { routeIssue } from '../engine/routing.ts'
import type { RouteInput, RoutingConfig } from '../engine/routing.ts'
import type { CliContext } from './main.ts'

type QueueCursor = { page: number; nextUrl: string | null; completed: boolean; fetchedPages: number }
type QueueFile = {
  schemaVersion: 1
  project: string
  updatedAt: string
  records: Record<string, IssueRecord>
  cursor: QueueCursor
  etags: Record<string, string>
}
function terminalSafe(s: unknown): string { return String(s).replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '').replace(/[\x00-\x1f\x7f]/g, '') }

function loadQueue(p: string): QueueFile | null {
  try {
    const raw = JSON.parse(fs.readFileSync(p, 'utf8'))
    if (raw && raw.schemaVersion === 1 && raw.records && typeof raw.records === 'object') return raw as QueueFile
    throw new Error('invalid queue schema')
  } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null; throw new Error('queue is unreadable or corrupted') }
}

function saveQueue(p: string, q: QueueFile): void {
  fs.mkdirSync(path.dirname(p), { recursive: true })
  const tmp = path.join(path.dirname(p), `queue.${process.pid}.${randomBytes(8).toString('hex')}.tmp`)
  const fd = fs.openSync(tmp, 'wx')
  try {
    try { fs.writeFileSync(fd, JSON.stringify(q, null, 2)) } catch (error) {
      try { fs.closeSync(fd) } catch { /* preserve the primary write error */ }
      throw error
    }
    fs.closeSync(fd)
    for (let attempt = 0; ; attempt++) {
      try { fs.renameSync(tmp, p); return } catch (e) {
        if (attempt >= 10 || !['EPERM', 'EACCES', 'EBUSY'].includes((e as NodeJS.ErrnoException).code ?? '')) throw e
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10 * (attempt + 1))
      }
    }
  } catch (e) {
    try { fs.rmSync(tmp, { force: true }) } catch { /* preserve the original write error */ }
    throw e
  }
}

type RateInput = { impact: { value: number; evidence: string }; urgency: { value: number; evidence: string }; confidence: { value: number; evidence: string }; effort: { value: number; evidence: string } }

/** Deterministic advisory ratings so the pipeline can show a priority without owner labels. Returns null when there is no text to reason about. */
function heuristicRatings(rec: IssueRecord): RateInput | null {
  const text = `${rec.snapshot.title}\n${rec.snapshot.body}`.trim().toLocaleLowerCase()
  if (!text) return null
  const hit = (pattern: RegExp): boolean => pattern.test(text)
  const impact = hit(/(потер[яю]|пропад|удаля|теря|lost|drop(s|ped)?|missing|crash|сбой|data)/) ? 2 : 1
  const urgency = hit(/(блокиру|block(s|ed)?|срочн|urgent|production|прод|сейчас|останов)/) ? 2 : 1
  const confidence = 1
  const effort = hit(/(нескольк|several|many|много|больш|крупн|integration|интеграц)/) ? 2 : 1
  return {
    impact: { value: impact, evidence: 'heuristic:impact_rating_from_title_body' },
    urgency: { value: urgency, evidence: 'heuristic:urgency_rating_from_title_body' },
    confidence: { value: confidence, evidence: 'heuristic:confidence_rating_default_1' },
    effort: { value: effort, evidence: 'heuristic:effort_rating_from_title_body' },
  }
}

function cardOf(rec: IssueRecord, project: string): CardInput {
  return { sourceId: rec.sourceId, projectId: project, title: rec.snapshot.title, body: rec.snapshot.body }
}

/** Edges derived from `#<issueId>` references inside an issue body (advisory, completed_note). */
function dependencyEdges(rec: IssueRecord, byIssue: Map<string, string>): DependencyEdge[] {
  if (rec.kind !== 'github' || rec.issueId === undefined) return []
  const targets = new Set<string>()
  for (const m of rec.snapshot.body.matchAll(/#([0-9]+)/g)) {
    const target = byIssue.get(m[1])
    if (target && target !== rec.sourceId) targets.add(target)
  }
  return [...targets].map(dependencyId => ({ dependencyId, condition: 'completed_note' as const }))
}

function validateSafeIdentifier(id: string): boolean {
  return id.length > 0 && !/[\s\p{Cc}"\\{}\[\]]/u.test(id) && !scanForSecrets(id).length
}

export async function ingest(ctx: CliContext): Promise<number> {
  const project = ctx.value('project', { def: 'pilot' })
  const repoId = ctx.value('repo-id', { def: project })
  const host = ctx.value('host', { def: 'github.com' })
  if ((ctx.has('repo-id') && !isGitHubLocation(host, repoId)) || ![project, repoId, host].every(validateSafeIdentifier)) {
    return ctx.error('INVALID_SOURCE_ID', 'unsafe project, repository or host identifier')
  }
  const stateDir = ctx.stateDir()
  const queuePath = path.join(stateDir, 'queues', `${createHash('sha256').update(project).digest('hex')}.json`)
  fs.mkdirSync(path.dirname(queuePath), { recursive: true })
  // The sidecar is permanent. Only the OS-held transaction lock owns the
  // read/modify/rename interval, even when a writer exits unexpectedly.
  const db = new DatabaseSync(queuePath + '.lock.db')
  let result: ReturnType<typeof updateQueue>
  let saved = false
  try {
    db.exec('PRAGMA busy_timeout = 10000; BEGIN IMMEDIATE')
    result = updateQueue(ctx, queuePath, project, repoId, host)
    saved = typeof result !== 'function'
    db.exec('COMMIT')
    db.close()
  } catch (e) {
    try { if (db.isTransaction) db.exec('ROLLBACK') } catch { /* preserve first failure */ }
    try { db.close() } catch { /* preserve first failure */ }
    if (saved) return ctx.error('QUEUE_RELEASE', 'queue saved but lock release failed: ' +
      (e instanceof Error ? e.message : String(e)), { queueCommitted: true })
    throw e
  }
  if (typeof result === 'function') return result()
  return reportQueue(ctx, project, queuePath, result)
}

// Defer validation responses until the transaction and database have closed.
function updateQueue(ctx: CliContext, queuePath: string, project: string, repoId: string, host: string) {
  let queue: QueueFile
  try { queue = loadQueue(queuePath) ?? {
    schemaVersion: 1 as const,
    project: '',
    updatedAt: '',
    records: {},
    cursor: { page: 1, nextUrl: null, completed: true, fetchedPages: 0 },
    etags: {},
  } } catch { return () => ctx.error('QUEUE_READ', 'project queue is unreadable or corrupted; refusing to overwrite') }
  if (queue.project && queue.project !== project) return () => ctx.error('QUEUE_PROJECT_MISMATCH', 'queue project binding mismatch')
  const records: Record<string, IssueRecord> = { ...queue.records }
  const now = new Date().toISOString()
  const thresholdText = ctx.value('threshold', { def: String(DEFAULT_DEDUP_THRESHOLD) })
  const threshold = Number.parseFloat(thresholdText)
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    return () => ctx.error('INVALID_THRESHOLD', `--threshold must be in [0,1], got ${JSON.stringify(thresholdText)}`)
  }

  let imported = 0
  let changed = 0
  let stale = 0
  let bump = 0
  let skippedPr = 0
  const identityLog: Array<{ sourceId: string; kind: string; issueId?: string; revision: number; title: string; changed: boolean; needsRefetch: boolean }> = []

  const apply = (record: IssueRecord, inputChanged: boolean, inputStale: boolean, inputBump: boolean): void => {
    records[record.sourceId] = record
    if (inputChanged) changed++
    if (inputStale) stale++
    if (inputBump) bump++
    identityLog.push({
      sourceId: record.sourceId,
      kind: record.kind,
      ...(record.issueId !== undefined ? { issueId: record.issueId } : {}),
      revision: record.revision,
      title: record.snapshot.title,
      changed: inputChanged,
      needsRefetch: record.needsRefetch,
    })
  }
  const ingestOne = (sourceId: string, kind: 'github' | 'manual', snapshot: IssueSnapshot, extra: { host?: string; repoId?: string; issueId?: string }): void => {
    const existing = records[sourceId]
    const out = ingestSnapshot(existing, snapshot, { sourceId, kind, host: extra.host, repoId: extra.repoId, issueId: extra.issueId, now })
    imported++
    apply(out.record, out.changed, out.staleEvent, out.revisionBumped)
  }

  if (ctx.has('manual-title') || ctx.has('manual-body')) {
    const title = ctx.value('manual-title', { required: true })
    const body = ctx.value('manual-body')
    const uuid = ctx.value('manual-uuid', { def: randomUUID() })
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(uuid)) return () => ctx.error('INVALID_UUID', 'manual UUID is invalid')
    const sourceId = manualSourceId(uuid)
    const existing = records[sourceId]
    const out = ingestManualCard(existing, { title, body, state: 'open', labels: [], author: ctx.value('owner', { def: 'owner' }), url: '', updatedAt: existing && existing.snapshot.title === title.trim() && existing.snapshot.body === body.trim() && existing.snapshot.state === 'open' && existing.snapshot.labels.length === 0 && existing.snapshot.url === '' ? existing.snapshot.updatedAt : now }, { uuid, now })
    imported++
    apply(out.record, out.changed, out.staleEvent, out.revisionBumped)
  }

  if (ctx.has('input')) {
    const inputFile = path.resolve(ctx.value('input'))
    let raw: unknown
    try {
      raw = JSON.parse(fs.readFileSync(inputFile, 'utf8'))
    } catch (e) {
      return () => ctx.error('INPUT_READ', `cannot read input: ${e instanceof Error ? e.message : String(e)}`)
    }
    const items = (Array.isArray(raw) ? raw : [raw]) as Array<Record<string, unknown>>
    for (const item of items) {
      if (!item || typeof item !== 'object') continue
      if ('pull_request' in item && item.pull_request != null) {
        skippedPr++
        continue
      }
      if (typeof item.sourceId === 'string' && item.sourceId) {
        const snapshot: IssueSnapshot = {
          title: String(item.title ?? '').trim(),
          body: String(item.body ?? '').trim(),
          state: String(item.state ?? 'open').trim().toLowerCase(),
          labels: Array.isArray(item.labels) ? [...new Set(item.labels.map((l) => typeof l === 'object' && l !== null ? String((l as { name?: unknown }).name ?? '') : String(l)).filter(Boolean))].sort() : [],
          author: String((item.author as string | undefined) ?? ((item.user as { login?: string } | undefined)?.login ?? '')),
          url: String((item.url as string | undefined) ?? (item.html_url as string | undefined) ?? ''),
          updatedAt: String((item.updatedAt as string | undefined) ?? (item.updated_at as string | undefined) ?? ''),
        }
        const id = item.sourceId
        const manual = /^manual:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)
        const git = /^github:([^:]+(?::\d{1,5})?):([^:]+):([^:]+)$/.exec(id)
        if (!manual && (!git || !isGitHubLocation(git[1], git[2]) || ![git[1], git[2], id].every(validateSafeIdentifier))) return () => ctx.error('INVALID_SOURCE_ID', 'invalid sourceId')
        if (git && (!isGitHubIssueId(item.id) || String(item.id) !== git[3])) return () => ctx.error('INVALID_SOURCE_ID', 'GitHub sourceId and id must match')
        ingestOne(id, manual ? 'manual' : 'github', snapshot, git ? { host: git[1], repoId: git[2], issueId: git[3] } : {})
      } else {
        if (!isGitHubLocation(host, repoId)) return () => ctx.error('INVALID_SOURCE_ID', 'invalid GitHub host or repository')
        const gitItem = item as GitHubIssueItem
        if (!isGitHubIssueId(gitItem.id)) return () => ctx.error('INVALID_SOURCE_ID', 'GitHub id must be a positive safe integer or decimal string')
        const issueId = String(gitItem.id)
        const sourceId = githubSourceId(host, repoId, issueId)
        if (!validateSafeIdentifier(sourceId)) return () => ctx.error('INVALID_SOURCE_ID', 'invalid sourceId')
        ingestOne(sourceId, 'github', snapshotFromGitHubItem(gitItem), { host, repoId, issueId })
      }
    }
  }

  if (imported === 0) {
    return () => ctx.error('NO_INPUT', 'nothing to ingest: pass --input <file> or --manual-title <text>')
  }

  // Persist the queue before any analysis reads it back.
  saveQueue(queuePath, { schemaVersion: 1, project, updatedAt: now, records, cursor: queue.cursor, etags: queue.etags })

  return { records, threshold, imported, changed, stale, bump, skippedPr, identityLog }
}

function reportQueue(ctx: CliContext, project: string, queuePath: string, result: Exclude<ReturnType<typeof updateQueue>, () => number>) {
  const { records, threshold, imported, changed, stale, bump, skippedPr, identityLog } = result

  // Duplicate suggestions: pairwise cosine across distinct identities, advisory only.
  const ids = Object.keys(records).sort()
  const suggestedDuplicates: Array<{ left: string; right: string; similarity: number }> = []
  const MAX_DUPES = 200
  const vectors = ids.map(id => { const r = records[id]; const m = new Map<string, number>(); for (const t of tokens(`${r.snapshot.title}\n${r.snapshot.body}`)) m.set(t, (m.get(t) ?? 0) + 1); return m })
  const norms = vectors.map(v => Math.sqrt([...v.values()].reduce((sum, n) => sum + n*n, 0)))
  outer: for (let i = 0; i < ids.length; i++) {
    for (let k = i + 1; k < ids.length; k++) {
      let dot = 0
      for (const [term, count] of vectors[i]) dot += count * (vectors[k].get(term) ?? 0)
      const similarity = norms[i] && norms[k] ? Math.min(1, dot / (norms[i] * norms[k])) : 0
      if (similarity >= threshold) {
        suggestedDuplicates.push({ left: ids[i] as string, right: ids[k] as string, similarity: Math.round(similarity * 10000) / 10000 })
        if (suggestedDuplicates.length >= MAX_DUPES) break outer
      }
    }
  }

  // Dependencies: derived from "#<issueId>" references; nothing is auto-unblocked.
  const byIssue = new Map<string, string>()
  for (const id of ids) { const r = records[id]; if (r.kind === 'github' && r.issueId !== undefined && !byIssue.has(r.issueId)) byIssue.set(r.issueId, id) }
  const tasks: DependencyTask[] = ids.map((id) => ({ id, kind: 'research_note' as const, dependsOn: dependencyEdges(records[id] as IssueRecord, byIssue) }))
  const readiness: ReadinessState = { completed: new Set(), baseShas: new Set() }
  const dep = resolveDependencies(tasks, readiness)

  // Advisory routing (risk/rights separate from priority; nothing here grants write access).
  const routing: RoutingConfig = { fixScoreMin: 8, researchScoreMin: 5, maxRisk: 2, allowFixWithoutOwner: false, weeklyReview: { enabled: false } }
  const priorities: Array<{ sourceId: string; score: number | null; needsData: boolean; route: string; reasons: string[] }> = []
  for (const id of ids) {
    const rec = records[id] as IssueRecord
    const rating = heuristicRatings(rec)
    let scored: ScoreOutcome
    if (!rating) scored = { status: 'needs_data', sourceId: id, missing: ['impact', 'urgency', 'confidence', 'effort'], score: null }
    else scored = scorePriority({ sourceId: id, projectId: project, createdAt: rec.observedAt, ...rating })
    const score = scored.status === 'scored' ? scored.score : null
    const blocked = (dep.blocked[id] ?? []).length > 0
    const routeInput: RouteInput = {
      sourceId: id,
      projectId: project,
      state: rec.snapshot.state === 'open' ? 'open' : 'closed',
      score,
      needsData: scored.status === 'needs_data',
      risk: 0,
      hasWritePermission: false,
      blockedByDependencies: blocked,
    }
    const decision = routeIssue(routeInput, routing)
    priorities.push({ sourceId: id, score, needsData: scored.status === 'needs_data', route: decision.route, reasons: decision.reasons })
  }

  const data: Record<string, unknown> = {
    project,
    queuePath,
    threshold,
    totals: { inQueue: ids.length, imported, changed, staleEvents: stale, revisionsBumped: bump, pullRequestsSkipped: skippedPr },
    identities: identityLog,
    suggestedDuplicates,
    dependencies: { runnable: dep.runnable, blocked: dep.blocked, errors: dep.errors },
    priorities,
  }
  return ctx.report(data, (d) => {
    const totals = d.totals as Record<string, number>
    const lines: string[] = [
      `Ingest complete for project '${d.project}' (queue: ${d.queuePath})`,
      `  identities: ${totals.inQueue}  imported: ${totals.imported}  changed: ${totals.changed}  revisionsBumped: ${totals.revisionsBumped}  staleEvents: ${totals.staleEvents}  PRs skipped: ${totals.pullRequestsSkipped}`,
    ]
    for (const id of d.identities as Array<Record<string, unknown>>) {
      lines.push(`  - ${terminalSafe(id.sourceId)} [${terminalSafe(id.kind)}${id.issueId !== undefined ? ' #' + terminalSafe(id.issueId) : ''}] rev ${id.revision} — ${terminalSafe(id.title)}`)
    }
    lines.push('  suggested duplicates (advisory only, never auto-merged):')
    const dups = d.suggestedDuplicates as Array<Record<string, unknown>>
    if (dups.length === 0) lines.push('    (none)')
    else for (const p of dups) lines.push(`    ${p.left} ~ ${p.right}  similarity ${Number(p.similarity).toFixed(4)}`)
    const deps = d.dependencies as { runnable: unknown[]; blocked: Record<string, unknown>; errors: unknown[] }
    lines.push(`  dependencies: runnable=${deps.runnable.length} blocked=${Object.keys(deps.blocked).length} errors=${deps.errors.length}`)
    lines.push('  advisory priorities:')
    for (const p of d.priorities as Array<Record<string, unknown>>) {
      lines.push(`    ${p.sourceId} score=${p.score ?? 'n/a'} route=${p.route} ${(p.reasons as string[]).join(', ')}`)
    }
    return lines.join('\n')
  })
}
