// Telemetry is opt-in per project. The local journal remains the source of truth.
import { setTimeout as wait } from 'node:timers/promises'
import { randomUUID } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import type { CliContext } from './main.ts'
import { CliCommandError } from './errors.ts'
import { openFlow, effectiveFor, type Flow } from './flow-context.ts'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { loadProfile } from '../engine/profile.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { workingTreeRulesHash } from '../engine/team-rules.ts'
import { PROVIDERS, MODELS } from '../telemetry/catalog.ts'
import { EVENT_SCHEMA, EVENT_FIELDS, METRIC_KEYS, MAX_EVENT_BYTES, TelemetryError } from '../telemetry/event-schema.ts'
import { readConfig, readToken, transportFor, updateConfig, validateDestination, type TelemetryConfig, type TelemetryProjectConfig } from '../telemetry/config.ts'
import { TelemetryOutbox, type Projects, type Delivery } from '../telemetry/outbox.ts'
import { compareTotals, sendTestEvent } from '../telemetry/self-test.ts'

export type { TelemetryConfig, TelemetryProjectConfig }
export const EXCLUDED_DATA = ['source code and diffs', 'prompts and model output', 'issue titles and bodies', 'secrets, keys and tokens', 'absolute paths and user names', 'raw logs and arbitrary error messages']
const repo = path.resolve(import.meta.dirname, '..')
const review = 'Review changes with telemetry contract --project <id>, then run telemetry enable again with --accept-data-contract --yes'
const fixes: Record<string, string> = {
  TELEMETRY_ACCESS_DENIED: 'Verify project access and the receiver credential with your administrator',
  TELEMETRY_INSECURE_TRANSPORT: 'Use http only for loopback. Any other receiver needs https and a token',
  TELEMETRY_SOLO_FORBIDDEN: 'Use Team mode with rules that ask for delivery (journal.delivery: team-receiver)',
  TELEMETRY_QUEUE_FULL: 'Check receiver access and run telemetry watch to drain the queue and resume journal ingestion',
  TELEMETRY_ID_CONFLICT: 'Compare the receiver and local journal for conflicting event IDs before resuming delivery',
  TELEMETRY_CONFIG_INVALID: 'Check telemetry.json and the state keys directory for invalid settings, links and permissions',
  TELEMETRY_CONFIG_WRITE_FAILED: 'Check free space and permissions on the state config and keys directories, then retry',
  TELEMETRY_CONFIG_BUSY: 'Retry after the other telemetry command finishes. Remove telemetry.json.lock only if the writer has stopped',
  TELEMETRY_TOKEN_MISSING: 'Pass a regular token file to telemetry enable. Check permissions in the state keys directory',
  TELEMETRY_TOKEN_INVALID: 'Pass a file containing only the receiver token of 16 to 512 URL-safe characters',
  TELEMETRY_LABEL_INVALID: 'Use a recipient name and endpoint that do not contain credentials or control characters',
}

function asCli(e: unknown): CliCommandError {
  if (e instanceof CliCommandError) return e
  const code = e instanceof TelemetryError ? e.code : 'TELEMETRY_DELIVERY_FAILED'
  return new CliCommandError(code, `Telemetry: ${code}`, { fix: fixes[code] ?? 'node cli/main.ts telemetry status' })
}

type Problem = { error: string; message: string; fix: string }
function problem(e: unknown): Problem {
  const err = asCli(e)
  return { error: err.code, message: err.message, fix: String(err.extra.fix) }
}

export function loadTelemetryConfig(flow: Flow): TelemetryConfig {
  try { return readConfig(flow.paths.stateDir) } catch (e) { throw asCli(e) }
}

function deliveryRequired(flow: Flow, projectId: string, repoRoot: string) {
  const eff = effectiveFor(flow, projectId, repoRoot)
  if (!eff.ok) throw new CliCommandError('POLICY_CONFLICT', `Project ${projectId} has policy conflicts`, { conflicts: eff.conflicts, fix: `node cli/main.ts doctor --project ${projectId}` })
  return { required: eff.effective.mode === 'team' && eff.effective.journal.delivery === 'team-receiver', retentionDays: eff.effective.journal.retentionDays }
}

export function contract(flow: Flow, projectId: string | null, repoRoot: string) {
  const p = projectId ? flow.profile.projects[projectId] : null
  const d = p ? deliveryRequired(flow, p.projectId, repoRoot) : null
  return {
    schemaVersion: EVENT_SCHEMA, providers: [...PROVIDERS], models: [...MODELS],
    delivery: 'Automatic after Team start or coordinate and while telemetry watch runs. A test or online doctor sends a probe.',
    fields: [...EVENT_FIELDS], metrics: [...METRIC_KEYS], maxEventBytes: MAX_EVENT_BYTES, excluded: EXCLUDED_DATA,
    unknownCost: 'kept as the value "unknown" and counted separately, never as 0',
    runId: 'per-agreement pseudonym of the run id. Probes use a fresh random identifier.',
    installationAlias: 'per-agreement HMAC of the installation id with a local key; the installation id itself is not sent',
    history: 'Each enable starts a new queue for new runs under the agreed rules. Earlier events and pending deliveries stay local.',
    ...(p ? { projectId: p.projectId, rulesHash: p.team?.rulesHash ?? null, mode: p.mode, teamRequiresDelivery: d!.required, retentionDays: d!.retentionDays } : {}),
    deletion: 'the receiver owner deletes by project or installation alias on request; the local journal stays the source of truth',
  }
}

type Destination = Pick<TelemetryProjectConfig, 'credentialId' | 'endpoint' | 'recipient' | 'consentedAt' | 'afterSeq'>

// Reconstruct the entire consent record from today's contract, including the deletion terms.
// A project ID alone can be reused for a different checkout or a different rules pin.
function agreement(flow: Flow, id: string, current: ReturnType<typeof contract>, dest: Destination): TelemetryProjectConfig {
  const p = flow.profile.projects[id]
  const { credentialId, endpoint, recipient, consentedAt, afterSeq } = dest
  const destination = { credentialId, endpoint, recipient, consentedAt, afterSeq }
  const consentHash = sha256Hex(canonicalJson({
    installationId: flow.profile.installationId, targetRepo: p.targetRepo, repository: p.repository ?? null,
    rulesHash: p.team!.rulesHash, current, destination,
  }))
  return { ...destination, consentHash, consentFields: current.fields, consentMetrics: current.metrics, retentionDays: current.retentionDays ?? null }
}

function notAgreed() {
  return new CliCommandError('TELEMETRY_NOT_AGREED', 'Delivery suspended. The current Team rules and data contract need owner consent', { fix: review })
}

/** The sole delivery gate. Call before journal ingestion, sending a batch or issuing a probe.
 * Re-read the profile and settings after asynchronous work, e.g. a previous project's network request. */
function authorize(flow: Flow, projectId: string, repoRoot: string, snapshot?: TelemetryConfig) {
  const profile = snapshot ? flow.profile : loadProfile(flow.root)
  if (!profile || profile.paths.stateDir !== flow.paths.stateDir || profile.installationId !== flow.profile.installationId ||
      !Object.hasOwn(profile.projects, projectId) || profile.projects[projectId].mode !== 'team') throw notAgreed()
  const active = { ...flow, profile }
  const saved = (snapshot ?? loadTelemetryConfig(active)).projects[projectId]
  if (!saved || !('consentedAt' in saved)) throw notAgreed()
  let current: ReturnType<typeof contract>
  try { current = contract(active, projectId, repoRoot) } catch { throw notAgreed() }
  if (!current.teamRequiresDelivery || !isDeepStrictEqual(saved, agreement(active, projectId, current, saved))) throw notAgreed()
  const project = profile.projects[projectId]
  const consent = {
    hash: saved.consentHash, afterSeq: saved.afterSeq, rulesHash: project.team!.rulesHash,
    repositoryHash: sha256Hex(canonicalJson({ targetRepo: project.targetRepo, repository: project.repository ?? null })),
  }
  const projects: Projects = { [projectId]: { mode: 'team', projectId, consent } }
  return { saved, projects, profile, transport: transportFor(active.paths.stateDir, projectId, saved) }
}

type Stats = ReturnType<TelemetryOutbox['stats']>
function queueError(stats: Stats, overflow = stats.overflow) {
  if (stats.conflicts) return new TelemetryError('TELEMETRY_ID_CONFLICT')
  if (overflow) return new TelemetryError('TELEMETRY_QUEUE_FULL')
}

export type ProjectTelemetryStatus = Partial<Problem> & {
  projectId: string; mode: string; teamRequiresDelivery: boolean; enabled: boolean; endpointHost: string | null; recipient: string | null
  queue: Stats | null; journal: { ok: boolean; events: number; reason?: string }
}

export function telemetryStatus(flow: Flow, repoRoot: string): ProjectTelemetryStatus[] {
  const cfg = loadTelemetryConfig(flow)
  let journal: ProjectTelemetryStatus['journal']
  try {
    const j = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
    try { const v = j.verify(); journal = v.ok ? { ok: true, events: v.count } : { ok: false, events: 0, reason: v.reason } } finally { j.close() }
  } catch (e) { journal = { ok: false, events: 0, reason: e instanceof Error ? e.message : String(e) } }
  const outboxFile = path.join(flow.paths.stateDir, 'telemetry', 'outbox.sqlite')
  const outbox = fs.existsSync(outboxFile) ? new TelemetryOutbox(flow.paths.stateDir) : null
  try {
    return Object.values(flow.profile.projects).map(p => {
      const id = p.projectId
      const savedConfig = cfg.projects[id]
      const scope = savedConfig && 'consentHash' in savedConfig ? savedConfig.consentHash : undefined
      const queue = p.mode === 'team' && outbox ? outbox.stats(id, undefined, scope) : null
      const status: ProjectTelemetryStatus = { projectId: id, mode: p.mode, teamRequiresDelivery: false, enabled: false, endpointHost: null, recipient: null, queue, journal }
      if (p.mode !== 'team') return status
      try { status.teamRequiresDelivery = deliveryRequired(flow, id, repoRoot).required } catch { /* doctor reports policy conflicts */ }
      if (cfg.projects[id]) {
        try {
          const { saved } = authorize(flow, id, repoRoot, cfg)
          status.enabled = true
          status.endpointHost = new URL(saved.endpoint).host
          status.recipient = saved.recipient
        } catch (e) { Object.assign(status, problem(e)) }
      }
      const issue = queue && (queueError(queue) ?? (queue.lastError === 'TELEMETRY_ACCESS_DENIED' ? new TelemetryError(queue.lastError) : null))
      if (issue && !status.error) Object.assign(status, problem(issue))
      return status
    })
  } finally { outbox?.close() }
}

type FlushResult = Partial<Problem & Delivery> & { enqueued?: number; overflow?: boolean; stats?: Stats }

/** One delivery round per configured project. Queue overflow never blocks delivery of due rows. */
export async function flush(flow: Flow, projectFilter?: string, repoRoot = repo) {
  const cfg = loadTelemetryConfig(flow)
  const out: Record<string, FlushResult> = Object.create(null)
  const ids = Object.keys(cfg.projects).filter(id => (!projectFilter || id === projectFilter) && Object.hasOwn(flow.profile.projects, id))
  for (const id of ids) {
    let outbox: TelemetryOutbox | undefined, journal: RunJournal | undefined
    const result: FlushResult = out[id] = {}
    try {
      const { projects, saved } = authorize(flow, id, repoRoot)
      outbox = new TelemetryOutbox(flow.paths.stateDir, { projects })
      journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
      if (!journal.verify().ok) throw new TelemetryError('JOURNAL_DIVERGED')
      const ingestion = outbox.ingestFromJournal(journal, { projects, projectId: id })
      Object.assign(result, ingestion)
      const { transport, saved: current } = authorize(flow, id, repoRoot)
      if (current.consentHash !== saved.consentHash) throw notAgreed()
      const delivery = await outbox.deliverOnce(transport, undefined, { projectId: id })
      Object.assign(result, delivery)
      if (ingestion.overflow && (delivery.delivered || delivery.conflicts)) {
        const active = authorize(flow, id, repoRoot)
        if (active.saved.consentHash !== saved.consentHash) throw notAgreed()
        const resumed = outbox.ingestFromJournal(journal, { projects: active.projects, projectId: id })
        result.enqueued = ingestion.enqueued + resumed.enqueued
      }
      result.stats = outbox.stats(id)
      const issue = queueError(result.stats, ingestion.overflow || result.stats.overflow)
      if (issue) Object.assign(result, problem(issue))
    } catch (e) { Object.assign(result, problem(e)) }
    finally {
      journal?.close()
      outbox?.close()
    }
  }
  return out
}

// Never turn a successful operation into a failure because the receiver is down.
// The journal remains durable even if the outbox cannot be opened.
export async function autoDelivery(ctx: CliContext) {
  if (ctx.flag('dry-run') || ctx.flag('offline') || (ctx.command === 'coordinate' && ctx.value('op') === 'doctor')) return
  try {
    const flow = openFlow(ctx)
    const ids = Object.keys(flow.profile.projects)
    let id = ctx.value('project')
    if (ctx.command === 'start') {
      const op = ['resume', 'decide', 'close'].find(k => ctx.has(k))
      if (op) {
        const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
        try {
          const run = journal.getRun(ctx.value(op))
          if (run?.projectMode !== 'team') return
          id = run.projectId
        } finally { journal.close() }
      } else if (!id && ids.length === 1) id = ids[0]
    }
    if (!id || flow.profile.projects[id]?.mode !== 'team' || !loadTelemetryConfig(flow).projects[id]) return
    await automaticRound(flow, id, ctx.repoRoot)
  } catch {
    // No arbitrary diagnostics from the repository, configuration or network.
    process.stderr.write('Telemetry suspended. Check telemetry status and doctor --offline. Your local journal is retained.\n')
  }
}

async function automaticRound(flow: Flow, id: string, repoRoot: string) {
  const { profile } = authorize(flow, id, repoRoot)
  const project = profile.projects[id]
  if (workingTreeRulesHash(project.targetRepo) !== project.team!.rulesHash) throw notAgreed()
  const result = (await flush(flow, id, repoRoot))[id]
  if (!result) throw notAgreed()
  if (result.error && result.error !== 'TELEMETRY_QUEUE_FULL') throw new CliCommandError(result.error, result.message!, { fix: result.fix })
  return result
}

async function watch(ctx: CliContext, id: string, flow: Flow) {
  if (ctx.flag('offline') || ctx.flag('dry-run')) throw new CliCommandError('USAGE', 'telemetry watch requires network access')
  const stop = new AbortController()
  const shutdown = () => stop.abort()
  process.once('SIGINT', shutdown)
  process.once('SIGTERM', shutdown)
  try {
    let state = ''
    while (!stop.signal.aborted) {
      const result = await automaticRound(flow, id, ctx.repoRoot)
      const next = result.error ?? result.stats?.lastError ?? (result.stats?.queued ? 'pending' : 'ready')
      if (next !== state) {
        state = next
        ctx.report({ projectId: id, state, stats: result.stats }, () => `Telemetry ${id}: ${state} (${result.stats?.queued} pending)`)
      }
      // Never run two rounds concurrently. The outbox maintains per-event retry deadlines.
      try { await wait(5000, undefined, { signal: stop.signal }) }
      catch (err) { if (!stop.signal.aborted) throw err }
    }
    return 0
  } finally {
    process.off('SIGINT', shutdown)
    process.off('SIGTERM', shutdown)
  }
}

/** One unique test event, durable ack and read-back. A lost ack is retried with the same ID. */
export async function probe(flow: Flow, projectId: string, repoRoot = repo) {
  let outbox: TelemetryOutbox | undefined
  try {
    const { profile, projects, saved } = authorize(flow, projectId, repoRoot)
    const currentTransport = () => {
      const active = authorize(flow, projectId, repoRoot)
      if (active.saved.consentHash !== saved.consentHash) throw notAgreed()
      return active.transport
    }
    outbox = new TelemetryOutbox(flow.paths.stateDir, { projects })
    const existing = queueError(outbox.stats(projectId))
    if (existing) throw existing
    const r = await sendTestEvent({ outbox, projects, projectId, installationId: profile.installationId,
      transport: { post: events => currentTransport().post(events), getEvent: (id, event) => currentTransport().getEvent(id, event) },
      flowVersion: profile.flow.version, rulesHash: profile.projects[projectId].team!.rulesHash })
    let comparison: ReturnType<typeof compareTotals> | undefined
    if (r.ok) {
      const alias = outbox.installationAlias(profile.installationId, projectId)
      const receiver = await currentTransport().stats(projectId, alias)
      const journal = new RunJournal(flow.paths.stateDir, profile.installationId)
      try { comparison = compareTotals(journal, projectId, receiver, projects[projectId].consent, outbox.expiredIds(projectId, saved.retentionDays ?? 30)) } finally { journal.close() }
    }
    const stats = outbox.stats(projectId)
    const issue = comparison?.receiver.conflicts ? new TelemetryError('TELEMETRY_ID_CONFLICT')
      : !r.ok && stats.lastError === 'TELEMETRY_ACCESS_DENIED' ? new TelemetryError(stats.lastError) : queueError(stats)
    return { ...r, stats, comparison, ...(issue ? { ok: false, status: issue.code === 'TELEMETRY_ID_CONFLICT' ? 'conflict' : issue.code === 'TELEMETRY_QUEUE_FULL' ? 'overflow' : 'denied', ...problem(issue) } : {}) }
  } catch (e) { throw asCli(e) } finally { outbox?.close() }
}

function report(ctx: CliContext, data: Record<string, unknown> & { ok: boolean }, human: () => string) {
  ctx.report(data, human)
  return data.ok ? 0 : 1
}

export async function telemetry(ctx: CliContext): Promise<number> {
  try { return await command(ctx) }
  catch (e) { throw e instanceof TelemetryError ? asCli(e) : e }
}

async function command(ctx: CliContext): Promise<number> {
  const sub = ctx.args.positionals[0] ?? 'status'
  const flow = openFlow(ctx)
  const projectId = ctx.has('project') ? ctx.value('project') : null
  if (projectId && !Object.hasOwn(flow.profile.projects, projectId)) throw new CliCommandError('PROJECT_UNKNOWN', 'Project is not in the profile', { fix: 'node cli/main.ts projects' })
  if (sub === 'contract') {
    const c = contract(flow, projectId, ctx.repoRoot)
    const saved = projectId && loadTelemetryConfig(flow).projects[projectId]
    const previous = saved && 'consentHash' in saved ? saved : null
    const changes = {
      needsConsent: !!projectId && !!c.teamRequiresDelivery && (!previous || !isDeepStrictEqual(previous, agreement(flow, projectId, c, previous))),
      addedFields: c.fields.filter(k => !previous?.consentFields.includes(k)),
      addedMetrics: c.metrics.filter(k => !previous?.consentMetrics.includes(k)),
      previousRetentionDays: previous?.retentionDays ?? null,
    }
    return ctx.report({ ...c, changes }, d => [`Telemetry data contract v${c.schemaVersion}${projectId ? ` for ${projectId}` : ''}`, `  rules: ${c.rulesHash ?? 'none'}`,
      `  ${c.delivery}`,
      ...(changes.needsConsent ? [`  Consent required. Newly requested fields: ${changes.addedFields.join(', ') || 'none'}. New metrics: ${changes.addedMetrics.join(', ') || 'none'}.`] : []),
      `  providers: ${c.providers.join(', ')}`, `  models: ${c.models.join(', ')}`,
      `  fields: ${(d.fields as string[]).join(', ')}`, `  metrics: ${(d.metrics as string[]).join(', ')}`, `  never sent: ${(d.excluded as string[]).join('; ')}`, `  unknown cost: ${d.unknownCost}`, `  history: ${d.history}`, `  alias: ${d.installationAlias}`, `  retention: ${d.retentionDays ?? 'not set by the team'} days; deletion: ${d.deletion}`].join('\n'))
  }
  if (sub === 'enable') {
    if (!projectId) throw new CliCommandError('USAGE', 'telemetry enable needs --project <id>')
    if (flow.profile.projects[projectId].mode !== 'team') throw new TelemetryError('TELEMETRY_SOLO_FORBIDDEN')
    const current = contract(flow, projectId, ctx.repoRoot)
    if (!current.teamRequiresDelivery) throw notAgreed()
    const endpoint = ctx.value('endpoint', { required: true })
    const recipient = ctx.value('recipient', { required: true })
    const source = ctx.value('token-file', { required: true })
    loadTelemetryConfig(flow)
    const token = readToken(path.resolve(source))
    validateDestination(projectId, endpoint, recipient, token)
    const endpointHost = new URL(endpoint).host
    if (ctx.flag('dry-run') || !ctx.flag('accept-data-contract') || !ctx.flag('yes')) {
      return ctx.report({ changed: false, dryRun: true, endpointHost, recipient, contract: current, fix: review },
        () => `Not enabled. Review: node cli/main.ts telemetry contract --project ${projectId}\nThen rerun with --accept-data-contract --yes`)
    }
    // The durable boundary survives queue loss. Never backfill a previous agreement.
    const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
    let afterSeq: number
    try {
      if (!journal.verify().ok) throw new TelemetryError('JOURNAL_DIVERGED')
      afterSeq = journal.events({ limit: Number.MAX_SAFE_INTEGER }).at(-1)?.seq ?? 0
    } finally { journal.close() }
    const entry = agreement(flow, projectId, current, { afterSeq, endpoint, recipient, credentialId: randomUUID(), consentedAt: new Date().toISOString() })
    updateConfig(flow.paths.stateDir, projectId, { entry, token })
    return ctx.report({ changed: true, projectId, endpointHost, recipient, next: `node cli/main.ts telemetry test --project ${projectId}` },
      () => `Delivery enabled for ${projectId} → ${endpointHost} (${recipient}).\nNext: node cli/main.ts telemetry test --project ${projectId}`)
  }
  if (sub === 'disable') {
    if (!projectId) throw new CliCommandError('USAGE', 'telemetry disable needs --project <id>')
    if (ctx.flag('dry-run') || !ctx.flag('yes')) {
      loadTelemetryConfig(flow)
      return ctx.report({ changed: false, dryRun: true, fix: 'Rerun with --yes' }, () => 'Rerun with --yes to disable delivery. Queued events stay in the local outbox and journal.')
    }
    const changed = updateConfig(flow.paths.stateDir, projectId)
    return ctx.report({ changed, projectId }, () => changed ? `Delivery disabled for ${projectId}. The local journal is unchanged.` : 'Delivery was not enabled.')
  }
  if (sub === 'watch') {
    if (!projectId) throw new CliCommandError('USAGE', 'telemetry watch needs --project <id>')
    return watch(ctx, projectId, flow)
  }
  if (sub === 'flush') {
    const projects = await flush(flow, projectId ?? undefined, ctx.repoRoot)
    const ok = Object.values(projects).every(r => !r.error)
    return report(ctx, { ok, projects }, () => Object.entries(projects).map(([id, r]) => {
      const progress = r.delivered === undefined ? '' : `delivered ${r.delivered}, pending ${r.stats?.queued}, conflicts ${r.stats?.conflicts}`
      return `${id}: ${progress}${r.error ? ` FAILED ${r.error}. ${r.fix}` : ''}`
    }).join('\n') || 'No Team project has delivery enabled.')
  }
  if (sub === 'test') {
    if (!projectId) throw new CliCommandError('USAGE', 'telemetry test needs --project <id>')
    const r = await probe(flow, projectId, ctx.repoRoot)
    return report(ctx, r, () => r.ok
      ? `Test event ${r.eventId} stored and read back. Team totals ${r.comparison?.matches ? 'match' : 'differ, check pending events'}.`
      : `Test event ${r.eventId}: ${r.status}. ${r.fix ?? 'Check the receiver and retry.'}`)
  }
  if (sub === 'status') {
    const projects = telemetryStatus(flow, ctx.repoRoot).filter(s => !projectId || s.projectId === projectId)
    return report(ctx, { ok: projects.every(s => !s.error), projects }, () => renderTelemetry(projects).join('\n'))
  }
  throw new CliCommandError('USAGE', `Unknown telemetry subcommand ${sub}`, { fix: 'telemetry status | contract | enable | disable | watch | flush | test' })
}

export function renderTelemetry(s: ProjectTelemetryStatus[]): string[] {
  const age = (ms: number | null | undefined) => ms === null || ms === undefined ? 'never' : ms < 120_000 ? `${Math.round(ms / 1000)} s ago` : `${Math.round(ms / 60_000)} min ago`
  return s.map(p => {
    if (p.error && !p.enabled) return `  ${p.projectId ?? 'telemetry'}: ${p.error}. ${p.fix ?? p.message ?? ''}`
    if (p.mode !== 'team') return `  ${p.projectId}: Solo — local journal only, nothing is sent`
    if (!p.enabled) return `  ${p.projectId}: Team — delivery ${p.teamRequiresDelivery ? 'required by the team but NOT enabled (telemetry enable)' : 'not requested by the team rules'}`
    const q = p.queue
    return `  ${p.projectId}: journal ${p.journal.ok ? 'ok' : 'BROKEN'} · delivery → ${p.endpointHost}: ${q ? `${q.queued} pending, ${q.delivered} delivered, ${q.conflicts} conflicts${q.overflow ? ', QUEUE FULL' : ''}` : 'nothing queued yet'} · last delivery ${age(q?.lastDeliveryAgeMs)} · oldest pending ${age(q?.oldestPendingAgeMs)}${q?.lastError ? ' · ' + q.lastError : ''}${q?.nextAttemptAt ? ' · retry ' + new Date(q.nextAttemptAt).toISOString() : ''}${p.error ? ' · ' + p.error + '. ' + p.fix : ''}`
  })
}
