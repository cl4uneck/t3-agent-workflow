import { randomUUID } from 'node:crypto'
import { type RunJournal, stableEventId } from '../engine/run-journal.ts'
import { EVENT_SCHEMA, contentHash, TelemetryError, type TelemetryEvent } from './event-schema.ts'
import { eligibleRun, type ConsentScope, type Projects, type TelemetryOutbox } from './outbox.ts'
import type { ReceiverStats, Transport } from './transport.ts'

export type ProbeOptions = {
  outbox: TelemetryOutbox; transport: Pick<Transport, 'post' | 'getEvent'>; projects: Projects
  projectId: string; installationId: string; flowVersion: string; rulesHash?: string | null; now?: number
}
export type ProbeResult = {
  ok: boolean; projectId: string; eventId: string; status: 'verified' | 'pending' | 'conflict' | 'unverified'
}

export async function sendTestEvent(options: ProbeOptions): Promise<ProbeResult> {
  const { outbox, transport, projects, projectId, installationId, flowVersion, rulesHash = null, now } = options
  if (!Object.hasOwn(projects, projectId) || projects[projectId].mode !== 'team') throw new TelemetryError('TELEMETRY_SOLO_FORBIDDEN')
  const runId = 'probe-' + randomUUID()
  // Resume a lost acknowledgement with the original ID, timestamp and alias.
  const event: TelemetryEvent = outbox.pendingProbe(projectId) ?? {
    schemaVersion: EVENT_SCHEMA, eventId: stableEventId(installationId, runId, 1), projectId, runId, eventSeq: 1,
    installationAlias: outbox.installationAlias(installationId, projectId), stage: 'doctor-probe', outcome: 'ok',
    ts: new Date(now ?? Date.now()).toISOString(), durationMs: null, flowVersion, rulesHash, metrics: {}, code: null,
  }
  outbox.enqueue(event, projects)
  const { eventId } = event
  await outbox.deliverOnce(transport, now, { projectId, eventId })
  const { status, hash } = outbox.entry(eventId)!
  if (status !== 'delivered') return { ok: false, projectId, eventId, status }
  try {
    const saved = await transport.getEvent(projectId, eventId)
    if (saved && saved.eventId === eventId && saved.projectId === projectId && contentHash(saved) === hash)
      return { ok: true, projectId, eventId, status: 'verified' }
  } catch { /* A durable ack alone does not prove read access. */ }
  return { ok: false, projectId, eventId, status: 'unverified' }
}

/** The receiver has already restricted its totals to this project and installation alias.
 * Exclude Solo history and probes. Undelivered Team events can legitimately cause a difference. */
export function compareTotals(journal: RunJournal, projectId: string, receiver: ReceiverStats, consent?: ConsentScope, expired = new Set<string>()) {
  const local = { runs: 0, totalDurationMs: 0, failures: 0, knownCostUsd: 0, unknownCostEvents: 0 }
  let events = 0
  const runs = new Map<string, boolean>()
  let afterSeq = consent?.afterSeq ?? 0
  for (;;) {
    const rows = journal.events({ afterSeq, limit: 500 })
    for (const row of rows) {
      afterSeq = row.seq
      if (expired.has(row.eventId) || row.projectId !== projectId || row.stage === 'doctor-probe' || (consent && row.rulesHash !== consent.rulesHash)) continue
      if (!runs.has(row.runId)) {
        const team = eligibleRun(journal, row.runId, projectId, consent)
        runs.set(row.runId, team)
        if (team) local.runs++
      }
      if (!runs.get(row.runId)) continue
      events++
      local.totalDurationMs += row.durationMs ?? 0
      if (row.outcome === 'failed') local.failures++
      const cost = row.metrics.costUsd
      if (cost === 'unknown') local.unknownCostEvents++
      else if (typeof cost === 'number' && cost >= 0) local.knownCostUsd += cost
    }
    if (rows.length < 500) break
  }
  const matches = events === receiver.count - receiver.probes && local.runs === receiver.runs && local.totalDurationMs === receiver.totalDurationMs &&
    local.failures === receiver.failures && local.unknownCostEvents === receiver.unknownCostEvents &&
    Math.abs(local.knownCostUsd - receiver.knownCostUsd) < 1e-9
  return { local, receiver, matches, events }
}
