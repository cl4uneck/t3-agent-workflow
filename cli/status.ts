// cli/status.ts — inspects the trusted SQLite journal and verifies the audit chain.
import { telemetryStatus, renderTelemetry } from './telemetry.ts'
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { CliContext } from './main.ts'
import { loadProfile, profilePaths, defaultProfileRoot } from '../engine/profile.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { runDoctor } from './doctor.ts'
import { leaseHint } from './start.ts'
import { serverEnvScript } from './flow-context.ts'
import { readRunArtifact } from './runner.ts'

type Row = Record<string, unknown>

export async function status(ctx: CliContext): Promise<number> {
  const limit = Number(ctx.value('limit', { def: '200' })), offset = Number(ctx.value('offset', { def: '0' }))
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 10000 || !Number.isSafeInteger(offset) || offset < 0) return ctx.error('INVALID_PAGINATION', '--limit must be 1..10000 and --offset must be non-negative')
  const j = ctx.openJournal()
  try {
    const count = (table: string): number => {
      try {
        const rows = j.exec.query(`SELECT COUNT(*) AS c FROM ${table}`)
        return Number((rows[0] as Row).c)
      } catch {
        return -1
      }
    }
    const approvals = (j.exec.query(`SELECT approval_id, run_id, digest, action, key_id, issued_at, expires_at, recorded_at FROM approvals ORDER BY recorded_at LIMIT ${limit} OFFSET ${offset}`) as Row[]).map((r) => ({
      approvalId: String(r.approval_id),
      runId: String(r.run_id),
      digest: String(r.digest),
      action: String(r.action),
      keyId: String(r.key_id),
      issuedAt: Number(r.issued_at),
      expiresAt: Number(r.expires_at),
      recordedAt: Number(r.recorded_at),
      expired: Number(r.expires_at) <= Date.now(),
    }))
    const revokedSet = new Set((j.exec.query('SELECT approval_id FROM revocations') as Row[]).map((r) => String(r.approval_id)))
    const revocations = (j.exec.query('SELECT approval_id, reason, actor, revoked_at FROM revocations ORDER BY revoked_at') as Row[]).map((r) => ({
      approvalId: String(r.approval_id),
      reason: String(r.reason),
      actor: String(r.actor),
      revokedAt: Number(r.revoked_at),
    }))
    const intents = (j.exec.query('SELECT status, COUNT(*) AS c FROM intents GROUP BY status') as Row[]).map((r) => ({
      status: String(r.status),
      count: Number(r.c),
    }))
    const intentRows = (j.exec.query(`SELECT intent_id, project_id, status, action, created_at FROM intents ORDER BY created_at LIMIT ${limit} OFFSET ${offset}`) as Row[]).map(r => ({ intentId: String(r.intent_id), projectId: String(r.project_id), status: String(r.status), action: String(r.action), createdAt: Number(r.created_at) }))
    const audit = (j.exec.query(`SELECT seq, ts, event, actor, entry_hash FROM audit_log ORDER BY seq LIMIT ${limit} OFFSET ${offset}`) as Row[]).map(r => ({ seq: Number(r.seq), ts: String(r.ts), event: String(r.event), actor: String(r.actor), entryHash: String(r.entry_hash) }))
    const locks = (j.exec.query('SELECT project_id, intent_id, acquired_at FROM project_locks') as Row[]).map((r) => ({
      projectId: String(r.project_id),
      intentId: String(r.intent_id),
      acquiredAt: Number(r.acquired_at),
    }))
    const data: Record<string, unknown> = {
      stateDir: j.stateDir,
      dbPath: j.dbPath,
      keyId: j.keyId,
      keysProvisioned: Boolean(j.keyId),
      checkpointSeq: j.exec.checkpointSeq(),
      writesFrozen: j.exec.writesFrozen(),
      auditChainOk: j.exec.verifyAudit(),
      counts: {
        approvals: count('approvals'),
        revocations: count('revocations'),
        intents: count('intents'),
        project_locks: count('project_locks'),
        receipts: count('receipts'),
        reconciliations: count('reconciliations'),
        audit_log: count('audit_log'),
      },
      approvals: approvals.map((a) => ({ ...a, revoked: revokedSet.has(String(a.approvalId)) })),
      revocations,
      intents,
      intentRows,
      audit,
      locks,
    }
    const flow = flowSection(ctx, j.stateDir)
    if (flow) data.flow = flow
    const ok = !Array.isArray(flow?.telemetry) || !flow.telemetry.some(project => project.error)
    ctx.report({ ...data, ok }, (d) => {
      const counts = d.counts as Record<string, number>
      const lines: string[] = [
        `Trusted executor journal: ${d.dbPath}`,
        `  writesFrozen:  ${String(d.writesFrozen)}`,
        `  checkpointSeq: ${d.checkpointSeq}`,
        `  auditChainOk:  ${String(d.auditChainOk)}${!d.auditChainOk && d.checkpointSeq === 0 && counts.audit_log === 0 ? ' (empty journal: no owner action recorded yet)' : ''}`,
        `  counts: approvals=${counts.approvals} revocations=${counts.revocations} intents=${counts.intents} receipts=${counts.receipts} locks=${counts.project_locks} reconciliations=${counts.reconciliations}`,
      ]
      const apps = d.approvals as Array<Record<string, unknown>>
      if (apps.length > 0) {
        lines.push('  approvals:')
        for (const a of apps) {
          lines.push(
            `    ${a.approvalId} run=${a.runId} action=${a.action} ${a.revoked ? 'REVOKED' : a.expired ? 'expired' : 'active'} expires ${new Date(Number(a.expiresAt)).toISOString()}`,
          )
        }
      }
      const lks = d.locks as Array<Record<string, unknown>>
      if (lks.length > 0) {
        lines.push('  project locks:')
        for (const l of lks) lines.push(`    ${l.projectId} -> ${l.intentId}`)
      }
      const f = d.flow as Record<string, any> | undefined
      if (f) {
        lines.push('', `Flow profile ${f.profileRoot} · ${f.installationId} · Flow ${f.flowVersion}`)
        lines.push(`  environment: ${f.environment.ready ? 'ready' : 'NOT READY (' + f.environment.failed.join(', ') + ')'} — run node cli/main.ts doctor for fixes`)
        for (const p of f.projects) lines.push(`  project ${p.projectId}: ${p.mode}${p.teamRulesHash ? ' rules ' + String(p.teamRulesHash).slice(0, 12) : ''} @ ${String(p.baseSha).slice(0, 12)}`)
        lines.push(`  local journal: ${f.journal.ok ? 'ok' : 'BROKEN'} · ${f.journal.events} events · runs ${JSON.stringify(f.journal.byStatus)} · known cost $${f.journal.knownCostUsd} (+${f.journal.unknownCostEvents} unknown)`)
        lines.push('  delivery (Team only; the local journal is the source of truth):', ...renderTelemetry(f.telemetry ?? []).map(l => '  ' + l))
        for (const r of f.runs) lines.push(`  run ${r.runId} [${r.projectId}] ${r.status} at ${r.currentStage ?? '-'}${r.ownerAction ? ' → ' + r.ownerAction : ''}`)
        if (f.serverEnv) lines.push('', 'Server environment (PowerShell):', f.serverEnv.powershell, '', 'Server environment (sh):', f.serverEnv.sh)
      }
      return lines.join('\n')
    })
    return ok ? 0 : 1
  } finally {
    j.exec.close()
  }
}

/** v1.1: profile, environment readiness (separate from candidates), runs and the local journal. */
function flowSection(ctx: CliContext, stateDir: string): Record<string, unknown> | null {
  // The profile owning this state: --profile, else the profile next to it, else the default (migrated v1 state may live elsewhere).
  const root = ctx.has('profile') ? path.resolve(ctx.value('profile')) : fs.existsSync(path.join(path.dirname(stateDir), 'profile.json')) ? path.dirname(stateDir) : defaultProfileRoot()
  let profile
  try { profile = loadProfile(root) } catch (e) { return { profileRoot: root, error: e instanceof Error ? e.message : String(e) } }
  if (!profile) return ctx.has('profile') || root === defaultProfileRoot() ? null : null
  const paths = profilePaths(root, profile)
  if (path.resolve(paths.stateDir) !== path.resolve(stateDir)) return null
  const doc = runDoctor({ root, repoRoot: ctx.repoRoot })
  let journal: Record<string, unknown> = { ok: false, events: 0 }
  let runs: Array<Record<string, unknown>> = []
  if (fs.existsSync(path.join(paths.stateDir, 'journal', 'runs.sqlite'))) {
    const j = new RunJournal(paths.stateDir, profile.installationId)
    try {
      const v = j.verify()
      journal = { ok: v.ok, file: j.file, ...j.stats() }
      const only = ctx.value('run')
      const list = only ? [j.getRun(only)].filter(Boolean) as ReturnType<typeof j.listRuns> : j.listRuns({ limit: Number(ctx.value('runs', { def: '10' })) })
      const flow = { root, profile, paths }
      runs = list.map(r => {
        const decision = r.runId.startsWith('local-') ? readRunArtifact(flow, r.runId, 'decision') as any : undefined
        const events = j.events({ runId: r.runId })
        const issue = events.find(e => e.stage === 'claim-bound')?.metrics?.githubIssueNumber
        const { leaseKeepAliveCommand, hint } = leaseHint(root, r.projectId, r.status, issue)
        return { ...r, leaseKeepAliveCommand, events: events.map(e => ({ eventId: e.eventId, stage: e.stage, outcome: e.outcome, durationMs: e.durationMs })), ownerAction: r.status === 'waiting_owner' ? `${hint}node cli/main.ts start --decide ${r.runId} --choice <proceed_local_approval|research_note_only|defer|reject>` : null, decision: decision?.choice ?? null }
      })
    } finally { j.close() }
  } else journal = { ok: true, events: 0, byStatus: {}, knownCostUsd: 0, unknownCostEvents: 0, note: 'no runs yet' }
  return {
    profileRoot: root, installationId: profile.installationId, flowVersion: profile.flow.version,
    environment: { ready: doc.ok, environmentReady: doc.environmentReady, failed: doc.checks.filter(c => c.status === 'fail').map(c => c.id), warnings: doc.checks.filter(c => c.status === 'warn').map(c => c.id) },
    projects: Object.values(profile.projects).map(p => ({ projectId: p.projectId, mode: p.mode, baseSha: p.baseSha, teamRulesHash: p.team?.rulesHash ?? null })),
    journal, runs, telemetry: (() => { try { return telemetryStatus({ root, profile, paths }, ctx.repoRoot) } catch (e) { return [{ error: e instanceof Error ? e.message : String(e) }] } })(),
    ...(ctx.flag('server-env') ? { serverEnv: serverEnvScript({ root, profile, paths }) } : {}),
  }
}
