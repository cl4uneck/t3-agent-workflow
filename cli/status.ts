// cli/status.ts — inspects the trusted SQLite journal and verifies the audit chain.
import type { CliContext } from './main.ts'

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
    return ctx.report(data, (d) => {
      const counts = d.counts as Record<string, number>
      const lines: string[] = [
        `Trusted executor journal: ${d.dbPath}`,
        `  writesFrozen:  ${String(d.writesFrozen)}`,
        `  checkpointSeq: ${d.checkpointSeq}`,
        `  auditChainOk:  ${String(d.auditChainOk)}`,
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
      return lines.join('\n')
    })
  } finally {
    j.exec.close()
  }
}
