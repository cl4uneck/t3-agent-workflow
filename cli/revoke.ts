// cli/revoke.ts — records a revocation in the trusted SQLite journal (BEGIN IMMEDIATE).
import type { CliContext } from './main.ts'

export async function revoke(ctx: CliContext): Promise<number> {
  const approvalId = ctx.value('approval-id', { required: true })
  const reason = ctx.value('reason', { def: 'revoked by owner' })
  const actor = ctx.value('actor', { def: 'owner' })
  const j = ctx.openJournal()
  try {
    const r = j.exec.revokeApproval({ approvalId, reason, actor, nowMs: Date.now() })
    if (!r.ok) {
      return ctx.error(r.code, `cannot revoke approval ${approvalId}: ${r.code}`)
    }
    return ctx.report(
      {
        approvalId,
        reason,
        actor,
        alreadyRevoked: r.alreadyRevoked,
        stateDir: j.stateDir,
      },
      (d) =>
        [
          d.alreadyRevoked ? 'Approval was already revoked' : 'Approval revoked',
          `  approvalId:     ${d.approvalId}`,
          `  alreadyRevoked: ${String(d.alreadyRevoked)}`,
          `  reason:         ${d.reason}`,
          `  actor:          ${d.actor}`,
        ].join('\n'),
    )
  } finally {
    j.exec.close()
  }
}