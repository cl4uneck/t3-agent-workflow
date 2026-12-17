// cli/reconcile.ts — journal backup, witness rollback check and fenced intent reconciliation.
import * as path from 'node:path'
import * as fs from 'node:fs'
import { createPublicKey } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { verifyAndRestoreJournal, signFencingProof, assertSafePathNoSymlinks, readOwnerPrivateKeySafe } from '../engine/executor.ts'
import type { CliContext } from './main.ts'

function formatRestore(d: Record<string, unknown>): string {
  return [
    'Restore-check (snapshot -> separate dir, witness comparison)',
    `  integrity:        ${d.integrity}`,
    `  checkpointSeq:    ${d.checkpointSeq}`,
    `  witnessSeq:       ${d.witnessSeq}`,
    `  witnessComplete=${d.witnessComplete}`,
    `  witnessHashMatch=${d.witnessHashMatch}`,
    `  rollbackDetected=${d.rollbackDetected}`,
    `  writesFrozen=${d.writesFrozen}`,
    `  auditChainOk:     ${d.auditChainOk}`,
    `  restored db:      ${d.dbPath}`,
  ].join('\n')
}

export async function reconcile(ctx: CliContext): Promise<number> {
  if (ctx.has('backup')) {
    const dest = path.resolve(ctx.value('backup'))
    const j = ctx.openJournal()
    try {
      const r = await j.exec.backupJournal(dest)
      return ctx.report(
        { mode: 'backup', path: r.path, checkpointSeq: r.checkpointSeq },
        (d) => [`Journal backup written`, `  path:          ${d.path}`, `  checkpointSeq: ${d.checkpointSeq}`].join('\n'),
      )
    } finally {
      j.exec.close()
    }
  }

  if (ctx.has('restore-check')) {
    const snapshotPath = path.resolve(ctx.value('restore-check'))
    const restoreDir = path.resolve(ctx.value('restore-dir', { required: true }))
    try { assertSafePathNoSymlinks(restoreDir) } catch { return ctx.error('UNSAFE_DESTINATION', 'unsafe restore directory') }
    const targetDb = path.join(restoreDir, 'journal.db')
    if (fs.existsSync(targetDb)) return ctx.error('RESTORE_TARGET_EXISTS', 'restore target journal.db already exists')
    let witness: { checkpointSeq: number; auditHeadHash: string; stateCommitmentHash?: string } | undefined
    const witnessFile = ctx.value('witness-file')
    if (witnessFile) {
      try { witness = JSON.parse(fs.readFileSync(path.resolve(witnessFile), 'utf8')) } catch { return ctx.error('INVALID_WITNESS', 'witness file is invalid') }
    }
    const seqText = ctx.value('witness-seq')
    const hashText = ctx.value('witness-hash')
    const stateHash = ctx.value('witness-state-hash')
    const seq = witness ? witness.checkpointSeq : Number(seqText)
    const expectedHash = witness ? witness.auditHeadHash : hashText
    if (!Number.isSafeInteger(seq) || seq < 0 || (!witness && !/^\d+$/.test(seqText)) || !/^[0-9a-f]{64}$/.test(expectedHash ?? '') || (witness?.stateCommitmentHash !== undefined && !/^[0-9a-f]{64}$/.test(witness.stateCommitmentHash))) return ctx.error('INVALID_WITNESS', 'invalid witness sequence or hashes')
    if (stateHash && !/^[0-9a-f]{64}$/.test(stateHash)) return ctx.error('INVALID_WITNESS', 'invalid witness state hash')
    if (witness && stateHash && stateHash !== witness.stateCommitmentHash) return ctx.error('INVALID_WITNESS', 'witness state hash disagrees')
    if (witness && ((ctx.has('witness-seq') && (!/^\d+$/.test(seqText) || Number(seqText) !== seq)) || (ctx.has('witness-hash') && hashText !== expectedHash))) return ctx.error('INVALID_WITNESS', 'witness file and explicit witness values disagree')
    let r: ReturnType<typeof verifyAndRestoreJournal>
    try { r = verifyAndRestoreJournal({ snapshotPath, restoreDir, witnessSeq: seq, witnessAuditHeadHash: expectedHash, witnessStateCommitmentHash: witness?.stateCommitmentHash ?? (stateHash || undefined) }) } catch (e) {
      if (!fs.existsSync(targetDb)) throw e
      return ctx.report({ mode: 'restore-check', dbPath: targetDb, integrity: 'corrupt', checkpointSeq: -1, witnessSeq: seq, witnessComplete: false, witnessMismatch: true, rollbackDetected: true, writesFrozen: true, auditChainOk: false, witnessHashMatch: false }, formatRestore)
    }
    let actualHash = ''
    try { const restored = new DatabaseSync(r.dbPath); try { actualHash = String((restored.prepare("SELECT value FROM journal_meta WHERE key='audit_head_hash'").get() as { value: unknown }).value) } finally { restored.close() } } catch { actualHash = '' }
    const witnessHashMatch = actualHash === expectedHash
    if (r.checkpointSeq >= seq && r.rollbackDetected && r.integrity === 'ok' && r.auditChainOk) return ctx.error('WITNESS_MISMATCH', 'restored journal does not match independent witness', { writesFrozen: r.writesFrozen })
    return ctx.report(
      {
        mode: 'restore-check',
        dbPath: r.dbPath,
        integrity: r.integrity,
        checkpointSeq: r.checkpointSeq,
        witnessSeq: r.witnessSeq,
        rollbackDetected: r.rollbackDetected,
        witnessHashMatch,
        witnessComplete: r.witnessComplete,
        witnessMismatch: r.witnessMismatch,
        writesFrozen: r.writesFrozen,
        auditChainOk: r.auditChainOk,
      },
      formatRestore,
    )
  }

  const intentId = ctx.value('intent-id', { required: true })
  const actor = ctx.value('actor', { def: 'owner' })
  const targetRepo = ctx.has('target-repo') ? ctx.value('target-repo') : ''
  const fenceHash = ctx.value('evidence-hash', { def: ctx.value('fence-hash') }), fencedBy = ctx.value('fenced-by'), stoppedText = ctx.value('stopped-at')
  const stoppedAt = /^\d+$/.test(stoppedText) ? Number(stoppedText) : Date.parse(stoppedText)
  const complete = ctx.flag('writer-stopped') && ctx.flag('workspace-revoked') && /^[0-9a-f]{64}$/i.test(fenceHash) && !/^0+$/i.test(fenceHash) && !!fencedBy.trim() && Number.isFinite(stoppedAt) && stoppedAt > 0
  const j = ctx.openJournal()
  try {
    if (j.exec.writesFrozen()) return ctx.error('WRITES_FROZEN', 'writes are frozen')
    if (!complete) return ctx.error('FENCE_REQUIRED', 'pass --writer-stopped --workspace-revoked --fence-hash (or --evidence-hash), --fenced-by and --stopped-at')
    let privateKeyPem: string
    try { privateKeyPem = readOwnerPrivateKeySafe(path.join(j.stateDir, 'keys', 'owner_ed25519.pem'), j.stateDir) } catch (e) { return ctx.error((e as NodeJS.ErrnoException).code === 'ENOENT' ? 'OWNER_KEY_MISSING' : 'INVALID_KEY', 'owner private key missing or invalid') }
    try {
      if (stoppedAt > Date.now() + 60_000 || createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }) !== createPublicKey(j.publicKeyPem).export({ type: 'spki', format: 'pem' })) return ctx.error('FENCE_REQUIRED', 'invalid fencing keypair or timestamp')
    } catch { return ctx.error('FENCE_REQUIRED', 'invalid fencing keypair or timestamp') }
    let fenceProof: any = { writerStopped: false, workspaceAccessRevoked: false }
    if (complete) {
      const intent = j.exec.getIntent(intentId)
      if (!intent) return ctx.error('INTENT_NOT_FOUND', 'intent not found', { intentId })
      fenceProof = signFencingProof({ schemaVersion: 1, intentId, projectId: intent.project_id, workspaceId: intent.workspace_path, writerStopped: true, workspaceAccessRevoked: true, fenceEvidenceHash: fenceHash, fencedBy, stoppedAt }, privateKeyPem)
    }
    const r = await j.exec.reconcileIntent({ intentId, fenceProof, actor, nowMs: Date.now() })
    if (!r.ok) {
      const hint = r.code === 'FENCE_REQUIRED' ? ' (pass --writer-stopped --workspace-revoked --fence-hash (or --evidence-hash) --fenced-by and --stopped-at)' : ''
      return ctx.error(r.code, `reconcile blocked: ${r.code}${hint}`, { intentId })
    }
    const data: Record<string, unknown> = { mode: 'intent', intentId, outcome: r.outcome, actor }
    if (r.receipt) data.receipt = r.receipt
    if (r.detail) data.detail = r.detail
    if (targetRepo) data.targetRepo = targetRepo
    return ctx.report(
      data,
      (d) => [
        `Reconciled intent ${d.intentId}`,
        `  outcome: ${d.outcome}`,
        ...(d.receipt ? [`  receipt: ${(d.receipt as { receiptId?: string }).receiptId ?? JSON.stringify(d.receipt)}`] : []),
        ...(d.detail ? [`  detail:  ${d.detail}`] : []),
        ...(d.targetRepo ? [`  target:  ${d.targetRepo}`] : []),
      ].join('\n'),
    )
  } finally {
    j.exec.close()
  }
}
