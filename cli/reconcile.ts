// cli/reconcile.ts — journal backup, witness rollback check and fenced intent reconciliation.
import * as path from 'node:path'
import * as fs from 'node:fs'
import { createPublicKey } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { verifyAndRestoreJournal, signFencingProof, assertSafePathNoSymlinks, readOwnerPrivateKeySafe } from '../engine/executor.ts'
import { createEncryptedBackup, restoreEncryptedBackup, generateBackupKeyFile, readBackupWitness, validateBackupPaths } from '../engine/backup-crypto.ts'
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
  if (ctx.has('encrypted-backup')) {
    if (ctx.has('witness-out') && !ctx.value('witness-out').trim()) return ctx.error('INVALID_WITNESS', 'witness output path must not be empty')
    const stateDir = ctx.stateDir()
    const destFile = path.resolve(ctx.value('encrypted-backup'))
    const keyFile = path.resolve(ctx.value('backup-key-file', { required: true }))
    const rel = path.relative(stateDir, keyFile)
    if (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep)) return ctx.error('BACKUP_KEY_INSIDE_STATE', 'backup key must be outside the state directory')
    try {
      validateBackupPaths({ stateDir, destFile, keyFile, witnessOutFile: ctx.value('witness-out') || undefined })
      if (ctx.flag('generate-backup-key')) generateBackupKeyFile(keyFile)
      const j = ctx.openJournal()
      try {
        const r = await createEncryptedBackup({ stateDir, exec: j.exec, destFile, keyFile, witnessOutFile: ctx.value('witness-out') || undefined })
        return ctx.report({ mode: 'encrypted-backup', ...r })
      } finally { j.exec.close() }
    } catch (e) {
      const code = e instanceof Error ? e.message : ''
      if (['UNSAFE_DESTINATION', 'BACKUP_KEY_INVALID', 'BACKUP_KEY_INSIDE_STATE', 'BACKUP_INTEGRITY_FAILED'].includes(code)) return ctx.error(code, code)
      throw e
    }
  }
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

  if (ctx.has('restore-check') || ctx.has('restore-encrypted')) {
    const encrypted = ctx.has('restore-encrypted')
    const snapshotPath = path.resolve(ctx.value(encrypted ? 'restore-encrypted' : 'restore-check'))
    const restoreDir = path.resolve(ctx.value('restore-dir', { required: true }))
    try { assertSafePathNoSymlinks(restoreDir) } catch { return ctx.error('UNSAFE_DESTINATION', 'unsafe restore directory') }
    const targetDb = path.join(restoreDir, 'journal.db')
    if (fs.existsSync(targetDb)) return ctx.error('RESTORE_TARGET_EXISTS', 'restore target journal.db already exists')
    let witness: { checkpointSeq: number; auditHeadHash: string; stateCommitmentHash?: string; runJournalHeadHash?: string | null; bundleSha256?: string } | undefined
    const witnessFile = ctx.value('witness-file')
    const keyFile = encrypted ? path.resolve(ctx.value('backup-key-file', { required: true })) : ''
    if (encrypted && ctx.has('witness-file') && !witnessFile) return ctx.error('INVALID_WITNESS', 'missing witness file')
    if (witnessFile) {
      try {
        witness = encrypted ? readBackupWitness(witnessFile, snapshotPath, keyFile) : JSON.parse(fs.readFileSync(path.resolve(witnessFile), 'utf8'))
      } catch { return ctx.error('INVALID_WITNESS', 'witness file is invalid') }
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
    if (encrypted) {
      const stateCommitmentHash = witness?.stateCommitmentHash ?? stateHash
      const headText = ctx.value('witness-run-head')
      const runJournalHeadHash = ctx.has('witness-run-head') ? (headText === 'null' ? null : headText) : witness?.runJournalHeadHash
      const bundleSha256 = ctx.has('witness-bundle-sha256') ? ctx.value('witness-bundle-sha256') : witness?.bundleSha256
      if (!stateCommitmentHash || (ctx.has('witness-state-hash') && !stateHash) ||
          (runJournalHeadHash !== null && !/^[0-9a-f]{64}$/.test(runJournalHeadHash ?? '')) ||
          !/^[0-9a-f]{64}$/.test(bundleSha256 ?? '') ||
          (witness && (witness.runJournalHeadHash !== runJournalHeadHash || witness.bundleSha256 !== bundleSha256))) {
        return ctx.error('INVALID_WITNESS', 'missing or conflicting encrypted backup witness fields')
      }
      try {
        const r = restoreEncryptedBackup({ bundleFile: snapshotPath, restoreDir, keyFile, witness: {
          checkpointSeq: seq, auditHeadHash: expectedHash, stateCommitmentHash, runJournalHeadHash, bundleSha256,
        } })
        return ctx.report({ mode: 'restore-encrypted', ...r })
      } catch (e) {
        const code = e instanceof Error ? e.message : ''
        if (code === 'WITNESS_MISMATCH' && e instanceof Error && 'rollbackDetected' in e && 'writesFrozen' in e)
          return ctx.error(code, code, { rollbackDetected: e.rollbackDetected, writesFrozen: e.writesFrozen })
        if (['UNSAFE_DESTINATION', 'BACKUP_KEY_INVALID', 'BACKUP_KEY_INSIDE_STATE', 'BACKUP_INTEGRITY_FAILED', 'RESTORE_TARGET_EXISTS', 'WITNESS_MISMATCH', 'INVALID_WITNESS'].includes(code)) return ctx.error(code, code)
        throw e
      }
    }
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
