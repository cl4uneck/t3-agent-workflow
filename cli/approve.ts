// cli/approve.ts — owner-signs and records an approval claim in the trusted journal.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { randomUUID } from 'node:crypto'
import { computeProposalDigest } from '../engine/canonical.ts'
import type { ProposalRevision } from '../engine/types.ts'
import { normalizeRepoPath } from '../engine/canonical.ts'
import { signApprovalClaim } from '../engine/approval.ts'
import type { ApprovalClaim } from '../engine/approval.ts'
import type { CliContext } from './main.ts'

const SHA256_RE = /^[0-9a-f]{64}$/i

export async function approve(ctx: CliContext): Promise<number> {
  const proposalFile = ctx.has('proposal') ? ctx.value('proposal') : ''
  let digest = ctx.value('digest')
  const runId = ctx.value('run-id', { def: 'manual' })
  const nonce = ctx.value('nonce', { def: randomUUID() })
  const action = ctx.value('action', { def: 'apply_local_patch' })
  const owner = ctx.value('owner', { def: 'owner' })
  const ttlText = ctx.value('ttl-sec', { def: '3600' })
  const ttlSec = Number.parseInt(ttlText, 10)
  if (!Number.isSafeInteger(ttlSec) || ttlSec <= 0 || ttlSec > 86400) {
    return ctx.error('INVALID_TTL', `--ttl-sec must be a positive integer, got ${JSON.stringify(ttlText)}`)
  }

  let proposal: ProposalRevision | undefined
  if (proposalFile) {
    let raw: unknown
    try {
      raw = JSON.parse(fs.readFileSync(path.resolve(proposalFile), 'utf8'))
    } catch (e) {
      return ctx.error('PROPOSAL_READ', `cannot read proposal: ${e instanceof Error ? e.message : String(e)}`)
    }
    try {
      const p = raw as ProposalRevision
      if (!p || p.schemaVersion !== 1 || typeof p.project !== 'string' || !p.project.trim() || typeof p.revision !== 'string' || !p.revision.trim() || typeof p.goal !== 'string' || !p.goal.trim() || typeof p.revisionId !== 'string' || !p.revisionId.trim() || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(p.baseSha) || !p.policy || typeof p.policy !== 'object' || !p.limits || typeof p.limits !== 'object' || !Array.isArray(p.allowedPaths) || !p.allowedPaths.length || !Array.isArray(p.requiredTests) || !p.requiredTests.length || !Array.isArray(p.allowedActions) || p.allowedActions.some(x => !['propose','research_note','apply_local_patch'].includes(x)) || !['propose','research_note','apply_local_patch'].includes(action) || !p.allowedActions.includes(action) || p.allowedPaths.some(x => typeof x !== 'string' || normalizeRepoPath(x) !== x) || p.requiredTests.some(x => typeof x !== 'string' || !x.trim()) || !Number.isFinite(Date.parse(p.expiresAt)) || Date.parse(p.expiresAt) <= Date.now()) throw new Error('proposal schema, action, paths, tests, baseSha or expiry is invalid')
      const source = p.source as { sourceId?: unknown; sourceRevision?: unknown } | null
      if (!source || typeof source.sourceId !== 'string' || !source.sourceId.trim() || source.sourceId !== source.sourceId.trim() || typeof source.sourceRevision !== 'number' || !Number.isSafeInteger(source.sourceRevision) || source.sourceRevision <= 0) throw new Error('proposal sourceId and positive sourceRevision are required')
      proposal = p
      digest = computeProposalDigest(p)
    } catch (e) {
      return ctx.error('INVALID_PROPOSAL', `invalid proposal revision: ${e instanceof Error ? e.message : String(e)}`)
    }
  }
  if (!proposalFile && !SHA256_RE.test(digest)) return ctx.error('INVALID_DIGEST', '--digest must be a 64-character hex SHA-256 (or provide --proposal)')
  if (!proposalFile && !ctx.flag('unsafe-raw-digest')) return ctx.error('UNSAFE_RAW_DIGEST', 'raw digest approvals require explicit --unsafe-raw-digest; prefer --proposal')
  if (!['propose','research_note','apply_local_patch'].includes(action)) return ctx.error('INVALID_ACTION', 'unsupported approval action')
  if (!SHA256_RE.test(digest)) {
    return ctx.error('INVALID_DIGEST', '--digest must be a 64-character hex SHA-256 (or provide --proposal)')
  }

  // The keypair lives in <state-dir>/keys. The private key is used only here in-process
  // and is never part of any report, log line or error message.
  const j = ctx.openJournal(true)
  try {
    const nowMs = Date.now()
    const proposalExpiry = proposal ? Date.parse(proposal.expiresAt) : undefined
    const claim: ApprovalClaim = {
      schemaVersion: 1,
      approvalId: randomUUID(),
      runId,
      digest,
      nonce,
      action,
      issuedAt: nowMs,
      expiresAt: Math.min(nowMs + ttlSec * 1000, proposalExpiry ?? Infinity),
      ownerSubject: owner,
      keyId: j.keyId,
    }
    const signed = signApprovalClaim(claim, j.privateKeyPem)
    const r = j.exec.recordApproval({
      proposal,
      ...(!proposal ? { projectId: 'manual', sourceId: `raw:${digest}`, sourceRevision: 1 } : { sourceRevision: (proposal.source as { sourceRevision: number }).sourceRevision }),
      supersedeSameRevision: ctx.flag('supersede-same-revision'),
      signedClaim: signed,
      publicKeyPem: j.publicKeyPem,
      expected: { runId, digest, nonce, action },
      nowMs,
    })
    if (!r.ok) {
      const reason = r.ok === false && 'reason' in r ? String((r as { reason?: string }).reason ?? '') : ''
      return ctx.error(r.code, `approval rejected: ${reason || 'unknown'}`)
    }
    return ctx.report(
      {
        approvalId: claim.approvalId,
        keyId: j.keyId,
        runId,
        digest,
        nonce,
        action,
        owner,
        issuedAt: claim.issuedAt,
        expiresAt: claim.expiresAt,
        ttlSec,
        source: proposalFile ? 'proposal' : 'flags',
        recordedIn: j.dbPath,
      },
      (d) =>
        [
          'Approval recorded (owner-signed Ed25519 claim)',
          `  approvalId: ${d.approvalId}`,
          `  keyId:       ${d.keyId}`,
          `  runId:       ${d.runId}`,
          `  digest:      ${d.digest}`,
          `  nonce:       ${d.nonce}`,
          `  action:      ${d.action}`,
          `  owner:       ${d.owner}`,
          `  issuedAt:    ${new Date(Number(d.issuedAt)).toISOString()}`,
          `  expiresAt:   ${new Date(Number(d.expiresAt)).toISOString()}`,
          `  journal:     ${d.recordedIn}`,
          `  keys:        ${path.join(j.stateDir, 'keys', 'owner_ed25519.pem')}  (private key is never printed)`,
        ].join('\n'),
    )
  } finally {
    j.exec.close()
  }
}
