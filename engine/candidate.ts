import { isTrustedCollector } from './types.ts'
import type { CollectorProvenance, StateMachineEvent } from './types.ts'

export type CandidateReceipt = { digest: string; patchHash: string; baseSha: string; candidateSha: string; diffHash: string; generation: 1; workspaceId: string; recordedAt: string }
export const isHash = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)
export const isCommit = (v: unknown): v is string => typeof v === 'string' && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(v)
export function createCandidateBinding(input: CandidateReceipt): CandidateReceipt {
  if (!input || !isHash(input.digest) || !isHash(input.patchHash) || !isHash(input.diffHash) || !isCommit(input.baseSha) || !isCommit(input.candidateSha) || input.candidateSha === input.baseSha || input.generation !== 1 || typeof input.workspaceId !== 'string' || !input.workspaceId.trim() || typeof input.recordedAt !== 'string' || !input.recordedAt.trim()) throw new TypeError('Invalid candidate binding')
  return { ...input }
}
export function verifyCandidateIntegrity(input: { receipt: CandidateReceipt; observedBaseSha: string; observedCandidateSha: string; observedDiffHash: string; observedPatchHash: string; collectorProvenance?: CollectorProvenance }): { accepted: boolean; reasons: string[]; event?: StateMachineEvent } {
  try { createCandidateBinding(input.receipt) } catch { return { accepted: false, reasons: ['invalid receipt'] } }
  const r = input.receipt
  const reasons = [input.observedBaseSha !== r.baseSha && 'base mismatch', input.observedCandidateSha !== r.candidateSha && 'candidate mismatch', input.observedDiffHash !== r.diffHash && 'diff mismatch', input.observedPatchHash !== r.patchHash && 'patch mismatch'].filter(Boolean) as string[]
  return reasons.length ? { accepted: false, reasons } : { accepted: true, reasons, event: { type: 'ack', trusted: isTrustedCollector(input.collectorProvenance), digest: r.digest, patch: r.patchHash, sha: r.candidateSha, generation: 1 } }
}
