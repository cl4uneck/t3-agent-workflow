import { createCandidateBinding, isHash } from './candidate.ts'
import type { CandidateReceipt } from './candidate.ts'
import { isTrustedCollector } from './types.ts'
import type { CollectorProvenance, StateMachineEvent } from './types.ts'

type Inspection = { exists: boolean; commitExists?: boolean; artifactExists?: boolean; clean?: boolean; unknownFiles?: boolean; candidateSha?: string; baseSha?: string; patchHash?: string; diffHash?: string }
export function reconcileInterruptedIntent(input: { intent: CandidateReceipt; fenceProof: { writerStopped: boolean; workspaceAccessRevoked: boolean; fenceEvidenceHash: string }; workspaceInspection: Inspection; trustedCollector?: boolean; collectorProvenance?: CollectorProvenance }): { outcome: 'blocked_unfenced' | 'absent' | 'done' | 'unresolved'; canUnlock: boolean; reason?: string; proofEvent?: StateMachineEvent; receipt?: CandidateReceipt } {
  const { intent, fenceProof: f, workspaceInspection: w } = input
  if (!f || f.writerStopped !== true || f.workspaceAccessRevoked !== true || !isHash(f.fenceEvidenceHash) || /^0+$/.test(f.fenceEvidenceHash)) return { outcome: 'blocked_unfenced', canUnlock: false }
  if ((intent?.candidateSha && intent.candidateSha === intent.baseSha) ||
      (w?.candidateSha && (w.candidateSha === w.baseSha || w.candidateSha === intent?.baseSha)))
    return { outcome: 'unresolved', canUnlock: false, reason: 'unchanged_base_sha' }
  try { createCandidateBinding(intent) } catch { return { outcome: 'unresolved', canUnlock: false } }
  if (!w) return { outcome: 'unresolved', canUnlock: false }
  const event = { type: 'proof' as const, trusted: input.trustedCollector === true && isTrustedCollector(input.collectorProvenance), digest: intent.digest, patch: intent.patchHash, fenced: true, fenceEvidenceHash: f.fenceEvidenceHash }
  if (w.exists === false && w.commitExists === false && w.artifactExists === false) return { outcome: 'absent', canUnlock: event.trusted, proofEvent: { ...event, result: 'absent' } }
  if (w.exists === true && w.clean === true && w.unknownFiles === false && w.candidateSha === intent.candidateSha && w.baseSha === intent.baseSha && w.patchHash === intent.patchHash && w.diffHash === intent.diffHash) return { outcome: 'done', canUnlock: event.trusted, receipt: { ...intent }, proofEvent: { ...event, result: 'done', sha: intent.candidateSha, generation: 1 } }
  return { outcome: 'unresolved', canUnlock: false }
}
