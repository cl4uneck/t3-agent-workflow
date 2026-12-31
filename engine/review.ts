import { canonicalJson, computeProposalDigest, sha256Hex } from './canonical.ts'
import { revisionPatchBinding } from './patch-binding.ts'
import type { ProposalRevision } from './types.ts'
import { isCommit, isHash } from './candidate.ts'
import { transition } from './state-machine.ts'
import { isTrustedCollector } from './types.ts'
import type { CollectorProvenance, StateMachineEvent, StateMachineState } from './types.ts'

type Binding = { digest: string; candidateSha: string; patchHash: string; generation: number }
type Suite = Binding & { suiteId: string; runnerToolSha256: string; exitCode: number; complete: boolean; total: number; passed: number; failed: number; skipped: number; executedTests: { name: string; status: string }[] }
type SuiteExpected = Binding & { suiteId: string; runnerToolSha256: string; requiredTests: string[] }
type Review = Binding & { auditId: string; reviewerId: string; reviewerModelFamily: string; verdict: string; findings: unknown[]; evidenceSummary: string }
type ReviewExpected = Binding & { auditId: string; authorId: string; authorModelFamily: string; requireCrossFamily: boolean; proposal?: ProposalRevision }
function bindingValid(r: Binding, e: Binding): boolean { return isHash(e.digest) && r.digest === e.digest && isHash(e.patchHash) && r.patchHash === e.patchHash && isCommit(e.candidateSha) && r.candidateSha === e.candidateSha && e.generation === 1 && r.generation === 1 }
function reportHash(report: unknown): string { return sha256Hex(canonicalJson(report)) }
export function verifyTestSuiteReport(report: Suite, expected: SuiteExpected, collectorProvenance?: CollectorProvenance): { accepted: boolean; reasons: string[]; event?: StateMachineEvent | null } {
  const reasons: string[] = []
  if (!report || !expected || !bindingValid(report, expected)) return { accepted: false, reasons: ['binding mismatch'], event: null }
  if (!expected.suiteId || report.suiteId !== expected.suiteId) reasons.push('suite mismatch')
  if (!isHash(expected.runnerToolSha256) || report.runnerToolSha256 !== expected.runnerToolSha256) reasons.push('runner mismatch')
  if (reasons.length) return { accepted: false, reasons, event: null }
  if (report.exitCode !== 0 || report.complete !== true || !Number.isSafeInteger(report.total) || report.total <= 0 || report.passed !== report.total || report.failed !== 0 || report.skipped !== 0) reasons.push('suite incomplete or failed')
  if (!Array.isArray(expected.requiredTests) || expected.requiredTests.length === 0 || new Set(expected.requiredTests).size !== expected.requiredTests.length || expected.requiredTests.some(n => typeof n !== 'string' || !n.trim()) || !Array.isArray(report.executedTests) || report.executedTests.length !== report.total || new Set(report.executedTests.map(t => t?.name)).size !== report.executedTests.length || report.executedTests.some(t => !t || typeof t.name !== 'string' || !t.name.trim() || t.status !== 'pass') || expected.requiredTests.some(n => !report.executedTests.some(t => t.name === n && t.status === 'pass'))) reasons.push('required tests missing or invalid')
  let hash: string; try { hash = reportHash(report) } catch { return { accepted: false, reasons: [...reasons, 'invalid report'] } }
  const accepted = reasons.length === 0
  return { accepted, reasons, event: { type: 'tests', trusted: isTrustedCollector(collectorProvenance), digest: expected.digest, patch: expected.patchHash, sha: expected.candidateSha, generation: 1, id: 'suite', hash, total: report.total, passed: report.passed, complete: accepted } }
}
export function verifyIndependentReviewReport(report: Review, expected: ReviewExpected, collectorProvenance?: CollectorProvenance): { accepted: boolean; reasons: string[]; event?: StateMachineEvent | null } {
  const reasons: string[] = []
  if (!report || !expected || !bindingValid(report, expected)) return { accepted: false, reasons: ['binding mismatch'], event: null }
  if (!expected.auditId || report.auditId !== expected.auditId) reasons.push('audit mismatch')
  if (expected.proposal) {
    try {
      const binding = revisionPatchBinding(expected.proposal)
      if (computeProposalDigest(expected.proposal) !== expected.digest || (binding && binding.patchHash !== expected.patchHash))
        reasons.push('proposal binding mismatch')
      if (binding) expected = { ...expected, authorId: binding.authorId, authorModelFamily: binding.authorModelFamily, requireCrossFamily: true }
    } catch { reasons.push('invalid patch binding') }
  }
  if (reasons.length) return { accepted: false, reasons, event: null }
  const norm = (v: unknown) => typeof v === 'string' ? v.normalize('NFC').trim().toLowerCase() : ''
  if (!norm(expected.authorId) || !norm(report.reviewerId) || norm(report.reviewerId) === norm(expected.authorId)) reasons.push('reviewer not independent')
  if (expected.requireCrossFamily && (!norm(expected.authorModelFamily) || !norm(report.reviewerModelFamily) || norm(report.reviewerModelFamily) === norm(expected.authorModelFamily))) reasons.push('model family mismatch')
  if (report.verdict !== 'clean' || !Array.isArray(report.findings) || report.findings.length !== 0) reasons.push('unclean review')
  if (typeof report.evidenceSummary !== 'string' || !report.evidenceSummary.trim()) reasons.push('missing evidence')
  let hash: string; try { hash = reportHash(report) } catch { return { accepted: false, reasons: [...reasons, 'invalid report'] } }
  const accepted = reasons.length === 0
  return { accepted, reasons, event: { type: 'review', trusted: isTrustedCollector(collectorProvenance), digest: expected.digest, patch: expected.patchHash, sha: expected.candidateSha, generation: 1, id: 'audit', hash, independent: accepted, clean: accepted } }
}
export function evaluateReadiness(state: StateMachineState, digest: string, events: StateMachineEvent[]): { ready: boolean; phase: StateMachineState['phase']; reasons: string[]; state: StateMachineState } {
  const result = events.reduce((s, e) => transition(s, e, digest), state)
  return { ready: result.phase === 'READY', phase: result.phase, reasons: result.phase === 'READY' ? [] : [`blocked: ${result.phase}`], state: result }
}
