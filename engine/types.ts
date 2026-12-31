import type { PatchBinding } from './patch-binding.ts'

export const SCHEMA_VERSION = 1 as const
export type Role = 'research_reproduction' | 'research_impact' | 'author' | 'reviewer'
export type TriageConfig = {
  schemaVersion: 1; project: string; repositories: { host: string; repoId: string; baseBranch: string }[];
  dedup: { threshold: number }; scoring: { weights: Record<string, number>; min: number; max: number };
  research: { lanes: { role: Role; timeoutMs: number }[] }; budget: { maxCalls: number; maxDurationMs: number; maxConcurrency: number };
  providers: { role: Role; provider: string; model: string; paid: boolean; providerHardLimitEnforced: boolean }[];
  allowedActions: string[]; allowedPaths: string[]; blockedPaths: string[]; requiredTests: string[];
  approvalTtlMs: number; isolationMode: 'synthetic' | 'os' | 'container'
}
export type ValidatedConfig = TriageConfig & { readonly validated: true }
export type ConfigValidationError = { path: string; message: string }
export type SourceSnapshot = { schemaVersion: 1; kind: 'source'; host: string; repoId: string; issueId: string; revision: string; title: string; body: string }
export type ProposalRevision = { schemaVersion: 1; project: string; source: unknown; revision: string; baseSha: string; goal: string; revisionId: string; allowedActions: string[]; allowedPaths: string[]; requiredTests: string[]; policy: unknown; limits: unknown; expiresAt: string }
export type BoundProposalRevision = ProposalRevision & {
  readonly digest: string
  readonly policy: Record<string, unknown> & { patchBinding: PatchBinding }
}
export type WorkflowRunKey = { schemaVersion: 1; project: string; sourceId: string; revisionId: string; workflow: string }
export type StepResult = { schemaVersion: 1; kind: 'step_result'; status: 'success' | 'failed' | 'unknown'; output: unknown }
export type StateMachineEvent = { type: 'grant' | 'reserve' | 'start' | 'write' | 'crash' | 'cancel' | 'reject' | 'expire' | 'base_changed' | 'change' | 'proof' | 'ack' | 'candidate' | 'tests' | 'review'; digest: string; trusted: boolean; [key: string]: unknown }
export type StateMachineState = { phase: 'WAIT' | 'GRANTED' | 'RESERVED' | 'STARTED' | 'WRITTEN' | 'UNKNOWN' | 'CANCELED' | 'CLOSED' | 'ACTIVE' | 'READY' | 'CONFLICT'; intent: 'none' | 'pending' | 'done' | 'absent'; starts: number; writes: number; schemaVersion?: 1; patch?: string; observed?: string; sha?: string; tests?: {hash: string; ok: boolean}; review?: {hash: string; ok: boolean} }
export type ApprovalClaim = { schemaVersion: 1; kind: 'approval'; digest: string; expiresAt: string }
export type CandidateBinding = { schemaVersion: 1; kind: 'candidate'; patch: string; sha: string; generation: number }
export type EvidenceReport = { schemaVersion: 1; kind: 'tests' | 'review'; binding: CandidateBinding; hash: string; ok: boolean }

export type CollectorProvenance = { trustedExecutor: boolean; collectedBy: string }
export function isTrustedCollector(p: CollectorProvenance | undefined): boolean { return p?.trustedExecutor === true && typeof p.collectedBy === 'string' && !!p.collectedBy.trim() }
