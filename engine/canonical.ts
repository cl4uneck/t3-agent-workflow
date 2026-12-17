import { createHash } from 'node:crypto'
import path from 'node:path'
import type { ProposalRevision, WorkflowRunKey } from './types.ts'

export function canonicalJson(value: unknown): string {
  const ancestors = new Set<object>()
  function encode(v: unknown): string {
    if (v === null || typeof v === 'string' || typeof v === 'boolean') return JSON.stringify(v)
    if (typeof v === 'number' && Number.isFinite(v)) return JSON.stringify(v)
    if (typeof v !== 'object') throw new TypeError('Unsupported JSON value')
    if (ancestors.has(v)) throw new TypeError('Circular JSON value')
    if (!Array.isArray(v) && Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null) throw new TypeError('Expected plain object')
    if (Object.getOwnPropertySymbols(v).length) throw new TypeError('Symbol keys are unsupported')
    ancestors.add(v)
    let result: string
    if (Array.isArray(v)) {
      const parts: string[] = []
      for (let i = 0; i < v.length; i++) { if (!Object.hasOwn(v, i)) throw new TypeError('Sparse array'); parts.push(encode(v[i])) }
      result = '[' + parts.join(',') + ']'
    } else result = '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + encode((v as Record<string, unknown>)[k])).join(',') + '}'
    ancestors.delete(v)
    return result
  }
  return encode(value)
}
export function normalizeRepoPath(p: string): string {
  if (typeof p !== 'string' || !p || p.includes('\\') || p.includes('\0') || p.startsWith('/') || /^[A-Za-z]:/.test(p) || p.split('/').some(part => part === '..' || part === '')) throw new TypeError('Invalid repository path')
  const normalized = path.posix.normalize(p)
  if (normalized === '.' || normalized.startsWith('../')) throw new TypeError('Invalid repository path')
  return normalized
}
export function sha256Hex(input: string | Uint8Array): string { return createHash('sha256').update(input).digest('hex') }
export function computeProposalDigest(proposal: ProposalRevision): string {
  if (!proposal || typeof proposal !== 'object' || typeof proposal.schemaVersion !== 'number' || ['project','revision','baseSha','goal','revisionId','expiresAt'].some(k => typeof (proposal as any)[k] !== 'string') || ['allowedActions','allowedPaths','requiredTests'].some(k => !Array.isArray((proposal as any)[k]) || (proposal as any)[k].some((v: unknown) => typeof v !== 'string'))) throw new TypeError('Invalid proposal fields')
  const { schemaVersion, project, source, revision, baseSha, goal, revisionId, allowedActions, requiredTests, policy, limits, expiresAt } = proposal
  const allowedPaths = proposal.allowedPaths.map(normalizeRepoPath)
  return sha256Hex(canonicalJson({ schemaVersion, project, source, revision, baseSha, goal, revisionId, allowedActions, allowedPaths, requiredTests, policy, limits, expiresAt }))
}
export function buildRunKey(parts: WorkflowRunKey): string { return sha256Hex(canonicalJson(parts)) }
export function buildSourceId(parts: { host: string; repoId: string; issueId: string | number }): string { return sha256Hex(canonicalJson({ host: parts.host.toLowerCase(), repoId: parts.repoId.toLowerCase(), issueId: String(parts.issueId) })) }
