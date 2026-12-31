import { randomUUID } from 'node:crypto'
import { canonicalJson, computeProposalDigest, sha256Hex } from './canonical.ts'
import { findCaseCollisions, pathComponents, validateRelPath } from './paths-guard.ts'
import type { BoundProposalRevision, ProposalRevision } from './types.ts'

export type PatchBinding = {
  version: 1
  mode: 'auto' | 'manual'
  patchHash: string
  researchFindingsHash: string
  parentDigest: string
  attempt: number
  authorId: string
  authorModelFamily: string
  touchedPaths: string[]
  rationaleHash: string
}

const fields = ['version', 'mode', 'patchHash', 'researchFindingsHash', 'parentDigest',
  'attempt', 'authorId', 'authorModelFamily', 'touchedPaths', 'rationaleHash']
const hash = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)
const identifier = (v: unknown) => typeof v === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._:/@+-]{0,127}$/.test(v)
const plain = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v))
function invalid(): never { throw new TypeError('INVALID_PATCH_BINDING') }

export function parsePatchBinding(policy: unknown): PatchBinding | undefined {
  if (!policy || typeof policy !== 'object' || !('patchBinding' in policy)) return undefined
  const property = Object.getOwnPropertyDescriptor(policy, 'patchBinding')
  if (!plain(policy) || !property?.enumerable || !('value' in property)) invalid()
  const b: unknown = property.value
  if (b === undefined) return undefined
  if (!plain(b) || Reflect.ownKeys(b).length !== fields.length) invalid()
  for (const key of fields) {
    const field = Object.getOwnPropertyDescriptor(b, key)
    if (!field?.enumerable || !('value' in field)) invalid()
  }
  if (b.version !== 1 || (b.mode !== 'auto' && b.mode !== 'manual') ||
      !hash(b.patchHash) || !hash(b.researchFindingsHash) || !hash(b.parentDigest) || !hash(b.rationaleHash) ||
      !Number.isSafeInteger(b.attempt) || Number(b.attempt) < 1 ||
      !identifier(b.authorId) || !identifier(b.authorModelFamily)) invalid()
  const paths = b.touchedPaths
  if (!Array.isArray(paths) || !paths.length) invalid()
  for (const [i, p] of paths.entries()) {
    const check = validateRelPath(p)
    if (!check.ok || check.path !== p || p.normalize('NFC') !== p || (i && paths[i - 1] >= p)) invalid()
  }
  if (findCaseCollisions(pathComponents(paths)).length) invalid()
  return b as PatchBinding
}

export function computePatchHash(diff: string): string {
  return sha256Hex(Buffer.from(diff, 'utf8'))
}

function freeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child)
    Object.freeze(value)
  }
  return value
}

// The signed revision ID retains the mode even when a transport drops the binding.
export function revisionPatchBinding(proposal: ProposalRevision): PatchBinding | undefined {
  const binding = parsePatchBinding(proposal.policy)
  const mode = /^patch-v1-(auto|manual)-/.exec(proposal.revisionId)?.[1]
  if (mode && mode !== binding?.mode) invalid()
  return binding
}

export function buildBoundProposal(proposal: ProposalRevision, binding: PatchBinding): BoundProposalRevision {
  if (proposal.schemaVersion !== 1 || !plain(proposal.policy)) invalid()
  const prior = revisionPatchBinding(proposal)
  const next = parsePatchBinding({ patchBinding: binding })
  if (!next || next.parentDigest !== computeProposalDigest(proposal) || (prior && prior.mode !== next.mode)) invalid()
  const revisionId = 'patch-v1-' + next.mode + '-' + randomUUID()
  const policy = { ...proposal.policy, patchBinding: next }
  const copy: Omit<BoundProposalRevision, 'digest'> = JSON.parse(canonicalJson({ ...proposal, revisionId, policy }))
  return freeze({ ...copy, digest: computeProposalDigest(copy) })
}

export function verifyPatchMatchesBinding(proposal: ProposalRevision, patch: string):
  | { ok: true; binding?: PatchBinding }
  | { ok: false; code: 'INVALID_PATCH_BINDING' | 'PATCH_BINDING_MISMATCH' } {
  try {
    const binding = revisionPatchBinding(proposal)
    if (!binding) return { ok: true }
    if (typeof patch !== 'string' || computePatchHash(patch) !== binding.patchHash ||
        ('digest' in proposal && proposal.digest !== computeProposalDigest(proposal)))
      return { ok: false, code: 'PATCH_BINDING_MISMATCH' }
    return { ok: true, binding }
  } catch { return { ok: false, code: 'INVALID_PATCH_BINDING' } }
}
