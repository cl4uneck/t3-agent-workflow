// shared/team-schema.ts — v1.1 Team declaration (`.orchestration/team.json`) schema.
// Pure validation, no I/O. The declaration lives in the project repository and is therefore
// UNTRUSTED input: it can only narrow what the trusted local profile already allows. It never
// carries commands, keys, absolute paths, reviewer sign-offs or delivery credentials.
import { normalizeRepoPath, canonicalJson, sha256Hex } from '../engine/canonical.ts'

export const TEAM_SCHEMA_VERSION = 1 as const
export const TEAM_FILE = '.orchestration/team.json'
export const ROLES = ['research_reproduction', 'research_impact', 'author', 'reviewer'] as const
export type Role = typeof ROLES[number]
export const ACTIONS = ['propose', 'research_note', 'apply_local_patch'] as const
export const JOURNAL_DELIVERY = ['none', 'team-receiver'] as const

export const EVIDENCE_MODES = ['auto', 'manual'] as const
export type EvidenceMode = typeof EVIDENCE_MODES[number]

export type TeamLimits = { maxCalls?: number; maxDurationMs?: number; maxConcurrency?: number; maxCostUsd?: number; approvalTtlSec?: number }
export type TeamDeclaration = {
  evidenceMode?: EvidenceMode
  schemaVersion: 1
  kind: 't3-flow-team'
  projectId: string
  flowVersion: string
  roles: { required: Role[] }
  models: Partial<Record<Role, { allowed: string[]; families?: string[] }>>
  paths: { allowed: string[]; blocked: string[] }
  actions: { allowed: string[] }
  tests: { required: string[] }
  review: { independent: boolean; distinctModelFamily: boolean; minReviewers: number }
  journal: { local: 'required'; delivery: typeof JOURNAL_DELIVERY[number]; retentionDays: number; fields?: string[] }
  limits: TeamLimits
}

export type SchemaIssue = { path: string; message: string }
export class TeamSchemaError extends Error {
  issues: SchemaIssue[]
  constructor(issues: SchemaIssue[]) { super('Invalid team declaration: ' + issues.map(i => `${i.path || '<root>'}: ${i.message}`).join('; ')); this.name = 'TeamSchemaError'; this.issues = issues }
}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const VERSION_RE = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/
const RANGE_RE = /^(?:\^|~|=)?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/
// Model identifiers are labels chosen in T3 (e.g. "codex/gpt-6-luna"); no whitespace or control chars.
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/

function isPlain(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v) && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null)
}

/** Validates and returns a frozen, normalized copy. Unknown fields, versions and values fail closed. */
export function validateTeamDeclaration(input: unknown): TeamDeclaration {
  const issues: SchemaIssue[] = []
  const fail = (p: string, m: string) => { issues.push({ path: p, message: m }) }
  const obj = (v: unknown, p: string, required: string[], optional: string[] = []): Record<string, any> => {
    if (!isPlain(v)) { fail(p, 'Expected object'); return {} }
    for (const k of Object.keys(v)) if (!required.includes(k) && !optional.includes(k)) fail(p ? `${p}.${k}` : k, 'Unknown field')
    for (const k of required) if (!Object.hasOwn(v, k)) fail(p ? `${p}.${k}` : k, 'Required field')
    return v as Record<string, any>
  }
  const strArray = (v: unknown, p: string, opts: { nonempty?: boolean; re?: RegExp; oneOf?: readonly string[] } = {}): string[] => {
    if (!Array.isArray(v) || (opts.nonempty && !v.length)) { fail(p, opts.nonempty ? 'Expected non-empty array' : 'Expected array'); return [] }
    const out: string[] = []
    v.forEach((x, i) => {
      if (typeof x !== 'string' || !x.trim() || x !== x.trim()) { fail(`${p}.${i}`, 'Expected trimmed non-empty string'); return }
      if (opts.re && !opts.re.test(x)) fail(`${p}.${i}`, 'Invalid value')
      if (opts.oneOf && !opts.oneOf.includes(x)) fail(`${p}.${i}`, 'Unknown value')
      if (out.includes(x)) fail(`${p}.${i}`, 'Duplicate value')
      out.push(x)
    })
    return out
  }
  const int = (v: unknown, p: string, min: number, max: number) => { if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min || v > max) fail(p, `Expected integer ${min}..${max}`) }

  let copy: unknown
  try { copy = JSON.parse(JSON.stringify(input)) } catch { throw new TeamSchemaError([{ path: '', message: 'Not JSON-serializable' }]) }
  const t = obj(copy, '', ['schemaVersion', 'kind', 'projectId', 'flowVersion', 'roles', 'models', 'paths', 'actions', 'tests', 'review', 'journal', 'limits'], ['evidenceMode'])
  if (t.evidenceMode !== undefined && !EVIDENCE_MODES.includes(t.evidenceMode)) fail('evidenceMode', 'Expected "auto" or "manual"')
  if (t.schemaVersion !== TEAM_SCHEMA_VERSION) fail('schemaVersion', 'Unknown version')
  if (t.kind !== 't3-flow-team') fail('kind', 'Expected "t3-flow-team"')
  if (typeof t.projectId !== 'string' || !ID_RE.test(t.projectId)) fail('projectId', 'Invalid project id')
  if (typeof t.flowVersion !== 'string' || !RANGE_RE.test(t.flowVersion)) fail('flowVersion', 'Expected version or ^/~/= range')
  const roles = obj(t.roles, 'roles', ['required'])
  const required = strArray(roles.required, 'roles.required', { nonempty: true, oneOf: ROLES })
  for (const r of ['reviewer'] as const) if (Array.isArray(roles.required) && !required.includes(r)) fail('roles.required', `Role ${r} is mandatory in Team mode`)
  const models = obj(t.models, 'models', [], [...ROLES])
  for (const role of Object.keys(models)) {
    const m = obj(models[role], `models.${role}`, ['allowed'], ['families'])
    strArray(m.allowed, `models.${role}.allowed`, { nonempty: true, re: MODEL_RE })
    if (m.families !== undefined) strArray(m.families, `models.${role}.families`, { nonempty: true, re: ID_RE })
  }
  const paths = obj(t.paths, 'paths', ['allowed', 'blocked'])
  const allowedPaths = strArray(paths.allowed, 'paths.allowed', { nonempty: true })
  const blockedPaths = strArray(paths.blocked, 'paths.blocked')
  for (const [k, list] of [['allowed', allowedPaths], ['blocked', blockedPaths]] as const) list.forEach((p, i) => { try { normalizeRepoPath(p.replace(/\/$/, '')) } catch { fail(`paths.${k}.${i}`, 'Invalid repository path') } })
  const actions = obj(t.actions, 'actions', ['allowed'])
  strArray(actions.allowed, 'actions.allowed', { nonempty: true, oneOf: ACTIONS })
  const tests = obj(t.tests, 'tests', ['required'])
  strArray(tests.required, 'tests.required', { re: ID_RE })
  const review = obj(t.review, 'review', ['independent', 'distinctModelFamily', 'minReviewers'])
  for (const k of ['independent', 'distinctModelFamily']) if (typeof review[k] !== 'boolean') fail(`review.${k}`, 'Expected boolean')
  int(review.minReviewers, 'review.minReviewers', 1, 5)
  if (review.independent === false) fail('review.independent', 'Team mode cannot disable independent review')
  const journal = obj(t.journal, 'journal', ['local', 'delivery', 'retentionDays'], ['fields'])
  if (journal.local !== 'required') fail('journal.local', 'Local journal is always required')
  if (!JOURNAL_DELIVERY.includes(journal.delivery)) fail('journal.delivery', 'Unknown delivery')
  int(journal.retentionDays, 'journal.retentionDays', 1, 3650)
  if (journal.fields !== undefined) strArray(journal.fields, 'journal.fields', { re: /^[a-zA-Z][a-zA-Z0-9]{0,63}$/ })
  const limits = obj(t.limits, 'limits', [], ['maxCalls', 'maxDurationMs', 'maxConcurrency', 'maxCostUsd', 'approvalTtlSec'])
  if (limits.maxCalls !== undefined) int(limits.maxCalls, 'limits.maxCalls', 1, 10000)
  if (limits.maxDurationMs !== undefined) int(limits.maxDurationMs, 'limits.maxDurationMs', 1, 86400000)
  if (limits.maxConcurrency !== undefined) int(limits.maxConcurrency, 'limits.maxConcurrency', 1, 16)
  if (limits.approvalTtlSec !== undefined) int(limits.approvalTtlSec, 'limits.approvalTtlSec', 60, 86400)
  if (limits.maxCostUsd !== undefined && (typeof limits.maxCostUsd !== 'number' || !Number.isFinite(limits.maxCostUsd) || limits.maxCostUsd < 0)) fail('limits.maxCostUsd', 'Expected non-negative number')
  if (issues.length) throw new TeamSchemaError(issues)
  return deepFreeze(copy) as TeamDeclaration
}

export function teamRulesHash(decl: TeamDeclaration): string { return sha256Hex(canonicalJson(decl)) }

function deepFreeze<T>(v: T): T {
  if (v && typeof v === 'object' && !Object.isFrozen(v)) { for (const c of Object.values(v)) deepFreeze(c); Object.freeze(v) }
  return v
}

export function parseVersion(v: string): [number, number, number, string] | null {
  const m = VERSION_RE.exec(v)
  return m ? [Number(m[1]), Number(m[2]), Number(m[3]), v.includes('-') ? v.slice(v.indexOf('-') + 1) : ''] : null
}

/** `^1.1.0` = same major, >= 1.1.0; `~1.1.0` = same major.minor; `=1.1.0`/`1.1.0` = exact major.minor.patch.
 *  A pre-release installed version (1.1.0-dev) satisfies a range only if the range names that pre-release. */
export function flowVersionSatisfies(installed: string, range: string): boolean {
  const iv = parseVersion(installed)
  const m = RANGE_RE.exec(range)
  if (!iv || !m) return false
  const op = /^[\^~=]/.test(range) ? range[0] : '='
  const rv = parseVersion(range.replace(/^[\^~=]/, ''))!
  if (iv[3] && iv[3] !== rv[3]) return false
  const cmp = iv[0] - rv[0] || iv[1] - rv[1] || iv[2] - rv[2]
  if (op === '=') return cmp === 0
  if (op === '~') return iv[0] === rv[0] && iv[1] === rv[1] && cmp >= 0
  return iv[0] === rv[0] && cmp >= 0
}
