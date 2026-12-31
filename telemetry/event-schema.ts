import { createHmac } from 'node:crypto'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import type { EventRow, Outcome } from '../engine/run-journal.ts'
import { PROVIDERS, MODELS } from './catalog.ts'
import { scanForSecrets } from '../engine/sanitize.ts'

export const EVENT_FIELDS = [
  'schemaVersion', 'eventId', 'projectId', 'installationAlias', 'runId', 'eventSeq', 'stage', 'outcome',
  'ts', 'durationMs', 'flowVersion', 'rulesHash', 'metrics', 'code',
] as const
const V1_METRICS = ['calls', 'tokensIn', 'tokensOut', 'costUsd', 'checks', 'warnings'] as const
export const METRIC_KEYS = [...V1_METRICS, 'retries', 'provider', 'model'] as const
export const EVENT_SCHEMA = 2
export const MAX_EVENT_BYTES = 4096
type Metrics = Partial<Record<typeof METRIC_KEYS[number], number | string>>
export type TelemetryEvent = {
  schemaVersion: 1 | 2; eventId: string; projectId: string; installationAlias: string; runId: string
  eventSeq: number; stage: string; outcome: Outcome; ts: string; durationMs: number | null
  flowVersion: string; rulesHash: string | null; metrics: Metrics; code: string | null
}

export class TelemetryError extends Error {
  readonly code: string
  readonly status?: number
  constructor(code: string, status?: number) {
    super(code)
    this.name = 'TelemetryError'
    this.code = code
    this.status = status
  }
}

const ID = /^[A-Za-z0-9_.:-]{1,128}$/
export const ESCALATION_CODES = [
  'PRIMARY_MODEL', 'ESCALATION_MODEL_FAILURE', 'ESCALATION_RETRY_AFTER_FINDINGS', 'ESCALATION_TEST_FAILURE',
  'ESCALATION_HIGH_RISK', 'ESCALATION_MANUAL_REQUIRED', 'ESCALATION_BUDGET_EXCEEDED',
  'ESCALATION_TRIGGER_DISABLED', 'NO_ESCALATION_MODEL', 'REVIEWER_NOT_INDEPENDENT',
] as const
const CODES = new Set([
  ...ESCALATION_CODES,
  'POLICY_MISMATCH', 'TEST_FAILED', 'BUDGET_EXCEEDED', 'STEP_FAILED', 'PENDING_INDEPENDENT_REVIEW',
  'ROUTE_DEFER', 'ROUTE_BLOCK', 'ROUTE_NEEDS_DATA', 'MISSING_BRANCH', 'INVALID_RESEARCH',
  'SOURCE_IDENTITY_MISMATCH', 'INVALID_PROPOSAL', 'T3_RUN_STARTED', 'T3_COMPLETED', 'T3_FAILED',
  'T3_STOPPED', 'T3_CANCELLED', 'T3_CANCELED', 'T3_SKIPPED', 'CLOSED_BY_OWNER', 'CLOSED_WITHOUT_T3',
  'PROCEED_LOCAL_APPROVAL', 'RESEARCH_NOTE_ONLY', 'DEFER', 'REJECT',
  'CLAIM_CHECK_FAILED', 'CLAIM_CONFLICT', 'CLAIM_MISMATCH', 'CLAIM_RUN_EXISTS', 'CLAIMS_UNAVAILABLE',
  'CLAIMS_NOT_CONFIGURED', 'CLAIMS_CONFIG_INVALID', 'CLAIMS_CREDENTIAL_INVALID', 'ASSIGNEE_CHANGED',
  'FOREIGN_PROJECT', 'INVALID_REQUEST', 'UNAUTHORIZED', 'STALE_FENCING_TOKEN', 'REQUEST_ID_REUSED',
  'NOT_RECOVERABLE', 'REGISTRY_UNAVAILABLE', 'INVALID_RESPONSE', 'GITHUB_READ_FAILED',
  'GITHUB_NOT_CONFIGURED', 'GITHUB_REPOSITORY_MISMATCH', 'PROJECT_UNKNOWN',
])
const STAGES = new Set([
  'unknown', 'doctor-probe', 'preflight', 'resume', 'claim-check', 'claim-bound', 't3-start', 'close',
  'owner-proposal', 'route', 'ingest-and-route', 'export-snapshot', 'branch-reproduction', 'branch-impact',
  'review-gate', 'independent-research-review', 'aggregate-research', 'test', 'review', 'work',
  'model-escalation', 'agent-result', 'workflow-start', 'workflow-end',
  ...['migrate', 'resolve', 'activate', 'pause', 'list', 'next', 'resume', 'renew', 'release', 'transfer',
    'defer-handoff', 'checkpoint', 'start', 'run', 'submit', 'finish', 'review', 'review-changes',
    'review-approve', 'evidence', 'approve', 'unknown'].map(op => 'coordinate-' + op),
])
const CODE = /^[A-Z][A-Z0-9_]{1,63}$/
const OUTCOMES = ['started', 'ok', 'failed', 'blocked', 'waiting', 'skipped', 'decided']

function fields(value: unknown, allowed: readonly string[]): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false
  return Reflect.ownKeys(value).every(k => {
    const desc = Object.getOwnPropertyDescriptor(value, k)!
    return typeof k === 'string' && allowed.includes(k) && desc.enumerable && 'value' in desc
  })
}

function safeString(value: string): boolean {
  return value.length <= 128 && !/[\s/\\]/.test(value) &&
    !/(?:GOCSPX-|AIza[\w-]{32,}|ya29\.|eyJ[\w-]+\.eyJ[\w-]+\.)|(?:github_pat_|gh[pousr]_|(?:^|[^a-z0-9])sk-(?:proj-|ant-)?)[a-z0-9_-]{16,}|TEST_SECRET_MARKER_|(?:AKIA|ASIA)[0-9A-Z]{16}/i.test(value) &&
    !scanForSecrets(value).length
}

function metric(key: string, value: unknown): value is number | string {
  if (key === 'provider') return typeof value === 'string' && (PROVIDERS as readonly string[]).includes(value)
  if (key === 'model') return typeof value === 'string' && (MODELS as readonly string[]).includes(value)
  return value === 'unknown' || (typeof value === 'number' && value >= 0 &&
    (key === 'costUsd' ? Number.isFinite(value) : Number.isSafeInteger(value)))
}

function validTime(value: string): boolean {
  return /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === (value.length === 20 ? value.slice(0, -1) + '.000Z' : value)
}

export function validateEvent(obj: unknown): TelemetryEvent {
  const invalid = () => new TelemetryError('TELEMETRY_INVALID_EVENT')
  if (!fields(obj, EVENT_FIELDS) || !EVENT_FIELDS.every(k => Object.hasOwn(obj, k)) ||
      !fields(obj.metrics, obj.schemaVersion === 1 ? V1_METRICS : METRIC_KEYS) || !Object.entries(obj.metrics).every(([k, v]) => metric(k, v))) throw invalid()
  const e = obj as TelemetryEvent
  if ((e.schemaVersion !== 1 && e.schemaVersion !== EVENT_SCHEMA) || !Number.isSafeInteger(e.eventSeq) || e.eventSeq < 1 ||
      (e.durationMs !== null && (!Number.isSafeInteger(e.durationMs) || e.durationMs < 0))) throw invalid()
  const strings = [e.eventId, e.projectId, e.installationAlias, e.runId, e.stage, e.outcome, e.ts, e.flowVersion]
  if (e.rulesHash !== null) strings.push(e.rulesHash)
  if (e.code !== null) strings.push(e.code)
  if (!strings.every(s => typeof s === 'string' && safeString(s)) ||
      !/^evt-[a-f0-9]{32}$/.test(e.eventId) || !ID.test(e.projectId) || !ID.test(e.runId) ||
      (e.schemaVersion === 2 && (!STAGES.has(e.stage) || !/^(?:run-[a-f0-9]{32}|probe-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})$/.test(e.runId))) ||
      !ID.test(e.installationAlias) || /^inst-/i.test(e.installationAlias) ||
      !/^[a-z][a-z0-9-]{0,63}$/.test(e.stage) || !OUTCOMES.includes(e.outcome) || !validTime(e.ts) ||
      !/^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$/.test(e.flowVersion) ||
      (e.rulesHash !== null && !/^[a-f0-9]{64}$/.test(e.rulesHash)) || (e.code !== null && !(e.schemaVersion === 1 ? CODE.test(e.code) : CODES.has(e.code))) ||
      Buffer.byteLength(canonicalJson(e)) > MAX_EVENT_BYTES) throw invalid()
  return e
}

export function projectEvent(row: EventRow, ctx: { installationAlias: string; aliasKey?: Buffer }): TelemetryEvent {
  const metrics: Metrics = {}
  for (const key of METRIC_KEYS) {
    const value = row.metrics[key]
    if (Object.hasOwn(row.metrics, key) && metric(key, value)) metrics[key] = value
  }
  // Never forward an external T3 identifier. The outbox supplies its private alias key.
  const alias = createHmac('sha256', ctx.aliasKey ?? ctx.installationAlias)
    .update(canonicalJson([ctx.installationAlias, row.runId])).digest('hex').slice(0, 32)
  return validateEvent({
    schemaVersion: EVENT_SCHEMA, eventId: row.eventId, projectId: row.projectId, installationAlias: ctx.installationAlias,
    runId: 'run-' + alias, eventSeq: row.runSeq, stage: STAGES.has(row.stage) ? row.stage : 'unknown', outcome: row.outcome, ts: row.ts,
    durationMs: row.durationMs, flowVersion: row.flowVersion, rulesHash: row.rulesHash, metrics,
    code: typeof row.code === 'string' && CODES.has(row.code) ? row.code : null,
  })
}

export function canonicalEvent(event: TelemetryEvent): string { return canonicalJson(validateEvent(event)) }
export function contentHash(event: TelemetryEvent): string { return sha256Hex(canonicalEvent(event)) }
