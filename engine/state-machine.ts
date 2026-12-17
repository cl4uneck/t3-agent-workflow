import type { StateMachineState, StateMachineEvent } from './types.ts'

const digests = new WeakMap<object, string>()
export function initialState(digest: string): StateMachineState {
  if (typeof digest !== 'string' || !digest) throw new TypeError('Invalid digest')
  const state: StateMachineState = { phase: 'WAIT', intent: 'none', starts: 0, writes: 0 }
  digests.set(state, digest)
  return state
}
export function assertValidStateVersion(state: StateMachineState): void {
  if (!state || typeof state !== 'object' || Array.isArray(state) || ['patch','observed','sha'].some(k => (state as any)[k] !== undefined && typeof (state as any)[k] !== 'string') || ['tests','review'].some(k => { const v = (state as any)[k]; return v !== undefined && (!v || typeof v !== 'object' || typeof v.hash !== 'string' || typeof v.ok !== 'boolean') }) || !['none','pending','done','absent'].includes(state.intent) || !Number.isSafeInteger(state.starts) || state.starts < 0 || !Number.isSafeInteger(state.writes) || state.writes < 0 || !['WAIT','GRANTED','RESERVED','STARTED','WRITTEN','UNKNOWN','CANCELED','CLOSED','ACTIVE','READY','CONFLICT'].includes(state.phase) || ('schemaVersion' in state && state.schemaVersion !== 1)) throw new TypeError('Unknown state or version')
}
export function transition(
  state: StateMachineState,
  event: StateMachineEvent,
  expectedDigest?: string,
): StateMachineState {
  assertValidStateVersion(state)
  if (!event || ('schemaVersion' in event && event.schemaVersion !== 1) || !['grant','reserve','start','write','crash','cancel','reject','expire','base_changed','change','proof','ack','candidate','tests','review'].includes(event.type)) throw new TypeError('Unknown event type')
  const stored = digests.get(state)
  if (stored !== undefined && expectedDigest !== undefined && stored !== expectedDigest) throw new TypeError('Digest mismatch for state')
  const digest = expectedDigest ?? stored
  if (typeof digest !== 'string' || !digest) throw new TypeError('State is not initialized')
  const result = reduce(state, event, digest)
  digests.set(result, digest)
  return result
}

export function createReducer(digest: string): (state: StateMachineState, event: StateMachineEvent) => StateMachineState {
  if (typeof digest !== 'string' || !digest) throw new TypeError('Invalid digest')
  return (state, event) => transition(state, event, digest)
}
const conflict = (s: any) => ({ ...s, phase: 'CONFLICT' })
const close = (s: any) => ({ ...s, phase: 'CANCELED' })
function reduce(s: any, e: any, digest: string): any {
  if (e.digest !== digest || e.trusted !== true) return s
  if (['cancel', 'reject', 'expire', 'base_changed', 'change'].includes(e.type)) return close(s)
  if (s.phase === 'WAIT' && e.type === 'grant' && e.human === true && e.valid === true)
    return { ...s, phase: 'GRANTED' }
  if (s.phase === 'GRANTED' && e.type === 'reserve' && e.patch)
    return { ...s, phase: 'RESERVED', patch: e.patch, intent: 'pending' }
  if (s.phase === 'RESERVED' && e.type === 'start' && e.valid === true && e.patch === s.patch)
    return { ...s, phase: 'STARTED', starts: s.starts + 1 }
  if (s.phase === 'STARTED' && e.type === 'write' && e.patch === s.patch && e.sha)
    return { ...s, phase: 'WRITTEN', writes: s.writes + 1, observed: e.sha }
  if (['RESERVED', 'STARTED', 'WRITTEN'].includes(s.phase) && e.type === 'crash')
    return { ...s, phase: 'UNKNOWN' }
  if (e.type === 'proof' && e.fenced === true && s.intent === 'pending' &&
      ['UNKNOWN', 'CANCELED'].includes(s.phase) && e.patch === s.patch) {
    const canceled = s.phase === 'CANCELED'
    if (e.result === 'absent' && !s.observed)
      return { ...s, phase: canceled ? s.phase : 'CLOSED', intent: 'absent' }
    if (e.result === 'done' && e.sha && e.sha === s.observed && e.generation === 1)
      return { ...s, phase: canceled ? s.phase : 'ACTIVE', intent: 'done', sha: e.sha }
  }
  if (e.type === 'ack' && ['WRITTEN', 'UNKNOWN', 'ACTIVE', 'READY'].includes(s.phase)) {
    if (!s.observed || e.sha !== s.observed || e.patch !== s.patch || e.generation !== 1)
      return conflict(s)
    // После сбоя даже корректная квитанция не заменяет сверку с остановкой писателя.
    return s.phase === 'WRITTEN' ? { ...s, phase: 'ACTIVE', intent: 'done', sha: e.sha } : s
  }
  if (!['ACTIVE', 'READY'].includes(s.phase)) return s

  // Один SHA в квитанции. Смена кандидата отзывает всю редакцию.
  const matches = e.patch === s.patch && e.sha === s.sha && e.generation === 1
  if (e.type === 'candidate') return matches ? s : close(s)
  if (!matches || !['tests', 'review'].includes(e.type)) return s
  const isTest = e.type === 'tests'
  if (e.id !== (isTest ? 'suite' : 'audit') || !e.hash) return s
  const previous = s[e.type]
  if (previous) return previous.hash === e.hash ? s : conflict(s)
  const ok = isTest
    ? e.complete === true && Number.isSafeInteger(e.total) && e.total > 0 && e.passed === e.total
    : e.independent === true && e.clean === true
  const updated = { ...s, [e.type]: { hash: e.hash, ok } }
  return { ...updated, phase: updated.tests?.ok && updated.review?.ok ? 'READY' : 'ACTIVE' }
}

export function packStateEnvelope(digest: string, state: StateMachineState) {
  if (typeof digest !== 'string' || !digest) throw new TypeError('Invalid digest')
  assertValidStateVersion(state)
  if (digests.has(state) && digests.get(state) !== digest) throw new TypeError('Digest mismatch for state')
  return { schemaVersion: 1 as const, digest, state: structuredClone(state) }
}
export function unpackStateEnvelope(envelope: { schemaVersion: number; digest: string; state: StateMachineState }, expectedDigest: string): StateMachineState {
  if (!envelope || envelope.schemaVersion !== 1 || typeof expectedDigest !== 'string' || !expectedDigest || envelope.digest !== expectedDigest) throw new TypeError('Invalid state envelope')
  const state = structuredClone(envelope.state)
  assertValidStateVersion(state)
  const nonempty = (x: unknown) => typeof x === 'string' && x.length > 0
  const structural = state.starts <= 1 && state.writes <= state.starts &&
    (state.intent === 'none' ? state.patch === undefined && state.starts === 0 : nonempty(state.patch)) &&
    (state.writes === 1 ? nonempty(state.observed) : state.observed === undefined) &&
    (state.intent === 'done' ? state.writes === 1 && nonempty(state.sha) && state.sha === state.observed : state.sha === undefined) &&
    (!state.tests || state.intent === 'done' && nonempty(state.tests.hash)) &&
    (!state.review || state.intent === 'done' && nonempty(state.review.hash))
  const phaseValid = state.phase === 'READY' ? state.starts === 1 && state.writes === 1 && state.intent === 'done' && nonempty(state.sha) && state.tests?.ok === true && state.review?.ok === true
    : state.phase === 'ACTIVE' ? !(state.tests?.ok && state.review?.ok) && state.starts === 1 && state.writes === 1 && state.intent === 'done' && nonempty(state.sha)
    : state.phase === 'WRITTEN' ? state.starts === 1 && state.writes === 1 && nonempty(state.observed) && state.intent === 'pending'
    : state.phase === 'STARTED' ? state.starts === 1 && state.writes === 0 && state.intent === 'pending'
    : state.phase === 'RESERVED' ? state.starts === 0 && state.writes === 0 && state.intent === 'pending' && typeof state.patch === 'string'
    : ['WAIT', 'GRANTED'].includes(state.phase) ? state.starts === 0 && state.writes === 0 && state.intent === 'none'
    : state.phase === 'UNKNOWN' ? state.intent === 'pending'
    : state.phase === 'CLOSED' ? state.intent === 'absent' && state.writes === 0
    // A mismatched ack can follow a crash at any pending prefix, including after start.
    : state.phase === 'CONFLICT' ? state.intent === 'pending' || state.intent === 'done'
    : state.phase === 'CANCELED' && (state.intent !== 'absent' || state.writes === 0)
  if (!structural || !phaseValid) throw new TypeError('Invalid state envelope invariants')
  digests.set(state, expectedDigest)
  return state
}

/** Buffers bound early evidence without changing the contract reducer. */
export type PreActiveEvidenceLedger = StateMachineEvent[]
export function applyBoundEvidenceWithBuffer(state: StateMachineState, digest: string, event: StateMachineEvent, preActiveBuffer: PreActiveEvidenceLedger): StateMachineState {
  const e = event as any
  if (['WRITTEN', 'UNKNOWN'].includes(state.phase) && state.observed && ['tests', 'review'].includes(e.type) && e.trusted === true && e.digest === digest && e.patch === state.patch && e.sha === state.observed && e.generation === 1) {
    preActiveBuffer.push(structuredClone(event))
    return transition(state, event, digest)
  }
  let next = transition(state, event, digest)
  if (next.phase === 'ACTIVE' && state.phase !== 'ACTIVE' && preActiveBuffer.length) {
    for (const buffered of preActiveBuffer.splice(0)) next = transition(next, buffered, digest)
  }
  return next
}
