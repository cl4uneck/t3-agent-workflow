import test from 'node:test'
import assert from 'node:assert/strict'
import { canonicalJson, normalizeRepoPath, computeProposalDigest, buildRunKey, buildSourceId } from '../engine/canonical.ts'
import { initialState, transition, createReducer, packStateEnvelope, unpackStateEnvelope, applyBoundEvidenceWithBuffer } from '../engine/state-machine.ts'
import config, { loadAndValidateConfig } from '../triage.ts'
import type { ProposalRevision, StateMachineEvent } from '../engine/types.ts'

test('canonical JSON sorts recursively and rejects unsupported values', () => {
  assert.equal(canonicalJson({ z: 1, a: { y: 2, x: 3 } }), canonicalJson({ a: { x: 3, y: 2 }, z: 1 }))
  const cycle: any = {}; cycle.self = cycle
  for (const value of [NaN, Infinity, -Infinity, undefined, { x: undefined }, [undefined], cycle, 1n, Symbol(), () => {}]) assert.throws(() => canonicalJson(value))
})
test('digest binds each proposal field', () => {
  const p: ProposalRevision = { schemaVersion: 1, project: 'p', source: { id: '1' }, revision: 'r', baseSha: 'a', goal: 'g', revisionId: 'id', allowedActions: ['x'], allowedPaths: ['src'], requiredTests: ['test'], policy: { x: 1 }, limits: { x: 1 }, expiresAt: 'tomorrow' }
  const digest = computeProposalDigest(p)
  assert.equal(digest, computeProposalDigest({ ...p }))
  for (const key of Object.keys(p)) {
    const changed: any = structuredClone(p)
    changed[key] = typeof changed[key] === 'number' ? 2 : typeof changed[key] === 'string' ? changed[key] + 'x' : Array.isArray(changed[key]) ? [...changed[key], 'x'] : { ...changed[key], extra: 1 }
    assert.notEqual(computeProposalDigest(changed), digest, key)
  }
})
test('identifiers are deterministic and paths reject traversal', () => {
  assert.equal(buildSourceId({host:'github.com',repoId:'a/b',issueId:1}),buildSourceId({host:'github.com',repoId:'a/b',issueId:'1'}))
  assert.notEqual(buildSourceId({host:'github.com',repoId:'a/b',issueId:1}),buildSourceId({host:'github.com',repoId:'a/b',issueId:2}))
  const k = { schemaVersion: 1 as const, project:'p',sourceId:'s',revisionId:'r',workflow:'w' }
  assert.equal(buildRunKey(k),buildRunKey({...k})); assert.notEqual(buildRunKey(k),buildRunKey({...k,revisionId:'r2'}))
  assert.equal(normalizeRepoPath('src/./file'), 'src/file')
  for (const p of ['../x','src/../x','C:\\x','a\\..\\b','/etc','']) assert.throws(() => normalizeRepoPath(p))
})
test('configuration fails closed with field paths', () => {
  assert.equal(loadAndValidateConfig(config).validated, true)
  const cases: [string, (c: any) => void][] = [
    ['schemaVersion', c => c.schemaVersion = 2], ['unknown', c => c.unknown = 1], ['dedup.extra', c => c.dedup.extra = 1],
    ['providers', c => c.providers.pop()], ['providers.0.providerHardLimitEnforced', c => c.providers[0].paid = true],
    ['dedup.threshold', c => c.dedup.threshold = 1.1], ['allowedPaths.0', c => c.allowedPaths = ['../escape']],
    ['research.lanes', c => c.research.lanes.pop()], ['repositories', c => c.repositories = []]
  ]
  for (const [path, mutate] of cases) { const c = structuredClone(config); mutate(c); assert.throws(() => loadAndValidateConfig(c), (e: any) => e.errors.some((x: any) => x.path === path), path) }
})

test('state machine transitions work purely across JSON serialization round-trips', () => {
  const digest = 'rev-persisted-1'
  const step = createReducer(digest)
  const s0 = JSON.parse(JSON.stringify(initialState(digest)))
  const s1 = step(s0, { type: 'grant', digest, trusted: true, human: true, valid: true })
  assert.equal(s1.phase, 'GRANTED')
  const s1Reloaded = JSON.parse(JSON.stringify(s1))
  const s2 = transition(s1Reloaded, { type: 'reserve', digest, trusted: true, patch: 'P1' }, digest)
  assert.equal(s2.phase, 'RESERVED')
  assert.equal(s2.patch, 'P1')
})

test('digest paths, state envelopes, and frozen validated configuration', () => {
 const p: any = { schemaVersion:1, project:'p', source:{}, revision:'r', baseSha:'a', goal:'g', revisionId:'r', allowedActions:['propose'], allowedPaths:['src'], requiredTests:['t'], policy:{}, limits:{}, expiresAt:'x' }
 assert.equal(computeProposalDigest(p), computeProposalDigest({...p, allowedPaths:['./src']}))
 assert.throws(() => computeProposalDigest({...p, allowedPaths:['../etc']}))
 assert.throws(() => computeProposalDigest({...p, project:1}))
 assert.equal(buildSourceId({host:'GITHUB.COM',repoId:'A/B',issueId:1}), buildSourceId({host:'github.com',repoId:'a/b',issueId:1}))
 const state = initialState('a'); assert.throws(() => transition(state,{type:'grant',digest:'b',trusted:true},'b'), /Digest mismatch/)
 const envelope = packStateEnvelope('a', state); const restored = unpackStateEnvelope(JSON.parse(JSON.stringify(envelope)), 'a')
 assert.throws(() => unpackStateEnvelope(envelope, 'b')); assert.throws(() => unpackStateEnvelope({...envelope, schemaVersion:2}, 'a')); assert.throws(() => unpackStateEnvelope({...envelope, state:{...state, starts:-1}}, 'a'))
 assert.throws(() => transition(restored,{type:'grant',digest:'b',trusted:true},'b'), /Digest mismatch/)
 const checked = loadAndValidateConfig(config); assert.ok(Object.isFrozen(checked)); assert.ok(Object.isFrozen(checked.repositories[0]))
 let reads = 0; const input: any = structuredClone(config); Object.defineProperty(input, 'project', {enumerable:true, get() { return ++reads === 1 ? 'valid' : '' }})
 assert.equal(loadAndValidateConfig(input).project, 'valid'); assert.equal(reads, 1)
 for (const mutate of [(c:any) => c.allowedActions=['evil'], (c:any) => c.allowedPaths=['secrets/a'], (c:any) => c.repositories.push(c.repositories[0])]) { const c = structuredClone(config); mutate(c); assert.throws(() => loadAndValidateConfig(c)) }
})

test('state envelopes reject forged readiness and buffer early contradictory evidence', () => {
  const digest = 'd'
  assert.throws(() => unpackStateEnvelope({ schemaVersion: 1, digest, state: { phase: 'READY', intent: 'none', starts: 0, writes: 0 } }, digest))
  for (const forged of [
    { phase: 'READY', intent: 'done', starts: 1, writes: 1, patch: 'p', observed: 'other', sha: 's', tests: { hash: 't', ok: true }, review: { hash: 'r', ok: true } },
    { phase: 'UNKNOWN', intent: 'none', starts: 0, writes: 0 },
    { phase: 'STARTED', intent: 'pending', starts: 1, writes: 0 },
    { phase: 'CLOSED', intent: 'done', starts: 1, writes: 1, patch: 'p', observed: 's', sha: 's' },
  ]) assert.throws(() => unpackStateEnvelope({ schemaVersion: 1, digest, state: forged as any }, digest))
  let state = initialState(digest)
  const buffer: any[] = []
  const send = (event: any) => { state = applyBoundEvidenceWithBuffer(state, digest, { digest, trusted: true, ...event }, buffer) }
  send({ type: 'grant', human: true, valid: true }); send({ type: 'reserve', patch: 'p' }); send({ type: 'start', valid: true, patch: 'p' }); send({ type: 'write', patch: 'p', sha: 's' })
  send({ type: 'tests', id: 'suite', patch: 'p', sha: 's', generation: 1, hash: 'fail', complete: true, total: 1, passed: 0 })
  send({ type: 'ack', patch: 'p', sha: 's', generation: 1 })
  send({ type: 'tests', id: 'suite', patch: 'p', sha: 's', generation: 1, hash: 'pass', complete: true, total: 1, passed: 1 })
  assert.equal(state.phase, 'CONFLICT')
})

test('UNKNOWN buffers contradictory evidence across fenced recovery', () => {
  const digest = 'd'
  let state = initialState(digest)
  const buffer: any[] = []
  const send = (type: any, fields = {}) => {
    state = applyBoundEvidenceWithBuffer(state, digest, { digest, trusted: true, patch: 'p', sha: 's', generation: 1, type, ...fields }, buffer)
    assert.deepEqual(unpackStateEnvelope(packStateEnvelope(digest, state), digest), state)
  }
  send('grant', { human: true, valid: true })
  send('reserve')
  send('start', { valid: true })
  send('write')
  send('crash')
  send('tests', { id: 'suite', hash: 'fail', complete: true, total: 1, passed: 0 })
  send('review', { id: 'audit', hash: 'review', independent: true, clean: true })
  assert.equal(buffer.length, 2)
  send('proof', { result: 'done', fenced: true })
  assert.equal(buffer.length, 0)
  assert.equal(state.tests?.ok, false)
  assert.equal(state.review?.ok, true)
  send('tests', { id: 'suite', hash: 'pass', complete: true, total: 1, passed: 1 })
  send('review', { id: 'audit', hash: 'review', independent: true, clean: true })
  assert.equal(state.phase, 'CONFLICT')
})

test('crash and recovery prefixes survive envelope round trips', () => {
  const digest = 'd'
  for (const [steps, phase] of [
    ['crash ack', 'CONFLICT'],
    ['crash absent', 'CLOSED'],
    ['start crash absent', 'CLOSED'],
    ['start crash cancel absent', 'CANCELED'],
    ['start write crash badAck', 'CONFLICT'],
    ['start write crash ack done', 'ACTIVE'],
    ['start write crash done badAck', 'CONFLICT'],
    ['start write crash cancel done', 'CANCELED'],
  ]) {
    let state = initialState(digest)
    for (const step of ('grant reserve ' + steps).split(' ')) {
      const type = step === 'badAck' ? 'ack' : ['absent', 'done'].includes(step) ? 'proof' : step
      state = transition(state, { digest, type: type as Parameters<typeof transition>[1]['type'],
        trusted: true, valid: true, human: true, patch: 'p', generation: 1,
        sha: step === 'badAck' ? 'wrong' : 's', fenced: true, result: step })
      const restored = unpackStateEnvelope(packStateEnvelope(digest, state), digest)
      assert.deepEqual(restored, state)
      state = restored
    }
    assert.equal(state.phase, phase, steps)
  }
})

test('BFS round-trips every reachable state and rejects unreachable envelopes', () => {
  const digest = 'd'
  // Patch and SHA are opaque. Use one binding, a mismatch and two hashes to
  // cover both replay and conflicting evidence for each outcome.
  const binding = { digest, trusted: true, patch: 'p', sha: 's', generation: 1 }
  const events: StateMachineEvent[] = [
    { ...binding, type: 'grant', human: true, valid: true },
    { ...binding, type: 'reserve' }, { ...binding, type: 'start', valid: true },
    { ...binding, type: 'write' }, { ...binding, type: 'crash' },
    { ...binding, type: 'cancel' }, { ...binding, type: 'reject' },
    { ...binding, type: 'expire' }, { ...binding, type: 'base_changed' }, { ...binding, type: 'change' },
    { ...binding, type: 'proof', fenced: true, result: 'absent' },
    { ...binding, type: 'proof', fenced: true, result: 'done' },
    { ...binding, type: 'ack' }, { ...binding, type: 'ack', sha: 'other' },
    { ...binding, type: 'candidate' }, { ...binding, type: 'candidate', sha: 'other' },
  ]
  for (const hash of ['a', 'b']) for (const ok of [false, true]) {
    events.push(
      { ...binding, type: 'tests', id: 'suite', hash, complete: true, total: 1, passed: Number(ok) },
      { ...binding, type: 'review', id: 'audit', hash, independent: true, clean: ok },
    )
  }
  const queue = [initialState(digest)]
  const seen = new Set([canonicalJson(queue[0])])
  for (const state of queue) {
    assert.deepEqual(unpackStateEnvelope(packStateEnvelope(digest, state), digest), state)
    for (const event of events) {
      const next = transition(state, event)
      const key = canonicalJson(next)
      if (!seen.has(key)) {
        seen.add(key)
        queue.push(next)
      }
    }
  }
  assert.equal(seen.size, 94)
  // Changing just the phase preserves all evidence and counter fields.
  const phases = new Set(queue.map(state => state.phase))
  assert.equal(phases.size, 11)
  for (const state of queue) for (const phase of phases) {
    const forged = { ...state, phase }
    if (!seen.has(canonicalJson(forged))) {
      assert.throws(() => unpackStateEnvelope(packStateEnvelope(digest, forged), digest), TypeError)
    }
  }
})

test('envelope phase, intent and counters must agree', () => {
  const allowed: Record<string, string[]> = {
    WAIT: ['none00'], GRANTED: ['none00'], RESERVED: ['pending00'], STARTED: ['pending10'],
    WRITTEN: ['pending11'], UNKNOWN: ['pending00', 'pending10', 'pending11'],
    CLOSED: ['absent00', 'absent10'], ACTIVE: ['done11'], READY: ['done11'],
    CONFLICT: ['pending00', 'pending10', 'pending11', 'done11'], CANCELED: ['none00', 'pending00', 'pending10', 'pending11', 'absent00', 'absent10', 'done11']
  }
  for (const [phase, valid] of Object.entries(allowed)) for (const intent of ['none','pending','done','absent'])
    for (const starts of [0,1,2]) for (const writes of [0,1,2]) {
      const state: any = { phase, intent, starts, writes }
      if (intent !== 'none') state.patch = 'p'
      if (writes) state.observed = 's'
      if (intent === 'done') state.sha = 's'
      if (phase === 'READY') state.tests = state.review = { hash: 'h', ok: true }
      const load = () => unpackStateEnvelope(packStateEnvelope('d', state), 'd')
      if (valid.includes(intent + starts + writes)) assert.deepEqual(load(), state)
      else assert.throws(load, TypeError)
    }
})
