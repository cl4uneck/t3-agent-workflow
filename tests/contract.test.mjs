import test from 'node:test'
import assert from 'node:assert/strict'
import { initialState, transition } from '../engine/state-machine.ts'

// Одна редакция, один патч. Идентификаторы символические. События идут по порядку.
// trusted означает внешнюю проверку источника и содержимого, а не поле из запроса агента.
// starts и writes — счётчики наблюдателя. Восстановление опирается только на свидетельства.
const digest = 'revision-A'
const initial = initialState(digest)
const event = (type, fields) => ({ type, digest, trusted: true, ...fields })
const grant = event('grant', { human: true, valid: true })
const reserve = event('reserve', { patch: 'P' })
const start = event('start', { patch: 'P', valid: true })
const write = event('write', { patch: 'P', sha: 'a' })
const crash = event('crash')
const revoke = ['cancel', 'reject', 'expire', 'base_changed', 'change'].map(type => event(type))
const binding = { patch: 'P', sha: 'a', generation: 1 }
const ack = event('ack', binding)
const proof = result => event('proof', { ...binding, result, fenced: true })
const candidate = event('candidate', binding)
const next = { ...candidate, sha: 'b', generation: 2 }
const tests = event('tests', { ...binding, id: 'suite', hash: 'T', total: 2, passed: 2, complete: true })
const review = event('review', { ...binding, id: 'audit', hash: 'R', independent: true, clean: true })
const failed = { ...tests, hash: 'F', passed: 1 }
const objection = { ...review, hash: 'O', clean: false }
const conflict = s => ({ ...s, phase: 'CONFLICT' })
const close = s => ({ ...s, phase: 'CANCELED' })

function modelStep(s, e) {
  if (e.digest !== digest || e.trusted !== true) return s
  if (revoke.some(r => r.type === e.type)) return close(s)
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

function step(s, e) {
  const actual = transition(s, e)
  assert.deepEqual(actual, modelStep(s, e))
  return actual
}

const run = (...events) => events.reduce(step, initial)
const prefix = [grant, reserve, start, write, ack]
const ready = run(...prefix, review, tests)

test('Одно применение и один SHA на разрешение', () => {
  assert.equal(ready.phase, 'READY')
  assert.deepEqual(run(...prefix, tests, review, review, tests, ack, candidate), ready)
  assert.deepEqual(step(ready, { ...next, trusted: false }), ready)
  assert.equal(step(ready, { ...ack, sha: 'b' }).phase, 'CONFLICT')
  const changed = step(ready, next)
  assert.equal(changed.phase, 'CANCELED')
  assert.deepEqual([...prefix, { ...tests, sha: 'b', generation: 2 },
    { ...review, sha: 'b', generation: 2 }].reduce(step, changed), changed)
  assert.equal(run(grant, reserve, { ...start, patch: 'other' }, write).starts, 0)
  const written = prefix.slice(0, -1)
  for (const bad of [{ sha: 'b' }, { patch: 'other' }, { generation: 2 }]) {
    const wrong = { ...ack, ...bad }
    for (const pair of [[ack, wrong], [wrong, ack]]) {
      assert.equal(run(...written, ...pair, tests, review).phase, 'CONFLICT')
      assert.equal(run(...written, crash, ...pair, proof('done'), tests, review).phase, 'CONFLICT')
    }
  }
  assert.deepEqual(run(...written, { ...ack, sha: 'b', trusted: false }, ack, review, tests), ready)
})

test('Просроченное решение, отказ, отмена и новая база блокируют запись', () => {
  for (const bad of [{ valid: false }, { human: false }, { trusted: false }, { digest: 'old' }])
    assert.equal(run({ ...grant, ...bad }, ...prefix.slice(1)).starts, 0)
  for (const stop of revoke) for (let i = 0; i <= 3; i++) {
    const result = run(...prefix.slice(0, i), stop, ...prefix, review, tests)
    assert.equal(result.phase, 'CANCELED')
    assert.equal(result.writes, 0)
  }
  assert.equal(run(grant, reserve, { ...start, valid: false }, write).starts, 0)
})

test('Противоречащие итоги требуют сверки в любом порядке', () => {
  for (const [a, b, other] of [[tests, failed, review], [review, objection, tests]]) {
    for (const pair of [[a, b], [b, a]]) {
      assert.equal(run(...prefix, other, ...pair, a, other).phase, 'CONFLICT')
    }
  }
})

test('Пустой, неполный, чужой или отрицательный отчёт не даёт готовности', () => {
  const stale = [{ trusted: false }, { digest: 'old' }, { sha: 'b' }, { generation: 0 },
    { id: 'foreign' }, { patch: 'other' }, { hash: '' }]
  for (const bad of [{ total: 0, passed: 0 }, { complete: false }, { passed: 1 }, ...stale])
    assert.equal(run(...prefix, review, { ...tests, ...bad }).phase, 'ACTIVE')
  for (const bad of [{ independent: false }, { clean: false }, ...stale])
    assert.equal(run(...prefix, tests, { ...review, ...bad }).phase, 'ACTIVE')
})

test('Сбой до запуска, до записи или до квитанции требует сверки и остановки старого писателя', () => {
  for (const i of [2, 3, 4]) {
    const lost = run(...prefix.slice(0, i), crash)
    const result = i === 4 ? 'done' : 'absent'
    assert.equal(lost.phase, 'UNKNOWN')
    assert.deepEqual([grant, reserve, start, write, { ...proof(result), trusted: false }, { ...proof(result), fenced: false },
      { ...proof(result), digest: 'old' }].reduce(step, lost), lost)
    assert.equal(step(lost, ack).phase, i === 4 ? 'UNKNOWN' : 'CONFLICT')
    const settled = step(lost, proof(result))
    assert.equal(settled.phase, i === 4 ? 'ACTIVE' : 'CLOSED')
    assert.deepEqual(step(settled, write), settled)
    const canceled = step(step(lost, revoke[0]), proof(result))
    assert.equal(canceled.intent, result)
    assert.equal(canceled.phase, 'CANCELED')
  }
})

test('Последовательности до длины 10 над заданным алфавитом с объединением равных состояний', () => {
  const alphabet = [...prefix, crash, ...revoke, next, tests, review, failed, objection,
    { ...grant, human: false }, { ...grant, digest: 'old' }]
  let layer = [initial]
  for (let depth = 0; depth < 10; depth++) {
    const unique = new Map()
    for (const s of layer) for (const e of [...alphabet, proof(s.writes ? 'done' : 'absent')]) {
      const t = step(s, e)
      assert.ok(t.starts >= s.starts && t.starts <= 1 && t.writes >= s.writes && t.writes <= t.starts)
      if (t.starts > s.starts) assert.ok(s.phase === 'RESERVED' && e === start)
      if (t.writes > s.writes) assert.ok(s.phase === 'STARTED' && e === write)
      if (t.phase === 'GRANTED' && s.phase !== 'GRANTED') assert.ok(s.phase === 'WAIT' && e === grant)
      if (t.phase === 'RESERVED' && s.phase !== 'RESERVED') assert.ok(s.phase === 'GRANTED' && e === reserve)
      if (s.phase === 'CANCELED' || revoke.includes(e)) assert.equal(t.phase, 'CANCELED')
      if (t.phase === 'READY') {
        assert.equal(t.writes, 1)
        assert.equal(t.intent, 'done')
        assert.equal(t.sha, 'a')
        assert.ok(t.tests.ok && t.review.ok)
      }
      unique.set(JSON.stringify(t), t)
    }
    layer = [...unique.values()]
  }
  assert.ok(layer.some(s => s.phase === 'READY'))
})
