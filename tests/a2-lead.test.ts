// Audit 2 regressions for the run journal anchor (A2-20) and T3 active-run discovery (A2-24).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { spawnSync } from 'node:child_process'
import { RUNTIME_DIRS, RUNTIME_FILES } from '../engine/flow-manifest.ts'
import { RunJournal, JournalDivergedError } from '../engine/run-journal.ts'
import { probeT3Runs } from '../cli/flow-context.ts'

function withRoot(fn: (root: string) => void | Promise<void>) {
  return async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3maw-a2lead-'))
    try { await fn(root) } finally { fs.rmSync(root, { recursive: true, force: true }) }
  }
}
const RUN = 'local-' + 'c'.repeat(24)
function journalWith(root: string, n: number) {
  const j = new RunJournal(root, 'inst-0123456789abcdef')
  j.createRun({ runId: RUN, projectId: 'p', projectMode: 'solo', execMode: 'deterministic', via: 'local', sourceId: null, baseSha: 'a'.repeat(40), flowVersion: '1.4.0', rulesHash: null })
  for (let i = 0; i < n; i++) j.append({ runId: RUN, stage: 'preflight', outcome: 'ok' })
  return j
}
function sql(root: string, statement: string) {
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite') as typeof import('node:sqlite')
  const db = new DatabaseSync(path.join(root, 'journal', 'runs.sqlite'))
  try { db.exec(statement) } finally { db.close() }
}

test('A2-20 an append after tail truncation is refused, so the evidence is kept', withRoot(root => {
  journalWith(root, 2).close()
  sql(root, 'DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)')
  const j = new RunJournal(root, 'inst-0123456789abcdef')
  try {
    assert.equal(j.verify().ok, false)
    assert.throws(() => j.append({ runId: RUN, stage: 'close', outcome: 'ok' }), (e: unknown) => e instanceof JournalDivergedError && e.code === 'JOURNAL_DIVERGED')
    const v = j.verify()
    assert.equal(v.ok, false, 'truncation must still be reported after the refused append')
    assert.equal(j.events({ runId: RUN }).length, 1)
  } finally { j.close() }
}))

test('A2-20 an append is refused when the head event was replaced or the anchor is gone', withRoot(root => {
  journalWith(root, 2).close()
  sql(root, "UPDATE events SET entry_hash = '" + 'f'.repeat(64) + "' WHERE seq = (SELECT MAX(seq) FROM events)")
  let j = new RunJournal(root, 'inst-0123456789abcdef')
  assert.throws(() => j.append({ runId: RUN, stage: 'close', outcome: 'ok' }), JournalDivergedError)
  j.close()
  const other = path.join(root, 'other'); fs.mkdirSync(other)
  journalWith(other, 1).close()
  fs.rmSync(path.join(other, 'journal', 'head.json'))
  j = new RunJournal(other, 'inst-0123456789abcdef')
  assert.throws(() => j.append({ runId: RUN, stage: 'close', outcome: 'ok' }), /anchor .*missing/)
  j.close()
}))

test('A2-20 an anchor one step behind (crash after commit, before the anchor write) still accepts appends', withRoot(root => {
  const j = journalWith(root, 2)
  const first = j.events({ runId: RUN })[0]
  j.close()
  fs.writeFileSync(path.join(root, 'journal', 'head.json'), JSON.stringify({ seq: first.seq, hash: first.entryHash }))
  const j2 = new RunJournal(root, 'inst-0123456789abcdef')
  try {
    j2.append({ runId: RUN, stage: 'close', outcome: 'ok' })
    assert.equal(j2.verify().ok, true)
  } finally { j2.close() }
}))

// A stand-in for the T3 CLI: answers `workflow list --json --status S [--limit N] [--before id]`
// from a JSON fixture keyed by data dir, and fails for dirs listed as unreachable.
const STUB = `#!/usr/bin/env node
// fixture.json sits next to bin/ (t3Call passes only a minimal environment)
const fs = require('node:fs')
const a = process.argv.slice(2)
const get = f => { const i = a.indexOf(f); return i < 0 ? null : a[i + 1] }
const fx = JSON.parse(fs.readFileSync(require('node:path').join(__dirname, '..', 'fixture.json'), 'utf8'))
const dir = get('--base-dir')
if (fx.unreachable.includes(dir)) { process.stderr.write('No running T3 Code server uses ' + dir); process.exit(1) }
const status = get('--status')
let runs = (fx.runs[dir] || []).filter(r => !status || r.status === status)
const before = get('--before')
if (before) runs = runs.slice(runs.findIndex(r => r.runId === before) + 1)
process.stdout.write(JSON.stringify(runs.slice(0, Number(get('--limit') || 500))))
`

test('A2-24 active runs behind 500 finished ones are found, and known runs survive an unreachable dir', { skip: process.platform === 'win32' }, withRoot(root => {
  const stub = path.join(root, 'bin', 't3'); fs.mkdirSync(path.dirname(stub)); fs.writeFileSync(stub, STUB, { mode: 0o755 })
  const a = path.join(root, 'a'), b = path.join(root, 'b'), c = path.join(root, 'c')
  for (const d of [a, b, c]) fs.mkdirSync(path.join(d, 'userdata'), { recursive: true })
  const finished = Array.from({ length: 600 }, (_, i) => ({ runId: `done-${i}`, status: 'completed', workflow: 't3_multi_agent_triage' }))
  const waiting = Array.from({ length: 501 }, (_, i) => ({ runId: `wait-${i}`, status: 'waiting', workflow: 't3_multi_agent_fix' }))
  const fixture = path.join(root, 'fixture.json')
  fs.writeFileSync(fixture, JSON.stringify({
    unreachable: [c],
    runs: { [a]: [...finished, { runId: 'old-active', status: 'running', workflow: 't3_multi_agent_triage' }], [b]: [...waiting, { runId: 'foreign', status: 'running', workflow: 'other_flow' }] },
  }))
  const saved = process.env.T3_EXECUTABLE
  process.env.T3_EXECUTABLE = stub
  try {
    const complete = probeT3Runs(null, [a, b])
    assert.equal(complete.active, 502, complete.details.join('\n'))
    assert.equal(complete.known, 502)
    assert.ok(complete.details.some(d => d.includes('old-active')))
    const partial = probeT3Runs(null, [a, c])
    assert.equal(partial.active, 'unknown')
    assert.equal(partial.known, 1, 'a run already found must not be discarded')
  } finally {
    if (saved === undefined) delete process.env.T3_EXECUTABLE; else process.env.T3_EXECUTABLE = saved
  }
}))

test('install and rollback keep active T3 definitions even when another data dir is unreachable', { skip: process.platform === 'win32' }, withRoot(root => {
  const repo = path.resolve(import.meta.dirname, '..'), src = path.join(root, 'src')
  for (const rel of [...RUNTIME_DIRS, ...RUNTIME_FILES]) fs.cpSync(path.join(repo, rel), path.join(src, rel), { recursive: true })
  const stub = path.join(root, 'bin', 't3')
  fs.mkdirSync(path.dirname(stub))
  fs.writeFileSync(stub, STUB, { mode: 0o755 })
  const profile = path.join(root, 'profile'), dest = path.join(profile, 'install')
  const home = path.join(profile, 't3-home'), offline = path.join(root, 'offline')
  fs.mkdirSync(path.join(offline, 'userdata'), { recursive: true })
  const fixture = (busy: boolean) => fs.writeFileSync(path.join(root, 'fixture.json'), JSON.stringify({
    unreachable: [offline], runs: { [home]: busy ? [{ runId: 'active-fix', workflow: 't3_multi_agent_fix', status: 'waiting' }] : [] },
  }))
  function cli(status: number, ...args: string[]) {
    const r = spawnSync(process.execPath, [path.join(src, 'cli/main.ts'), ...args, '--profile', profile, '--dev', '--json'], {
      encoding: 'utf8', timeout: 60_000, env: { ...process.env, T3_EXECUTABLE: stub, T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '' },
    })
    assert.equal(r.status, status, r.stdout + r.stderr)
    return JSON.parse(r.stdout)
  }
  const install = (status: number, ...args: string[]) => cli(status, 'install', '--t3-workflows-dir', dest, ...args)
  const live = () => ['VERSION.json', 'triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts']
    .map(rel => fs.readFileSync(path.join(dest, 'workflows', rel), 'utf8'))
  fixture(false)
  const initial = cli(0, 'setup', '--update').install
  const original = live()
  fs.appendFileSync(path.join(src, 'workflows/triage.ts'), '\n// updated definition\n')
  fixture(true)
  assert.equal(install(1).code, 'ACTIVE_RUNS')
  const partial = ['--t3-base-dir', offline]
  const staged = install(0, '--defer', ...partial)
  assert.equal(staged.t3Runs, 'unknown')
  assert.equal(staged.deferred, true)
  assert.ok(staged.t3RunDetails.some((detail: string) => detail.includes('active-fix')))
  assert.deepEqual(live(), original)
  fixture(false)
  const updated = install(0)
  assert.equal(updated.t3Runs, 0)
  assert.notEqual(updated.bundleId, initial.bundleId)
  const current = live()
  fixture(true)
  assert.equal(install(1, '--rollback', ...partial).code, 'ACTIVE_RUNS')
  assert.equal(install(1, '--rollback', '--active-runs', '0').code, 'ACTIVE_RUNS')
  assert.deepEqual(live(), current)
  fixture(false)
  assert.equal(install(0, '--rollback').bundleId, initial.bundleId)
  assert.deepEqual(live().slice(1), original.slice(1))
}))
