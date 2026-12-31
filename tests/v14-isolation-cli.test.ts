import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { spawnSync } from 'node:child_process'
import { detectIsolation } from '../isolation/sandbox.ts'
import { isolation } from '../cli/isolation.ts'

const run = (...args: string[]) => spawnSync(process.execPath, ['cli/main.ts', ...args], { encoding: 'utf8' })
test('status and probe report consistently in JSON and human output', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'isolation-cli-test-'))
  try {
    for (const args of [[], ['status'], ['probe']]) {
      const json = run('isolation', ...args, '--state-dir', dir, '--json')
      const result = JSON.parse(json.stdout)
      assert.equal(json.status, result.ok ? 0 : 1)
      assert.equal(typeof result.backend, 'string')
      assert.ok(Array.isArray(result.reasons))
      const human = run('isolation', ...args, '--state-dir', dir)
      assert.ok([0, 1].includes(human.status!))
      assert.match(human.stdout, /isolation/i)
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})
test('unavailable probe creates no state and reports reasons', async () => {
  const dir = path.join(os.tmpdir(), `absent-${crypto.randomUUID()}`)
  let result: any
  const ctx = { args: { positionals: ['probe'] }, stateDir: () => dir, report: (data: any) => { result = data; return 0 } } as any
  assert.equal(await isolation(ctx, () => ({available:false, backend:'none', reasons:['unavailable fixture']})), 1)
  assert.deepEqual(result.reasons, ['unavailable fixture'])
  assert.equal(fs.existsSync(dir), false)
})
test('unsafe state, unknown subcommand and removed command fail closed', () => {
  const unsafe = run('isolation', 'probe', '--state-dir', process.cwd(), '--json')
  assert.equal(unsafe.status, 1)
  assert.equal(JSON.parse(unsafe.stdout).code, 'UNSAFE_DESTINATION')
  const unknown = run('isolation', 'bad', '--json')
  assert.equal(unknown.status, 2)
  assert.equal(JSON.parse(unknown.stdout).code, 'USAGE')
  const removed = run('legacy-removed', '--json')
  assert.equal(removed.status, 2)
  assert.equal(JSON.parse(removed.stdout).code, 'UNKNOWN_COMMAND')
})


test('available isolation proves its guarantees and removes temporary directories', () => {
  if (!detectIsolation().available) return
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'isolation-cli-test-'))
  try {
    const status = run('isolation', 'status', '--state-dir', dir, '--json')
    assert.equal(status.status, 0)
    assert.equal(JSON.parse(status.stdout).available, true)
    const before = new Set(fs.readdirSync(os.tmpdir()).filter(x => x.startsWith('t3-isolation-probe-')))
    const probe = run('isolation', 'probe', '--state-dir', dir, '--json')
    assert.equal(probe.status, 0)
    const result = JSON.parse(probe.stdout)
    for (const key of ['proven','markersUnreadable','networkUnreachable','mainCopyIntact']) assert.equal(result[key], true)
    assert.deepEqual(fs.readdirSync(os.tmpdir()).filter(x => x.startsWith('t3-isolation-probe-') && !before.has(x)), [])
  } finally { fs.rmSync(dir, {recursive:true, force:true}) }
})
