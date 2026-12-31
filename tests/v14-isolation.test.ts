import { once } from 'node:events'
import { execFileSync, spawn } from 'node:child_process'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { probeIsolation } from '../isolation/probe.ts'
import { detectIsolation, runIsolated, type IsolatedCommand } from '../isolation/sandbox.ts'

function command(t: TestContext, code: string): IsolatedCommand {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-work-'))
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 8 }))
  return { cmd: process.execPath, args: ['-e', code], workDir, readOnly: [],
    env: { FAKE_TOKEN: 'do-not-inherit' }, network: false, timeoutMs: 5000, maxOutputBytes: 2048 }
}

const windows = process.platform === 'win32'
function windowsState(pid = process.pid) {
  return {
    nodeAcl: execFileSync('icacls.exe', [process.execPath]).toString(),
    profiles: fs.readdirSync(path.join(process.env.LOCALAPPDATA!, 'Packages')).filter(p => p.toLowerCase().startsWith('t3flow.' + pid + '.')),
  }
}
const before = windows && windowsState()
const detection = detectIsolation()
if (windows) assert.equal(detection.backend, 'appcontainer', detection.reasons.join(', '))
const reason = detection.reasons.join(', ')
test('v1.4 snapshot alone exposes the key, main copy, foreign file and host listener', async t => {
  if (!detection.available) return t.skip(reason)
  const old = process.env.FAKE_TOKEN
  process.env.FAKE_TOKEN = 'parent-only-marker'
  t.after(() => { if (old === undefined) delete process.env.FAKE_TOKEN; else process.env.FAKE_TOKEN = old })
  const r = await probeIsolation()
  assert.deepEqual(r.control.readable, [true, true, true])
  assert.deepEqual(r.control.listed, [true, true, true])
  assert.equal(r.control.loopback, true)
  assert.equal(r.control.external, null)
  await t.test('OS isolation blocks all markers, listings, host writes, secrets, loopback and external TCP', t => {
    assert.ok(r.isolated)
    assert.deepEqual(r.isolated.readable, [false, false, false])
    assert.deepEqual(r.isolated.listed, [false, false, false])
    assert.equal(r.isolated.mainWritable, false)
    assert.equal(r.before, r.after)
    assert.equal(r.isolated.privateNetwork, true)
    assert.equal(r.isolated.loopback, false)
    assert.equal(r.isolated.external, false)
    assert.equal(r.isolated.workWritable, true)
    assert.deepEqual(r.isolated.secretKeys, [])
    assert.ok(r.control.udpBytes > 0)
    assert.equal(r.isolated.udpBytes, 0)
    assert.equal(r.isolated.readOnly, true)
    if (windows) {
      assert.equal(r.isolated.denied, true)
      assert.deepEqual(r.isolated.token, { isAppContainer: 1, capabilities: 0 })
    }
    assert.equal(r.proven, true)
  })
})

test('v1.4 unavailable isolation refuses before executing anything', async t => {
  const input = command(t, "require('fs').writeFileSync('executed', 'bad')")
  t.mock.property(process, 'platform', 'aix')
  const unavailable = detectIsolation()
  assert.equal(unavailable.backend, 'none')
  assert.ok(unavailable.reasons.length)
  await assert.rejects(runIsolated(input), { code: 'ISOLATION_UNAVAILABLE' })
  assert.equal(fs.existsSync(path.join(input.workDir, 'executed')), false)
})

test('v1.4 read-only binds stay read-only, unsafe binds and network opt-in are refused', async t => {
  if (!detection.available) return t.skip(reason)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-runtime-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, 'marker')
  fs.writeFileSync(file, 'fixed')
  const input = command(t, `
    const fs = require('fs'), file = process.argv[1]
    console.log(fs.readFileSync(file, 'utf8'), process.env.FAKE_TOKEN)
    try { fs.writeFileSync(file, 'bad'); process.exit(2) } catch (e) { if (!['EROFS','EPERM','EACCES'].includes(e.code)) throw e }
  `)
  input.args.push(file)
  const r = await runIsolated({ ...input, readOnly: [dir] })
  assert.equal(r.code, 0, r.stderr)
  assert.equal(r.stdout.trim(), 'fixed undefined')
  assert.equal(fs.readFileSync(file, 'utf8'), 'fixed')
  await assert.rejects(runIsolated({ ...input, readOnly: [os.homedir()] }), /unsafe isolation bind/)
  await assert.rejects(runIsolated({ ...input, network: true as false }), /network access forbidden/)
  fs.linkSync(file, path.join(input.workDir, 'hardlink'))
  await assert.rejects(runIsolated(input), /links and special files/)
})

test('v1.4 output is bounded across both streams', async t => {
  if (!detection.available) return t.skip(reason)
  const input = command(t, "process.stdout.write('x'.repeat(1500)); process.stderr.write('y'.repeat(1500))")
  const r = await runIsolated(input)
  assert.equal(r.truncated, true)
  assert.equal(Buffer.byteLength(r.stdout + r.stderr), input.maxOutputBytes)
})

test('v1.4 timeout terminates even a descendant in a new session', async t => {
  if (!detection.available) return t.skip(reason)
  // Windows AppContainer cannot open the host NUL device for ignored stdio.
  const input = command(t, `
    require('child_process').spawn(process.execPath, ['-e',
      "setInterval(() => require('fs').appendFileSync('heartbeat','x'), 20); setTimeout(() => process.exit(), 5000)"
    ], { detached: true, stdio: process.platform === 'win32' ? [0,1,2].map(i => require('fs').openSync('io'+i,'w+')) : 'ignore' })
    setInterval(() => {}, 1000)
  `)
  const r = await runIsolated({ ...input, timeoutMs: 1000 })
  assert.equal(r.timedOut, true, r.stderr)
  assert.equal(r.signal, 'SIGKILL')
  const beats = () => fs.statSync(path.join(input.workDir, 'heartbeat')).size
  const n = beats()
  assert.ok(n > 0)
  await delay(200)
  assert.equal(beats(), n)
})

if (windows) test('AppContainer rejects path aliases and leaves Node ACL and profiles unchanged', async t => {
  const input = command(t, "require('fs').writeFileSync('executed','bad')")
  const other = command(t, '').workDir
  for (const readOnly of [[other + ':ads'], ['\\\\server\\share'], [input.workDir], [path.dirname(input.workDir)]])
    await assert.rejects(runIsolated({ ...input, readOnly }), { code: 'ISOLATION_UNAVAILABLE' })
  await assert.rejects(runIsolated({ ...input, stateDir: input.workDir }), { code: 'ISOLATION_UNAVAILABLE' })
  const streamFile = path.join(other, 'file')
  fs.writeFileSync(streamFile, 'plain')
  fs.writeFileSync(streamFile + ':hidden', 'stream')
  await assert.rejects(runIsolated({ ...input, readOnly: [other] }), /alternate data stream/)
  fs.symlinkSync(other, path.join(input.workDir, 'junction'), 'junction')
  await assert.rejects(runIsolated(input), { code: 'ISOLATION_UNAVAILABLE' })
  assert.equal(fs.existsSync(path.join(input.workDir, 'executed')), false)
  assert.deepEqual(windowsState(), before)
})

if (windows) test('AppContainer runs a script from the verified tree with disposable environment paths', async t => {
  const input = command(t, '')
  const script = path.join(input.workDir, 'test.js')
  fs.writeFileSync(script, `
    const assert = require('node:assert/strict')
    for (const name of ['TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA'])
      assert.ok(process.env[name] === process.cwd() || process.env[name].startsWith(process.cwd() + require('node:path').sep))
    assert.equal(process.env.FAKE_TOKEN, undefined)
    console.log(process.execPath)
  `)
  const result = await runIsolated({ ...input, args: [script] })
  assert.equal(result.code, 0, result.stderr)
  assert.notEqual(result.stdout.trim(), process.execPath)
  assert.equal(fs.existsSync(result.stdout.trim()), false)
  assert.deepEqual(windowsState(), before)
})

if (windows) test('parent termination stops the job and permits profile cleanup', async t => {
  const temp = command(t, '').workDir
  const workDir = fs.mkdtempSync(path.join(temp, 'work-'))
  const heartbeat = path.join(workDir, 'alive')
  const input = { ...command(t, "setInterval(() => require('fs').appendFileSync('alive','x'),20)"),
    workDir, timeoutMs: 15000 }
  const module = new URL('../isolation/sandbox.ts', import.meta.url).href
  const code = 'import {runIsolated} from ' + JSON.stringify(module) + ';await runIsolated(' + JSON.stringify(input) + ')'
  const parent = spawn(process.execPath, ['--input-type=module', '-e', code], {
    env: { ...process.env, TEMP: temp, TMP: temp }, stdio: 'inherit', windowsHide: true,
  })
  t.after(() => { if (parent.exitCode === null && !parent.killed) parent.kill() })
  for (let i = 0; i < 200 && !fs.existsSync(heartbeat) && parent.exitCode === null; i++) await delay(100)
  assert.ok(fs.existsSync(heartbeat))
  assert.equal(windowsState(parent.pid).profiles.length, 1)
  const exited = once(parent, 'exit')
  parent.kill()
  await exited
  for (let i = 0; i < 50 && windowsState(parent.pid).profiles.length; i++) await delay(100)
  assert.deepEqual(windowsState(parent.pid).profiles, [])
  const n = fs.statSync(heartbeat).size
  await delay(250)
  assert.equal(fs.statSync(heartbeat).size, n)
})
