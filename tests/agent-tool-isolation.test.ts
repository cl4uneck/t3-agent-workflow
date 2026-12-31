import assert from 'node:assert/strict'
import * as dgram from 'node:dgram'
import { once } from 'node:events'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import { test, type TestContext } from 'node:test'
import { sha256Hex } from '../engine/canonical.ts'
import {
  createSandboxedAgentAdapter, hashFileSha256, isTrustedSandboxedAgentAdapter,
  type SandboxedAgentConfig, type SandboxedAgentInvocation, type SandboxedAgentResult,
} from '../isolation/agent-tool.ts'
import { detectIsolation, runIsolated } from '../isolation/sandbox.ts'
import { probeIsolation } from '../isolation/probe.ts'

const unavailable = { code: 'ISOLATION_UNAVAILABLE' }
const windows = process.platform === 'win32'
const fake = 'ghp_' + 'x'.repeat(36)
const worker = String.raw`
import fs from 'node:fs'
import path from 'node:path'
import net from 'node:net'
import dgram from 'node:dgram'
import { spawn, spawnSync } from 'node:child_process'
const [r, request, s, snapshot, w, scratch] = process.argv.slice(2)
if (r !== '--request' || s !== '--snapshot' || w !== '--scratch' || scratch !== process.cwd()) process.exit(3)
const data = JSON.parse(fs.readFileSync(request, 'utf8'))
const file = path.join(snapshot, 'src', 'value')
const done = value => console.log(JSON.stringify({ outcome: 'done', value }))
const denied = f => {
  try { f(); return false } catch (e) { return ['EPERM','EACCES','ENOENT','EROFS'].includes(e.code) }
}
function connect(host, port) {
  return new Promise(resolve => {
    const socket = net.createConnection({host,port})
    function end(ok) { socket.destroy(); resolve(ok) }
    socket.on('connect', () => end(true)).on('error', () => end(false)).setTimeout(500, () => end(false))
  })
}
const stdio = () => process.platform === 'win32' ? [0,1,2].map(i => fs.openSync('io'+i,'w+')) : 'ignore'
switch (data.stage) {
  case 'inspect': {
    const { files, tcpPort, udpPort } = JSON.parse(data.brief)
    fs.accessSync(process.argv[1], fs.constants.R_OK)
    fs.writeFileSync('result', 'temporary')
    const udp = dgram.createSocket('udp4')
    udp.on('error', () => {})
    udp.send('test', udpPort, '127.0.0.1', () => {})
    const loopback = await connect('127.0.0.1', tcpPort)
    const external = await connect('192.0.2.1', 53)
    await new Promise(resolve => setTimeout(resolve, 100))
    udp.close()
    done({
      data, scratch, snapshot, request, text: fs.readFileSync(file, 'utf8'),
      files: files.map(f => [denied(() => fs.readFileSync(f)), denied(() => fs.readdirSync(path.dirname(f)))]),
      writes: [file,request,process.argv[1]].map(f => denied(() => fs.appendFileSync(f, 'bad'))),
      loopback, external, env: ['GITHUB_TOKEN','OPENAI_API_KEY','AGENT_TEST_SECRET'].filter(k => k in process.env)
    })
    break
  }
  case 'timeout': {
    const child = spawn(process.execPath, ['-e',
      "require('fs').writeFileSync('pid', String(process.pid)); setInterval(()=>{}, 500); setTimeout(()=>process.exit(), 15000)"
    ], { detached: true, stdio: stdio() })
    child.on('error', () => process.exit(4))
    setInterval(() => {}, 500)
    break
  }
  case 'process': {
    const child = spawnSync(process.execPath, ['-e', 'process.exit(0)'], { stdio: stdio() })
    done(!!child.error)
    break
  }
  case 'memory': done(Buffer.alloc(300 * 1024 ** 2, 1).length); break
  case 'scratch': fs.writeFileSync('a', Buffer.alloc(4096)); fs.writeFileSync('b', 'x'); done(1); break
  case 'overflow': process.stdout.write('x'.repeat(65536)); break
  case 'stdout': done('ghp_' + 'x'.repeat(36)); break
  case 'stderr': console.error('ghp_' + 'x'.repeat(36)); done(1); break
  case 'escaped': console.log('{"outcome":"done","value":"\\u0067hp_' + 'x'.repeat(36) + '"}'); break
  case 'bad': console.log('{"outcome":"done","extra":true}'); break
  case 'nested': console.log('{"outcome":"done","value":[{"__proto__":{"polluted":true}}]}'); break
  case 'escaped-code': console.log('{"outcome":"failed","code":"\\u0067hp_' + 'x'.repeat(36) + '"}'); break
  case 'failed': console.log(JSON.stringify({ outcome: 'failed', code: data.brief })); break
  default: done('unexpected execution')
}
`

function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 't3-adapter-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 8 }))
  function dir(name: string) {
    const file = path.join(root, name)
    fs.mkdirSync(file, { recursive: true })
    return file
  }
  const entrypoint = path.join(dir('worker'), 'agent.mjs')
  fs.writeFileSync(entrypoint, worker)
  const stateDir = dir('state'), projectDir = dir('project'), t3StorageDir = dir('storage')
  const extra = dir('extra')
  const files = [dir('state/keys'), stateDir, projectDir, t3StorageDir, extra, dir('foreign')].map((d, i) => {
    const file = path.join(d, i === 0 ? 'owner_ed25519.pem' : 'private')
    fs.writeFileSync(file, 'private')
    return file
  })
  const config = { entrypoint, expectedSha256: sha256Hex(worker), stateDir, projectDir, t3StorageDir,
    extraPrivateDirs: [extra, path.join(root, 'absent')] }
  const source = path.join(dir('state/snapshot/src'), 'value')
  fs.writeFileSync(source, 'original')
  const entry = { path: 'src/value', sha256: sha256Hex('original'), bytes: 8 }
  const req: SandboxedAgentInvocation = { role: 'research_review', model: 'local', family: 'local', stage: 'inspect',
    brief: 'review', snapshotDir: path.join(stateDir, 'snapshot'), snapshotManifest: [entry], snapshotAllow: ['src/'] }
  return { config, req, source, entry, files, temp: dir('temp') }
}

function environment(t: TestContext, values: Record<string, string>) {
  for (const [key, value] of Object.entries(values)) {
    const old = process.env[key]
    process.env[key] = value
    t.after(() => { if (old === undefined) delete process.env[key]; else process.env[key] = old })
  }
}

function failure(result: SandboxedAgentResult, code: string) {
  assert.equal(JSON.stringify(result).includes(fake), false)
  assert.equal(result.outcome, 'failed')
  assert.equal(result.code, code)
}

test('agent rejects forged capabilities, unavailable OS, bypass options and invalid configuration', async t => {
  const { config } = fixture(t)
  assert.equal(isTrustedSandboxedAgentAdapter({ backend: 'appcontainer', isProven: () => true, invoke() {} }), false)
  assert.equal(isTrustedSandboxedAgentAdapter(null), false)
  for (const limits of [{ timeoutMs: 999 }, { maxProcesses: 65 }, { maxOutputBytes: 0 }, { maxScratchBytes: 4095 },
    { maxMemoryBytes: 63 * 1024 ** 2 }, { timeoutMs: 1.1 }, { maxProcesses: NaN }])
    await assert.rejects(createSandboxedAgentAdapter({ ...config, limits }), unavailable)
  for (const override of [{ expectedSha256: '0'.repeat(64) }, { expectedSha256: config.expectedSha256.toUpperCase() },
    { entrypoint: 'agent.mjs' }, { t3StorageDir: path.dirname(config.entrypoint) }, { requireIsolationProof: false }])
    await assert.rejects(createSandboxedAgentAdapter({ ...config, ...override } as SandboxedAgentConfig), unavailable)
  const hard = config.entrypoint + '.link'
  fs.linkSync(config.entrypoint, hard)
  await assert.rejects(createSandboxedAgentAdapter(config), unavailable)
  fs.unlinkSync(hard)
  if (windows) {
    fs.writeFileSync(config.entrypoint + ':hidden', 'data')
    await assert.rejects(createSandboxedAgentAdapter(config), unavailable)
    fs.unlinkSync(config.entrypoint + ':hidden')
  }
  t.mock.property(process, 'platform', 'aix')
  await assert.rejects(createSandboxedAgentAdapter(config), unavailable)
})

test('agent runs only in a proven OS sandbox', async t => {
  const detected = detectIsolation()
  if (windows) assert.equal(detected.backend, 'appcontainer', detected.reasons.join(', '))
  if (!detected.available) return t.skip(detected.reasons.join(', '))
  const { config, req, entry, files, source, temp } = fixture(t)
  environment(t, { TEMP: temp, TMP: temp, TMPDIR: temp, GITHUB_TOKEN: 'host', OPENAI_API_KEY: 'host', AGENT_TEST_SECRET: 'host' })
  assert.equal(hashFileSha256(config.entrypoint), config.expectedSha256)
  // RLIMIT_NPROC also counts the runtime's threads on Linux.
  const agent = await createSandboxedAgentAdapter({ ...config, limits: {
    maxOutputBytes: 8192, maxScratchBytes: 4096, ...(windows ? {} : { maxProcesses: 64 }),
  } })
  assert.equal(isTrustedSandboxedAgentAdapter(agent), true)
  assert.equal(isTrustedSandboxedAgentAdapter({ ...agent }), false)
  assert.ok(Object.isFrozen(agent) && Object.isFrozen(agent.limits))
  assert.equal(agent.workerSha256, config.expectedSha256)
  assert.equal(agent.backend, detected.backend)
  const clean = () => assert.deepEqual(fs.readdirSync(temp), [])
  clean()
  for (const file of files) assert.ok(!fs.readdirSync(path.dirname(file)).some(p => p.startsWith('.t3-marker-')))

  await t.test('request and snapshot readable, private files and listings, writes, network and environment denied', async t => {
    let contacted = false
    const tcp = net.createServer(socket => { contacted = true; socket.destroy() })
    const udp = dgram.createSocket('udp4')
    udp.on('message', () => { contacted = true })
    tcp.listen(0, '127.0.0.1')
    await once(tcp, 'listening')
    t.after(() => tcp.close())
    udp.bind(0, '127.0.0.1')
    await once(udp, 'listening')
    t.after(() => udp.close())
    const brief = JSON.stringify({ files, tcpPort: (tcp.address() as net.AddressInfo).port, udpPort: udp.address().port })
    const result = await agent.invoke({ ...req, brief })
    assert.equal(result.outcome, 'done')
    assert.equal(result.backend, agent.backend)
    if (windows) assert.deepEqual(result.token, { isAppContainer: 1, capabilities: 0 })
    const value = result.value as Record<string, any>
    assert.deepEqual(value.data, { schemaVersion: 1, role: req.role, model: req.model, stage: req.stage, brief, limits: agent.limits })
    assert.equal(value.text, 'original')
    assert.deepEqual(value.writes, [true, true, true])
    assert.deepEqual(value.files, files.map(() => [true, true]))
    assert.deepEqual(value.env, [])
    assert.deepEqual([value.loopback, value.external, contacted], [false, false, false])
    assert.equal(fs.readFileSync(source, 'utf8'), 'original')
    for (const p of [value.request, value.snapshot, value.scratch, path.dirname(value.scratch)]) assert.ok(!fs.existsSync(p))
    clean()
  })

  await t.test('bad inputs, links, reference patches, manifest drift and worker replacement fail before staging', async t => {
    const created: string[] = []
    const watcher = fs.watch(temp, (_, name) => { if (name?.startsWith('t3-agent-stage-')) created.push(name) })
    t.after(() => watcher.close())
    const reject = (overrides: Partial<SandboxedAgentInvocation> = {}) =>
      assert.rejects(agent.invoke({ ...req, ...overrides }), unavailable)
    for (const override of [{ brief: fake }, { brief: '' }, { brief: 'ü'.repeat(250001) }, { stage: '' }, { model: '' }, { family: '' },
      { snapshotAllow: [] }, { blockedPaths: ['SRC/'] }, { snapshotManifest: [] }, { snapshotManifest: [entry, entry] },
      { snapshotManifest: [{ ...entry, bytes: 7 }] }, { snapshotManifest: [{ ...entry, sha256: '0'.repeat(64) }] },
      { snapshotManifest: [entry, { ...entry, path: 'src/missing' }] }]) await reject(override)
    for (const name of ['expected-fix.patch', 'other.DIFF', 'id_ed25519', '.netrc']) {
      const file = path.join(path.dirname(source), name)
      fs.writeFileSync(file, 'original')
      await assert.rejects(agent.invoke({ ...req, snapshotManifest: [entry, { ...entry, path: 'src/' + name }] }),
        { ...unavailable, phase: 'snapshot' })
      fs.unlinkSync(file)
    }
    const link = path.join(req.snapshotDir, 'link')
    fs.symlinkSync(config.projectDir, link, windows ? 'junction' : 'dir')
    await reject()
    fs.unlinkSync(link)
    fs.linkSync(source, link)
    await reject()
    fs.unlinkSync(link)
    const git = path.join(req.snapshotDir, '.git')
    fs.mkdirSync(git)
    await reject()
    fs.rmdirSync(git)
    if (windows) {
      fs.writeFileSync(source + ':hidden', 'data')
      await reject()
      fs.unlinkSync(source + ':hidden')
    }
    fs.appendFileSync(config.entrypoint, '\n// changed')
    await reject()
    fs.writeFileSync(config.entrypoint, worker)
    await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual(created, [])
    clean()
  })

  for (const [stage, code, brief = 'review'] of [['stdout', 'SECRET_DETECTED'], ['stderr', 'SECRET_DETECTED'],
    ['nested', 'AGENT_EXECUTION_FAILED'], ['escaped-code', 'SECRET_DETECTED'],
    ['escaped', 'SECRET_DETECTED'], ['overflow', 'AGENT_OUTPUT_LIMIT'], ['scratch', 'AGENT_SCRATCH_LIMIT'],
    ['bad', 'AGENT_EXECUTION_FAILED'], ['failed', 'AGENT_EXECUTION_FAILED', 'unsafe code'], ['failed', 'TOOL_ERROR', 'TOOL_ERROR']])
    await t.test(stage + ' returns only ' + code, async () => {
      failure(await agent.invoke({ ...req, stage, brief }), code)
      clean()
    })

  await t.test('timeout terminates a running detached descendant and cleans its scratch', async t => {
    let pid = 0
    const timer = setInterval(() => {
      for (const name of fs.readdirSync(temp)) {
        const file = path.join(temp, name, 'scratch', 'pid')
        try { pid = Number(fs.readFileSync(file, 'utf8')) || pid }
        catch (e: any) { if (e.code !== 'ENOENT') throw e }
      }
    }, 40)
    t.after(() => clearInterval(timer))
    failure(await agent.invoke({ ...req, stage: 'timeout', timeoutMs: 2500 }), 'AGENT_TIMEOUT')
    assert.ok(pid > 0)
    if (windows) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
    clean()
  })

  if (windows) await t.test('probe fails when the Job Object cannot commit enough memory for Node', async () => {
    // Node can start within the adapter's 64 MiB minimum on Windows. Exercise
    // the lower-level probe at its own minimum without relaxing adapter validation.
    const workDir = fs.mkdtempSync(path.join(temp, 'probe-'))
    try {
      await assert.rejects(probeIsolation({ workDir, readOnly: [config.entrypoint], readOnlyFile: config.entrypoint,
        maxMemoryBytes: 16 * 1024 ** 2, maxProcesses: agent.limits.maxProcesses }), unavailable)
    } finally { fs.rmSync(workDir, { recursive: true, force: true }) }
    clean()
  })
  else await t.test('adapter creation fails when Node cannot run under the requested memory limit', async () => {
    await assert.rejects(createSandboxedAgentAdapter({ ...config, limits: {
      maxMemoryBytes: 64 * 1024 ** 2, maxProcesses: agent.limits.maxProcesses,
    } }), unavailable)
    clean()
  })

  if (windows) await t.test('job limits deny a second process and a 300 MiB allocation', async () => {
    const limited = await createSandboxedAgentAdapter({ ...config, limits: { maxProcesses: 1, maxMemoryBytes: 192 * 1024 ** 2 } })
    const result = await limited.invoke({ ...req, stage: 'process' })
    assert.equal(result.outcome, 'done')
    assert.equal(result.value, true)
    failure(await limited.invoke({ ...req, stage: 'memory' }), 'AGENT_EXECUTION_FAILED')
    clean()
  })

  await t.test('direct binds never silently accept private roots or invalid resource limits', async () => {
    const input = { cmd: process.execPath, args: ['-e', 'process.exit(0)'], workDir: fs.mkdtempSync(path.join(temp, 'work-')),
      readOnly: [], timeoutMs: 5000, maxOutputBytes: 1024, env: {}, network: false as const }
    try {
      await assert.rejects(runIsolated({ ...input, extraPrivateDirs: [input.workDir] }), /unsafe isolation bind/)
      await assert.rejects(runIsolated({ ...input, maxProcesses: 1025 }), unavailable)
      await assert.rejects(runIsolated({ ...input, maxMemoryBytes: 1 }), unavailable)
    } finally { fs.rmdirSync(input.workDir) }
    clean()
  })
})
