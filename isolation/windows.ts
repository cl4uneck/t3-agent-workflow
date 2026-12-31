import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { helperSource } from './windows-helper.ts'
import { resolveRealNode } from '../engine/node-runtime.ts'
import { supervise, type ChildResult } from './process.ts'
import type { IsolatedCommand } from './sandbox.ts'

const digest = (data: Buffer | string) => createHash('sha256').update(data).digest('hex')
const remove = (dir: string) => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 8, retryDelay: 75 })
const environment = () => ({ SystemRoot: process.env.SystemRoot!, TEMP: os.tmpdir(), TMP: os.tmpdir() })
// The user profile ACL keeps the cache outside disposable test trees. SQLite
// serializes compilers across processes and releases its lock on process death.
function launcher() {
  const home = fs.realpathSync.native(os.userInfo().homedir)
  const dir = path.join(home, 'AppData', 'Local', 't3-flow-appcontainer')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  if (path.relative(dir, fs.realpathSync.native(dir)) || fs.lstatSync(dir).isSymbolicLink()) unsafe()
  const source = digest(helperSource)
  const exe = path.join(dir, source + '.exe')
  const dbFile = path.join(dir, 'builds.sqlite')
  const regular = (file: string) => {
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (st && (!st.isFile() || st.nlink !== 1)) unsafe()
    return !!st
  }
  regular(dbFile)
  const db = new DatabaseSync(dbFile)
  try {
    db.exec('PRAGMA busy_timeout=75000; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS builds(source TEXT PRIMARY KEY, hash TEXT NOT NULL)')
    const row = db.prepare('SELECT hash FROM builds WHERE source=?').get(source)
    if (regular(exe) && row?.hash === digest(fs.readFileSync(exe))) return exe
    const tmp = fs.mkdtempSync(path.join(dir, 'build-'))
    try {
      const cs = path.join(tmp, 'helper.cs'), output = path.join(tmp, 'helper.exe')
      fs.writeFileSync(cs, helperSource, { flag: 'wx' })
      const compiler = path.join(environment().SystemRoot, 'Microsoft.NET/Framework64/v4.0.30319/csc.exe')
      const r = spawnSync(compiler, ['/nologo', '/noconfig', '/r:System.dll', '/r:System.Core.dll', '/warnaserror', '/platform:x64',
        '/out:' + output, cs], { encoding: 'utf8', cwd: tmp, windowsHide: true, timeout: 60000, env: environment() })
      if (r.error || r.status !== 0 || digest(fs.readFileSync(cs)) !== source || !regular(output))
        throw Object.assign(r.error ?? new Error('AppContainer compiler failed'), { status: r.status, signal: r.signal })
      const hash = digest(fs.readFileSync(output))
      fs.renameSync(output, exe)
      if (!regular(exe) || digest(fs.readFileSync(exe)) !== hash) throw new Error('launcher hash mismatch')
      db.prepare('INSERT OR REPLACE INTO builds VALUES (?,?)').run(source, hash)
      db.exec('COMMIT')
      return exe
    } finally { remove(tmp) }
  } catch (error) { throw Object.assign(error as Error, { stage: 'helper_compile' }) }
  finally { db.close() }
}

function inside(root: string, p: string) {
  const rel = path.relative(root, p)
  return rel === '' || (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..\\'))
}
function overlap(a: string, b: string) { return inside(a, b) || inside(b, a) }
const unsafe = (): never => { throw new Error('unsafe isolation bind') }

// Node's test coordinator loads reporters before spawning workers. libuv's
// default stdio pipe names lack the AppContainer-required LOCAL prefix, and
// uv__pipe_server retries ERROR_ACCESS_DENIED as a name collision forever.
// Supply connected LOCAL handles only for the coordinator's test workers.
// The worker, Node's binary test protocol and the trusted reporter stay intact.
export const windowsTestReporter = String.raw`
export { default } from './test-reporter.mjs'
import { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { openSync, closeSync, constants } from 'node:fs'
import { createServer } from 'node:net'
import { PassThrough } from 'node:stream'

function channel() {
  const name = '\\\\.\\pipe\\LOCAL\\' + randomUUID()
  const stream = new PassThrough()
  const server = createServer(socket => {
    server.close()
    socket.on('error', error => stream.destroy(error))
    socket.pipe(stream)
  })
  server.listen(name)
  return { stream, fd: openSync(name, constants.O_WRONLY) }
}

const spawn = ChildProcess.prototype.spawn
ChildProcess.prototype.spawn = function(options) {
  if (options.file !== process.execPath || !options.envPairs.includes('NODE_TEST_CONTEXT=child-v8') ||
      options.stdio?.join() !== 'pipe,pipe,pipe') throw new Error('unsupported test worker transport')
  const out = channel()
  const err = channel()
  try {
    const result = spawn.call(this, { ...options, stdio: ['inherit', out.fd, err.fd] })
    this.stdout = out.stream
    this.stderr = err.stream
    return result
  } finally {
    closeSync(out.fd)
    closeSync(err.fd)
  }
}
`

function validate(p: string, runtime: boolean) {
  if (!/^[a-z]:\\/i.test(p) || /[:/]|[. ](?:\\|$)/.test(p.slice(2)) || path.resolve(p) !== p ||
      fs.realpathSync.native(p).toLowerCase() !== p.toLowerCase()) unsafe()
  for (let dir = path.dirname(p); dir !== path.dirname(dir); dir = path.dirname(dir))
    if (fs.lstatSync(dir).isSymbolicLink() || fs.existsSync(path.join(dir, '.git'))) unsafe()
  function visit(file: string) {
    const name = path.basename(file)
    if (/^(\.git|keys|\.ssh|\.gnupg)$/i.test(name) ||
        (runtime && /^(\.env.*|\.t3-orchestration|t3-home|state|profile\.json|id_rsa|id_ed25519|\.netrc|credentials|.*\.(pem|key|p12|pfx|jks|ppk|asc|gpg|sqlite.*|token|log))$/i.test(name)))
      throw new Error('private data in isolation bind')
    const st = fs.lstatSync(file)
    if (st.isDirectory()) for (const entry of fs.readdirSync(file)) visit(path.join(file, entry))
    else if (!st.isFile() || st.nlink !== 1) throw new Error('links and special files forbidden in isolation bind')
  }
  visit(p)
}

function quote(arg: string) {
  if (arg.includes('\0')) unsafe()
  return '"' + arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1') + '"'
}

// Node lstat alone does not expose all Windows reparse tags or named streams.
export function checkWindowsTree(file: string) {
  execFileSync(launcher(), ['--check-tree', file],
    { env: environment(), windowsHide: true, timeout: 30000, stdio: 'ignore' })
}

export function validateResourceLimits({ maxMemoryBytes, maxProcesses }: IsolatedCommand) {
  if ((maxMemoryBytes !== undefined && (!Number.isSafeInteger(maxMemoryBytes) ||
      maxMemoryBytes < 16 * 1024 ** 2 || maxMemoryBytes > 16 * 1024 ** 3)) ||
      (maxProcesses !== undefined && (!Number.isSafeInteger(maxProcesses) || maxProcesses < 1 || maxProcesses > 1024)))
    throw Object.assign(new Error('invalid process limits'), { code: 'ISOLATION_UNAVAILABLE' })
}

function prepare(input: IsolatedCommand, root: string) {
  const { workDir, stateDir, projectDir, readOnly, cmd, timeoutMs, maxOutputBytes } = input
  validateResourceLimits(input)
  if (![timeoutMs, maxOutputBytes].every(n => Number.isSafeInteger(n) && n > 0 && n <= 0x7fffffff))
    throw new Error('invalid process limits')
  const temp = fs.realpathSync.native(os.tmpdir())
  const forbidden = [stateDir, projectDir, ...(input.extraPrivateDirs ?? []), process.env.T3_WORKFLOW_STATE_DIR,
    process.cwd(), path.dirname(import.meta.dirname), root]
    .filter((p): p is string => !!p).flatMap(p => {
      const absolute = path.resolve(p)
      if (!/^[a-z]:\\/i.test(absolute) || absolute.slice(2).includes(':')) unsafe()
      let parent = absolute
      while (!fs.existsSync(parent) && path.dirname(parent) !== parent) parent = path.dirname(parent)
      return [absolute, path.resolve(fs.realpathSync.native(parent), path.relative(parent, absolute))]
    })
  if (input.network !== false || !inside(temp, workDir) || inside(workDir, temp)) unsafe()
  const paths = [workDir, ...readOnly]
  for (const [i, p] of paths.entries()) {
    if (!/^[a-z]:\\/i.test(p) || p.slice(2).includes(':')) unsafe()
    if ([os.homedir(), temp, environment().SystemRoot].some(dir => inside(p, dir)) ||
        forbidden.some(dir => overlap(dir, p)) || paths.slice(0, i).some(dir => overlap(dir, p)) ||
        /\\(keys|\.git|\.ssh|\.gnupg)(\\|$)/i.test(p)) unsafe()
    validate(p, i !== 0)
  }
  if (!fs.statSync(workDir).isDirectory()) unsafe()
  const runtime = path.join(root, 'runtime')
  const copies = readOnly.map((src, i) => [src, path.join(runtime, String(i) + '-' + path.basename(src))])
  const map = (arg: string) => {
    const pair = copies.find(([src]) => path.isAbsolute(arg) && inside(src, arg))
    return pair ? path.join(pair[1], path.relative(pair[0], arg)) : arg
  }
  let exe = map(cmd)
  let isNode = cmd === process.execPath
  if (!isNode) {
    try { isNode = path.normalize(cmd).toLowerCase() === path.normalize(resolveRealNode()).toLowerCase() }
    catch { /* A non-Node command can still run from a validated read-only mount. */ }
  }
  const args = input.args.map(arg => {
    const prefix = '--test-reporter='
    if (!isNode || !arg.startsWith(prefix + 'file:')) return map(arg)
    const original = fileURLToPath(arg.slice(prefix.length))
    const copied = map(original)
    if (copied === original) unsafe()
    return prefix + pathToFileURL(copied).href
  })
  if (isNode) args.unshift(...['--preserve-symlinks', '--preserve-symlinks-main'].filter(flag => !args.includes(flag)))
  if (cmd === process.execPath) {
    validate(cmd, false)
    exe = path.join(runtime, 'node.exe')
    copies.push([cmd, exe])
  } else {
    if (exe === cmd || !/\.exe$/i.test(cmd) || !/^[a-z]:\\/i.test(cmd) || cmd.slice(2).includes(':') ||
        cmd !== path.resolve(cmd) || !fs.lstatSync(cmd).isFile()) unsafe()
  }
  const command = [exe, ...args].map(quote).join(' ')
  const request = [process.pid, workDir, exe, command, timeoutMs, maxOutputBytes,
    input.maxMemoryBytes ?? 0, input.maxProcesses ?? 0, ...copies.flat()]
    .map(v => Buffer.from(String(v)).toString('base64')).join('\n')
  fs.writeFileSync(path.join(root, 'request'), request, { flag: 'wx' })
}

function status(root: string, result: ChildResult): ChildResult {
  if (result.code !== 0 || result.timedOut || result.truncated) {
    const file = path.join(root, 'failure')
    const match = fs.existsSync(file) && /^(cleanup|isolation_launch) (EWIN32_[A-F0-9]{8}|EADS)$/.exec(fs.readFileSync(file, 'utf8'))
    throw Object.assign(new Error(match && match[2] === 'EADS' ? 'alternate data stream' : 'helper failed'), {
      status: result.code, signal: result.signal, stage: match ? match[1] : 'isolation_launch',
      code: match ? match[2] : result.timedOut ? 'ETIMEDOUT' : undefined,
    })
  }
  const match = /^(-?\d+) (exit|timeout|overflow) 1 0$/.exec(fs.readFileSync(path.join(root, 'status'), 'utf8'))
  if (!match) throw new Error('missing AppContainer proof')
  return { ...result, code: match[2] === 'exit' ? Number(match[1]) : null,
    signal: match[2] === 'exit' ? null : 'SIGKILL', timedOut: match[2] === 'timeout', truncated: match[2] === 'overflow',
    token: { isAppContainer: 1, capabilities: 0 } }
}

export function checkWindows() {
  const exe = launcher()
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3-ready-'))
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-check-'))
  try {
    const cmd = resolveRealNode()
    prepare({ cmd, args: ['-e', 'process.stdout.write("ready")'], workDir, readOnly: cmd === process.execPath ? [] : [cmd],
      timeoutMs: 15000, maxOutputBytes: 4096, env: {}, network: false }, root)
    // Allow for copying and hashing Node on a busy disk, independently of
    // the job deadline for the agent command.
    const stdout = execFileSync(exe, [root], { cwd: root, env: environment(), windowsHide: true, timeout: 60000, encoding: 'utf8' })
    if (stdout !== 'ready' || fs.readFileSync(path.join(root, 'status'), 'utf8') !== '0 exit 1 0')
      throw new Error('AppContainer readiness failed')
  } finally { remove(root); remove(workDir) }
}

export async function runWindows(input: IsolatedCommand) {
  const exe = launcher()
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3-app-'))
  try {
    prepare(input, root)
    const result = await supervise(exe, [root], root, environment(),
      Math.min(input.timeoutMs + 30000, 0x7fffffff), Math.max(input.maxOutputBytes, 16384))
    return status(root, result)
  } finally {
    try { remove(root) } catch (error) { throw Object.assign(error as Error, { stage: 'cleanup' }) }
  }
}
