import { checkWindows, runWindows, validateResourceLimits } from './windows.ts'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { supervise, type ChildResult } from './process.ts'

export type Isolation = { available: boolean; backend: 'bwrap' | 'appcontainer' | 'none'; reasons: string[] }
export type IsolationMounts = {
  workDir: string; readOnly: readonly string[]; stateDir?: string; projectDir?: string
  extraPrivateDirs?: readonly string[]
}
export type IsolatedCommand = IsolationMounts & {
  cmd: string; args: string[]; env: Record<string, string>
  timeoutMs: number; maxOutputBytes: number; network: false
  maxMemoryBytes?: number; maxProcesses?: number
}

const bwrap = '/usr/bin/bwrap'
const baseEnv = { PATH: '/usr/bin:/bin', HOME: '/tmp/home', TMPDIR: '/tmp' }
const systemDirs = ['/usr/bin', '/usr/lib', '/usr/lib64', '/usr/lib32', '/usr/libx32', '/lib', '/lib64', '/lib32', '/libx32', '/bin']
function baseArgs(): string[] {
  const args = ['--unshare-user', '--unshare-all', '--die-with-parent', '--new-session',
    '--cap-drop', 'ALL', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--dir', '/tmp/home']
  for (const dir of systemDirs) {
    if (fs.existsSync(dir)) args.push('--ro-bind', dir, dir)
  }
  return args
}

export function detectIsolation(): Isolation {
  const none = (reason: string): Isolation => ({ available: false, backend: 'none', reasons: [reason] })
  if (process.platform === 'win32') {
    try { checkWindows(); return { available: true, backend: 'appcontainer', reasons: [] } }
    catch (e) { return none(String(e)) }
  }
  if (process.platform !== 'linux') return none(`unsupported platform: ${process.platform}`)
  // A package or version check alone misses kernels that refuse unprivileged namespaces.
  const r = spawnSync(bwrap, [...baseArgs(), '--chdir', '/tmp', '--', '/bin/true'],
    { env: baseEnv, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL' })
  if (r.error || r.status !== 0) return none(r.error?.message || r.stderr.trim() || `bwrap exited ${r.signal ?? r.status}`)
  return { available: true, backend: 'bwrap', reasons: [] }
}

function includesPath(parent: string, child: string): boolean {
  return parent === child || child.startsWith(parent.endsWith(path.sep) ? parent : parent + path.sep)
}

// Inputs come from the trusted launcher. Bind only a fresh disposable tree and
// individually approved runtime paths, never a user-controlled list of mounts.
function checkedBind(input: string, writable: boolean, privateDirs: string[]): string {
  const p = path.resolve(input)
  const runtime = !writable && p === process.execPath
  const checkout = path.dirname(import.meta.dirname)
  if (!path.isAbsolute(input) || p === '/' || fs.realpathSync(p) !== p ||
      [os.homedir(), process.cwd(), import.meta.dirname, os.tmpdir()].some(dir => includesPath(p, dir)) ||
      (!runtime && (includesPath(os.homedir(), p) || includesPath(checkout, p))) ||
      (writable && includesPath('/usr', p)) ||
      privateDirs.some(dir => includesPath(p, dir) || includesPath(dir, p)) ||
      /^\/(?:proc|dev|sys|etc|run|var\/run)(?:\/|$)/.test(p) ||
      /\/(?:\.git|\.ssh|\.gnupg|keys)(?:\/|$)/.test(p) ||
      ['.git', 'keys'].some(name => fs.existsSync(path.join(p, name))))
    throw new Error('unsafe isolation bind')
  const st = fs.lstatSync(p)
  if (!st.isDirectory() && (writable || !st.isFile() || st.nlink !== 1)) throw new Error('invalid isolation bind')
  return p
}

function checkTree(dir: string, runtime = false): void {
  for (const name of fs.readdirSync(dir)) {
    const file = path.join(dir, name)
    const st = fs.lstatSync(file)
    if (name === '.git' || name === 'keys' ||
        (runtime && /^(?:\.env.*|\.ssh|\.gnupg|\.t3-orchestration|t3-home|state|profile\.json|id_rsa|id_ed25519|\.netrc|credentials|.*\.(?:pem|key|p12|pfx|jks|ppk|asc|gpg|sqlite.*|token|log))$/i.test(name)))
      throw new Error('private data in isolation bind')
    if (st.isDirectory()) checkTree(file, runtime)
    else if (!st.isFile() || st.nlink !== 1) throw new Error('links and special files forbidden in isolation bind')
  }
}

function linuxLimits(input: IsolatedCommand): string[] {
  validateResourceLimits(input)
  if (input.maxMemoryBytes === undefined && input.maxProcesses === undefined) return []
  const tool = '/usr/bin/prlimit'
  const args = [tool]
  if (input.maxMemoryBytes !== undefined) args.push('--as=' + input.maxMemoryBytes)
  if (input.maxProcesses !== undefined) args.push('--nproc=' + input.maxProcesses)
  args.push('--')
  try {
    const st = fs.lstatSync(tool)
    if (!st.isFile() || st.uid !== 0 || (st.mode & 0o6022) || fs.realpathSync.native(tool) !== tool)
      throw new Error('unsafe prlimit')
    fs.accessSync(tool, fs.constants.X_OK)
    const check = spawnSync(bwrap, [...baseArgs(), '--chdir', '/tmp', '--', ...args, '/bin/true'],
      { env: baseEnv, stdio: 'ignore', timeout: 5000, killSignal: 'SIGKILL' })
    if (!check.error && check.status === 0) return args
  } catch { /* missing or unusable limiter */ }
  throw Object.assign(new Error('ISOLATION_UNAVAILABLE: prlimit'), { code: 'ISOLATION_UNAVAILABLE' })
}

export async function runIsolated(input: IsolatedCommand): Promise<ChildResult> {
  if (process.platform === 'win32') {
    try {
      if (input.network !== false) throw new Error('network access forbidden')
      return await runWindows(input)
    } catch (e) {
      throw Object.assign(new Error('ISOLATION_UNAVAILABLE: ' + String(e), { cause: e }), { code: 'ISOLATION_UNAVAILABLE' })
    }
  }
  const isolation = detectIsolation()
  if (!isolation.available) throw Object.assign(new Error('ISOLATION_UNAVAILABLE: ' + isolation.reasons.join(', ')),
    { code: 'ISOLATION_UNAVAILABLE' })
  if (input.network !== false) throw new Error('network access forbidden')
  const privateDirs = [input.stateDir, input.projectDir, ...(input.extraPrivateDirs ?? []), process.env.T3_WORKFLOW_STATE_DIR]
    .filter((p): p is string => !!p).flatMap(p => {
      const absolute = path.resolve(p)
      let parent = absolute
      while (!fs.existsSync(parent)) parent = path.dirname(parent)
      return [absolute, path.resolve(fs.realpathSync.native(parent), path.relative(parent, absolute))]
    })
  if (privateDirs.some(p => systemDirs.some(dir => includesPath(dir, p) || includesPath(p, dir))))
    throw new Error('unsafe isolation bind')
  const work = checkedBind(input.workDir, true, privateDirs)
  checkTree(work)
  const args = baseArgs()
  const mounts = input.readOnly.map(p => checkedBind(p, false, privateDirs))
  if (input.cmd === process.execPath && !systemDirs.some(dir => includesPath(dir, input.cmd)) &&
      !mounts.some(dir => includesPath(dir, input.cmd)))
    mounts.push(checkedBind(process.execPath, false, privateDirs))
  for (const p of new Set(mounts)) {
    if (includesPath(work, p) || includesPath(p, work)) throw new Error('overlapping isolation binds')
    if (fs.lstatSync(p).isDirectory()) checkTree(p, true)
    args.push('--ro-bind', p, p)
  }
  args.push('--bind', work, work, '--chdir', work, '--', ...linuxLimits(input), input.cmd, ...input.args)
  const env = { ...buildScrubbedEnv(input.env, ['LANG', 'LC_ALL', 'TZ']), ...baseEnv,
    PATH: path.dirname(input.cmd) + ':' + baseEnv.PATH }
  return supervise(bwrap, args, '/', env, input.timeoutMs, input.maxOutputBytes)
}
