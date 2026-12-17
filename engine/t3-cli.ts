import { readFileSync } from 'node:fs'
import { redactSecrets } from './sanitize.ts'
import { spawn, spawnSync } from 'node:child_process'
import path from 'node:path'
import type { SpawnSyncReturns } from 'node:child_process'

export type Invocation = { executable: string; args: string[]; env: NodeJS.ProcessEnv; timeoutMs: number; maxBuffer: number }
export type Runner = (invocation: Invocation) => SpawnSyncReturns<string>
export function parseWindowsLauncher(contents: string): { executable: string; script: string } {
  const match = contents.match(/^\s*"([^"\r\n]+\.exe)"\s+"([^"\r\n]+bin\.mjs)"\s+%\*\s*$/im)
  if (!match) throw new TypeError('Unsupported T3 Windows launcher')
  return { executable: match[1], script: match[2] }
}
export function realRunner(i: Invocation): SpawnSyncReturns<string> {
  return spawnSync(i.executable, i.args, { env: i.env, encoding: 'utf8', shell: false, windowsHide: true, timeout: i.timeoutMs, maxBuffer: i.maxBuffer })
}
export class T3CliError extends Error {
  result: SpawnSyncReturns<string>
  constructor(result: SpawnSyncReturns<string>) { super(`T3 CLI failed: ${result.error?.message ?? result.signal ?? result.status}`); this.name = 'T3CliError'; this.result = result }
}
export function resolveT3Launcher(options: { executable: string; platform?: string; launcherContents?: string }): { executable: string; prefix: string[] } {
  const windows = (options.platform ?? process.platform) === 'win32'
  const paths = windows ? path.win32 : path.posix
  let executable = options.executable
  let prefix: string[] = []
  if (windows && /\.cmd$/i.test(executable)) {
    const launcher = parseWindowsLauncher(options.launcherContents ?? readFileSync(executable, 'utf8'))
    const resolveLauncher = (s: string) => s.replace(/%~dp0/ig, paths.dirname(options.executable) + paths.sep)
    executable = resolveLauncher(launcher.executable); prefix = [resolveLauncher(launcher.script)]
  }
  return { executable, prefix }
}
export type RunT3Options = { executable?: string; baseDir?: string; t3Home?: string; platform?: string; launcherContents?: string; timeoutMs?: number; maxBuffer?: number; allowFailure?: boolean }
export type RunT3Result = { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; timedOut: boolean; truncated: boolean }
type CliOptions = RunT3Options & { executable: string; baseDir: string; t3Home: string; runner?: Runner }

function prepareCli(options: CliOptions) {
  const windows = (options.platform ?? process.platform) === 'win32'
  const paths = windows ? path.win32 : path.posix
  if (!options.executable || !options.baseDir || !paths.isAbsolute(options.baseDir) || !options.t3Home || !paths.isAbsolute(options.t3Home)) throw new TypeError('Executable and absolute isolated directories are required')
  const timeoutMs = options.timeoutMs ?? 30000, maxBuffer = options.maxBuffer ?? 10 * 1024 * 1024
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || !Number.isSafeInteger(maxBuffer) || maxBuffer <= 0) throw new TypeError('Invalid process limits')
  const { executable, prefix } = resolveT3Launcher(options)
  const env: NodeJS.ProcessEnv = {}
  for (const key of ['PATH','SYSTEMROOT','COMSPEC','TEMP','TMP','LOCALAPPDATA','USERPROFILE']) if (process.env[key] !== undefined) env[key] = process.env[key]
  env.ELECTRON_RUN_AS_NODE = '1'; env.T3CODE_HOME = options.t3Home; env.T3CODE_DESKTOP_CLI_LAUNCHER = '1'
  const allowed = new Map([['workflow', ['start','list','show','signal','withdraw','cancel','resume','questions','store']], ['project', ['add','remove']]])
  return (args: string[]): Invocation => {
    if (!Array.isArray(args) || (args[0] !== 'serve' && !allowed.get(args[0])?.includes(args[1])) ||
        args.some(a => typeof a !== 'string' || a === '--base-dir' || a.startsWith('--base-dir='))) throw new TypeError('Unsupported command or arguments')
    return { executable, args: [...prefix, ...args, '--base-dir', options.baseDir], env: { ...env }, timeoutMs, maxBuffer }
  }
}

export function createT3Cli(options: CliOptions) {
  const invocation = prepareCli(options)
  return {
    invoke(group: string, command: string, args: string[] = [], invokeOptions: { allowFailure?: boolean } = {}) {
      if (!Array.isArray(args)) throw new TypeError('Unsupported command or arguments')
      const result = (options.runner ?? realRunner)(invocation([group, command, ...args]))
      if (result.error || result.signal || (result.status !== 0 && !(invokeOptions.allowFailure ?? options.allowFailure))) throw new T3CliError(result)
      return result
    },
  }
}

export async function runT3Async(args: string[], opts: RunT3Options = {}): Promise<RunT3Result> {
  const t3Home = opts.t3Home ?? process.env.T3CODE_HOME ?? ''
  const i = prepareCli({ ...opts, executable: opts.executable ?? process.env.T3_EXECUTABLE ?? 't3', t3Home, baseDir: opts.baseDir ?? t3Home })(args)
  return new Promise((resolve, reject) => {
    const child = spawn(i.executable, i.args, { env: i.env, windowsHide: true, detached: process.platform !== 'win32', stdio: ['ignore','pipe','pipe'] })
    let size = 0, timedOut = false, truncated = false
    const stdout: Buffer[] = [], stderr: Buffer[] = []
    const terminate = () => {
      if (!child.pid) return
      if (process.platform === 'win32') {
        const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide:true, stdio:'ignore', timeout:5000 })
        killer.on('error', () => child.kill())
        killer.on('close', code => { if (code !== 0) child.kill() })
      } else {
        try { process.kill(-child.pid, 'SIGKILL') } catch { child.kill('SIGKILL') }
      }
    }
    const take = (bucket: Buffer[]) => (chunk: Buffer) => {
      if (truncated || timedOut) return
      const room = i.maxBuffer - size
      bucket.push(chunk.subarray(0, room))
      size += Math.min(room, chunk.length)
      if (chunk.length > room) { truncated = true; terminate() }
    }
    child.stdout.on('data', take(stdout))
    child.stderr.on('data', take(stderr))
    const timer = setTimeout(() => { timedOut = true; terminate() }, i.timeoutMs)
    child.on('error', err => { clearTimeout(timer); reject(new Error(redactSecrets(err.message))) })
    child.on('close', (status, signal) => {
      clearTimeout(timer)
      const diagnostic = redactSecrets(Buffer.concat(stderr).toString())
      if (timedOut || truncated || signal || (status !== 0 && !opts.allowFailure)) {
        reject(new Error(`T3 CLI failed (${timedOut ? 'timeout' : truncated ? 'output limit' : signal ?? status}): ${diagnostic}`))
      } else resolve({ status, signal, stdout: Buffer.concat(stdout).toString(), stderr: diagnostic, timedOut, truncated })
    })
  })
}
