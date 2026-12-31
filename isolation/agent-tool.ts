import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { resolveRealNode } from '../engine/node-runtime.ts'
import { isSecretBearingPath, matchesAllowedPath, validateRelPath, validateTreePaths, pathComponents } from '../engine/paths-guard.ts'
import { scanForSecrets, type ManifestEntry } from '../engine/sanitize.ts'
import { probeIsolation } from './probe.ts'
import { detectIsolation, runIsolated } from './sandbox.ts'
import { checkWindowsTree } from './windows.ts'

const roles = ['research_reproduction', 'research_impact', 'research_review', 'author', 'reviewer'] as const
export type AgentToolRole = typeof roles[number]
export type SandboxedAgentLimits = {
  timeoutMs?: number
  maxOutputBytes?: number
  maxMemoryBytes?: number
  maxProcesses?: number
  maxScratchBytes?: number
}
export type SandboxedAgentConfig = {
  entrypoint: string
  expectedSha256: string
  stateDir?: string
  projectDir?: string
  t3StorageDir?: string
  extraPrivateDirs?: readonly string[]
  limits?: SandboxedAgentLimits
}
export type SandboxedAgentInvocation = {
  role: AgentToolRole
  model: string
  family: string
  stage: string
  brief: string
  snapshotDir: string
  snapshotManifest: readonly ManifestEntry[]
  snapshotAllow: readonly string[]
  blockedPaths?: readonly string[]
  timeoutMs?: number
}
type Backend = 'appcontainer' | 'bwrap'
export type SandboxedAgentResult =
  | { outcome: 'done'; value: unknown; durationMs: number; backend: Backend; token?: { isAppContainer: 1; capabilities: 0 } }
  | { outcome: 'failed'; code: string; durationMs: number; backend: Backend }
export type SandboxedAgentAdapter = {
  readonly backend: Backend
  readonly workerSha256: string
  readonly limits: Required<SandboxedAgentLimits>
  isProven(): boolean
  invoke(req: SandboxedAgentInvocation): Promise<SandboxedAgentResult>
}

const trustedAdapters = new WeakSet<SandboxedAgentAdapter>()
export function isTrustedSandboxedAgentAdapter(value: unknown): value is SandboxedAgentAdapter {
  return trustedAdapters.has(value as SandboxedAgentAdapter) && (value as SandboxedAgentAdapter).isProven() === true
}

function unavailable(phase?: string): never {
  throw Object.assign(new Error('ISOLATION_UNAVAILABLE'), { code: 'ISOLATION_UNAVAILABLE', phase })
}
function bounded(n: number | undefined, fallback: number, min: number, max: number) {
  if (n === undefined) return fallback
  if (!Number.isSafeInteger(n) || n < min || n > max) unavailable()
  return n
}
const MiB = 1024 ** 2
function limitsFor(input: SandboxedAgentLimits = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) unavailable()
  const limits = Object.freeze({
    timeoutMs: bounded(input.timeoutMs, 60_000, 1000, 300_000),
    maxOutputBytes: bounded(input.maxOutputBytes, MiB, 1024, 8 * MiB),
    // Linux limits virtual address space, Windows limits committed memory.
    maxMemoryBytes: bounded(input.maxMemoryBytes, (process.platform === 'linux' ? 4096 : 1024) * MiB, 64 * MiB, 8192 * MiB),
    maxProcesses: bounded(input.maxProcesses, 8, 1, 64),
    maxScratchBytes: bounded(input.maxScratchBytes, 16 * MiB, 4096, 128 * MiB),
  })
  if (Object.keys(input).some(k => !Object.hasOwn(limits, k))) unavailable()
  return limits
}

function outside(file: string, roots: readonly string[]) {
  for (const root of roots) {
    const rel = path.relative(root, file)
    if (!path.isAbsolute(rel) && rel.split(path.sep)[0] !== '..') unavailable()
  }
}

function absolute(file: string) {
  if (!path.isAbsolute(file) || path.resolve(file) !== file ||
      (process.platform === 'win32' && (!/^[a-z]:\\/i.test(file) || /:|[. ](?:\\|$)/.test(file.slice(2))))) unavailable()
  return file
}

function checkRoot(file: string) {
  absolute(file)
  for (let p = file; ; p = path.dirname(p)) {
    if (fs.lstatSync(p).isSymbolicLink()) unavailable()
    if (p === path.dirname(p)) break
  }
  if (path.relative(file, fs.realpathSync.native(file))) unavailable()
  if (process.platform === 'win32') checkWindowsTree(file)
}

function readRegular(file: string, st: fs.Stats) {
  if (!st.isFile() || st.nlink !== 1 || path.relative(file, fs.realpathSync.native(file))) unavailable()
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0))
  try {
    const opened = fs.fstatSync(fd)
    if (!opened.isFile() || opened.nlink !== 1 || opened.ino !== st.ino || opened.dev !== st.dev ||
        opened.size !== st.size || path.relative(file, fs.realpathSync.native(file))) unavailable()
    const bytes = fs.readFileSync(fd)
    if (bytes.length !== st.size) unavailable()
    return bytes
  } finally { fs.closeSync(fd) }
}
const digest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex')
function readWorker(file: string) {
  const st = fs.lstatSync(absolute(file))
  if (!st.isFile() || st.nlink !== 1) unavailable()
  checkRoot(file)
  return readRegular(file, st)
}
export function hashFileSha256(filePath: string): string {
  try { return digest(readWorker(filePath)) } catch { return unavailable() }
}

function walk(root: string, accept: (file: string, rel: string, st: fs.Stats) => void, snapshot = false) {
  checkRoot(root)
  function visit(dir: string, prefix: string) {
    if (!fs.lstatSync(dir).isDirectory() || path.relative(dir, fs.realpathSync.native(dir))) unavailable()
    for (const name of fs.readdirSync(dir)) {
      const rel = prefix + name
      if (snapshot) {
        const check = validateRelPath(rel)
        if (!check.ok || check.path !== rel || /^\.git$/i.test(name)) unavailable()
      }
      const file = path.join(dir, name)
      const st = fs.lstatSync(file)
      if (st.isDirectory()) visit(file, rel + '/')
      else if (st.isFile() && st.nlink === 1) accept(file, rel, st)
      else unavailable()
    }
  }
  visit(root, '')
}

function verifiedSnapshot({ snapshotDir, snapshotManifest, snapshotAllow, blockedPaths = [] }: SandboxedAgentInvocation) {
  if (![snapshotManifest, snapshotAllow, blockedPaths].every(Array.isArray)) unavailable()
  const fold = (s: string) => s.normalize('NFC').toLowerCase()
  const blocked = blockedPaths.map(b => fold(b.replace(/\\/g, '/').replace(/\/$/, '')))
  const pending = new Map<string, ManifestEntry>()
  for (const entry of snapshotManifest) {
    const p = entry.path
    const check = validateRelPath(p)
    if (!check.ok || check.path !== p || pending.has(p) || /(?:^|\/)(?:\.git(?:\/|$)|.*\.(?:patch|diff)$)/i.test(p) ||
        isSecretBearingPath(p) || !matchesAllowedPath(p, snapshotAllow) ||
        blocked.some(b => fold(p) === b || fold(p).startsWith(b + '/'))) unavailable()
    pending.set(p, entry)
  }
  if (!validateTreePaths(pathComponents([...pending.keys()])).ok) unavailable()
  const files = new Map<string, Buffer>()
  walk(snapshotDir, (file, rel, st) => {
    const entry = pending.get(rel)
    if (!entry || st.size !== entry.bytes) unavailable()
    const bytes = readRegular(file, st)
    if (digest(bytes) !== entry.sha256) unavailable()
    files.set(rel, bytes)
    pending.delete(rel)
  }, true)
  if (pending.size) unavailable()
  return files
}

function scratchOk(dir: string, limit: number) {
  try {
    walk(dir, (_file, _rel, st) => {
      limit -= st.size
      if (limit < 0) unavailable()
    })
    return true
  } catch { return false }
}

const remove = (dir: string) => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 8, retryDelay: 75 })
const write = (file: string, data: Buffer | string) => fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 })
function backendNow(): Backend {
  const isolation = detectIsolation()
  if (!isolation.available || isolation.backend === 'none') unavailable()
  return isolation.backend
}

export async function createSandboxedAgentAdapter(config: SandboxedAgentConfig): Promise<SandboxedAgentAdapter> {
  try {
    const { entrypoint, expectedSha256, stateDir, projectDir, t3StorageDir, extraPrivateDirs = [] } = config
    const fields = ['entrypoint', 'expectedSha256', 'stateDir', 'projectDir', 't3StorageDir', 'extraPrivateDirs', 'limits']
    if (Object.keys(config).some(key => !fields.includes(key)) ||
        !Array.isArray(extraPrivateDirs) || typeof expectedSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(expectedSha256))
      unavailable()
    const limits = limitsFor(config.limits)
    const extra = t3StorageDir === undefined ? [...extraPrivateDirs] : [t3StorageDir, ...extraPrivateDirs]
    if (extra.some(p => typeof p !== 'string')) unavailable()
    const privacy = { stateDir, projectDir, extraPrivateDirs: extra }
    const roots = [stateDir, projectDir, ...extra, process.env.T3_WORKFLOW_STATE_DIR]
      .filter((p): p is string => p !== undefined).flatMap(p => {
        let parent = absolute(p)
        while (!fs.existsSync(parent) && path.dirname(parent) !== parent) parent = path.dirname(parent)
        return [p, path.resolve(fs.realpathSync.native(parent), path.relative(parent, p))]
      })
    roots.push(path.dirname(import.meta.dirname), process.cwd())
    const temp = fs.realpathSync.native(os.tmpdir())
    outside(temp, roots)
    outside(absolute(entrypoint), roots)
    if (hashFileSha256(entrypoint) !== expectedSha256) unavailable()
    const backend = backendNow()
    const workDir = fs.mkdtempSync(path.join(temp, 't3-agent-probe-'))
    try {
      const probe = await probeIsolation({ workDir, readOnly: [entrypoint], readOnlyFile: entrypoint, ...privacy,
        maxMemoryBytes: limits.maxMemoryBytes, maxProcesses: limits.maxProcesses })
      if (!probe.proven || probe.isolation.backend !== backend) unavailable()
    } finally { remove(workDir) }

    async function invoke(req: SandboxedAgentInvocation): Promise<SandboxedAgentResult> {
      const start = Date.now()
      const failed = (code: string): SandboxedAgentResult => ({ outcome: 'failed', code, backend, durationMs: Date.now() - start })
      // Only expose a fixed phase label. OS errors can include paths or child output.
      let phase = 'request'
      try {
        const { role, model, family, stage, brief } = req
        if (!roles.includes(role) || [model, family, stage, brief].some(s =>
          typeof s !== 'string' || !s.trim() || Buffer.byteLength(s) > 500_000 || scanForSecrets(s).length)) unavailable()
        const timeoutMs = Math.min(limits.timeoutMs, bounded(req.timeoutMs, limits.timeoutMs, 1000, 300_000))
        phase = 'worker'
        const worker = readWorker(entrypoint)
        if (digest(worker) !== expectedSha256) unavailable()
        phase = 'snapshot'
        const files = verifiedSnapshot(req)
        phase = 'readiness'
        if (backendNow() !== backend) unavailable()
        const cmd = resolveRealNode()
        phase = 'staging'
        const root = fs.mkdtempSync(path.join(temp, 't3-agent-stage-'))
        try {
          outside(fs.realpathSync.native(root), roots)
          const snapshot = path.join(root, 'snapshot')
          const request = path.join(root, 'request.json')
          const scratch = path.join(root, 'scratch')
          // Pin the bytes, not just the pathname, across the launcher's copy/bind.
          const resolvedEntrypoint = path.join(root, 'worker', path.basename(entrypoint))
          for (const dir of [snapshot, scratch, path.dirname(resolvedEntrypoint)]) fs.mkdirSync(dir)
          write(resolvedEntrypoint, worker)
          for (const [rel, bytes] of files) {
            const dest = path.join(snapshot, rel)
            fs.mkdirSync(path.dirname(dest), { recursive: true })
            write(dest, bytes)
          }
          write(request, JSON.stringify({ schemaVersion: 1, role, model, stage, brief, limits: { ...limits, timeoutMs } }))
          phase = 'launch'
          const result = await runIsolated({
            cmd, args: [resolvedEntrypoint, '--request', request, '--snapshot', snapshot, '--scratch', scratch],
            workDir: scratch, readOnly: [resolvedEntrypoint, request, snapshot, ...(cmd === process.execPath ? [] : [cmd])],
            ...privacy, env: {}, timeoutMs, maxOutputBytes: limits.maxOutputBytes,
            maxMemoryBytes: limits.maxMemoryBytes, maxProcesses: limits.maxProcesses, network: false,
          })
          phase = 'result'
          if (backend === 'appcontainer' && (result.token?.isAppContainer !== 1 || result.token.capabilities !== 0)) unavailable()
          if (!scratchOk(scratch, limits.maxScratchBytes)) return failed('AGENT_SCRATCH_LIMIT')
          if (result.timedOut) return failed('AGENT_TIMEOUT')
          if (result.truncated) return failed('AGENT_OUTPUT_LIMIT')
          if (scanForSecrets(result.stdout).length || scanForSecrets(result.stderr).length) return failed('SECRET_DETECTED')
          if (result.code !== 0 || result.signal) return failed('AGENT_EXECUTION_FAILED')
          try {
            const parsed = JSON.parse(result.stdout.trim(), (key, value) => {
              if (key === '__proto__' || key === 'constructor' || key === 'prototype') throw new Error('invalid worker key')
              return value
            })
            if (!parsed || typeof parsed !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(parsed)) ||
                Object.keys(parsed).some(k => !['outcome', 'value', 'code'].includes(k))) return failed('AGENT_EXECUTION_FAILED')
            if (typeof parsed.code === 'string' && scanForSecrets(parsed.code).length) return failed('SECRET_DETECTED')
            if (parsed.outcome === 'failed') return failed(typeof parsed.code === 'string' && /^[A-Z0-9_]{2,64}$/.test(parsed.code)
              ? parsed.code : 'AGENT_EXECUTION_FAILED')
            if (parsed.outcome !== 'done') return failed('AGENT_EXECUTION_FAILED')
            const value = parsed.value ?? null
            if (scanForSecrets(JSON.stringify(value)).length) return failed('SECRET_DETECTED')
            return { outcome: 'done', value, backend, durationMs: Date.now() - start, ...(result.token && { token: result.token }) }
          } catch { return failed('AGENT_EXECUTION_FAILED') }
        } finally {
          try { remove(root) } catch { phase = 'cleanup'; unavailable() }
        }
      } catch { return unavailable(phase) }
    }

    const adapter = Object.freeze({ backend, workerSha256: expectedSha256, limits, isProven: () => true, invoke })
    trustedAdapters.add(adapter)
    return adapter
  } catch { return unavailable() }
}
