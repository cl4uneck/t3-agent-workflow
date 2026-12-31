import { AsyncLocalStorage } from 'node:async_hooks'
// engine/profile.ts — v1.1 trusted local profile.
//
// The profile holds everything personal: absolute paths, the isolated T3 home, model choices,
// limits, trusted test commands and the pin of the accepted team rules. It never holds secrets
// (the owner key stays in <state>/keys and is never read here). Writes are atomic and keep the
// previous version as profile.json.bak so `configure --rollback` can return to it.
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { canonicalJson, sha256Hex } from './canonical.ts'
import { ESCALATION_MODES, ESCALATION_TRIGGERS } from './model-escalation.ts'
import { ROLES } from '../shared/team-schema.ts'
import type { LocalProject, EffectivePolicy } from './team-policy.ts'

export const PROFILE_SCHEMA_VERSION = 1 as const
export type TestSuiteDef = { command: string; args: string[]; entrypoint: string; timeoutMs: number; maxOutputBytes: number; requiredTests: string[] }
export type Profile = {
  schemaVersion: 1
  kind: 't3-flow-profile'
  installationId: string
  createdAt: string
  updatedAt: string
  setupMethod: 'manual' | 'agent' | 'tutorial' | 'migrated-v1'
  flow: { version: string; bundleId?: string; sourceSha?: string; workflowsDir?: string; installedAt?: string; integrity?: string }
  paths: { stateDir: string; t3Home: string; installRoot: string; profileRoot?: string }
  t3: { executable?: string }
  testSuites: Record<string, TestSuiteDef>
  modelCatalog: string[]
  authorPolicy?: { authorId: string; authorModelFamily: string }
  projects: Record<string, LocalProject & { autoFix?: { maxReworkRounds: 0 | 1 } }>
  telemetry?: { enabled: boolean; endpoint?: string; projectTokenFile?: string; consentedAt?: string; consentFields?: string[] }
  legacy?: { v1PolicyHash?: string; migratedAt: string }
}

export type ProfilePaths = {
  root: string; profileFile: string; backupFile: string; stateDir: string; installRoot: string; t3Home: string
  configDir: string; policyFile: string; teamDir: string; journalDir: string; runsDir: string
}

export function defaultProfileRoot(): string {
  return process.env.T3_FLOW_PROFILE ? path.resolve(process.env.T3_FLOW_PROFILE) : path.join(os.homedir(), '.t3-orchestration')
}

export function profilePaths(root: string, profile?: Profile | null): ProfilePaths {
  const r = path.resolve(root)
  const stateDir = profile?.paths.stateDir ?? path.join(r, 'state')
  const configDir = path.join(stateDir, 'config')
  return {
    root: r, profileFile: path.join(r, 'profile.json'), backupFile: path.join(r, 'profile.json.bak'), stateDir,
    installRoot: profile?.paths.installRoot ?? path.join(r, 'install'), t3Home: profile?.paths.t3Home ?? path.join(r, 't3-home'),
    configDir, policyFile: path.join(configDir, 'policy.json'), teamDir: path.join(configDir, 'team'),
    journalDir: path.join(stateDir, 'journal'), runsDir: path.join(stateDir, 'runs'),
  }
}

export class ProfileError extends Error {
  code: string
  fix: string
  constructor(code: string, message: string, fix = '') { super(message); this.name = 'ProfileError'; this.code = code; this.fix = fix }
}

function isPlain(v: unknown): v is Record<string, any> { return !!v && typeof v === 'object' && !Array.isArray(v) }

function validModel(value: unknown, baseOnly = false): boolean {
  if (!isPlain(value) || typeof value.model !== 'string' || !value.model.trim() ||
      typeof value.family !== 'string' || !value.family.trim()) return false
  const keys = ['model', 'family']
  if (!baseOnly) keys.push('fallback', 'escalation', 'escalationMode', 'escalationTriggers')
  if (Object.keys(value).some(key => !keys.includes(key))) return false
  if (baseOnly) return true
  for (const key of ['fallback', 'escalation']) if (key in value && !validModel(value[key], true)) return false
  if ('escalationMode' in value && !ESCALATION_MODES.includes(value.escalationMode)) return false
  const triggers = value.escalationTriggers
  return !('escalationTriggers' in value) || (Array.isArray(triggers) && triggers.length > 0 &&
    new Set(triggers).size === triggers.length && triggers.every(t => ESCALATION_TRIGGERS.includes(t)))
}

export function validateProfile(p: unknown): Profile {
  const bad = (m: string) => { throw new ProfileError('PROFILE_INVALID', `profile.json: ${m}`, 'Restore the previous profile: node cli/main.ts configure --rollback') }
  if (!isPlain(p)) bad('expected object')
  const v = p as Record<string, any>
  if (v.schemaVersion !== PROFILE_SCHEMA_VERSION) bad(`unknown schemaVersion ${String(v.schemaVersion)}`)
  if (v.kind !== 't3-flow-profile') bad('unknown kind')
  for (const k of ['installationId', 'createdAt', 'updatedAt', 'setupMethod']) if (typeof v[k] !== 'string' || !v[k]) bad(`missing ${k}`)
  if (!/^inst-[a-f0-9]{16}$/.test(v.installationId)) bad('invalid installationId')
  if (!isPlain(v.flow) || typeof v.flow.version !== 'string') bad('missing flow.version')
  if (!isPlain(v.paths)) bad('missing paths')
  for (const k of ['stateDir', 't3Home', 'installRoot']) if (typeof v.paths[k] !== 'string' || !path.isAbsolute(v.paths[k])) bad(`paths.${k} must be absolute`)
  if (!isPlain(v.testSuites) || !isPlain(v.projects) || !Array.isArray(v.modelCatalog)) bad('missing testSuites/projects/modelCatalog')
  for (const [id, pr] of Object.entries(v.projects as Record<string, any>)) {
    if (!isPlain(pr) || pr.projectId !== id) bad(`project ${id} id mismatch`)
    if (pr.mode !== 'solo' && pr.mode !== 'team') bad(`project ${id}: unknown mode ${String(pr.mode)}`)
    if (typeof pr.targetRepo !== 'string' || !path.isAbsolute(pr.targetRepo)) bad(`project ${id}: targetRepo must be absolute`)
    if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(String(pr.baseSha))) bad(`project ${id}: invalid baseSha`)
    for (const k of ['allowedPaths', 'blockedPaths', 'allowedActions', 'snapshotPaths', 'testSuites', 'executionModes']) if (!Array.isArray(pr[k])) bad(`project ${id}: ${k} must be an array`)
    if (!isPlain(pr.models) || Object.keys(pr.models).some(r => !(ROLES as readonly string[]).includes(r))) bad(`project ${id}: unknown model role`)
    for (const [role, choice] of Object.entries(pr.models)) if (!validModel(choice)) bad(`project ${id}: invalid models.${role}`)
    if (pr.autoFix !== undefined && (!isPlain(pr.autoFix) || ![0, 1].includes(pr.autoFix.maxReworkRounds))) bad(`project ${id}: invalid autoFix.maxReworkRounds`)
    if (!isPlain(pr.review) || !isPlain(pr.limits)) bad(`project ${id}: review/limits required`)
    if (pr.mode === 'team' && (!isPlain(pr.team) || !/^[a-f0-9]{64}$/.test(String(pr.team.rulesHash)))) bad(`project ${id}: Team mode requires a pinned rules hash`)
  }
  return v as Profile
}

export function loadProfile(root: string): Profile | null {
  const file = path.join(path.resolve(root), 'profile.json')
  const st = fs.lstatSync(file, { throwIfNoEntry: false })
  if (!st) return null
  if (!st.isFile() || st.isSymbolicLink()) throw new ProfileError('PROFILE_UNSAFE', 'profile.json is not a regular file', 'Remove the link and restore profile.json.bak')
  let parsed: unknown
  try { parsed = JSON.parse(fs.readFileSync(file, 'utf8')) } catch { throw new ProfileError('PROFILE_INVALID', 'profile.json is not valid JSON', 'node cli/main.ts configure --rollback') }
  return validateProfile(parsed)
}

export function loadStatePolicy(state: string): Record<string, any> {
  const dir = path.join(state, 'config')
  const file = path.join(dir, 'policy.json')
  try {
    const parent = fs.lstatSync(dir, { throwIfNoEntry: false })
    if (!parent) return {}
    if (!parent.isDirectory()) throw new Error()
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (!st) return {}
    if (!st.isFile() || st.nlink !== 1) throw new Error()
    const policy = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new Error()
    return policy
  } catch {
    throw new ProfileError('POLICY_INVALID', 'Cannot safely read the state policy', 'Restore a regular config/policy.json file in the trusted state directory')
  }
}

export function newInstallationId(): string { return 'inst-' + randomBytes(8).toString('hex') }

/** Restricts a directory to the current user (POSIX 0700, Windows icacls). Best effort, reported by doctor. */
export function restrictDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  if (process.platform === 'win32') {
    if (process.env.USERNAME) try { execFileSync('icacls', [dir, '/inheritance:r', '/grant:r', `${process.env.USERNAME}:(OI)(CI)F`], { windowsHide: true, stdio: 'ignore' }) } catch { /* doctor reports ACL state */ }
  } else { try { fs.chmodSync(dir, 0o700) } catch { /* doctor reports */ } }
}

const samePath = (a: string, b: string) => process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b

/**
 * Rejects an existing file that is a link, not a regular file, or hard-linked elsewhere. Returns its stat, or null when it is
 * absent. With `root`, every directory between the root and the file must be a real directory (no symlink or junction) and
 * the parent must resolve (realpath) to the same place under the root's real path. The root itself may be a link.
 */
export function assertSafeRegularPath(file: string, root?: string, retryDeletePending = false): fs.Stats | null {
  const abs = path.resolve(file)
  const unsafe = (why: string) => new ProfileError('UNSAFE_FILE', `refusing to use unsafe file ${path.basename(abs)}: ${why}`, 'Remove links or non-regular files and restore from a trusted backup')
  if (root) {
    const base = path.resolve(root)
    const rel = path.relative(base, path.dirname(abs))
    if (rel.startsWith('..') || path.isAbsolute(rel)) throw unsafe('outside the profile root')
    let cur = base
    for (const part of rel ? rel.split(path.sep) : []) {
      cur = path.join(cur, part)
      const d = fs.lstatSync(cur, { throwIfNoEntry: false })
      if (!d) break
      if (d.isSymbolicLink() || !d.isDirectory()) throw unsafe('a parent directory is a link or not a directory')
    }
    if (fs.existsSync(path.dirname(abs))) {
      try {
        if (!samePath(fs.realpathSync.native(path.dirname(abs)), path.join(fs.realpathSync.native(base), rel))) throw unsafe('the parent directory resolves outside the profile root')
      } catch (e) { throw e instanceof ProfileError ? e : unsafe('the parent directory cannot be resolved') }
    }
  }
  const st = fs.lstatSync(abs, { throwIfNoEntry: false })
  if (!st) return null
  if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) throw unsafe('not a regular file with a single link')
  if (st.nlink !== 1) {
    if (process.platform === 'win32' && st.nlink === 0 && retryDeletePending)
      throw Object.assign(new Error('windows delete pending'), { code: 'EBUSY', deletePending: true })
    throw unsafe('not a regular file with a single link')
  }
  return st
}

/**
 * Reads a small regular file without following links: lstat checks, O_NOFOLLOW + dev/ino match on POSIX, and on every
 * platform an fstat/lstat recheck (regular, nlink 1) of the opened descriptor plus a realpath check on Windows.
 * Returns null when the file does not exist. Never reads more than `maxBytes`.
 */
export function readSafeRegularFile(file: string, opts: { root?: string; maxBytes: number }): Buffer | null {
  const abs = path.resolve(file)
  const unsafe = (why: string) => new ProfileError('UNSAFE_FILE', `refusing to read unsafe file ${path.basename(abs)}: ${why}`, 'Remove links or non-regular files and restore from a trusted backup')
  const pre = assertSafeRegularPath(abs, opts.root)
  if (!pre) return null
  let fd: number
  try { fd = fs.openSync(abs, fs.constants.O_RDONLY | (process.platform === 'win32' ? 0 : fs.constants.O_NOFOLLOW ?? 0)) }
  catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null; throw unsafe('cannot be opened without following links') }
  try {
    const st = fs.fstatSync(fd)
    const post = fs.lstatSync(abs, { throwIfNoEntry: false })
    if (!st.isFile() || st.nlink !== 1 || !post || post.isSymbolicLink() || !post.isFile() || post.nlink !== 1) throw unsafe('not a regular file with a single link')
    if (process.platform !== 'win32' && (st.dev !== pre.dev || st.ino !== pre.ino)) throw unsafe('changed while being opened')
    if (process.platform === 'win32') {
      try { if (!samePath(fs.realpathSync.native(abs), path.join(fs.realpathSync.native(path.dirname(abs)), path.basename(abs)))) throw unsafe('resolves elsewhere') }
      catch (e) { throw e instanceof ProfileError ? e : unsafe('cannot be resolved') }
    }
    if (st.size > opts.maxBytes) throw unsafe(`larger than ${opts.maxBytes} bytes`)
    const buf = Buffer.alloc(opts.maxBytes + 1)
    let n = 0
    for (;;) {
      const r = fs.readSync(fd, buf, n, buf.length - n, null)
      if (!r) break
      n += r
      if (n > opts.maxBytes) throw unsafe(`larger than ${opts.maxBytes} bytes`)
    }
    return Buffer.from(buf.subarray(0, n))
  } finally { fs.closeSync(fd) }
}

const heldProfileLocks = new Set<string>()
const lockKey = (root: string) => { const k = path.join(path.resolve(root), 'profile.lock'); return process.platform === 'win32' ? k.toLowerCase() : k }
export const profileLockHeld = (root: string): boolean => heldProfileLocks.has(lockKey(root))

/**
 * Serializes profile/policy mutations across processes with a SQLite write reservation (BEGIN IMMEDIATE) on
 * `<root>/profile.lock`. The OS releases it when the process dies. Re-entrant within one process. The lock file and its
 * sidecars must be unlinked regular files; nothing is ever written to them.
 */
const profileLockContext = new AsyncLocalStorage<Set<string>>()
const asyncLockTails = new Map<string, Promise<void>>()

function acquireProfileLock(root: string): () => void {
  const key = lockKey(root)
  const base = path.resolve(root)
  const name = path.join(base, 'profile.lock')
  const deadline = performance.now() + 8000
  for (let attempt = 1; ; attempt++) {
    try {
      const check = () => { for (const f of [name, `${name}-journal`, `${name}-wal`, `${name}-shm`]) assertSafeRegularPath(f, base, true) }
      check()
      try { fs.closeSync(fs.openSync(name, 'wx', 0o600)) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e }
      check()
      break
    } catch (e) {
      const err = e as NodeJS.ErrnoException & { deletePending?: boolean }
      if (process.platform !== 'win32' || attempt > 8 || !['EPERM', 'EBUSY', 'EACCES'].includes(err.code ?? '') || performance.now() + 5 * attempt > deadline) {
        if (err.deletePending) throw new ProfileError('UNSAFE_FILE', 'refusing to use unsafe profile lock file', 'Remove links or non-regular files and restore from a trusted backup')
        throw e
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * attempt)
    }
  }
  const db = new DatabaseSync(name)
  try {
    try { db.exec('PRAGMA busy_timeout = 8000; BEGIN IMMEDIATE') }
    catch (e) { throw new ProfileError('PROFILE_LOCKED', `Another Flow configuration change holds the profile lock (${e instanceof Error ? e.message : String(e)})`, 'Wait for it to finish, then rerun the command') }
    heldProfileLocks.add(key)
    return () => {
      try { db.exec('ROLLBACK') } catch { /* no open transaction */ }
      try { db.close() } finally { heldProfileLocks.delete(key) }
    }
  } catch (e) {
    try { db.exec('ROLLBACK') } catch { /* no open transaction */ }
    try { db.close() } finally { heldProfileLocks.delete(key) }
    throw e
  }
}

export function withProfileLock<T>(root: string, fn: () => T): T {
  const key = lockKey(root)
  if (profileLockContext.getStore()?.has(key)) return fn()
  if (heldProfileLocks.has(key)) throw new ProfileError('PROFILE_LOCKED', 'Another Flow configuration change holds the profile lock', 'Wait for it to finish, then rerun the command')
  const release = acquireProfileLock(root)
  try { return profileLockContext.run(new Set([...(profileLockContext.getStore() ?? []), key]), fn) }
  finally { release() }
}

export async function withProfileLockAsync<T>(root: string, fn: () => Promise<T>): Promise<T> {
  const key = lockKey(root)
  if (profileLockContext.getStore()?.has(key)) return fn()
  const previous = asyncLockTails.get(key)
  let done!: () => void
  const tail = new Promise<void>(resolve => { done = resolve })
  asyncLockTails.set(key, tail)
  try {
    if (previous) await previous
    const release = acquireProfileLock(root)
    try { return await profileLockContext.run(new Set([...(profileLockContext.getStore() ?? []), key]), fn) }
    finally { release() }
  } finally {
    if (asyncLockTails.get(key) === tail) asyncLockTails.delete(key)
    done()
  }
}

/** Atomic replace that keeps the previous content in `<file>.bak`. Never leaves a partial file. */
export function atomicReplace(file: string, contents: string | Buffer, backup = true, opts: { root?: string } = {}): void {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const st = assertSafeRegularPath(file, opts.root)
  const tmp = `${file}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
  const fd = fs.openSync(tmp, 'wx', 0o600)
  try { fs.writeFileSync(fd, contents); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
  try {
    if (backup && st) atomicReplace(`${file}.bak`, fs.readFileSync(file), false, opts)
    fs.renameSync(tmp, file)
  } finally { fs.rmSync(tmp, { force: true }) }
}

/** Snapshot the mutable parts of a profile operation, including the *previous* rollback point.
 * Content-addressed bundles and the executor/run journals are deliberately outside the transaction. */
export function checkpointProfile(paths: ProfilePaths, extra: string[] = []): () => void {
  const files = [paths.profileFile, paths.backupFile, identityFile(paths.root), paths.policyFile, paths.policyFile + '.bak', ...extra]
  const read = (file: string) => {
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (!st) return null
    if (!st.isFile() || st.nlink !== 1) throw new ProfileError('UNSAFE_FILE', `Unsafe profile file: ${file}`, 'Restore a regular file without links')
    return fs.readFileSync(file)
  }
  const original = new Map(files.map(file => [file, read(file)] as const))
  return () => {
    const failed: string[] = []
    for (const [file, bytes] of original) {
      try {
        const current = read(file)
        if (bytes === null) { if (current !== null) fs.rmSync(file) }
        else if (!current?.equals(bytes)) atomicReplace(file, bytes, false)
      } catch { failed.push(file) }
    }
    if (failed.length) throw new ProfileError('PROFILE_RESTORE_FAILED', `Failed to restore: ${failed.join(', ')}`, 'Inspect the profile and restore the affected files from a trusted backup before continuing')
  }
}

const identityFile = (root: string) => path.resolve(root, 'installation.json')
const identityPaths = ['profileRoot', 'stateDir', 'installRoot', 't3Home'] as const
function canonicalDir(dir: string): string {
  if (!path.isAbsolute(dir)) throw new Error('Expected an absolute installation path')
  return fs.existsSync(dir) ? fs.realpathSync.native(dir) : path.resolve(dir)
}

function installationIdentity(root: string, profile: Profile) {
  const paths = { ...profile.paths, profileRoot: profile.paths.profileRoot ?? root }
  return { installationId: profile.installationId, paths: Object.fromEntries(identityPaths.map(k => [k, canonicalDir(paths[k])])) }
}

/** Check ownership before probing any paths or launching T3 from a recovery candidate. */
export function verifyRecoveryIdentity(root: string, backup: Profile, damaged: Buffer): void {
  const mismatch = () => { throw new ProfileError('PROFILE_MISMATCH', 'Cannot verify the backup belongs to this installation', 'Restore a matching profile and installation record from a trusted backup') }
  try {
    const bytes = readSafeRegularFile(identityFile(root), { root, maxBytes: 1024 * 1024 })
    if (!bytes || !backup.paths.profileRoot) return mismatch()
    const anchor = JSON.parse(bytes.toString('utf8'))
    const expected = installationIdentity(root, backup)
    if (!samePath(expected.paths.profileRoot, canonicalDir(root)) || anchor.installationId !== expected.installationId ||
        identityPaths.some(k => !samePath(anchor.paths[k], expected.paths[k]))) mismatch()

    // A schema error may leave the entire identity intact. For truncated JSON, check every
    // complete identity field that survived. These values can veto recovery, never authorize it.
    const text = damaged.toString('utf8')
    let parsed: unknown
    try { parsed = JSON.parse(text) } catch { /* truncated or otherwise malformed */ }
    const check = (key: string, value: unknown) => {
      if (typeof value !== 'string' || (key === 'installationId' ? value !== expected.installationId :
        !samePath(canonicalDir(value), expected.paths[key]))) mismatch()
    }
    if (isPlain(parsed)) {
      if (Object.hasOwn(parsed, 'installationId')) check('installationId', parsed.installationId)
      if (isPlain(parsed.paths)) for (const k of identityPaths) if (Object.hasOwn(parsed.paths, k)) check(k, parsed.paths[k])
    } else {
      for (const m of text.matchAll(/"(installationId|profileRoot|stateDir|installRoot|t3Home)"\s*:\s*("(?:[^"\\]|\\.)*")/g))
        check(m[1], JSON.parse(m[2]))
    }
    const owner = loadStatePolicy(backup.paths.stateDir).flowProfile
    if (owner?.installationId !== undefined) check('installationId', owner.installationId)
    if (owner?.profileRoot !== undefined) check('profileRoot', owner.profileRoot)
    const workflows = path.join(backup.paths.installRoot, 'workflows')
    const version = readSafeRegularFile(path.join(workflows, 'VERSION.json'), { root: backup.paths.installRoot, maxBytes: 16 * 1024 * 1024 })
    if (version) {
      const { workflowsDir } = JSON.parse(version.toString('utf8'))
      if (workflowsDir !== undefined && !samePath(canonicalDir(workflowsDir), canonicalDir(workflows))) mismatch()
    }
  } catch { mismatch() }
}

export function saveProfile(root: string, profile: Profile): void {
  const valid = validateProfile({ ...profile, updatedAt: new Date().toISOString() })
  restrictDir(path.resolve(root))
  // Keep this independent of profile.json and its rotating backup.
  if (!assertSafeRegularPath(identityFile(root), root))
    atomicReplace(identityFile(root), JSON.stringify(installationIdentity(root, valid), null, 2) + '\n', false, { root })
  atomicReplace(path.join(path.resolve(root), 'profile.json'), JSON.stringify(valid, null, 2) + '\n')
}

export function rollbackProfile(root: string): Profile {
  const bak = path.join(path.resolve(root), 'profile.json.bak')
  if (!fs.existsSync(bak)) throw new ProfileError('NO_BACKUP', 'No previous profile to restore', 'Run node cli/main.ts setup')
  const prev = validateProfile(JSON.parse(fs.readFileSync(bak, 'utf8')))
  const current = path.join(path.resolve(root), 'profile.json')
  atomicReplace(current, fs.readFileSync(bak))
  return prev
}

export type LegacyState = { present: boolean; keys: boolean; executor: boolean; policy: boolean; policyHash?: string }
export function detectLegacyV1(stateDir: string): LegacyState {
  const keys = fs.existsSync(path.join(stateDir, 'keys', 'owner_ed25519.pub.pem'))
  const executor = fs.existsSync(path.join(stateDir, 'executor.sqlite'))
  const policyFile = path.join(stateDir, 'config', 'policy.json')
  const policy = fs.existsSync(policyFile)
  return { present: keys || executor || policy, keys, executor, policy, ...(policy ? { policyHash: sha256Hex(fs.readFileSync(policyFile)) } : {}) }
}

/** Server policy (T3_WORKFLOW_POLICY_FILE) rendered from effective policies. Unknown keys and
 *  projects that this tool does not manage are preserved verbatim (v1 hand-written policies). */
export type PathKind = 'dir' | 'file' | 'missing'
/** Hand-written (v1) policy entries that a managed value would replace. Never overwritten silently. */
export class PolicyClashError extends Error {
  code = 'POLICY_UNMANAGED_CLASH'
  clashes: string[]
  constructor(clashes: string[]) { super(`The server policy already has hand-written entries with the same names: ${clashes.join(', ')}`); this.name = 'PolicyClashError'; this.clashes = clashes }
}

/** Server pattern for a repo path: directories end with '/', files do not (decided from the pinned tree when known). */
export function policyPattern(p: string, kind: PathKind = 'missing'): string {
  const bare = p.replace(/\/+$/, '')
  if (kind === 'dir') return bare + '/'
  if (kind === 'file') return bare
  return p.endsWith('/') || !bare.split('/').pop()!.includes('.') ? bare + '/' : bare
}

/** Accept all v1 representations understood by projectPolicy, including top-level string lists. */
export function projectBindings(base: Record<string, any>): Record<string, any> {
  const entries = new Map<string, any>()
  const add = (id: unknown, value: any) => {
    if (typeof id !== 'string' || !id.trim() || !value || (value.projectId !== undefined && value.projectId !== id) ||
        (entries.has(id) && canonicalJson(entries.get(id)) !== canonicalJson(value)))
      throw new PolicyClashError([`projects.${String(id)}`])
    entries.set(id, value)
  }
  for (const key of ['projects', 'allowedRepos']) {
    const bindings = base[key]
    if (bindings == null) continue
    if (isPlain(bindings)) for (const [id, value] of Object.entries(bindings)) add(id, value)
    else if (!Array.isArray(bindings)) throw new PolicyClashError([key])
    else if (bindings.length && bindings.every(x => typeof x === 'string')) add(base.projectId, { allowedRepos: bindings })
    else for (const entry of bindings) add(entry?.projectId, entry)
  }
  return Object.fromEntries(entries)
}

export function isPinnedTutorial(project: LocalProject, root?: string): boolean {
  return !!root && project.syntheticFixture === true && project.tutorialSha === project.baseSha &&
    ['csv-solo', 'csv-team'].some(name => path.relative(path.join(root, 'tutorial', name), project.targetRepo) === '')
}

export function renderServerPolicy(profile: Profile, effective: Record<string, EffectivePolicy>, existing: Record<string, any> | null, kindOf: (projectId: string, p: string) => PathKind = () => 'missing'): Record<string, any> {
  const base: Record<string, any> = existing && isPlain(existing) ? structuredClone(existing) : {}
  const projects = projectBindings(base)
  delete base.allowedRepos
  const prevMeta: Record<string, any> = isPlain(base.flowProfile) ? base.flowProfile : {}
  if (prevMeta.installationId && prevMeta.installationId !== profile.installationId) throw new PolicyClashError(['flowProfile.installationId'])
  const managedSuites = new Set<string>(Array.isArray(prevMeta.managedSuites) ? prevMeta.managedSuites : [])
  const usedByHandWritten = new Set(Object.values(projects).filter(e => e?.managedBy !== 't3-flow')
    .flatMap(e => [e?.suiteId, e?.testSuiteId, typeof e?.testSuite === 'string' ? e.testSuite : e?.testSuite?.suiteId]).filter(Boolean))
  const existingSuites: Record<string, any> = isPlain(base.testSuites) ? base.testSuites : {}
  const clashes: string[] = []
  for (const id of Object.keys(effective)) if (Object.hasOwn(projects, id) && projects[id]?.managedBy !== 't3-flow') clashes.push(`projects.${id}`)
  const ownedSuites: string[] = []
  for (const [sid, def] of Object.entries(profile.testSuites)) {
    if (!Object.hasOwn(existingSuites, sid) || (managedSuites.has(sid) && !usedByHandWritten.has(sid))) ownedSuites.push(sid)
    else if (canonicalJson(existingSuites[sid]) !== canonicalJson(def)) clashes.push(`testSuites.${sid}`)
  }
  if (clashes.length) throw new PolicyClashError(clashes)
  // A managed project that is no longer effective (removed, rolled back, conflicted) loses its server entry.
  for (const [id, entry] of Object.entries(projects)) if (entry?.managedBy === 't3-flow' && !Object.hasOwn(effective, id)) delete projects[id]
  for (const [id, eff] of Object.entries(effective)) {
    const local = profile.projects[id]
    const suites = eff.requiredTestSuites
    const synthetic = isPinnedTutorial(local, profile.paths?.profileRoot)
    const entry: Record<string, any> = {
      managedBy: 't3-flow', projectMode: eff.mode, targetRepo: local.targetRepo, baseSha: local.baseSha,
      allowDeterministicMode: eff.executionModes.includes('deterministic'),
      allowAgentMode: eff.executionModes.includes('agent'),
      allowSyntheticFixtureTests: synthetic,
      ...(synthetic ? { pinnedSyntheticFixtureSha: local.baseSha } : {}),
      allowedSnapshotPaths: eff.snapshotPaths.map(p => policyPattern(p, kindOf(id, p))),
      allowedPaths: eff.allowedPaths.map(p => policyPattern(p, kindOf(id, p))), blockedPaths: eff.blockedPaths.map(p => policyPattern(p, kindOf(id, p))), allowedActions: eff.allowedActions,
      requiredTestSuites: suites, ...(suites.length ? { suiteId: suites[0] } : {}),
      budget: { maxCalls: eff.limits.maxCalls, maxDurationMs: eff.limits.maxDurationMs, maxConcurrency: eff.limits.maxConcurrency, ...(eff.limits.maxCostUsd !== undefined ? { maxCostUsd: eff.limits.maxCostUsd } : {}) },
      approvalTtlSec: eff.limits.approvalTtlSec, review: eff.review, journal: eff.journal,
      flow: { version: eff.flowVersion, ...(eff.rulesHash ? { teamRulesHash: eff.rulesHash, teamRulesFile: '.orchestration/team.json' } : {}) },
    }
    const m = eff.models
    if (local.autoFix) entry.autoFix = { maxReworkRounds: local.autoFix.maxReworkRounds }
    entry.models = structuredClone(m)
    if (synthetic && !m.author && !m.reviewer) {
      entry.models.author = { model: 'csv-snapshot-author', family: 'csv-transform', paid: false }
      entry.models.reviewer = { model: 'independent-static-auditor', family: 'deterministic-auditor', paid: false }
    }
    if (m.research_reproduction && m.research_impact) entry.models = { ...entry.models, reproduction: m.research_reproduction.model, reproductionModelFamily: m.research_reproduction.family, impact: m.research_impact.model, impactModelFamily: m.research_impact.family }
    if (m.reviewer) { entry.researchReviewerModel = m.reviewer.model; entry.researchReviewerModelFamily = m.reviewer.family; entry.reviewerModel = m.reviewer.model; entry.reviewerModelFamily = m.reviewer.family }
    projects[id] = entry
  }
  base.projects = projects
  for (const sid of managedSuites) if (!Object.hasOwn(profile.testSuites, sid) && !usedByHandWritten.has(sid)) delete existingSuites[sid]
  base.testSuites = { ...existingSuites, ...profile.testSuites }
  // A hand-written authorPolicy (v1) is never replaced; Flow only fills it when absent or when it wrote it.
  const authorManaged = prevMeta.managedAuthorPolicy === true || base.authorPolicy === undefined
  if (profile.authorPolicy && authorManaged) base.authorPolicy = profile.authorPolicy
  base.flowProfile = { installationId: profile.installationId, ...(profile.paths?.profileRoot ? { profileRoot: profile.paths.profileRoot } : {}), flowVersion: profile.flow.version, managedSuites: ownedSuites.sort(), managedAuthorPolicy: authorManaged && !!profile.authorPolicy, generatedAt: new Date().toISOString() }
  return base
}

export function policyHash(policy: unknown): string { return sha256Hex(canonicalJson(policy)) }
