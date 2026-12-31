// cli/install.ts — validates triage.ts, installs versioned loader shims for
// workflows/triage.ts, workflows/fix.ts and workflows/lib/ into --t3-workflows-dir.
// NEVER touches the user's global settings.json; prints manual Labs-verification steps.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { createHash, randomBytes } from 'node:crypto'
import { validateConfig } from '../engine/config.ts'
import type { CliContext } from './main.ts'
import { CliCommandError } from './errors.ts'
import { listRuntimeFiles, verifyFlowManifest, verifyFlowManifestSignatureBytes, type TrustedKeys } from '../engine/flow-manifest.ts'
import { atomicReplace, checkpointProfile, loadProfile, profilePaths, ProfileError, validateProfile, withProfileLockAsync, type Profile, type ProfilePaths } from '../engine/profile.ts'
import { activeWork, assertWorkIntegrity, probeT3Runs, profileRootFrom, writeServerPolicy } from './flow-context.ts'

type TriageValidation = { ok: true; project: string } | { ok: false; error: string }

async function validateTriage(file: string): Promise<TriageValidation> {
  try {
    const canonical = fs.realpathSync(path.join(import.meta.dirname, '..', 'triage.ts'))
    const resolved = fs.realpathSync(file)
    if (resolved === canonical) {
      const mod = await import(pathToFileURL(canonical).href) as Record<string, unknown>
      const config = (mod.default as Record<string, unknown> | undefined) ?? mod
      const valid = validateConfig(config)
      return { ok: true, project: valid.project }
    }
    const config: unknown = path.extname(resolved).toLowerCase() === '.json' ? JSON.parse(fs.readFileSync(resolved, 'utf8')) : ((await import(pathToFileURL(resolved).href)).default ?? await import(pathToFileURL(resolved).href))
    const valid = validateConfig(config)
    return { ok: true, project: valid.project }
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) }
  }
}

function posix(p: string): string {
  return p.split(path.sep).join('/')
}

function fileUrl(p: string): string {
  return pathToFileURL(path.resolve(p)).href
}

function safeComponents(target: string): void {
  const abs = path.resolve(target), root = path.parse(abs).root
  let cur = root
  for (const part of abs.slice(root.length).split(path.sep).filter(Boolean)) {
    cur = path.join(cur, part)
    try {
      const stat = fs.lstatSync(cur)
      if (stat.isSymbolicLink() || (stat.isFile() && stat.nlink > 1)) throw new Error(`unsafe link in destination: ${cur}`)
    } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
  }
}
function atomicWrite(target: string, contents: string | Buffer): void {
  safeComponents(target)
  const tmp = `${target}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`
  try { fs.writeFileSync(tmp, contents, { flag: 'wx' }); safeComponents(target); fs.renameSync(tmp, target) }
  finally { fs.rmSync(tmp, { force: true }) }
}
export type InstallOptions = {
  repoRoot: string
  t3WorkflowsDir: string
  checkConfig?: string
  settingsPath?: string
  /** Number of active runs that still depend on the currently installed definitions. */
  activeRuns?: number
  t3Unknown?: boolean
  /** Stage the new bundle but keep the current shims while runs are active. */
  deferIfActive?: boolean
  rollback?: boolean
  /** Install from a source without flow-manifest.json that is not a Git checkout (explicit --dev). */
  allowDevCheckout?: boolean
  /** SHA-256 of flow-manifest.json published with the release (--expect-manifest). */
  expectManifestSha256?: string
  /** In-process test hook only: replaces the compiled-in pinned release keys. There is no flag or environment override. */
  trustedKeys?: TrustedKeys
  /** Integrity of the currently installed version: a verified install is never replaced by an unverified one without --dev. */
  previousIntegrity?: string
  /** A managed install may only stage while the profile is busy, even on a same-version reinstall. */
  managed?: boolean
}
export type InstallResult = Record<string, unknown> & { workflowsDir: string; sourceSha: string; bundleId: string; deferred: boolean; flowVersion: string; integrity: string }

function hashManifest(bundle: string): string {
  return createHash('sha256').update(fs.readFileSync(path.join(bundle, 'flow-manifest.json'))).digest('hex')
}

function hashSig(bundle: string): string {
  return createHash('sha256').update(fs.readFileSync(path.join(bundle, 'flow-manifest.sig'))).digest('hex')
}

function readVersion(workflowsDir: string): Record<string, any> | null {
  const manifest = path.join(workflowsDir, 'VERSION.json')
  if (!fs.existsSync(manifest)) return null
  try { const v = JSON.parse(fs.readFileSync(manifest, 'utf8')); if (v.managed !== 't3-multi-agent-workflow managed shim') throw new Error('unmanaged'); return v }
  catch { throw new CliCommandError('UNMANAGED_FILE', `refusing to overwrite unmanaged file: ${manifest}`) }
}

/** Read the live installation record, including the original integrity mode after rollback. */
export function installedMetadata(paths: ProfilePaths): Profile['flow'] | null {
  const workflowsDir = path.join(paths.installRoot, 'workflows')
  safeComponents(path.join(workflowsDir, 'VERSION.json'))
  const v = readVersion(workflowsDir)
  if (!v) return null
  if (typeof v.bundleId !== 'string' || !/^[a-f0-9]{64}$/.test(v.bundleId) ||
      (v.flowVersion !== undefined && typeof v.flowVersion !== 'string'))
    throw new CliCommandError('UNMANAGED_FILE', 'Invalid installed Flow metadata')
  return { version: v.flowVersion ?? 'v1', bundleId: v.bundleId, sourceSha: v.sourceSha,
    workflowsDir, installedAt: v.installedAt, integrity: v.integrity }
}

export function checkpointInstall(paths: ProfilePaths, pin?: string) {
  const shims = Object.keys(shimSources(paths.installRoot, ''))
  return checkpointProfile(paths, [
    ...[...shims, 'VERSION.json', 'PENDING_UPDATE.json'].map(rel => path.join(paths.installRoot, 'workflows', rel)),
    ...(pin ? [pin] : []),
  ])
}

export function shimSources(bundle: string, sourceSha: string): Record<string, string> {
  const marker = '// t3-multi-agent-workflow managed shim'
  return {
    'triage.ts': `${marker}\n// Generated by cli/install.ts (source ${sourceSha}).\nimport ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'triage.ts')))}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'triage.ts')))}\n`,
    'fix.ts': `${marker}\n// Generated by cli/install.ts (source ${sourceSha}).\nimport ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'fix.ts')))}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'fix.ts')))}\n`,
    'lib/research.ts': `${marker}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'lib', 'research.ts')))}\n`,
    'lib/snapshot.ts': `${marker}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'lib', 'snapshot.ts')))}\n`,
  }
}

function commitFiles(contents: Map<string, string | Buffer>): void {
  const staged = new Map<string, string>()
  const originals = new Map<string, Buffer | null>()
  const written: string[] = []
  try {
    for (const [dest, content] of contents) {
      safeComponents(dest)
      originals.set(dest, fs.existsSync(dest) ? fs.readFileSync(dest) : null)
      fs.mkdirSync(path.dirname(dest), { recursive: true })
      const tmp = `${dest}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`
      fs.writeFileSync(tmp, content, { flag: 'wx' })
      staged.set(dest, tmp)
    }
    if (process.env.T3_FLOW_TEST_FAIL_INSTALL === 'after-stage') throw new Error('simulated install failure after staging')
    for (const [dest, tmp] of staged) {
      safeComponents(dest)
      fs.renameSync(tmp, dest)
      written.push(dest)
      if (process.env.T3_FLOW_TEST_FAIL_INSTALL === 'mid-commit' && written.length === 2) throw new Error('simulated install failure during commit')
    }
  } catch (e) {
    for (const dest of written.reverse()) {
      const old = originals.get(dest)
      if (old === null) fs.rmSync(dest, { force: true })
      else if (old !== undefined) atomicWrite(dest, old)
    }
    throw e
  } finally { for (const tmp of staged.values()) fs.rmSync(tmp, { force: true }) }
}

// Call before consuming executable release fixtures as well as before install.
export function verifyInstallSource(o: Pick<InstallOptions, 'repoRoot' | 'allowDevCheckout' | 'expectManifestSha256' | 'trustedKeys'>) {
  // 0) Integrity: a release artifact carries a signed flow-manifest.json (flow-manifest.sig, pinned Ed25519 key).
  // The signature and every source must verify BEFORE copying, with or without --expect-manifest.
  const integrity = verifyFlowManifest(o.repoRoot, o.trustedKeys ? { trustedKeys: o.trustedKeys } : undefined)
  if (!integrity.ok) throw new CliCommandError('INTEGRITY_FAILED', `Flow release verification failed (flow-manifest.json / flow-manifest.sig signature): ${integrity.mismatches.slice(0, 5).join(', ')}`, { mismatches: integrity.mismatches, signatureVerified: integrity.signatureVerified === true, fix: 'Re-extract the original, signed release and check its published SHA-256.' })
  // The bytes that are installed are read once more here and re-verified, so a swap after verifyFlowManifest cannot slip through.
  let manifestBytes: Buffer | null = null, sigBytes: Buffer | null = null
  if (integrity.mode === 'verified') {
    try {
      manifestBytes = fs.readFileSync(path.join(o.repoRoot, 'flow-manifest.json'))
      sigBytes = fs.readFileSync(path.join(o.repoRoot, 'flow-manifest.sig'))
    } catch { throw new CliCommandError('INTEGRITY_FAILED', 'flow-manifest.json or flow-manifest.sig became unreadable during verification', { fix: 'Re-extract the original release.' }) }
    const again = verifyFlowManifestSignatureBytes(manifestBytes, sigBytes, o.trustedKeys)
    if (!again.ok) throw new CliCommandError('INTEGRITY_FAILED', `Flow release signature verification failed: ${again.reason}`, { mismatches: [again.reason], fix: 'Re-extract the original, signed release.' })
  }
  if (o.expectManifestSha256 !== undefined) {
    const got = manifestBytes ? createHash('sha256').update(manifestBytes).digest('hex') : null
    if (got !== o.expectManifestSha256.toLowerCase()) throw new CliCommandError('INTEGRITY_FAILED', `flow-manifest.json ${got ? `hash ${got.slice(0, 12)}… differs from the published hash` : 'is missing'}`, { fix: 'Download the release again and compare with the SHA-256 in the release notes' })
  }
  const isGitRoot = integrity.mode === 'dev-checkout' && (() => {
    try {
      const top = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: o.repoRoot, encoding: 'utf8', windowsHide: true,
        stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }).trim()
      return fs.realpathSync(top) === fs.realpathSync(o.repoRoot)
    } catch { return false }
  })()
  if (integrity.mode === 'dev-checkout' && !isGitRoot && !o.allowDevCheckout)
    throw new CliCommandError('INTEGRITY_MANIFEST_MISSING', 'flow-manifest.json is missing and this is not the root of a Git checkout', { fix: 'Use the original release archive, or pass --dev for a local development copy' })
  return { integrity, manifestBytes, sigBytes, isGitRoot }
}

/** Programmatic install/update used by `install`, `setup` and `setup --update`. Throws CliCommandError. */
export async function performInstall(o: InstallOptions): Promise<InstallResult> {
  const root = path.resolve(o.t3WorkflowsDir)
  const workflowsDir = path.join(root, 'workflows')
  const libDir = path.join(workflowsDir, 'lib')
  const settingsPath = o.settingsPath ? path.resolve(o.settingsPath) : ''
  const settingsExisted = !!settingsPath && fs.existsSync(settingsPath)
  const settingsHashBefore = settingsExisted ? createHash('sha256').update(fs.readFileSync(settingsPath)).digest('hex') : null
  const checkConfig = o.checkConfig ? path.resolve(o.checkConfig) : path.join(o.repoRoot, 'triage.ts')
  for (const rel of ['triage.ts', 'workflows/triage.ts', 'workflows/fix.ts', 'workflows/lib/research.ts', 'workflows/lib/snapshot.ts']) {
    const f = path.join(o.repoRoot, rel)
    if (!fs.existsSync(f)) throw new CliCommandError('MISSING_SOURCE', `source file not found: ${f}`)
  }
  try { safeComponents(root); safeComponents(workflowsDir); safeComponents(libDir); for (const rel of ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts', 'VERSION.json']) safeComponents(path.join(workflowsDir, rel)) } catch (e) { throw new CliCommandError('UNSAFE_DESTINATION', e instanceof Error ? e.message : 'unsafe destination') }

  const previous = readVersion(workflowsDir)
  const wasVerified = previous?.integrity === 'verified' || o.previousIntegrity === 'verified'

  const { integrity, manifestBytes, sigBytes, isGitRoot } = verifyInstallSource(o)
  if (manifestBytes && (!sigBytes || !verifyFlowManifestSignatureBytes(manifestBytes, sigBytes, o.trustedKeys).ok))
    throw new CliCommandError('INTEGRITY_FAILED', 'flow-manifest.json does not match its Ed25519 signature', { fix: 'Re-extract the original, signed release.' })
  function preventDowngrade(nextIntegrity: unknown) {
    if (wasVerified && nextIntegrity !== 'verified' && !o.allowDevCheckout)
      throw new CliCommandError('INTEGRITY_DOWNGRADE', 'The installed Flow came from a verified release and the replacement is unverified', { fix: 'Install a verified release, or pass --dev to accept a development checkout' })
  }
  if (!o.rollback) preventDowngrade(integrity.mode)
  const flowVersion = integrity.version

  // 1) The checked configuration must validate.
  const cfg = await validateTriage(checkConfig)
  if (!cfg.ok) throw new CliCommandError('CONFIG_INVALID', `triage configuration validation failed: ${cfg.error}`, { checkConfig })

  for (const rel of ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts']) {
    const dest = path.join(workflowsDir, rel)
    if (fs.existsSync(dest) && (!fs.lstatSync(dest).isFile() || !fs.readFileSync(dest, 'utf8').startsWith('// t3-multi-agent-workflow managed shim'))) throw new CliCommandError('UNMANAGED_FILE', `refusing to overwrite unmanaged file: ${dest}`)
  }
  const history: Array<Record<string, unknown>> = Array.isArray(previous?.history) ? previous!.history : []

  if (o.rollback) {
    const target = history[history.length - 1]
    if (!previous || !target || typeof target.bundleId !== 'string') throw new CliCommandError('NO_PREVIOUS_VERSION', 'no previous installed Flow version to roll back to')
    preventDowngrade(target.integrity)
    const bundle = path.join(root, 'bundles', target.bundleId)
    let signingKeyId = target.signingKeyId
    if (target.integrity === 'verified') {
      const check = verifyFlowManifest(bundle, o.trustedKeys ? { trustedKeys: o.trustedKeys } : undefined)
      if (!check.ok || check.mode !== 'verified' || !check.signatureVerified || hashManifest(bundle) !== target.manifestSha256 || hashSig(bundle) !== target.manifestSigSha256)
        throw new CliCommandError('INTEGRITY_FAILED', 'Previous release bundle no longer matches the installation record or its signature', { fix: 'Restore the original verified release.' })
      signingKeyId = check.keyId
    }
    if (!fs.existsSync(path.join(bundle, 'workflows', 'triage.ts'))) throw new CliCommandError('NO_PREVIOUS_VERSION', 'previous bundle is missing on disk')
    if ((o.activeRuns ?? 0) > 0) throw new CliCommandError('ACTIVE_RUNS', `${o.activeRuns} active run(s) depend on the installed definitions; finish or cancel them before rollback`)
    if (o.t3Unknown) throw unknownRunsError(true)
    const contents = new Map<string, string | Buffer>()
    const shims = shimSources(bundle, String(target.sourceSha ?? 'unknown'))
    for (const [rel, c] of Object.entries(shims)) contents.set(path.join(workflowsDir, rel), c)
    const hashes: Record<string, string> = {}
    for (const rel of [...listRuntimeFiles(bundle), ...(target.integrity === 'verified' ? ['flow-manifest.json', 'flow-manifest.sig'] : [])]) hashes[posix(rel)] = createHash('sha256').update(fs.readFileSync(path.join(bundle, rel))).digest('hex')
    const shimHashes = Object.fromEntries(Object.entries(shims).map(([rel, content]) => [rel, createHash('sha256').update(content).digest('hex')]))
    const rest = history.slice(0, -1)
    contents.set(path.join(workflowsDir, 'VERSION.json'), JSON.stringify({ ...target, repoRoot: target.repoRoot ?? previous.repoRoot, signingKeyId, hashes, shimHashes, manifestSha256: hashes['flow-manifest.json'], manifestSigSha256: hashes['flow-manifest.sig'], managed: 't3-multi-agent-workflow managed shim', schemaVersion: 1, history: rest, rolledBackFrom: previous.bundleId, rolledBackAt: new Date().toISOString(), workflowsDir: posix(workflowsDir) }, null, 2) + '\n')
    commitFiles(contents)
    return { workflowsDir, sourceSha: String(target.sourceSha ?? 'unknown'), bundleId: target.bundleId, deferred: false, flowVersion: String(target.flowVersion ?? 'unknown'), integrity: 'rollback', rolledBackFrom: previous.bundleId, configValid: cfg.ok, project: cfg.project, checkConfig, filesCreated: [], settingsPath: settingsPath || null, settingsExisted, settingsUnchanged: true }
  }

  let sourceSha = integrity.sourceSha ?? 'unknown'
  if (isGitRoot) try {
    sourceSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: o.repoRoot, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }).trim().slice(0, 64)
  } catch { /* not a git checkout: release artifacts carry the SHA in flow-manifest.json */ }

  // Copy a content-addressed snapshot so existing runs keep their original code.
  let sources: string[]
  try { sources = listRuntimeFiles(o.repoRoot) }
  catch { throw new CliCommandError('INTEGRITY_FAILED', 'Unsafe runtime file or directory', { fix: 'Use a complete, link-free source tree.' }) }
  // Read every source ONCE: the bytes that are hashed (and checked against the manifest) are the bytes installed.
  const hashes: Record<string, string> = {}
  const bytes = new Map<string, Buffer>()
  for (const rel of sources) { const b = fs.readFileSync(path.join(o.repoRoot, rel)); bytes.set(rel, b); hashes[posix(rel)] = createHash('sha256').update(b).digest('hex') }
  if (manifestBytes) {
    const listed = (JSON.parse(manifestBytes.toString('utf8')) as { files: Record<string, string> }).files
    const bad = Object.entries(hashes).filter(([rel, h]) => listed[rel] !== h).map(([rel]) => rel)
    for (const rel of Object.keys(listed)) if (!Object.hasOwn(hashes, rel)) bad.push(rel)
    if (bad.length) throw new CliCommandError('INTEGRITY_FAILED', `Files changed or not covered by flow-manifest.json: ${bad.slice(0, 5).join(', ')}`, { mismatches: bad, fix: 'Re-extract the original release.' })
    sources.push('flow-manifest.json', 'flow-manifest.sig')
    bytes.set('flow-manifest.json', manifestBytes)
    bytes.set('flow-manifest.sig', sigBytes!)
    hashes['flow-manifest.json'] = createHash('sha256').update(manifestBytes).digest('hex')
    hashes['flow-manifest.sig'] = createHash('sha256').update(sigBytes!).digest('hex')
  }
  const bundleId = createHash('sha256').update(JSON.stringify(hashes)).digest('hex')
  const bundle = path.join(root, 'bundles', bundleId)
  // A previous copy can have acquired additional fixture inputs since it was
  // installed. Never merge a verified release into a modified directory.
  if (manifestBytes && fs.existsSync(bundle)) {
    safeComponents(bundle)
    const installed = verifyFlowManifest(bundle, o.trustedKeys ? { trustedKeys: o.trustedKeys } : undefined)
    if (!installed.ok || installed.mode !== 'verified' || !installed.signatureVerified || hashManifest(bundle) !== hashes['flow-manifest.json'] || hashSig(bundle) !== hashes['flow-manifest.sig'])
      throw new CliCommandError('INTEGRITY_FAILED', 'Installed bundle no longer matches its release manifest', { fix: 'Restore the original verified bundle before reinstalling.' })
  }
  const bundleFiles = new Map<string, string | Buffer>()
  for (const rel of sources) {
    const dest = path.join(bundle, rel)
    safeComponents(dest)
    const content = bytes.get(rel)!
    if (fs.existsSync(dest)) {
      if (!fs.lstatSync(dest).isFile() || createHash('sha256').update(fs.readFileSync(dest)).digest('hex') !== hashes[posix(rel)]) throw new CliCommandError('UNMANAGED_FILE', `existing bundle content mismatch: ${dest}`)
    } else bundleFiles.set(dest, content)
  }
  const shims = shimSources(bundle, sourceSha)
  const shimHashes: Record<string, string> = {}
  for (const [rel, content] of Object.entries(shims)) shimHashes[rel] = createHash('sha256').update(content).digest('hex')
  const changesShims = !previous || previous.bundleId !== bundleId
  const nextHistory = previous && previous.bundleId !== bundleId ? [...history, { bundleId: previous.bundleId, sourceSha: previous.sourceSha, flowVersion: previous.flowVersion ?? 'v1', installedAt: previous.installedAt, integrity: previous.integrity, manifestSha256: previous.manifestSha256, manifestSigSha256: previous.manifestSigSha256, signingKeyId: previous.signingKeyId, repoRoot: previous.repoRoot }].slice(-10) : history
  const versionDoc = { bundleId, hashes, shimHashes, manifestSha256: hashes['flow-manifest.json'], manifestSigSha256: hashes['flow-manifest.sig'], ...(integrity.keyId ? { signingKeyId: integrity.keyId } : {}), managed: 't3-multi-agent-workflow managed shim', schemaVersion: 1, flowVersion, integrity: integrity.mode, sourceSha, repoRoot: posix(o.repoRoot), installedAt: new Date().toISOString(), workflowsDir: posix(workflowsDir), history: nextHistory }

  // Active runs keep the definitions they started with: stage the bundle, leave shims untouched.
  if ((o.managed || (changesShims && previous)) && ((o.activeRuns ?? 0) > 0 || o.t3Unknown)) {
    if (!o.deferIfActive && o.t3Unknown && !o.activeRuns) throw unknownRunsError(false)
    if (!o.deferIfActive) throw new CliCommandError('ACTIVE_RUNS', `${o.activeRuns} active run(s) depend on the installed definitions; rerun with --defer to stage the update or finish the runs first`)
    commitFiles(bundleFiles)
    const pending = path.join(workflowsDir, 'PENDING_UPDATE.json')
    // A same-bundle retry must not replace an already staged upgrade.
    if (changesShims || !fs.existsSync(pending))
      atomicWrite(pending, JSON.stringify({ ...versionDoc, stagedAt: new Date().toISOString() }, null, 2) + '\n')
    return { workflowsDir, sourceSha, bundleId, deferred: true, flowVersion, integrity: integrity.mode, pendingFile: pending, activeBundleId: previous?.bundleId ?? null, configValid: cfg.ok, project: cfg.project, checkConfig, filesCreated: [], settingsPath: settingsPath || null, settingsExisted, settingsUnchanged: true }
  }
  const contents = new Map<string, string | Buffer>(bundleFiles)
  for (const [rel, content] of Object.entries(shims)) contents.set(path.join(workflowsDir, rel), content)
  contents.set(path.join(workflowsDir, 'VERSION.json'), JSON.stringify(versionDoc, null, 2) + '\n')
  commitFiles(contents)
  fs.rmSync(path.join(workflowsDir, 'PENDING_UPDATE.json'), { force: true })

  // settings.json is never written. --settings-path (optional) is read-only.
  const settingsHashAfter = settingsExisted ? createHash('sha256').update(fs.readFileSync(settingsPath)).digest('hex') : null
  const settingsUnchanged = (!!settingsPath && fs.existsSync(settingsPath)) === settingsExisted && settingsHashBefore === settingsHashAfter
  if (!settingsUnchanged) throw new CliCommandError('SETTINGS_CHANGED', 'settings.json changed during installation')
  const filesCreated = ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts', 'VERSION.json'].map((f) => path.join(workflowsDir, f))
  return { configValid: cfg.ok, project: cfg.ok ? cfg.project : null, checkConfig, workflowsDir, sourceSha, bundleId, flowVersion, integrity: integrity.mode, deferred: false, previousBundleId: previous?.bundleId ?? null, filesCreated, settingsPath: settingsPath || null, settingsExisted, settingsUnchanged: true }
}

const unknownFix = 'Start T3 or, after confirming no T3 runs are active, rerun with --no-active-t3-runs'
function unknownRunsError(rollback: boolean) {
  const fix = unknownFix + (rollback ? '' : ', or use --defer to stage the update')
  return new CliCommandError('ACTIVE_RUNS', `T3 run state unknown. ${fix}`, { t3Runs: 'unknown', fix })
}

export async function install(ctx: CliContext): Promise<number> {
  const root = profileRootFrom(ctx)
  const dest = path.resolve(ctx.value('t3-workflows-dir', { required: true }))
  const managed = (profile: Profile) => path.relative(profile.paths.installRoot, dest) === ''
  try {
    const profile = loadProfile(root)
    if (!profile || !managed(profile)) return await installChecked(ctx, dest, profile)
    return await withProfileLockAsync(root, async () => {
      const current = loadProfile(root)
      if (!current || !managed(current) || current.installationId !== profile.installationId)
        throw new CliCommandError('PROFILE_CHANGED', 'Profile changed during install; retry the command')
      return installChecked(ctx, dest, current, profilePaths(root, current))
    })
  } catch (e) {
    if (e instanceof ProfileError) throw new CliCommandError(e.code, e.message, { fix: e.fix })
    throw e
  }
}

async function installChecked(ctx: CliContext, dest: string, prof: Profile | null, paths?: ProfilePaths) {
  const t3BaseDirs = ctx.has('t3-base-dir') ? [ctx.value('t3-base-dir')] : []
  const local = paths && prof ? activeWork({ paths, profile: prof }, { probeT3: true, t3BaseDirs }) : null
  if (local) assertWorkIntegrity(local)
  const dirs = [...t3BaseDirs, ...(prof ? [prof.paths.t3Home] : [])].filter(d => fs.existsSync(d))
  const probed = local ? { active: local.t3, known: local.total, details: local.details }
    : dirs.length ? probeT3Runs(prof, dirs) : { active: 'unknown' as const, known: 0, details: [] }
  const declared = ctx.has('active-runs') ? Number(ctx.value('active-runs', { required: true })) : 0
  if (!Number.isSafeInteger(declared) || declared < 0) throw new CliCommandError('USAGE', '--active-runs must be a non-negative integer')
  // Legacy standalone installs have no associated T3 home. Never treat a failed probe as zero:
  // a manual --active-runs estimate cannot stand in for an unreadable T3 run list, only --no-active-t3-runs can.
  const t3Unknown = probed.active === 'unknown' && !!(prof || ctx.has('t3-base-dir')) && !ctx.flag('no-active-t3-runs')
  const activeRuns = Math.max(declared, probed.known)
  if (paths && (activeRuns || t3Unknown) && (ctx.flag('rollback') || !ctx.flag('defer'))) {
    if (!activeRuns) throw unknownRunsError(ctx.flag('rollback'))
    throw new CliCommandError('ACTIVE_RUNS', 'Finish active work before changing managed definitions', { active: local })
  }
  const restore = paths && checkpointInstall(paths)
  let data: InstallResult
  try {
    data = await performInstall({
      repoRoot: ctx.repoRoot, t3WorkflowsDir: dest, managed: !!paths, previousIntegrity: paths ? prof?.flow.integrity : undefined,
      checkConfig: ctx.has('check-config') ? ctx.value('check-config') : undefined,
      settingsPath: ctx.has('settings-path') ? ctx.value('settings-path') : undefined,
      activeRuns, t3Unknown, deferIfActive: ctx.flag('defer'), rollback: ctx.flag('rollback'),
      allowDevCheckout: ctx.flag('dev'),
      ...(ctx.has('expect-manifest') ? { expectManifestSha256: ctx.value('expect-manifest') } : {}),
    })
    if (paths && prof && !data.deferred) {
      const live = installedMetadata(paths)
      if (!live || live.bundleId !== data.bundleId) throw new CliCommandError('INSTALL_FAILED', 'Missing installed Flow record')
      // A definitions change must not consume the owner's configuration rollback point.
      const next = validateProfile({ ...prof, flow: live, updatedAt: new Date().toISOString() })
      atomicReplace(paths.profileFile, JSON.stringify(next, null, 2) + '\n', !fs.existsSync(paths.backupFile), { root: paths.root })
      if (Object.keys(next.projects).length) {
        const policy = writeServerPolicy({ root: paths.root, profile: next, paths }, ctx.repoRoot, {
          setupWork: { activeRuns, t3Runs: probed.active, activeDetails: probed.details },
          noActiveT3Runs: ctx.flag('no-active-t3-runs'), force: ctx.flag('force'),
        })
        data.policy = { changed: policy.changed, conflicts: policy.conflicts, file: policy.file }
      }
    }
  } catch (e) { restore?.(); throw e }
  Object.assign(data, { t3Runs: ctx.has('active-runs') ? 'declared' : probed.active, t3RunDetails: probed.details })
  if (data.deferred && t3Unknown && !activeRuns) data.fix = unknownFix
  return ctx.report(data, (d) => [
    d.deferred ? 'Update staged (active runs keep the current definitions)' : d.integrity === 'rollback' ? 'Rollback complete' : 'Install complete',
    ...(d.fix ? [String(d.fix)] : []),
    `  configValid:   ${String(d.configValid)}${d.project ? ` (project: ${d.project})` : ''}`,
    `  flowVersion:   ${d.flowVersion} (integrity: ${d.integrity})`,
    ...(d.policy ? [`  policy:        ${JSON.stringify(d.policy)}`] : []),
    `  workflowsDir:  ${d.workflowsDir}`,
    `  sourceSha:     ${d.sourceSha}`,
    ...((d.filesCreated as string[]) ?? []).map((f) => `  created:       ${f}`),
    `  settings.json: untouched (never modified by this tool)`,
    '',
    'Manual verification — T3 Settings → Labs is never auto-enabled:',
    '  1. Open T3 Code → Settings → Labs.',
    '  2. Enable the "Workflows" preview flag.',
    `  3. Point the workflows directory at: ${d.workflowsDir}`,
    '  4. Restart T3 Code; then run from the project dir:  t3 workflow list --base-dir <project-dir>',
  ].join('\n'))
}
