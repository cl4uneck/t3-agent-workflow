// cli/setup.ts — v1.1 one-command install/update and the 8-step setup wizard.
//
//   node cli/main.ts setup                      interactive wizard (TTY)
//   node cli/main.ts setup --answers a.json --yes --json   reproducible, machine report without secrets
//   node cli/main.ts setup --update             install/update Flow, migrate v1 to Solo, keep Team
//
// Setup method (manual | agent | tutorial) is chosen separately from the project mode (solo | team).
// Nothing is written before the summary is confirmed. A failure after confirmation restores the
// previous profile and policy; installed bundles are content-addressed and never overwritten.
import * as fs from 'node:fs'
import { createHash } from 'node:crypto'
import * as os from 'node:os'
import { spawnSync } from 'node:child_process'
import { ROLES, flowVersionSatisfies } from '../shared/team-schema.ts'
import * as path from 'node:path'
import { createInterface } from 'node:readline/promises'
import type { CliContext } from './main.ts'
import { CliCommandError } from './errors.ts'
import { performInstall, checkpointInstall, installedMetadata, verifyInstallSource } from './install.ts'
import { runDoctor, renderChecks } from './doctor.ts'
import { activeWork, assertWorkIntegrity, profileRootFrom, writeServerPolicy, serverEnvScript, effectiveFor, installedFlowVersion } from './flow-context.ts'
import type { Flow } from './flow-context.ts'
import { withProfileLockAsync, isPinnedTutorial, PolicyClashError, ProfileError, projectBindings, loadProfile, loadStatePolicy, profilePaths, saveProfile, newInstallationId, restrictDir, detectLegacyV1, PROFILE_SCHEMA_VERSION } from '../engine/profile.ts'
import type { Profile } from '../engine/profile.ts'
import { computeEffectivePolicy } from '../engine/team-policy.ts'
import { readTeamRulesAtSha, pinTeamRules, TeamRulesError } from '../engine/team-rules.ts'
import { readFlowVersion, verifyFlowManifest } from '../engine/flow-manifest.ts'
import { redactStructured } from '../engine/sanitize.ts'
import { canonicalJson, normalizeRepoPath } from '../engine/canonical.ts'
import { bindRepository, buildLocalProject, parseList, parseModelSpec, parseEscalationModeSpec, parseEscalationTriggersSpec, ensureTutorialRepo, verifyTutorial, tutorialProjectAnswers, tutorialTeamDeclaration, CSV_SUITE } from './project-builder.ts'
import type { ProjectAnswers } from './project-builder.ts'

// An answers file may be written by the user's AI agent: it fills in values, it never decides.
// Confirmation, acceptance of team rules and the T3 executable stay with the human (flags or prompts).
type Answers = {
  method?: 'manual' | 'agent' | 'tutorial'
  project?: ProjectAnswers
  testSuites?: Record<string, unknown>
}
const ANSWER_FIELDS = ['method', 'project', 'testSuites']
const PROJECT_FIELDS = ['id', 'mode', 'repo', 'sha', 'allowedPaths', 'blockedPaths', 'snapshotPaths', 'actions', 'testSuites', 'limits', 'repository']
const HUMAN_ONLY_FIELDS: Record<string, string> = { confirm: '--yes (after reading the summary)', acceptTeamRules: '--accept-team-rules', t3Executable: '--t3-executable <absolute path>',
  syntheticFixture: '--method tutorial', allowSyntheticFixtureTests: '--method tutorial', executionPolicy: '--method tutorial',
  pinnedSyntheticFixtureSha: '--method tutorial', tutorialSha: '--method tutorial', executionModes: 'configure --exec-modes',
  reviewerModel: '--model reviewer=<model>:<family>', models: '--model <role>=<model>:<family>', modelCatalog: 'models --add', review: 'configure --project <id>',
}

/** Default project id from the repo folder name; always valid even for non-ASCII folder names (explicit ids stay strictly validated). */
export function defaultProjectId(repoInput: string): string {
  const id = path.basename(path.resolve(repoInput)).replace(/[^A-Za-z0-9._:-]+/g, '-')
    .replace(/^[^A-Za-z0-9]+/, '').replace(/-+$/, '').slice(0, 128)
  return /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id) ? id : 'project'
}

function humanOnly(field: string, fix: string): never {
  throw new CliCommandError('ANSWERS_HUMAN_ONLY_FIELD', `"${field}" cannot come from an answers file; only the person running setup decides it`, { fix: `Remove "${field}" from the file and use ${fix}` })
}

class Prompter {
  private lines?: AsyncIterator<string>
  private rl: ReturnType<typeof createInterface> | null = null
  readonly interactive: boolean
  constructor(interactive: boolean) { this.interactive = interactive }
  async ask(q: string, def: string): Promise<string> {
    if (!this.interactive) return def
    this.rl ??= createInterface({ input: process.stdin, output: process.stderr })
    const prompt = `${q}${def ? ` [${def}]` : ''}: `
    if (!process.stdin.isTTY) {
      // Keep lines buffered when a test sends all answers before the next question.
      this.lines ??= this.rl[Symbol.asyncIterator]()
      process.stderr.write(prompt)
      const line = await this.lines.next()
      if (line.done) throw new CliCommandError('SETUP_NEEDS_INPUT', 'Input ended before confirmation')
      return line.value.trim() || def
    }
    const a = (await this.rl.question(prompt)).trim()
    return a || def
  }
  async choose<T extends string>(q: string, options: readonly T[], def: T): Promise<T> {
    while (true) {
      const a = await this.ask(`${q} (${options.join('/')})`, def)
      if ((options as readonly string[]).includes(a)) return a as T
      process.stderr.write(`  choose one of: ${options.join(', ')}\n`)
    }
  }
  async yes(q: string, def: boolean): Promise<boolean> { return (await this.ask(`${q} (y/n)`, def ? 'y' : 'n')).toLowerCase().startsWith('y') }
  say(s: string): void { if (this.interactive) process.stderr.write(s + '\n') }
  close(): void { this.rl?.close() }
}

async function setupModels(ctx: CliContext, P: Prompter, tutorial: boolean) {
  const models: NonNullable<ProjectAnswers['models']> = {}
  if (ctx.has('model')) {
    for (const spec of ctx.value('model').split(',')) {
      const [role, choice] = parseModelSpec(spec.trim())
      models[role] = choice
    }
  } else if (!tutorial && await P.yes('Configure AI models for agent mode now?', false)) {
    for (const role of ROLES) {
      const primary = await P.ask(`${role} primary (model:family, Enter to skip)`, '')
      if (!primary) continue
      const [, choice] = parseModelSpec(`${role}=${primary}`)
      for (const key of ['fallback', 'escalation'] as const) {
        const value = await P.ask(`${role} ${key} (model:family, optional)`, '')
        if (value) choice[key] = parseModelSpec(`${role}=${value}`)[1]
      }
      if (choice.fallback || choice.escalation)
        choice.escalationMode = await P.choose(`${role} escalation mode`, ['manual', 'auto'] as const, 'manual')
      models[role] = choice
    }
  }
  for (const flag of ['model-fallback', 'model-escalation', 'escalation-mode', 'escalation-triggers']) {
    if (!ctx.has(flag)) continue
    for (const raw of ctx.value(flag).split(',')) {
      const spec = raw.trim()
      const [role, value] = flag === 'escalation-mode' ? parseEscalationModeSpec(spec)
        : flag === 'escalation-triggers' ? parseEscalationTriggersSpec(spec) : parseModelSpec(spec)
      const choice = models[role]
      if (!choice) throw new CliCommandError('USAGE_MODEL', `Assign --model ${role}=<model>:<family> first`)
      if (typeof value === 'string') choice.escalationMode = value
      else if (Array.isArray(value)) choice.escalationTriggers = value
      else choice[flag === 'model-fallback' ? 'fallback' : 'escalation'] = value
    }
  }
  return models
}

function readAnswers(file: string): Answers {
  let a: unknown
  try { a = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8')) }
  catch (e) { throw new CliCommandError('ANSWERS_INVALID', `Cannot read answers file: ${e instanceof Error ? e.message : String(e)}`) }
  if (!a || typeof a !== 'object' || Array.isArray(a)) throw new CliCommandError('ANSWERS_INVALID', 'Answers file must be a JSON object')
  const fields = (v: unknown, names: string[], prefix: string) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new CliCommandError('ANSWERS_INVALID', 'Answers project must be a JSON object', { fix: 'Use examples/setup-answers.json' })
    for (const k of Object.keys(v)) {
      if (Object.hasOwn(HUMAN_ONLY_FIELDS, k)) humanOnly(prefix + k, HUMAN_ONLY_FIELDS[k])
      if (!names.includes(k)) throw new CliCommandError('ANSWERS_INVALID', `Unknown field "${prefix + k}" in the answers file`, { fix: `Allowed fields: ${names.join(', ')} (see examples/setup-answers.json)` })
    }
  }
  fields(a, ANSWER_FIELDS, '')
  if ('project' in a) fields(a.project, PROJECT_FIELDS, 'project.')
  return a as Answers
}

function ensureT3Home(t3Home: string): { created: boolean } {
  if (fs.existsSync(t3Home)) return { created: false }
  restrictDir(t3Home)
  fs.mkdirSync(path.join(t3Home, 'userdata'), { recursive: true })
  fs.writeFileSync(path.join(t3Home, 'userdata', 'settings.json'), '{"workflowsEnabled":true}', { flag: 'wx' })
  return { created: true }
}

function newProfile(root: string, method: Profile['setupMethod'], flowVersion: string): Profile {
  const now = new Date().toISOString()
  const r = path.resolve(root)
  return {
    schemaVersion: PROFILE_SCHEMA_VERSION, kind: 't3-flow-profile', installationId: newInstallationId(), createdAt: now, updatedAt: now, setupMethod: method,
    flow: { version: flowVersion }, paths: { stateDir: path.join(r, 'state'), t3Home: path.join(r, 't3-home'), installRoot: path.join(r, 'install') },
    t3: {}, testSuites: {}, modelCatalog: [], projects: {},
  }
}

/** Install or update the Flow definitions for a profile and record the pinned version. */
// Installed definitions are read by T3 runs: when T3 cannot be asked, the update is staged (fail closed)
// unless the owner states there are no T3 runs (--no-active-t3-runs).
async function installInto(ctx: CliContext, profile: Profile, flowCtx: { paths: ReturnType<typeof profilePaths> }, repoRoot: string, opts: { defer: boolean }) {
  const t3BaseDirs = ctx.has('t3-base-dir') ? [ctx.value('t3-base-dir')] : []
  const active = activeWork({ paths: flowCtx.paths, profile }, { probeT3: true, t3BaseDirs })
  assertWorkIntegrity(active)
  const t3Unknown = active.t3 === 'unknown' && !ctx.flag('no-active-t3-runs')
  const managed = fs.existsSync(flowCtx.paths.profileFile)
  const r = await performInstall({ repoRoot, t3WorkflowsDir: flowCtx.paths.installRoot, managed, activeRuns: active.total, t3Unknown, deferIfActive: opts.defer,
    allowDevCheckout: ctx.flag('dev'), previousIntegrity: profile.flow?.integrity, ...(ctx.has('expect-manifest') ? { expectManifestSha256: ctx.value('expect-manifest') } : {}) })
  if (!r.deferred || !profile.flow.bundleId) profile.flow = installedMetadata(flowCtx.paths) ?? profile.flow
  return { ...r, activeRuns: active.total, t3Runs: active.t3, activeDetails: active.details,
    ...(r.deferred && t3Unknown && !active.total ? { fix: 'Start the T3 server for this profile (status --server-env) so Flow can check its runs, or, if no Flow run is open in T3, rerun with --no-active-t3-runs' } : {}) }
}

/**
 * Where the v1 state lives. v1 documented --state-dir and T3_WORKFLOW_STATE_DIR besides the default
 * <root>/state. A safeguard (keys, executor journal, witness, writes_frozen, open intents) must never be
 * left behind by creating a fresh state next to it, so an ambiguous situation stops instead of guessing.
 */
export function resolveLegacyStateDir(ctx: CliContext, root: string, profile: Profile | null): { stateDir: string; source: string } {
  const def = path.join(path.resolve(root), 'state')
  const flag = ctx.value('state-dir') ? path.resolve(ctx.value('state-dir')) : null
  const env = process.env.T3_WORKFLOW_STATE_DIR ? path.resolve(process.env.T3_WORKFLOW_STATE_DIR) : null
  const same = (a: string, b: string) => path.relative(a, b) === ''
  if (profile) {
    const cur = profile.paths.stateDir
    for (const [name, v] of [['--state-dir', flag], ['T3_WORKFLOW_STATE_DIR', env]] as const)
      if (v && !same(v, cur) && detectLegacyV1(v).present) throw new CliCommandError('STATE_DIR_MISMATCH', `${name} points to ${v}, but this profile uses ${cur}; both contain trusted state`, { fix: 'Use the profile that owns that state (--profile <dir>) or unset the variable; state directories are never merged' })
    return { stateDir: cur, source: 'profile' }
  }
  if (flag) return { stateDir: flag, source: '--state-dir' }
  const candidates = [env ? { dir: env, source: 'T3_WORKFLOW_STATE_DIR' } : null, { dir: def, source: 'default' }].filter((c): c is { dir: string; source: string } => !!c)
  const withState = candidates.filter(c => detectLegacyV1(c.dir).present)
  if (withState.length > 1 && !same(withState[0].dir, withState[1].dir)) throw new CliCommandError('STATE_AMBIGUOUS', `Two v1 state directories found: ${withState.map(c => `${c.source}=${c.dir}`).join(', ')}`, { fix: 'Choose one explicitly: node cli/main.ts setup --update --state-dir <dir>' })
  return withState[0] ? { stateDir: withState[0].dir, source: withState[0].source } : { stateDir: def, source: 'default' }
}

function profileDigest(file: string): string | null {
  try { return createHash('sha256').update(fs.readFileSync(file)).digest('hex') }
  catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null; throw e }
}

type SetupInstall = Awaited<ReturnType<typeof installInto>>

// A new profile (including an empty migration) has no Flow project using its isolated T3 home yet.
// Known work always counts, including runs seen before a partial probe failed.
function setupPolicyOptions(ctx: CliContext, setupWork: SetupInstall, hasProjects: boolean) {
  return { setupWork, noActiveT3Runs: ctx.flag('no-active-t3-runs') || (!hasProjects && !ctx.has('t3-base-dir')), force: ctx.flag('force') }
}

function deferredVersionError(install: SetupInstall, command: 'setup' | 'update'): never {
  const retry = command === 'update' ? 'node cli/main.ts setup --update' : 'node cli/main.ts setup'
  const active = install.activeRuns > 0 || (typeof install.t3Runs === 'number' && install.t3Runs > 0)
  const fix = active ? `Finish open runs first, then rerun ${retry}.`
    : `Start the isolated T3 server or confirm there are no open T3 runs and rerun ${retry} with --no-active-t3-runs.`
  const reason = active ? 'runs are active' : 'the isolated T3 server is offline'
  throw new CliCommandError(active ? 'DEFERRED_ACTIVE_RUNS' : 'DEFERRED_T3_OFFLINE',
    `The team requires a Flow upgrade, but installation was deferred because ${reason}. Changes rolled back. ${fix}`,
    { rolledBack: true, install, fix, retry })
}

function checkSetup(doc: ReturnType<typeof runDoctor>, command: 'setup' | 'update', install: SetupInstall) {
  if (doc.ok) return
  const failed = doc.checks.filter(c => c.status === 'fail')
  // A deferred version mismatch can also leave a stale project entry in the installed policy.
  const versionFailures = failed.filter(c => c.id !== 'flow.profile-version' && !(c.id === 'policy.server' && c.data?.drift))
  if (install.deferred && versionFailures.length > 0 && versionFailures.every(c => c.id === 'project.policy.FLOW_VERSION_MISMATCH' &&
    typeof c.data?.team === 'string' && flowVersionSatisfies(install.flowVersion, c.data.team))) deferredVersionError(install, command)
  const fix = failed.map(c => c.fix).filter(Boolean).join('; ') || 'node cli/main.ts doctor'
  throw new CliCommandError('SELF_CHECK_FAILED', `Flow ${command} self-check failed, changes rolled back: ${failed.map(c => c.id).join(', ')}. ${fix}`, {
    rolledBack: true, fix, retry: command === 'update' ? 'node cli/main.ts setup --update' : 'node cli/main.ts setup',
    selfCheck: { ok: false, environmentReady: doc.environmentReady, failed: failed.map(c => c.id), checks: failed },
  })
}

function runIsolatedDemoCheck(ctx: CliContext, mode: 'solo' | 'team') {
  if (ctx.flag('skip-demo') || process.env.T3_FLOW_SKIP_AUTO_DEMO === '1') return null
  try {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 't3-flow-check-'))
    try {
      const args = [path.join(ctx.repoRoot, 'cli', 'main.ts'), 'demo', '--mode', mode, '--profile', tmp, '--json']
      if (ctx.flag('dev')) args.push('--dev')
      if (ctx.has('expect-manifest')) args.push('--expect-manifest', ctx.value('expect-manifest'))
      const r = spawnSync(process.execPath, args, { encoding: 'utf8', windowsHide: true, timeout: 610_000,
        env: { ...process.env, T3_FLOW_PROFILE: tmp, T3_WORKFLOW_STATE_DIR: undefined, T3_WORKFLOW_POLICY_FILE: undefined, T3_FLOW_SKIP_AUTO_DEMO: '1' } })
      if (r.error) throw r.error
      const out = JSON.parse(r.stdout)
      if (r.status !== 0 || out?.ok !== true || out.mode !== mode || out.comparison?.match !== true ||
          typeof out.runId !== 'string' || !out.runId.trim() || out.journal?.runFound !== true ||
          out.journal.chainOk !== true || out.signed !== false)
        throw new Error(out?.code ?? 'Expected a matching unsigned proposal and a verified journal entry')
      return { ok: true, mode, match: true, runId: out.runId as string, journalVerified: true, signed: false }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 })
    }
  } catch (e) {
    throw new CliCommandError('DEMO_CHECK_FAILED', `Isolated ${mode} demo failed, changes rolled back: ${e instanceof Error ? e.message : String(e)}`,
      { rolledBack: true, fix: `Run node cli/main.ts demo --mode ${mode} to inspect the failure` })
  }
}

function demoLine(check: ReturnType<typeof runIsolatedDemoCheck>) {
  return check ? `  demo: MATCH (run ${check.runId}, journal verified, unsigned)` : ''
}

// Older profiles only stored a boolean. Carry permission forward solely for an intact bundled tutorial.
function migrateTutorialPins(profile: Profile, root: string, repoRoot: string): string[] {
  const disabled: string[] = []
  for (const p of Object.values(profile.projects)) {
    if (!p.syntheticFixture || isPinnedTutorial(p, root)) continue
    if (!p.tutorialSha && isPinnedTutorial({ ...p, tutorialSha: p.baseSha }, root)) {
      try {
        const bound = bindRepository(p.targetRepo, p.baseSha)
        const at = readTeamRulesAtSha(bound.repo, bound.sha)
        verifyTutorial(bound.repo, bound.sha, repoRoot, at.present ? at.decl : null)
        p.tutorialSha = bound.sha
        continue
      } catch { /* Unverified code stays read-only. */ }
    }
    p.syntheticFixture = false
    disabled.push(p.projectId)
  }
  return disabled
}

async function update(ctx: CliContext, root: string): Promise<number> {
  const repoRoot = ctx.repoRoot
  const flowVersion = readFlowVersion(repoRoot)
  const integrity = verifyFlowManifest(repoRoot)
  if (!integrity.ok) throw new CliCommandError('INTEGRITY_FAILED', `Flow release verification failed (flow-manifest.json / flow-manifest.sig signature); refusing to update: ${integrity.mismatches.slice(0, 5).join(', ')}`, { mismatches: integrity.mismatches, signatureVerified: integrity.signatureVerified === true, fix: 'Re-extract the original, signed release and check its published SHA-256.' })
  let profile = loadProfile(root)
  const originalProfile = profileDigest(profilePaths(root, profile).profileFile)
  let migrated = false
  const located = resolveLegacyStateDir(ctx, root, profile)
  const legacy = detectLegacyV1(located.stateDir)
  if (!profile) {
    // v1 → v1.1: Solo by default; keys, executor journal, witness and the hand-written policy stay as they are, where they are.
    profile = newProfile(root, 'migrated-v1', flowVersion)
    profile.paths.stateDir = located.stateDir
    if (ctx.value('t3-workflows-dir')) profile.paths.installRoot = path.resolve(ctx.value('t3-workflows-dir'))
    if (legacy.present) profile.legacy = { ...(legacy.policyHash ? { v1PolicyHash: legacy.policyHash } : {}), migratedAt: new Date().toISOString() }
    migrated = true
  }
  const paths = profilePaths(root, profile)
  profile.paths.profileRoot = paths.root
  const disabledFixtures = migrateTutorialPins(profile, paths.root, repoRoot)
  restrictDir(paths.root)
  return withProfileLockAsync(root, async () => {
  if (profileDigest(paths.profileFile) !== originalProfile) throw new CliCommandError('PROFILE_CHANGED', 'Profile changed during update; retry the command')
  const restore = checkpointInstall(paths)
  try {
    restrictDir(paths.stateDir)
    const t3 = ensureT3Home(paths.t3Home)
    const inst = await installInto(ctx, profile, { paths }, repoRoot, { defer: true })
    const before = JSON.stringify(profile.projects)
    const flow: Flow = { root, profile, paths }
    if (Object.keys(profile.projects).length) writeServerPolicy(flow, repoRoot, { dryRun: true })
    saveProfile(root, profile)
    // Team projects stay Team: re-render only when nothing is active and every project has no conflict.
    let policy: Record<string, unknown> = { skipped: true }
    if (Object.keys(profile.projects).length) {
      try { const w = writeServerPolicy(flow, repoRoot, setupPolicyOptions(ctx, inst, true)); policy = { changed: w.changed, conflicts: w.conflicts, file: w.file } }
      catch (e) { if (e instanceof CliCommandError && e.code === 'ACTIVE_RUNS') policy = { deferred: true, reason: e.message }; else throw e }
    }
    const modes = Object.fromEntries(Object.entries(profile.projects).map(([id, p]) => [id, p.mode]))
    if (JSON.stringify(profile.projects) !== before) throw new CliCommandError('INTERNAL', 'update must not change project settings')
    const doc = runDoctor({ root, repoRoot })
    checkSetup(doc, 'update', inst)
    const demoCheck = runIsolatedDemoCheck(ctx, Object.values(modes).includes('team') ? 'team' : 'solo')
    const data = { profileRoot: root, stateDir: paths.stateDir, stateSource: located.source, migratedFromV1: migrated && legacy.present, legacy, flowVersion, install: inst, t3ProfileCreated: t3.created, policy, projectModes: modes, selfCheck: { ok: doc.ok, environmentReady: doc.environmentReady, failed: doc.checks.filter(c => c.status === 'fail').map(c => c.id) }, next: Object.keys(profile.projects).length ? ['node cli/main.ts status', 'node cli/main.ts doctor'] : ['node cli/main.ts setup  (add a project)', 'node cli/main.ts demo'] }
    return ctx.report(redactStructured({ ...data, demoCheck, disabledFixtures }), d => [
      `Flow ${flowVersion} ${(d.install as any).deferred ? 'staged (active runs keep the old definitions)' : 'installed'} in ${root}`,
      disabledFixtures.length ? `  unverified synthetic execution disabled for: ${disabledFixtures.join(', ')}` : '',
      migrated && legacy.present ? '  v1 state migrated to Solo; keys, executor journal and policy kept unchanged' : '',
      `  projects: ${Object.entries(modes).map(([k, v]) => `${k}=${v}`).join(', ') || 'none'}`,
      `  self-check: ${doc.ok ? 'ok' : 'failed: ' + (d.selfCheck as any).failed.join(', ')}`,
      demoLine(demoCheck),
    ].filter(Boolean).join('\n'))
  } catch (e) {
    restore()
    if (e instanceof CliCommandError || e instanceof ProfileError || e instanceof TeamRulesError) throw e
    throw new CliCommandError('UPDATE_FAILED', `Update failed and was rolled back: ${e instanceof Error ? e.message : String(e)}`, { fix: 'Resolve the error and rerun setup --update' })
  }
  })
}

export async function setup(ctx: CliContext): Promise<number> {
  try { return await setupOrUpdate(ctx) }
  catch (e) {
    if (e instanceof PolicyClashError) throw new CliCommandError(e.code, e.message, { clashes: e.clashes, fix: 'Resolve the ambiguous legacy project or suite bindings in the state policy' })
    if (e instanceof ProfileError || e instanceof TeamRulesError) throw new CliCommandError(e.code, e.message, { fix: e.fix })
    throw e
  }
}

async function setupOrUpdate(ctx: CliContext): Promise<number> {
  const root = profileRootFrom(ctx)
  if (ctx.flag('update')) return update(ctx, root)
  const repoRoot = ctx.repoRoot
  const answers: Answers = ctx.has('answers') ? readAnswers(ctx.value('answers')) : {}
  const tty = (!!process.stdin.isTTY || process.env.T3_FLOW_TEST_TTY === '1') && !ctx.flag('yes') && !ctx.json
  if (!tty && !ctx.flag('yes') && !ctx.has('answers')) throw new CliCommandError('SETUP_NEEDS_INPUT', 'No terminal for the interactive wizard', { fix: 'Run in a terminal, or pass --answers <file.json> (review the summary) and then add --yes (see docs/FIRST_RUN.md)' })
  const t3Executable = ctx.value('t3-executable')
  if (t3Executable && (!path.isAbsolute(t3Executable) || !fs.existsSync(t3Executable))) throw new CliCommandError('USAGE', '--t3-executable must be an absolute path to an existing T3 launcher')
  let createdTutorial: string | null = null
  const dropTutorial = () => { if (createdTutorial) fs.rmSync(createdTutorial, { recursive: true, force: true, maxRetries: 3 }) }
  const P = new Prompter(tty)
  const steps: Array<{ step: number; name: string; result: unknown }> = []
  try {
    // 1. Environment.
    P.say('Step 1/8 · Environment')
    P.say('Checking Node.js, Git and local prerequisites before installation.')
    const env = runDoctor({ root, repoRoot })
    const envFails = env.checks.filter(c => c.status === 'fail' && c.id.startsWith('env.'))
    steps.push({ step: 1, name: 'environment', result: env.checks.filter(c => c.id.startsWith('env.')).map(c => ({ id: c.id, status: c.status, message: c.message })) })
    if (envFails.length) throw new CliCommandError('ENVIRONMENT_NOT_READY', envFails.map(c => c.message).join('; '), { fix: envFails.map(c => c.fix).join('; '), retry: 'node cli/main.ts doctor' })

    // 2. Setup method (independent of Solo/Team).
    P.say('Step 2/8 · Setup method')
    P.say('Choose manual to answer here, agent for a prepared answers file, or tutorial to try a sample CSV project.')
    if (ctx.has('method') && !ctx.value('method').trim()) throw new CliCommandError('USAGE', '--method must be manual, agent or tutorial')
    const method = (ctx.value('method') || answers.method || await P.choose('Setup method', ['manual', 'agent', 'tutorial'] as const, 'manual')) as Answers['method']
    if (!['manual', 'agent', 'tutorial'].includes(String(method))) throw new CliCommandError('USAGE', '--method must be manual, agent or tutorial')
    // An answers-only preview may describe the example; execution requires an explicit owner flag.
    if (method === 'tutorial' && ctx.value('method') !== 'tutorial' && answers.method === 'tutorial' && (tty || ctx.flag('yes'))) {
      for (const [sid, def] of Object.entries(answers.testSuites ?? {})) validateSuite(sid, def)
      humanOnly('method=tutorial', '--method tutorial')
    }
    if (method === 'agent' && !ctx.has('answers')) {
      const data = { method, instructions: 'docs/SETUP_WITH_AGENT.md', template: 'examples/setup-answers.json', next: 'node cli/main.ts setup --answers <filled answers.json> --yes' }
      return ctx.report(data, () => 'Agent setup: give docs/SETUP_WITH_AGENT.md and examples/setup-answers.json to your AI agent, review the filled file, then run:\n  node cli/main.ts setup --answers <file> --yes')
    }
    steps.push({ step: 2, name: 'method', result: method })

    const existing = loadProfile(root)
    const originalProfile = profileDigest(profilePaths(root, existing).profileFile)
    const flowVersion = readFlowVersion(repoRoot)
    const located = resolveLegacyStateDir(ctx, root, existing)
    if (!existing && located.source !== 'default' && detectLegacyV1(located.stateDir).present) throw new CliCommandError('V1_STATE_ELSEWHERE', `v1 state found at ${located.stateDir} (${located.source}); a new profile would start with empty state`, { fix: `Migrate it first: node cli/main.ts setup --update --state-dir "${located.stateDir}" --profile "${root}"` })
    const profile: Profile = existing ? structuredClone(existing) : newProfile(root, method!, flowVersion)
    if (!existing && located.source === '--state-dir') profile.paths.stateDir = located.stateDir
    const paths = profilePaths(root, profile)
    profile.paths.profileRoot = paths.root
    migrateTutorialPins(profile, paths.root, repoRoot)

    // The release is verified before anything from it (the tutorial repo, tests) is copied or run.
    verifyInstallSource({ repoRoot, allowDevCheckout: ctx.flag('dev'), ...(ctx.has('expect-manifest') ? { expectManifestSha256: ctx.value('expect-manifest') } : {}) })

    // 3. Project, mode and isolated T3 profile.
    P.say('Step 3/8 · Project and mode')
    P.say('Solo = local single-owner workflow, no server or telemetry. Team = shared project rules and team coordination.')
    const pa: ProjectAnswers = { ...(method === 'tutorial' ? tutorialProjectAnswers('solo') : {}), ...(answers.project ?? {}) }
    if (method === 'tutorial' && !answers.project?.mode) delete pa.mode
    const modeFlag = ctx.value('mode') || pa.mode
    const mode = (modeFlag || await P.choose('Project mode', ['solo', 'team'] as const, 'solo')) as 'solo' | 'team'
    if (mode !== 'solo' && mode !== 'team') throw new CliCommandError('USAGE', '--mode must be solo or team')
    if (mode === 'team') P.say('Team reads .orchestration/team.json from the pinned commit. Review and accept these rules before saving.')
    let repoInput = ctx.value('repo') || pa.repo
    let shaInput = ctx.value('sha') || pa.sha
    if (method === 'tutorial') {
      const t = ensureTutorialRepo(path.join(root, 'tutorial', mode === 'team' ? 'csv-team' : 'csv-solo'), repoRoot, { team: mode === 'team' ? tutorialTeamDeclaration(flowVersion) : null })
      if (t.created) createdTutorial = t.repo
      repoInput = t.repo; shaInput = t.sha
    }
    if (!repoInput) repoInput = await P.ask('Path to the allowed Git repository', '')
    if (!repoInput) throw new CliCommandError('USAGE', 'A repository is required (--repo <path>)')
    const id = ctx.value('project') || pa.id || await P.ask('Project id', defaultProjectId(repoInput))
    if (existing?.projects[id] && !ctx.flag('replace')) throw new CliCommandError('PROJECT_EXISTS', `Project ${id} already exists in this profile`, { fix: `Use node cli/main.ts configure --project ${id} ... or setup --replace` })
    steps.push({ step: 3, name: 'project', result: { id, mode, t3Home: paths.t3Home } })

    // 4. Repository and SHA.
    P.say('Step 4/8 · Repository binding')
    P.say('Flow pins a specific Git commit. HEAD selects the current commit and excludes uncommitted edits.')
    const bound = bindRepository(repoInput, shaInput || await P.ask('Commit to pin', 'HEAD'))
    const stateRel = path.relative(bound.repo, paths.stateDir)
    if (!path.isAbsolute(stateRel) && stateRel.split(path.sep)[0] !== '..') throw new CliCommandError('STATE_INSIDE_REPO', 'The profile state must be outside the target repository', { fix: 'Use --profile <dir outside the repository>' })
    steps.push({ step: 4, name: 'repository', result: { repo: bound.repo, sha: bound.sha } })

    // 5. Permissions and tests (trusted commands are local only).
    P.say('Step 5/8 · Permissions and tests')
    P.say('List repository-relative paths separated by commas. Allow writes only where changes belong. Block sensitive paths.')
    P.say('Read-only snapshot paths supply context without granting write access. Select only local test commands you trust.')
    const serverPolicy = loadStatePolicy(paths.stateDir)
    const bindings = projectBindings(serverPolicy)
    const suiteClash = (sid: string): never => {
      throw new CliCommandError('SUITE_EXISTS', `Suite "${sid}" is already defined; setup will not replace a trusted command`, { fix: 'Use a new suite ID or review the change with configure --add-suite <file.json>' })
    }
    if (method === 'tutorial') {
      if (Object.hasOwn(profile.testSuites, 'csv') && canonicalJson(profile.testSuites.csv) !== canonicalJson(CSV_SUITE)) suiteClash('csv')
      profile.testSuites.csv = CSV_SUITE
    }
    for (const [sid, def] of Object.entries(answers.testSuites ?? {})) {
      if (Object.hasOwn(profile.testSuites, sid) || Object.hasOwn(serverPolicy.testSuites ?? {}, sid)) suiteClash(sid)
      profile.testSuites[sid] = validateSuite(sid, def)
    }
    if (method === 'tutorial' && answers.project?.testSuites) humanOnly('project.testSuites', 'the bundled tutorial suite')
    const pathsInput = async (flag: string, supplied: string[] | undefined, prompt: string, def: string) =>
      ctx.value(flag) ? parseList(ctx.value(flag), []) : supplied ?? parseList(await P.ask(prompt, def), [])
    const allowedPaths = await pathsInput('allowed-paths', pa.allowedPaths, 'Allowed write paths (comma separated)', 'src/')
    const blockedPaths = await pathsInput('blocked-paths', pa.blockedPaths, 'Blocked paths (optional)', '')
    const snapshotPaths = await pathsInput('snapshot-paths', pa.snapshotPaths, 'Read-only snapshot paths', 'src/,tests/')
    let testSuites = parseList(ctx.value('tests'), pa.testSuites ?? (tty ? [] : Object.keys(profile.testSuites)))
    if (tty && method !== 'tutorial' && !ctx.has('tests') && !pa.testSuites) {
      const suites = Object.entries(profile.testSuites)
      if (suites.length) {
        for (const [sid, suite] of suites) P.say(`  ${sid}: ${[suite.command, ...suite.args].join(' ')}`)
        testSuites = parseList(await P.ask('Required test suite IDs (comma separated, Enter for none)', ''), [])
      }
      if (!testSuites.length && await P.yes('Define a new local node --test suite now?', false)) {
        const sid = await P.ask('Suite ID', 'unit')
        if (Object.hasOwn(profile.testSuites, sid) || Object.hasOwn(serverPolicy.testSuites ?? {}, sid)) suiteClash(sid)
        const entrypoint = await P.ask('Entrypoint test file', 'tests/unit.test.ts')
        const requiredTests = parseList(await P.ask('Required test names (comma separated)', ''), [])
        profile.testSuites[sid] = validateSuite(sid, { command: 'node', args: ['--test', '--test-reporter=tap', entrypoint],
          entrypoint, timeoutMs: 60000, maxOutputBytes: 1000000, requiredTests })
        testSuites = [sid]
      }
    }
    steps.push({ step: 5, name: 'permissions', result: { allowedPaths, blockedPaths, snapshotPaths, testSuites } })

    // 6. Models and independent review.
    P.say('Step 6/8 · Models and independent review')
    P.say(`Deterministic mode needs no models. Agent mode requires all four roles: ${ROLES.join(', ')}. Skip all to stay deterministic.`)
    P.say('Optional fallback and escalation models can switch with approval (manual) or automatically (auto). Keep reviewer families separate from all other roles.')
    const models = await setupModels(ctx, P, method === 'tutorial')
    const catalog = [...new Set([...(profile.modelCatalog ?? []), ...Object.values(models).flatMap(m =>
      [m, m?.fallback, m?.escalation].flatMap(choice => choice ? [choice.model] : []))])]
    const execModes = pa.executionModes ?? (Object.keys(models).length ? ['deterministic', 'agent'] as Array<'deterministic' | 'agent'> : ['deterministic'] as Array<'deterministic'>)
    steps.push({ step: 6, name: 'models', result: { models, executionModes: execModes } })

    // 7. Limits.
    P.say('Step 7/8 · Limits')
    P.say('Press Enter to keep each default. Leave the optional cost cap blank for no local cost cap.')
    if (mode === 'team') P.say('Team rules can only make these limits stricter.')
    const limits = { ...buildLocalProject({ id, ...bound }).limits, ...pa.limits }
    const labels = { maxCalls: 'model calls per run', maxDurationMs: 'run time in milliseconds', maxConcurrency: 'parallel tasks',
      approvalTtlSec: 'approval lifetime in seconds', maxCostUsd: 'optional cost cap in USD' }
    for (const k of Object.keys(labels) as Array<keyof typeof labels>) {
      const flag = ctx.value(k.replace(/[A-Z]/g, c => '-' + c.toLowerCase()))
      if (flag) limits[k] = Number(flag)
      else if (tty && pa.limits?.[k] === undefined) {
        const value = await P.ask(`${k} (${labels[k]})`, String(limits[k] ?? ''))
        if (value) limits[k] = Number(value)
      }
    }
    const project = buildLocalProject({ ...pa, id, mode, repo: bound.repo, sha: bound.sha, allowedPaths, blockedPaths, snapshotPaths, testSuites, models, executionModes: execModes, limits })
    if (method === 'tutorial') {
      project.syntheticFixture = true
      project.tutorialSha = bound.sha
    }
    steps.push({ step: 7, name: 'limits', result: project.limits })

    // Team: read the declaration at the pinned commit; acceptance is explicit.
    let team = null
    if (mode === 'team') {
      const at = readTeamRulesAtSha(bound.repo, bound.sha)
      if (!at.present) throw new CliCommandError('TEAM_RULES_MISSING_AT_SHA', `.orchestration/team.json is absent at ${bound.sha.slice(0, 12)}; Team mode is never downgraded to Solo`, { fix: 'Commit the team declaration (docs/TEAM.md) or choose --mode solo' })
      team = at.decl
      P.say(`Team rules ${at.hash.slice(0, 12)}: paths ${team.paths.allowed.join(', ')}; tests ${team.tests.required.join(', ') || '-'}; review independent, distinct family=${team.review.distinctModelFamily}`)
      const accept = ctx.flag('accept-team-rules') || await P.yes('Accept and pin these team rules?', false)
      if (!accept) throw new CliCommandError('TEAM_RULES_NOT_ACCEPTED', 'Team rules were not accepted; nothing was saved', { fix: 'Rerun with --accept-team-rules after reviewing them' })
      project.team = { rulesHash: at.hash, acceptedAt: new Date().toISOString(), acceptedFromSha: bound.sha, flowVersion: team.flowVersion }
    }

    // 8. Summary, confirmation, save, self-check.
    const eff = computeEffectivePolicy(project, { installedFlowVersion: flowVersion, team, definedSuites: Object.keys(profile.testSuites), modelCatalog: catalog })
    const suiteChanges = Object.fromEntries(Object.entries(profile.testSuites)
      .filter(([sid, suite]) => canonicalJson(existing?.testSuites[sid] ?? null) !== canonicalJson(suite))
      .map(([sid, suite]) => [sid, { before: existing?.testSuites[sid] ?? null, after: suite }]))
    const projects = Object.fromEntries(Object.entries({ ...profile.projects, [id]: project }).map(([pid, pr]) => {
      const result = pid === id ? eff : effectiveFor({ root, profile: { ...profile, modelCatalog: catalog }, paths }, pid, repoRoot)
      const suites = result.ok ? result.effective.requiredTestSuites : pr.testSuites
      const previous = existing?.projects[pid]
      return [pid, { mode: pr.mode, testSuites: suites, syntheticFixture: isPinnedTutorial(pr, paths.root), reviewer: pr.models.reviewer ?? null,
        executionModes: pr.executionModes, affected: pid === id || !!t3Executable || !result.ok || suites.some(s => Object.hasOwn(suiteChanges, s)) ||
          Object.values(pr.models).some(m => m && !existing?.modelCatalog.includes(m.model)),
        ...(previous ? { previous: { mode: previous.mode, testSuites: previous.testSuites, syntheticFixture: previous.syntheticFixture, reviewer: previous.models.reviewer ?? null } } : {}),
        ...(result.ok ? {} : { conflicts: result.conflicts.map(c => c.code) }) }]
    }))
    for (const [pid, entry] of Object.entries(bindings)) {
      if (Object.hasOwn(projects, pid)) continue
      const suite = entry.suiteId ?? entry.testSuiteId ?? (typeof entry.testSuite === 'string' ? entry.testSuite : entry.testSuite?.suiteId)
      const syntheticFixture = (entry.allowSyntheticFixtureTests ?? serverPolicy.allowSyntheticFixtureTests) === true
      const affected = suite ? Object.hasOwn(suiteChanges, suite) : Object.keys(suiteChanges).length > 0
      if (syntheticFixture && affected && Object.keys(answers.testSuites ?? {}).length) humanOnly('testSuites', 'configure --add-suite after reviewing the legacy execution settings')
      projects[pid] = { managed: false, affected, testSuites: suite ? [suite] : [], syntheticFixture, reviewer: entry.reviewerModel ?? serverPolicy.reviewerModel ?? null }
    }
    const suiteCommands = Object.fromEntries(Object.entries(profile.testSuites).map(([sid, suite]) => [sid, [suite.command, ...suite.args].join(' ')]))
    const summary = { projectId: id, mode, method, repo: bound.repo, baseSha: bound.sha, trustedTestCommands: suiteCommands, suiteChanges, projects,
      syntheticFixture: projects[id].syntheticFixture, reviewer: projects[id].reviewer, modelCatalog: catalog,
      ...(t3Executable ? { t3Executable } : {}), effective: eff.ok ? eff.effective : null, provenance: eff.provenance, warnings: eff.warnings, conflicts: eff.ok ? [] : eff.conflicts }
    steps.push({ step: 8, name: 'summary', result: summary })
    if (!eff.ok) throw new CliCommandError('POLICY_CONFLICT', `Effective policy has ${eff.conflicts.length} conflict(s); nothing was saved`, { conflicts: eff.conflicts, provenance: eff.provenance })
    P.say('Step 8/8 · Summary\nReview permissions, trusted commands, models and limits. Confirm to save and verify the installation.\n' + JSON.stringify(summary, null, 2))
    const confirmed = ctx.flag('yes') || await P.yes('Save this configuration?', false)
    if (!confirmed) {
      dropTutorial()
      const why = tty ? 'Canceled at summary' : 'Not confirmed: review the summary above and rerun with --yes to save'
      if (ctx.json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command: 'setup', code: 'SETUP_CANCELED', error: `${why}; nothing was written`, summary, steps })) + '\n')
      else process.stderr.write(`${tty ? '' : 'Step 8/8 · Summary\n' + JSON.stringify(redactStructured(summary), null, 2) + '\n'}${why}; nothing was written.\n`)
      return 3
    }

    // Save: install (content-addressed) → isolated T3 home (only if new) → profile → server policy.
    const pin = project.team ? path.join(paths.teamDir, id.replace(/:/g, '_'), project.team.rulesHash + '.json') : undefined
    let doc: ReturnType<typeof runDoctor>
    let demoCheck: ReturnType<typeof runIsolatedDemoCheck>
    let install!: SetupInstall & { t3ProfileCreated?: boolean }
    restrictDir(paths.root)
    await withProfileLockAsync(root, async () => {
    if (profileDigest(paths.profileFile) !== originalProfile) throw new CliCommandError('PROFILE_CHANGED', 'Profile changed during setup; retry the command')
    const restore = checkpointInstall(paths, pin)
    try {
      restrictDir(paths.stateDir)
      const t3 = ensureT3Home(paths.t3Home)
      install = await installInto(ctx, profile, { paths }, repoRoot, { defer: true })
      // The summary already validated the new version. Stop before a policy write can fail with ACTIVE_RUNS.
      if (install.deferred && team && !flowVersionSatisfies(installedFlowVersion(repoRoot, profile), team.flowVersion)) deferredVersionError(install, 'setup')
      install.t3ProfileCreated = t3.created
      if (team) pinTeamRules(paths.teamDir, id, team)
      profile.projects[id] = project
      profile.modelCatalog = catalog
      if (t3Executable) profile.t3 = { executable: t3Executable }
      if (method === 'tutorial') profile.authorPolicy ??= { authorId: 'e2e-fixture-author', authorModelFamily: 'e2e-fixture-model' }
      writeServerPolicy({ root, profile, paths }, repoRoot, { dryRun: true })
      if (process.env.T3_FLOW_TEST_FAIL_SETUP === 'before-profile') throw new Error('simulated failure before profile save')
      saveProfile(root, profile)
      if (process.env.T3_FLOW_TEST_FAIL_SETUP === 'after-profile') throw new Error('simulated failure after profile save')
      writeServerPolicy({ root, profile, paths }, repoRoot, setupPolicyOptions(ctx, install, !!existing && Object.keys(existing.projects).length > 0))
      if (process.env.T3_FLOW_TEST_FAIL_SETUP === 'after-policy') throw new Error('simulated failure after policy save')
      doc = runDoctor({ root, repoRoot, projectFilter: id })
      checkSetup(doc, 'setup', install)
      demoCheck = runIsolatedDemoCheck(ctx, mode)
    } catch (e) {
      restore()
      if (e instanceof CliCommandError || e instanceof TeamRulesError) throw e
      throw new CliCommandError('SETUP_FAILED', `Setup failed and was rolled back: ${e instanceof Error ? e.message : String(e)}`, { fix: 'Fix the cause and rerun setup; the previous profile is intact' })
    }
    })
    const flow: Flow = { root, profile, paths }
    const effAfter = effectiveFor(flow, id, repoRoot)
    const data = {
      profileRoot: root, projectId: id, mode, method, summary, installationId: profile.installationId, flowVersion, demoCheck,
      effective: effAfter.ok ? effAfter.effective : null, provenance: effAfter.provenance, warnings: effAfter.warnings, install,
      selfCheck: { ok: doc.ok, environmentReady: doc.environmentReady, failed: doc.checks.filter(c => c.status === 'fail').map(c => ({ id: c.id, message: c.message, fix: c.fix })) },
      steps: steps.map(s => ({ step: s.step, name: s.name })),
      serverEnv: serverEnvScript(flow),
      next: method === 'tutorial' ? [`node cli/main.ts start --project ${id} --tutorial`] : [`node cli/main.ts start --project ${id} --issue <card.json>`],
    }
    const code = ctx.report(redactStructured(data), () => [
      `Saved ${mode === 'team' ? 'Team' : 'Solo'} project ${id} in ${root}`,
      `  Flow ${flowVersion}; installation ${profile.installationId}`,
      renderChecks(doc.checks.filter(c => c.status !== 'ok' || c.project)),
      ...(demoCheck ? [demoLine(demoCheck)] : []),
      '', `Next: ${data.next[0]}`,
    ].join('\n'))
    return doc.ok ? code : 1
  } catch (e) { dropTutorial(); throw e } finally { P.close() }
}

// Trusted test runner arguments: node's own --test flags and repository-relative test files only.
// Anything that evaluates code or loads modules from elsewhere (-e, --import, --require, --loader, ...) is refused.
const SAFE_NODE_TEST_FLAG = /^--test(?:-reporter=(?:tap|spec|dot|junit|lcov)|-(?:name-pattern|skip-pattern|concurrency|timeout)=[A-Za-z0-9 ._:,/@+-]{1,200}|-(?:only|force-exit))?$/
function validateSuite(id: string, def: unknown): Profile['testSuites'][string] {
  const d = def as Record<string, any>
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id) || !d || typeof d.command !== 'string' || !Array.isArray(d.args) || d.args.some((a: unknown) => typeof a !== 'string') ||
      typeof d.entrypoint !== 'string' || !Number.isSafeInteger(d.timeoutMs) || !Number.isSafeInteger(d.maxOutputBytes) || !Array.isArray(d.requiredTests) || !d.requiredTests.length)
    throw new CliCommandError('SUITE_INVALID', `Test suite ${id}: needs command, args[], entrypoint, timeoutMs, maxOutputBytes, requiredTests[]`)
  if (d.command !== 'node') throw new CliCommandError('SUITE_INVALID', `Test suite ${id}: only the trusted "node" runner is supported in v1`)
  for (const arg of d.args as string[]) {
    if (arg.startsWith('-')) { if (!SAFE_NODE_TEST_FLAG.test(arg)) throw new CliCommandError('SUITE_INVALID', `Test suite ${id}: argument ${JSON.stringify(arg.slice(0, 40))} is not an allowed node --test flag`, { fix: 'Use --test, --test-reporter=..., --test-name-pattern=... and repository-relative test files only' }) }
    else if (!/\.(?:[cm]?[jt]s)$/.test(arg) || (() => { try { normalizeRepoPath(arg); return false } catch { return true } })()) throw new CliCommandError('SUITE_INVALID', `Test suite ${id}: ${JSON.stringify(arg.slice(0, 80))} must be a repository-relative .js/.ts test file`)
  }
  if (!d.args.includes('--test') || d.entrypoint.startsWith('-') || !(d.args as string[]).includes(d.entrypoint)) throw new CliCommandError('SUITE_INVALID', `Test suite ${id}: --test and the entrypoint test file are required in args`)
  if (d.requiredTests.some((t: unknown) => typeof t !== 'string' || !t.trim() || t.length > 300)) throw new CliCommandError('SUITE_INVALID', `Test suite ${id}: requiredTests must be non-empty test names`)
  return { command: d.command, args: d.args, entrypoint: d.entrypoint, timeoutMs: d.timeoutMs, maxOutputBytes: d.maxOutputBytes, requiredTests: d.requiredTests }
}
export { validateSuite }
