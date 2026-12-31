// cli/manage.ts — v1.1 `projects`, `configure` and `models`.
// Every change is shown (before → after effective policy) and saved only with --yes; the previous
// profile is kept for `configure --rollback`. Team → Solo is never automatic: it needs --mode solo --yes.
import * as fs from 'node:fs'
import { createHash } from 'node:crypto'
import * as path from 'node:path'
import type { CliContext } from './main.ts'
import { CliCommandError } from './errors.ts'
import { openFlow, effectiveFor, writeServerPolicy, activeWork, profileRootFrom, projectActiveRuns, assertWorkIntegrity, installedFlowVersion } from './flow-context.ts'
import type { Flow } from './flow-context.ts'
import { setup, validateSuite } from './setup.ts'
import { atomicReplace, validateProfile, saveProfile, profilePaths, checkpointProfile, isPinnedTutorial, ProfileError, withProfileLock, profileLockHeld, readSafeRegularFile, verifyRecoveryIdentity } from '../engine/profile.ts'
import { computeEffectivePolicy } from '../engine/team-policy.ts'
import type { LocalProject } from '../engine/team-policy.ts'
import { readTeamRulesAtSha, pinTeamRules, loadPinnedRules, TeamRulesError } from '../engine/team-rules.ts'
import { ROLES } from '../shared/team-schema.ts'
import { installedMetadata } from './install.ts'
import { redactStructured } from '../engine/sanitize.ts'
import { bindRepository, parseList, parseModelSpec, parseEscalationModeSpec, parseEscalationTriggersSpec, validateRepoPaths } from './project-builder.ts'

function diffObjects(a: unknown, b: unknown, prefix = ''): string[] {
  if (JSON.stringify(a) === JSON.stringify(b)) return []
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const keys = [...new Set([...Object.keys(a as object), ...Object.keys(b as object)])].sort()
    return keys.flatMap(k => diffObjects((a as any)[k], (b as any)[k], prefix ? `${prefix}.${k}` : k))
  }
  return [`${prefix}: ${JSON.stringify(a)} → ${JSON.stringify(b)}`]
}

/** Human view of the effective policy and where each value came from (no secrets: paths, ids and numbers only). */
function renderEffective(extra: Record<string, unknown>): string[] {
  const eff = (extra.after ?? extra.effective) as Record<string, unknown> | undefined
  const prov = (extra.provenance ?? {}) as Record<string, string>
  if (!eff) return []
  const show = (v: unknown) => typeof v === 'string' ? v : JSON.stringify(v)
  return ['Effective policy (value · source):', ...Object.entries(eff).filter(([k]) => k !== 'targetRepo').map(([k, v]) => `  ${k}: ${show(v)}${prov[k] ? `  · ${prov[k]}` : ''}`)]
}

function saveChanges<T>(flow: Flow, fn: () => T, extra: string[] = []): T {
  try {
    const restore = checkpointProfile(flow.paths, extra)
    try { return fn() } catch (e) { restore(); throw e }
  } catch (e) {
    if (e instanceof ProfileError || e instanceof TeamRulesError) throw new CliCommandError(e.code, e.message, { fix: e.fix })
    if (e instanceof CliCommandError) throw e
    throw new CliCommandError('CONFIGURE_FAILED', `Could not change configuration: ${e instanceof Error ? e.message : String(e)}`, { fix: 'Check profile files and permissions, then rerun the command' })
  }
}

// Replay only configuration inputs through their normal validators. Never persist the whole
// profile, arbitrary CLI flags, a pin destination, or authority such as --force / --yes.
const inputs = {
  configure: ['project', 'sha', 'allowed-paths', 'blocked-paths', 'snapshot-paths', 'actions', 'tests', 'exec-modes',
    'model', 'model-fallback', 'model-escalation', 'escalation-mode', 'escalation-triggers', 'unset-model',
    'independent-review', 'distinct-family', 'max-calls', 'max-duration-ms', 'max-concurrency', 'approval-ttl-sec', 'max-cost-usd', 'mode'],
  remove: ['project'], 'accept-rules': ['project', 'sha'], models: ['add', 'remove'],
}
type Pending = {
  schemaVersion: 1; stagedAt: string; installationId: string; expectedProfileHash: string; resultHash: string
  operation: keyof typeof inputs; values: Record<string, string>; suite: { id: string } & Flow['profile']['testSuites'][string] | null
}
type ChangeContext = CliContext & { pending?: Pending }
const pendingPath = (flow: Flow) => path.join(flow.root, 'PENDING_CONFIGURE.json')
const digest = (data: string | Buffer) => createHash('sha256').update(data).digest('hex')
function conflict(): never {
  throw new CliCommandError('PENDING_CONFLICT', 'Pending configuration is invalid or the profile has changed', { fix: 'Review the current profile and stage the change again' })
}
function profileHash(flow: Flow) {
  const raw = fs.readFileSync(flow.paths.profileFile)
  if (JSON.stringify(JSON.parse(raw.toString())) !== JSON.stringify(flow.profile)) conflict()
  return digest(raw)
}
const PENDING_KEYS = ['expectedProfileHash', 'installationId', 'operation', 'resultHash', 'schemaVersion', 'stagedAt', 'suite', 'values']
const PENDING_MAX_BYTES = 256 * 1024
/** The staged request, read without following links and capped in size. null = none staged; anything unsafe or malformed conflicts. */
function readPending(flow: Flow): Pending | null {
  let raw: Buffer | null
  try { raw = readSafeRegularFile(pendingPath(flow), { root: flow.root, maxBytes: PENDING_MAX_BYTES }) } catch (e) { if (e instanceof ProfileError) conflict(); throw e }
  if (!raw) return null
  let p: unknown
  try { p = JSON.parse(raw.toString('utf8')) } catch { conflict() }
  if (!p || typeof p !== 'object' || Array.isArray(p)) conflict()
  return p as Pending
}
/** Every profile/policy mutation (stage, commit, rollback, apply) must run inside the profile lock. */
function requireLock(flow: Flow) {
  if (!profileLockHeld(flow.root)) throw new CliCommandError('PROFILE_LOCK_REQUIRED', 'Internal error: profile change attempted outside the profile lock')
}
/** Runs a mutation under the profile lock with a freshly loaded flow; read-only runs (live=false) take no lock. */
function locked<T>(ctx: CliContext, live: boolean, fn: (flow: Flow) => T, open: () => Flow = () => openFlow(ctx)): T {
  const root = profileRootFrom(ctx)
  if (!live || !fs.existsSync(path.join(root, 'profile.json'))) return fn(open())
  try { return withProfileLock(root, () => fn(open())) } catch (e) {
    if (e instanceof ProfileError) throw new CliCommandError(e.code, e.message, { fix: e.fix })
    throw e
  }
}
const isLive = (ctx: CliContext) => ctx.flag('yes') && !ctx.flag('dry-run')

function stage(ctx: CliContext, flow: Flow, next: Flow['profile']) {
  requireLock(flow)
  const operation = (ctx.command === 'projects' ? ctx.args.positionals[0] : ctx.command) as Pending['operation']
  const values = Object.fromEntries(inputs[operation].filter(k => ctx.has(k)).map(k => [k, ctx.value(k)]))
  const project = next.projects[values.project]
  if (Object.hasOwn(values, 'sha') && project) values.sha = project.baseSha
  const suiteId = Object.keys(next.testSuites).find(id => JSON.stringify(next.testSuites[id]) !== JSON.stringify(flow.profile.testSuites[id]))
  const pending: Pending = {
    schemaVersion: 1, installationId: flow.profile.installationId, expectedProfileHash: profileHash(flow),
    stagedAt: operation === 'accept-rules' ? project.team!.acceptedAt : new Date().toISOString(),
    resultHash: digest(JSON.stringify(validateProfile(next))), operation, values,
    suite: suiteId ? { id: suiteId, ...next.testSuites[suiteId] } : null,
  }
  if (JSON.stringify(redactStructured(pending)) !== JSON.stringify(pending))
    throw new CliCommandError('PENDING_UNSAFE', 'Cannot stage sensitive configuration values')
  const serialized = JSON.stringify(pending, null, 2) + '\n'
  if (Buffer.byteLength(serialized, 'utf8') > PENDING_MAX_BYTES) throw new CliCommandError('PENDING_TOO_LARGE', 'Pending configuration exceeds the 256 KiB limit')
  atomicReplace(pendingPath(flow), serialized, false, { root: flow.root })
}

function applyPending(ctx: CliContext, flow: Flow) {
  const p = readPending(flow)
  if (!p) throw new CliCommandError('NO_PENDING', 'No pending configuration')
  const keys = Object.keys(p).sort()
  if (p.schemaVersion !== 1 || keys.length !== PENDING_KEYS.length || keys.some((k, i) => k !== PENDING_KEYS[i]) ||
      p.installationId !== flow.profile.installationId || p.expectedProfileHash !== profileHash(flow) ||
      typeof p.stagedAt !== 'string' || !Number.isFinite(Date.parse(p.stagedAt)) || typeof p.resultHash !== 'string' || !/^[a-f0-9]{64}$/.test(p.resultHash) ||
      typeof p.operation !== 'string' || !Object.hasOwn(inputs, p.operation) || !p.values || typeof p.values !== 'object' || Array.isArray(p.values) ||
      Object.entries(p.values).some(([k, v]) => !inputs[p.operation].includes(k) || typeof v !== 'string') ||
      (p.suite !== null && (p.operation !== 'configure' || typeof p.suite?.id !== 'string' ||
        JSON.stringify(p.suite) !== JSON.stringify({ id: p.suite.id, ...validateSuite(p.suite.id, p.suite) })))) conflict()
  const replay: ChangeContext = { ...ctx, pending: p, args: { ...ctx.args, positionals: [p.operation] },
    flag: k => ['yes', 'dry-run', 'force', 'no-active-t3-runs'].includes(k) && ctx.flag(k),
    has: k => Object.hasOwn(p.values, k),
    value: k => k === 'profile' ? flow.root : p.values[k] ?? '',
  }
  if (p.operation === 'configure') return configureChanges(replay, flow)
  return p.operation === 'models' ? modelsChange(replay, flow) : projectsChange(replay, flow)
}

function checkWork(ctx: CliContext, flow: Flow, canDefer: boolean) {
  const active = activeWork(flow, { probeT3: true })
  // An unverifiable run journal may hide active runs: refuse even with --force, --defer or --no-active-t3-runs.
  assertWorkIntegrity(active)
  const unknown = active.t3 === 'unknown' && !ctx.flag('no-active-t3-runs')
  const blocked = !ctx.flag('force') && (active.total > 0 || unknown)
  const fix = (active.total ? 'Finish active work' : 'Start T3 or confirm no T3 runs are active with --no-active-t3-runs') +
    (canDefer ? ', use --defer to stage the change' : '') + ', or use --force after checking the policy is safe to change'
  if (blocked && !(canDefer && ctx.flag('defer')))
    throw new CliCommandError('ACTIVE_RUNS', `Configuration change refused: ${active.details.join('; ')}`, { fix, t3Runs: active.t3 })
  return { active, blocked }
}

// Project removal also protects waiting-owner runs, even when ordinary policy changes are forced.
function guardProjectRemoval(flow: Flow, next: Flow['profile'], corrupt = false) {
  const removed = (id: string) => !Object.hasOwn(next.projects, id) && (corrupt || Object.hasOwn(flow.profile.projects, id))
  if ((corrupt || Object.keys(flow.profile.projects).some(removed)) && projectActiveRuns(flow, removed))
    throw new CliCommandError('ACTIVE_RUNS', 'Cannot remove a project with active runs')
}

function commit(ctx: ChangeContext, flow: Flow, next: Flow['profile'], changes: string[], extra: Record<string, unknown> = {}, pin?: { file: string; save: () => void }): number {
  const pending = ctx.pending
  if (pending && (!changes.length || digest(JSON.stringify(next)) !== pending.resultHash || profileHash(flow) !== pending.expectedProfileHash)) conflict()
  if (!changes.length) return ctx.report(redactStructured({ changed: false, ...extra }), () => ['No changes.', ...renderEffective(extra)].join('\n'))
  if (!ctx.flag('yes') || ctx.flag('dry-run')) {
    const fix = pending ? `Review the staged ${pending.operation} (staged ${pending.stagedAt}) and apply it with: node cli/main.ts configure --apply-pending --yes` : 'Review the changes and rerun with --yes to save'
    const data = { changed: false, dryRun: true, changes, ...(pending ? { operation: pending.operation, stagedAt: pending.stagedAt } : {}), ...extra, fix }
    return ctx.report(redactStructured(data), () => [pending ? `Staged ${pending.operation} from ${pending.stagedAt} (not applied):` : 'Pending changes (not saved):', ...changes.map(c => '  ' + c), pending ? 'Apply with: configure --apply-pending --yes.' : 'Rerun with --yes to save.'].join('\n'))
  }
  requireLock(flow)
  const force = ctx.flag('force')
  // Under the lock: the staged request must still be the one that was validated, and the profile must still match.
  const samePending = () => { const cur = readPending(flow); if (!cur) throw new CliCommandError('NO_PENDING', 'No pending configuration'); if (JSON.stringify(cur) !== JSON.stringify(pending)) conflict() }
  if (pending) samePending()
  const { active, blocked } = checkWork(ctx, flow, !pending)
  if (blocked) {
    stage(ctx, flow, next)
    const fix = 'After work finishes, run configure --apply-pending --yes' +
      (active.t3 === 'unknown' ? ' (if T3 remains unreachable, confirm no T3 runs are active with --no-active-t3-runs)' : '')
    return ctx.report({ changed: false, deferred: true, pendingFile: pendingPath(flow), changes, t3Runs: active.t3, fix }, () => `Configuration staged. ${fix}`)
  }
  guardProjectRemoval(flow, next)
  const policy = saveChanges(flow, () => {
    if (pending && profileHash(flow) !== pending.expectedProfileHash) conflict()
    pin?.save()
    const nextFlow: Flow = { root: flow.root, profile: next, paths: profilePaths(flow.root, next) }
    writeServerPolicy(nextFlow, ctx.repoRoot, { dryRun: true })
    saveProfile(flow.root, next)
    const w = writeServerPolicy(nextFlow, ctx.repoRoot, { force })
    if (pending) {
      // A new deferral may have replaced this request while T3 was being polled.
      samePending()
      fs.unlinkSync(pendingPath(flow))
    }
    return { changed: w.changed, conflicts: w.conflicts, ...(active.t3 === 'unknown' ? { warning: 'T3 run state unknown (server not reachable); runs read the new policy at their next step' } : {}) }
  }, pin ? [pin.file] : [])
  return ctx.report(redactStructured({ changed: true, ...(pending ? { appliedPending: true } : {}), changes, policy, rollback: 'node cli/main.ts configure --rollback --yes', ...extra }), () => ['Saved:', ...changes.map(c => '  ' + c), 'Undo: node cli/main.ts configure --rollback --yes'].join('\n'))
}

export async function projects(ctx: ChangeContext): Promise<number> {
  const sub = ctx.args.positionals[0] ?? 'list'
  if (sub === 'add') return setup(ctx)
  return locked(ctx, isLive(ctx) && (sub === 'remove' || sub === 'accept-rules'), flow => projectsChange(ctx, flow))
}

function projectsChange(ctx: ChangeContext, flow: Flow): number {
  const sub = ctx.args.positionals[0] ?? 'list'
  if (sub === 'list') {
    const list = Object.values(flow.profile.projects).map(p => {
      const eff = effectiveFor(flow, p.projectId, ctx.repoRoot)
      return { projectId: p.projectId, mode: p.mode, repo: p.targetRepo, baseSha: p.baseSha, teamRulesHash: p.team?.rulesHash ?? null, policyOk: eff.ok, conflicts: eff.ok ? [] : eff.conflicts.map(c => c.code) }
    })
    return ctx.report({ projects: list }, () => list.length ? list.map(p => `${p.projectId}  ${p.mode.padEnd(4)}  ${p.baseSha.slice(0, 12)}  ${p.policyOk ? 'ok' : 'CONFLICT ' + p.conflicts.join(',')}  ${p.repo}`).join('\n') : 'No projects. Add one: node cli/main.ts projects add --repo <path>')
  }
  const id = ctx.value('project', { required: true })
  const current = flow.profile.projects[id]
  if (!current) throw new CliCommandError('PROJECT_UNKNOWN', `Project ${id} is not registered`)
  if (sub === 'remove') {
    const next = structuredClone(flow.profile); delete next.projects[id]
    return commit(ctx, flow, next, [`remove project ${id} (${current.mode}); its journal history is kept`])
  }
  if (sub === 'accept-rules') {
    const bound = ctx.has('sha') ? bindRepository(current.targetRepo, ctx.value('sha')) : { repo: current.targetRepo, sha: current.baseSha }
    const at = readTeamRulesAtSha(bound.repo, bound.sha)
    if (!at.present) throw new CliCommandError('TEAM_RULES_MISSING_AT_SHA', `.orchestration/team.json is absent at ${bound.sha.slice(0, 12)}`)
    const oldDecl = current.team ? (() => { try { return loadPinnedRules(flow.paths.teamDir, id, current.team!.rulesHash) } catch { return null } })() : null
    const ruleChanges = oldDecl ? diffObjects(oldDecl, at.decl).map(c => `rules.${c}`) : ['rules: (none pinned) → ' + at.hash.slice(0, 12)]
    const next = structuredClone(flow.profile)
    next.projects[id] = { ...current, mode: 'team', baseSha: bound.sha, team: { rulesHash: at.hash, acceptedAt: ctx.pending?.stagedAt ?? new Date().toISOString(), acceptedFromSha: bound.sha, flowVersion: at.decl.flowVersion } }
    const eff = computeEffectivePolicy(next.projects[id], { installedFlowVersion: installedFlowVersion(ctx.repoRoot, flow.profile), team: at.decl, definedSuites: Object.keys(next.testSuites), modelCatalog: next.modelCatalog })
    if (!eff.ok) throw new CliCommandError('POLICY_CONFLICT', 'The new team rules conflict with the local profile; nothing was pinned', { conflicts: eff.conflicts })
    const changes = [...(current.mode !== 'team' ? [`mode: ${current.mode} → team`] : []), ...(bound.sha !== current.baseSha ? [`baseSha: ${current.baseSha.slice(0, 12)} → ${bound.sha.slice(0, 12)}`] : []), ...(at.hash !== current.team?.rulesHash ? ruleChanges : [])]
    if (!oldDecl && current.team?.rulesHash === at.hash) changes.push(`repair missing pin for ${id}: ${at.hash} at ${bound.sha}`)
    if (bound.sha !== current.baseSha) next.projects[id].syntheticFixture = false
    const file = path.join(flow.paths.teamDir, id.replace(/:/g, '_'), at.hash + '.json')
    return commit(ctx, flow, next, changes, { rulesHash: at.hash, effective: eff.effective, provenance: eff.provenance },
      { file, save: () => pinTeamRules(flow.paths.teamDir, id, at.decl) })
  }
  throw new CliCommandError('USAGE', 'projects [list | add | remove --project <id> | accept-rules --project <id> [--sha <commit>]]')
}

const onOff = (v: string, name: string): boolean => { if (v === 'on') return true; if (v === 'off') return false; throw new CliCommandError('USAGE', `${name} expects on|off`) }

function backupFlow(root: string): Flow {
  const bytes = readSafeRegularFile(profilePaths(root).backupFile, { root, maxBytes: 16 * 1024 * 1024 })
  if (!bytes) throw new CliCommandError('NO_BACKUP', 'No previous profile to restore')
  let parsed: unknown
  try { parsed = JSON.parse(bytes.toString('utf8')) }
  catch { throw new CliCommandError('PROFILE_INVALID', 'profile.json.bak is not valid JSON') }
  const profile = validateProfile(parsed)
  return { root, profile, paths: profilePaths(root, profile) }
}

export async function configure(ctx: CliContext): Promise<number> {
  if (ctx.flag('apply-pending')) {
    if (ctx.flag('apply') || ctx.flag('rollback')) throw new CliCommandError('USAGE', 'Choose only one configure operation')
    const open = (): Flow => {
      try { return openFlow(ctx) } catch (e) {
        if (e instanceof CliCommandError && e.code.startsWith('PROFILE_') && fs.existsSync(path.join(profileRootFrom(ctx), 'PENDING_CONFIGURE.json'))) conflict()
        throw e
      }
    }
    return locked(ctx, isLive(ctx), flow => applyPending(ctx, flow), open)
  }
  if (ctx.flag('rollback')) {
    const root = profileRootFrom(ctx)
    if (!isLive(ctx)) return ctx.report({ changed: false, dryRun: true, fix: 'Rerun with --yes to restore profile.json.bak' }, () => 'Would restore the previous profile (profile.json.bak). Rerun with --yes.')
    let corrupt: Buffer | null = null
    const open = () => {
      try { return openFlow(ctx) } catch (e) {
        if (!(e instanceof CliCommandError && e.code === 'PROFILE_INVALID')) throw e
        const backup = backupFlow(root)
        corrupt = readSafeRegularFile(backup.paths.profileFile, { root, maxBytes: 16 * 1024 * 1024 })
        if (!corrupt) throw new CliCommandError('PROFILE_CHANGED', 'Profile disappeared during recovery')
        verifyRecoveryIdentity(root, backup.profile, corrupt)
        return backup
      }
    }
    return locked(ctx, true, flowBefore => {
      checkWork(ctx, flowBefore, false)
      const corruptFile = flowBefore.paths.profileFile + '.corrupt'
      const { prev, w } = saveChanges(flowBefore, () => {
        const flow = corrupt ? flowBefore : backupFlow(root)
        const prev = flow.profile
        if (!corrupt && (prev.installationId !== flowBefore.profile.installationId || path.relative(flow.paths.stateDir, flowBefore.paths.stateDir) !== '' ||
            path.relative(flow.paths.installRoot, flowBefore.paths.installRoot) !== '' || path.relative(flow.paths.t3Home, flowBefore.paths.t3Home) !== '' ||
            (prev.paths.profileRoot !== undefined && path.relative(prev.paths.profileRoot, root) !== '')))
          throw new CliCommandError('PROFILE_MISMATCH', 'The backup belongs to another state or installation', { fix: 'Restore a matching profile backup' })
        guardProjectRemoval(flowBefore, prev, !!corrupt)
        const live = installedMetadata(flow.paths)
        const current = flowBefore.profile.flow
        if (live) prev.flow = !corrupt && current.bundleId === live.bundleId && current.version === live.version ? current : live
        if (corrupt) {
          const bytes = readSafeRegularFile(flow.paths.profileFile, { root, maxBytes: 16 * 1024 * 1024 })
          if (!bytes?.equals(corrupt)) throw new CliCommandError('PROFILE_CHANGED', 'Profile changed during recovery')
          atomicReplace(corruptFile, bytes, false, { root })
        }
        atomicReplace(flow.paths.profileFile, JSON.stringify(prev, null, 2) + '\n', !corrupt, { root })
        const w = writeServerPolicy(flow, ctx.repoRoot, { force: ctx.flag('force') })
        try { fs.unlinkSync(pendingPath(flowBefore)) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
        return { prev, w }
      }, [pendingPath(flowBefore), ...(corrupt ? [corruptFile] : [])])
      return ctx.report({ restored: true, projects: Object.fromEntries(Object.entries(prev.projects).map(([k, v]) => [k, v.mode])), policyChanged: w.changed }, () => 'Previous profile restored and server policy regenerated.')
    }, open)
  }
  if (ctx.flag('apply')) {
    const dry = ctx.flag('dry-run')
    return locked(ctx, !dry, flow => {
      // Regenerating the server policy is a policy change: same T3 probe and active-work checks as any other.
      if (!dry) checkWork(ctx, flow, false)
      const w = writeServerPolicy(flow, ctx.repoRoot, { dryRun: dry, force: ctx.flag('force') })
      return ctx.report({ policyFile: w.file, changed: w.changed, policyHash: w.policyHash, conflicts: w.conflicts }, () => `Server policy ${w.changed ? (dry ? 'would change' : 'regenerated') : 'unchanged'}: ${w.file}`)
    })
  }
  return locked(ctx, isLive(ctx), flow => configureChanges(ctx, flow))
}

function configureChanges(ctx: ChangeContext, flow: Flow) {
  const next = structuredClone(flow.profile)
  const changes: string[] = []
  if (ctx.pending?.suite || ctx.has('add-suite')) {
    const def = ctx.pending?.suite ?? JSON.parse(fs.readFileSync(path.resolve(ctx.value('add-suite')), 'utf8'))
    const id = String(def.id ?? '')
    const { id: _i, ...rest } = def
    next.testSuites[id] = validateSuite(id, rest)
    changes.push(...diffObjects(flow.profile.testSuites[id] ?? null, next.testSuites[id], `testSuites.${id}`))
    if (changes.length) for (const pr of Object.values(next.projects)) {
      const result = effectiveFor({ ...flow, profile: next }, pr.projectId, ctx.repoRoot)
      if ((result.ok ? result.effective.requiredTestSuites : pr.testSuites).includes(id))
        changes.push(`suite ${id} affects ${pr.projectId}: syntheticFixture=${isPinnedTutorial(pr, flow.root)}, reviewer=${pr.models.reviewer?.model ?? 'none'}`)
    }
  }
  const id = ctx.value('project')
  const modelFlags = ['model-fallback', 'model-escalation', 'escalation-mode', 'escalation-triggers'] as const
  if (!id && modelFlags.some(flag => ctx.has(flag))) throw new CliCommandError('USAGE_MODEL', 'Model configuration requires --project')
  if (id) {
    const cur = flow.profile.projects[id]
    if (!cur) throw new CliCommandError('PROJECT_UNKNOWN', `Project ${id} is not registered`)
    const p: LocalProject = structuredClone(cur)
    if (ctx.has('sha')) {
      p.baseSha = bindRepository(p.targetRepo, ctx.value('sha')).sha
      if (p.baseSha !== cur.baseSha) p.syntheticFixture = false
    }
    if (ctx.has('allowed-paths')) p.allowedPaths = validateRepoPaths(parseList(ctx.value('allowed-paths'), []), 'allowedPaths')
    if (ctx.has('blocked-paths')) p.blockedPaths = validateRepoPaths(parseList(ctx.value('blocked-paths'), []), 'blockedPaths')
    if (ctx.has('snapshot-paths')) p.snapshotPaths = validateRepoPaths(parseList(ctx.value('snapshot-paths'), []), 'snapshotPaths')
    if (ctx.has('actions')) p.allowedActions = parseList(ctx.value('actions'), [])
    if (ctx.has('tests')) p.testSuites = parseList(ctx.value('tests'), [])
    if (ctx.has('exec-modes')) p.executionModes = parseList(ctx.value('exec-modes'), []) as LocalProject['executionModes']
    if (ctx.has('model')) for (const spec of ctx.value('model').split(',')) { const [r, m] = parseModelSpec(spec.trim()); p.models[r] = { ...p.models[r], ...m } }
    for (const flag of modelFlags) {
      if (!ctx.has(flag)) continue
      for (const raw of ctx.value(flag).split(',')) {
        const spec = raw.trim()
        const [role, value] = flag === 'escalation-mode' ? parseEscalationModeSpec(spec)
          : flag === 'escalation-triggers' ? parseEscalationTriggersSpec(spec) : parseModelSpec(spec)
        const choice = p.models[role]
        if (!choice) throw new CliCommandError('USAGE_MODEL', `Assign --model ${role}=<model>:<family> first`)
        if (typeof value === 'string') choice.escalationMode = value
        else if (Array.isArray(value)) choice.escalationTriggers = value
        else {
          choice[flag === 'model-fallback' ? 'fallback' : 'escalation'] = value
          if (!next.modelCatalog.includes(value.model)) {
            next.modelCatalog.push(value.model)
            changes.push(`modelCatalog: + ${value.model}`)
          }
        }
      }
    }
    if (ctx.has('unset-model')) for (const r of ctx.value('unset-model').split(',')) delete p.models[r.trim() as keyof LocalProject['models']]
    if (ctx.has('independent-review')) p.review.independent = onOff(ctx.value('independent-review'), '--independent-review')
    if (ctx.has('distinct-family')) p.review.distinctModelFamily = onOff(ctx.value('distinct-family'), '--distinct-family')
    for (const [flag, key] of [['max-calls', 'maxCalls'], ['max-duration-ms', 'maxDurationMs'], ['max-concurrency', 'maxConcurrency'], ['approval-ttl-sec', 'approvalTtlSec'], ['max-cost-usd', 'maxCostUsd']] as const) if (ctx.has(flag)) (p.limits as any)[key] = Number(ctx.value(flag))
    if (ctx.has('mode')) {
      const m = ctx.value('mode')
      if (m === 'solo') { delete p.team; p.mode = 'solo' }
      else if (m === 'team') throw new CliCommandError('USAGE', 'Switch to Team with: node cli/main.ts projects accept-rules --project <id> (pins the rules at the commit)')
      else throw new CliCommandError('USAGE', '--mode must be solo or team')
    }
    next.projects[id] = p
    const before = effectiveFor(flow, id, ctx.repoRoot)
    const after = effectiveFor({ ...flow, profile: next }, id, ctx.repoRoot)
    if (!after.ok) throw new CliCommandError('POLICY_CONFLICT', 'The change would create a policy conflict; nothing was saved', { conflicts: after.conflicts })
    changes.push(...diffObjects(cur, p, `projects.${id}`))
    return commit(ctx, flow, next, changes, { before: before.ok ? { ...before.effective, syntheticFixture: isPinnedTutorial(cur, flow.root) } : null,
      after: { ...after.effective, syntheticFixture: isPinnedTutorial(p, flow.root) }, provenance: after.provenance })
  }
  return commit(ctx, flow, next, changes)
}

export async function models(ctx: CliContext): Promise<number> {
  return locked(ctx, isLive(ctx), flow => modelsChange(ctx, flow))
}

function modelsChange(ctx: CliContext, flow: Flow): number {
  const next = structuredClone(flow.profile)
  const changes: string[] = []
  if (ctx.has('add')) for (const m of ctx.value('add').split(',').map(s => s.trim()).filter(Boolean)) if (!next.modelCatalog.includes(m)) { next.modelCatalog.push(m); changes.push(`modelCatalog: + ${m}`) }
  if (ctx.has('remove')) for (const m of ctx.value('remove').split(',').map(s => s.trim())) if (next.modelCatalog.includes(m)) { next.modelCatalog = next.modelCatalog.filter(x => x !== m); changes.push(`modelCatalog: - ${m}`) }
  if (changes.length) return commit(ctx, flow, next, changes)
  const filter = ctx.value('project')
  const rows: Array<Record<string, unknown>> = []
  for (const p of Object.values(flow.profile.projects)) {
    if (filter && p.projectId !== filter) continue
    let team = null
    try { if (p.mode === 'team') team = loadPinnedRules(flow.paths.teamDir, p.projectId, p.team!.rulesHash) } catch { /* reported by doctor */ }
    for (const role of ROLES) {
      const sel = p.models[role]
      const allowed = team?.models[role]?.allowed ?? null
      const status = !sel ? (team?.roles.required.includes(role) && p.executionModes.includes('agent') ? 'missing' : 'unassigned')
        : !flow.profile.modelCatalog.includes(sel.model) ? 'not-in-catalog'
        : allowed && !allowed.includes(sel.model) ? 'not-allowed-by-team' : 'ok'
      rows.push({ projectId: p.projectId, role, selected: sel ?? null, teamAllowed: allowed, required: team?.roles.required.includes(role) ?? false, status })
    }
  }
  return ctx.report({ catalog: flow.profile.modelCatalog, availability: 'declared (T3 0.1.16 has no model listing command; availability is not probed)', roles: rows }, () => [
    `Catalog: ${flow.profile.modelCatalog.join(', ') || '(empty)'}  — add with: node cli/main.ts models --add <model> --yes`,
    ...rows.map(r => `${String(r.projectId).padEnd(12)} ${String(r.role).padEnd(22)} ${r.selected ? `${(r.selected as any).model} (${(r.selected as any).family})` : '-'}  ${r.status}${r.teamAllowed ? `  team: ${(r.teamAllowed as string[]).join(', ')}` : ''}`),
  ].join('\n'))
}
