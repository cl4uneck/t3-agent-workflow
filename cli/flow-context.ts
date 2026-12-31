// cli/flow-context.ts — shared helpers for the v1.1 commands (setup, doctor, configure, models,
// projects, demo, start, status). Loads the trusted profile, computes effective policies from the
// pinned team rules and renders the server policy file. Never reads the owner's private key.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { CliCommandError } from './errors.ts'
import type { CliContext } from './main.ts'
import { defaultProfileRoot, loadProfile, loadStatePolicy, profilePaths, renderServerPolicy, atomicReplace, policyHash, ProfileError, PolicyClashError, readSafeRegularFile } from '../engine/profile.ts'
import type { Profile, ProfilePaths, PathKind } from '../engine/profile.ts'
import { computeEffectivePolicy } from '../engine/team-policy.ts'
import type { EffectiveResult, EffectivePolicy } from '../engine/team-policy.ts'
import { loadPinnedRules, TeamRulesError } from '../engine/team-rules.ts'
import { readFlowVersion } from '../engine/flow-manifest.ts'
import { RunJournal } from '../engine/run-journal.ts'
import type { RunRow } from '../engine/run-journal.ts'
import { buildScrubbedEnv } from '../engine/sanitize.ts'

export type Flow = { root: string; profile: Profile; paths: ProfilePaths }

export function profileRootFrom(ctx: CliContext): string {
  return path.resolve(ctx.value('profile', { def: defaultProfileRoot() }))
}

export function openFlow(ctx: CliContext): Flow {
  const root = profileRootFrom(ctx)
  let profile: Profile | null
  try { profile = loadProfile(root) } catch (e) { if (e instanceof ProfileError) throw new CliCommandError(e.code, e.message, { fix: e.fix }); throw e }
  if (!profile) throw new CliCommandError('PROFILE_MISSING', `No Flow profile at ${root}`, { fix: 'node cli/main.ts setup', retry: 'node cli/main.ts doctor' })
  return { root, profile, paths: profilePaths(root, profile) }
}

/** The Flow version the T3 server actually runs: the installed bundle, not the checkout (a staged update does not count). */
export function installedFlowVersion(repoRoot: string, profile?: Profile | null): string {
  return profile?.flow?.bundleId && profile.flow.version ? profile.flow.version : readFlowVersion(repoRoot)
}

export function effectiveFor(flow: Flow, projectId: string, repoRoot: string): EffectiveResult {
  const local = flow.profile.projects[projectId]
  if (!local) throw new CliCommandError('PROJECT_UNKNOWN', `Project ${projectId} is not registered in the profile`, { fix: 'node cli/main.ts projects add ...' })
  let team = null
  if (local.mode === 'team') {
    try { team = loadPinnedRules(flow.paths.teamDir, projectId, local.team!.rulesHash) }
    catch (e) { if (e instanceof TeamRulesError) return { ok: false, provenance: {}, warnings: [], conflicts: [{ code: e.code, field: 'team', message: e.message, fix: e.fix }] }; throw e }
  }
  return computeEffectivePolicy(local, { installedFlowVersion: installedFlowVersion(repoRoot, flow.profile), team, definedSuites: Object.keys(flow.profile.testSuites), modelCatalog: flow.profile.modelCatalog })
}

export function effectiveAll(flow: Flow, repoRoot: string): Record<string, EffectiveResult> {
  const out: Record<string, EffectiveResult> = {}
  for (const id of Object.keys(flow.profile.projects)) out[id] = effectiveFor(flow, id, repoRoot)
  return out
}

export type ActiveInfo = {
  localRuns: number; waitingOwner: number; executorIntents: number; executorLocks: number; t3: 'unknown' | number; total: number; details: string[]
  /** The run journal exists but failed verification or could not be read: its run states cannot be trusted. */
  journalIntegrityFailed?: boolean; journalError?: string
  executorIntegrityFailed?: boolean; orphanLocks?: number
}

/** Verified view of the run journal. Never throws: an unreadable or diverged journal is reported, not trusted. */
function readJournal(flow: Pick<Flow, 'paths' | 'profile'>): { runs: RunRow[]; error: string | null } {
  if (!fs.existsSync(path.join(flow.paths.stateDir, 'journal', 'runs.sqlite'))) {
    try {
      const state = flow.paths.stateDir
      const head = readSafeRegularFile(path.join(state, 'journal', 'head.json'), { root: state, maxBytes: 1024 * 1024 })
      const standalone = readSafeRegularFile(path.join(state, 'run-journal-witness.json'), { root: state, maxBytes: 1024 * 1024 })
      const missing = 'run journal database missing while head/witness anchor exists'
      if (head || standalone) return { runs: [], error: missing }
      const witness = readSafeRegularFile(path.join(state, 'witness.json'), { root: state, maxBytes: 1024 * 1024 })
      const parsed = witness ? JSON.parse(witness.toString('utf8')) : null
      if (parsed && typeof parsed === 'object' && Object.hasOwn(parsed, 'runJournalHead')) return { runs: [], error: missing }
      return { runs: [], error: null }
    } catch (e) { return { runs: [], error: `unreadable: ${e instanceof Error ? e.message.split('\n')[0] : String(e)}` } }
  }
  let j: RunJournal | null = null
  try {
    j = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
    const v = j.verify()
    const runs = j.activeRuns()
    return v.ok ? { runs, error: null } : { runs, error: `${v.reason} (seq ${v.seq})` }
  } catch (e) {
    return { runs: [], error: `unreadable: ${e instanceof Error ? e.message.split('\n')[0] : String(e)}` }
  } finally { j?.close() }
}

/** Fails closed when the run journal cannot be trusted: tampered run states could hide active runs. Not bypassable by --force or --no-active-t3-runs. */
export function assertJournalTrusted(flow: Pick<Flow, 'paths' | 'profile'>): void {
  const { error } = readJournal(flow)
  if (error) throw journalDiverged(error)
}
export function journalDiverged(error: string): CliCommandError {
  return new CliCommandError('JOURNAL_DIVERGED', `Change refused: the run journal failed verification (${error}), so active runs cannot be trusted`,
    { journalError: error, fix: 'Investigate the run journal (journal/runs.sqlite, head.json, witness.json) and restore it from a trusted backup; this check cannot be bypassed with --force or --no-active-t3-runs' })
}

/** Active runs, including waiting_owner. During recovery the current project list may be unreadable. */
export function projectActiveRuns(flow: Pick<Flow, 'paths' | 'profile'>, projectId: string | ((id: string) => boolean)): number {
  const { runs, error } = readJournal(flow)
  if (error) throw journalDiverged(error)
  return runs.filter(r => typeof projectId === 'string' ? r.projectId === projectId : projectId(r.projectId)).length
}

/** Active work that depends on the installed definitions or the current policy. Read-only; never throws for a bad journal (see `journalIntegrityFailed`). */
export function activeWork(flow: Pick<Flow, 'paths' | 'profile'>, opts: { probeT3?: boolean; t3BaseDirs?: string[] } = {}): ActiveInfo {
  const details: string[] = []
  let localRuns = 0, waitingOwner = 0, executorIntents = 0, executorLocks = 0
  const journal = readJournal(flow)
  // A local run waiting for the owner's decision no longer reads policy or definitions;
  // runs still executing, and any non-terminal T3 run, do.
  const blocking = journal.runs.filter(r => r.status !== 'waiting_owner' || r.via === 't3')
  localRuns = blocking.length
  for (const r of blocking) details.push(`run ${r.runId} (${r.status}, ${r.currentStage ?? '-'})`)
  waitingOwner = journal.runs.length - blocking.length
  if (journal.error) details.push(`run journal failed verification: ${journal.error}`)
  const execDb = path.join(flow.paths.stateDir, 'executor.sqlite')
  let orphanLocks = 0, unreadable = false
  try {
    const st = fs.lstatSync(execDb, { throwIfNoEntry: false })
    if (st) {
      if (!st.isFile() || st.nlink !== 1) throw new Error('Unsafe executor journal')
      const db = new DatabaseSync(execDb, { readOnly: true })
      try {
        // One SQLite snapshot. A matching project lock protects the same work as its active intent.
        const counts = db.prepare(`WITH active AS (
          SELECT intent_id, project_id FROM intents WHERE status IN ('reserved','started','written','unknown')
        ) SELECT (SELECT COUNT(*) FROM active) AS intents, COUNT(*) AS locks,
          COUNT(*) FILTER (WHERE NOT EXISTS (
            SELECT 1 FROM active a WHERE a.intent_id=l.intent_id AND a.project_id=l.project_id
          )) AS orphans FROM project_locks l`).get() as { intents: number; locks: number; orphans: number }
        executorIntents = counts.intents
        executorLocks = counts.locks
        orphanLocks = counts.orphans
      } finally { db.close() }
      if (executorIntents) details.push(`${executorIntents} unfinished executor intent(s)`)
      if (executorLocks) details.push(`${executorLocks} project lock(s), ${orphanLocks} orphaned`)
    }
  } catch { unreadable = true; details.push('executor journal unreadable') }
  let t3: 'unknown' | number = 'unknown', t3Known = 0
  if (opts.probeT3) {
    const probed = probeT3Runs(flow.profile, [flow.paths.t3Home, ...(opts.t3BaseDirs ?? [])])
    t3 = probed.active
    t3Known = probed.known
    details.push(...probed.details)
  }
  return {
    localRuns, waitingOwner, executorIntents, executorLocks, t3, total: localRuns + executorIntents + orphanLocks + Number(unreadable) + t3Known + (journal.error ? 1 : 0), details,
    ...(unreadable || orphanLocks ? { executorIntegrityFailed: true, orphanLocks } : {}),
    ...(journal.error ? { journalIntegrityFailed: true, journalError: journal.error } : {}),
  }
}

export function assertWorkIntegrity(active: ActiveInfo) {
  if (active.journalIntegrityFailed) throw journalDiverged(active.journalError ?? 'unknown journal error')
  if (active.executorIntegrityFailed) throw new CliCommandError(active.orphanLocks ? 'ACTIVE_RUNS' : 'EXECUTOR_UNREADABLE',
    `Cannot verify executor work: ${active.details.join('; ')}`, { active, fix: 'Check the executor journal and reconcile outstanding locks before retrying' })
}

const T3_ACTIVE = ['running', 'waiting', 'paused'] as const
const T3_PAGE = 500, T3_MAX_PAGES = 20
/**
 * Non-terminal runs of this project's workflows on each T3 data dir. Each active state is asked for
 * directly and paged to the end, so finished runs cannot push an active one off the first page.
 * `known` is every active run actually seen. `active` is 'unknown' when any dir could not be asked or
 * paging was cut off (callers fail closed), but runs already found still count in `known`.
 * A run without a recognisable workflow name counts as ours.
 */
export function probeT3Runs(profile: Profile | null, baseDirs: string[]): { active: number | 'unknown'; known: number; details: string[] } {
  const details: string[] = []
  let known = 0, unknown = false
  for (const dir of [...new Set(baseDirs.map(d => path.resolve(d)))]) {
    // A data dir that does not exist has no runs; asking T3 about it would create it.
    if (!fs.existsSync(path.join(dir, 'userdata'))) continue
    const seen = new Set<string>()
    for (const status of T3_ACTIVE) {
      let before: string | null = null, pages = 0
      for (;;) {
        const args = ['workflow', 'list', '--json', '--status', status, '--limit', String(T3_PAGE), ...(before ? ['--before', before] : [])]
        const r = t3Call(profile, args, 8000, dir)
        let runs: unknown
        try { runs = r.ok ? JSON.parse(r.stdout || '[]') : null } catch { runs = null }
        if (!Array.isArray(runs)) { unknown = true; details.push(`T3 run state unknown for ${dir} (${r.ok ? 'unparsable output' : 'server not reachable'})`); break }
        for (const x of runs as Array<Record<string, unknown>>) {
          const id = String(x.runId ?? x.id ?? '')
          const name = String(x.workflow ?? x.workflowName ?? x.name ?? '')
          if (name && !/t3_multi_agent/.test(name)) continue
          if (id && seen.has(id)) continue
          if (id) seen.add(id)
          known++; details.push(`T3 run ${id || '?'} (${String(x.status ?? status)})`)
        }
        if (runs.length < T3_PAGE) break
        const last = runs[runs.length - 1] as Record<string, unknown>
        const next = String(last?.runId ?? last?.id ?? '')
        if (!next || next === before || ++pages >= T3_MAX_PAGES) { unknown = true; details.push(`T3 run list for ${dir} not read to the end (${status})`); break }
        before = next
      }
    }
  }
  return { active: unknown ? 'unknown' : known, known, details }
}

export function findT3Executable(profile?: Profile | null): string | null {
  const cands = [profile?.t3?.executable, process.env.T3_EXECUTABLE, process.env.T3CODE_LAUNCHER_PATH].filter((x): x is string => !!x)
  const exts = process.platform === 'win32' ? ['.cmd', '.exe'] : ['']
  for (const dir of String(process.env.PATH ?? '').split(path.delimiter).filter(Boolean)) for (const e of exts) cands.push(path.join(dir, 't3' + e))
  return cands.find(c => path.isAbsolute(c) && fs.existsSync(c)) ?? null
}

export function t3Call(profile: Profile | null, args: string[], timeoutMs = 15000, baseDir?: string): { ok: boolean; stdout: string; stderr: string; status: number | null } {
  const exe = findT3Executable(profile)
  if (!exe) return { ok: false, stdout: '', stderr: 't3 not found', status: null }
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, SYSTEMROOT: process.env.SYSTEMROOT, TEMP: process.env.TEMP, TMP: process.env.TMP, LOCALAPPDATA: process.env.LOCALAPPDATA, ELECTRON_RUN_AS_NODE: '1', T3CODE_DESKTOP_CLI_LAUNCHER: '1' }
  let exec = exe, prefix: string[] = []
  if (process.platform === 'win32' && /\.cmd$/i.test(exe)) {
    const m = fs.readFileSync(exe, 'utf8').match(/^\s*"([^"\r\n]+\.exe)"\s+"([^"\r\n]+bin\.mjs)"\s+%\*\s*$/im)
    if (!m) return { ok: false, stdout: '', stderr: 'unsupported t3.cmd launcher', status: null }
    exec = m[1].replace(/%~dp0/ig, path.dirname(exe) + path.sep); prefix = [m[2].replace(/%~dp0/ig, path.dirname(exe) + path.sep)]
  }
  const home = baseDir ?? profile?.paths.t3Home
  const withBase = home && args[0] !== '--version' ? [...args, '--base-dir', home] : args
  if (home && args[0] !== '--version') env.T3CODE_HOME = home
  try {
    const stdout = execFileSync(exec, [...prefix, ...withBase], { env, encoding: 'utf8', timeout: timeoutMs, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    return { ok: true, stdout, stderr: '', status: 0 }
  } catch (e: any) { return { ok: false, stdout: String(e.stdout ?? ''), stderr: String(e.stderr ?? e.message ?? ''), status: typeof e.status === 'number' ? e.status : null } }
}

/** Renders the server policy from the effective policies. Refuses to change it under active work. */
export function writeServerPolicy(flow: Flow, repoRoot: string, opts: { dryRun?: boolean; force?: boolean; setupWork?: { activeRuns: number; t3Runs: number | 'unknown'; activeDetails: string[] }; noActiveT3Runs?: boolean } = {}): { changed: boolean; policyHash: string; previousHash: string | null; conflicts: Record<string, unknown[]>; file: string } {
  const all = effectiveAll(flow, repoRoot)
  const conflicts: Record<string, unknown[]> = {}
  const effective: Record<string, EffectivePolicy> = {}
  for (const [id, r] of Object.entries(all)) { if (r.ok) effective[id] = r.effective; else conflicts[id] = r.conflicts }
  let existing: Record<string, any> | null = null
  let previousHash: string | null = null
  if (fs.existsSync(flow.paths.policyFile)) {
    try { existing = loadStatePolicy(flow.paths.stateDir); previousHash = policyHash(existing) } catch { throw new CliCommandError('POLICY_INVALID', 'Cannot safely read the existing server policy', { fix: 'Restore policy.json.bak in the state config directory' }) }
  }
  // Projects with conflicts (or removed from the profile) are dropped from the rendered policy: they must not run under stale rules.
  const kindOf = (id: string, p: string): PathKind => {
    const proj = flow.profile.projects[id]
    try {
      const t = execFileSync('git', ['-C', proj.targetRepo, 'cat-file', '-t', `${proj.baseSha}:${p.replace(/\/+$/, '')}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, env: { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' } }).trim()
      return t === 'tree' ? 'dir' : t === 'blob' ? 'file' : 'missing'
    } catch { return 'missing' }
  }
  let rendered: Record<string, any>
  try { rendered = renderServerPolicy(flow.profile, effective, existing, kindOf) }
  catch (e) {
    if (e instanceof PolicyClashError) throw new CliCommandError('POLICY_UNMANAGED_CLASH', e.message, { clashes: e.clashes, fix: 'Rename the project or suite in the Flow profile, or move the hand-written entry out of policy.json after checking which runs use it' })
    throw e
  }
  // Ignore only the rendering timestamp. Ownership, managed suites and the live version matter.
  const comparable = (policy: Record<string, any>) => {
    const { generatedAt, ...flowProfile } = policy.flowProfile ?? {}
    return policyHash({ ...policy, flowProfile })
  }
  const changed = !existing || comparable(rendered) !== comparable(existing)
  if (changed && !opts.dryRun) {
    const active = activeWork(flow)
    assertWorkIntegrity(active)
    const work = opts.setupWork
    const unknown = work?.t3Runs === 'unknown' && !opts.noActiveT3Runs
    if ((active.total || work?.activeRuns || unknown) && !opts.force) {
      const details = [...new Set([...active.details, ...(work?.activeDetails ?? [])])]
      const fix = unknown && !active.total && !work?.activeRuns ? 'Start T3 or confirm no T3 runs are active with --no-active-t3-runs'
        : 'Finish or cancel active runs first; the server reads the policy during runs'
      throw new CliCommandError('ACTIVE_RUNS', `Policy change refused: ${details.join('; ')}`, { fix, active, t3Runs: work?.t3Runs })
    }
    fs.mkdirSync(flow.paths.configDir, { recursive: true, mode: 0o700 })
    atomicReplace(flow.paths.policyFile, JSON.stringify(rendered, null, 2) + '\n')
  }
  return { changed, policyHash: policyHash(rendered), previousHash, conflicts, file: flow.paths.policyFile }
}

export function serverEnv(flow: Flow): Record<string, string> {
  return {
    T3_WORKFLOW_STATE_DIR: flow.paths.stateDir,
    T3_WORKFLOW_POLICY_FILE: flow.paths.policyFile,
    T3CODE_WORKFLOWS: path.join(flow.paths.installRoot, 'workflows'),
    T3CODE_HOME: flow.paths.t3Home,
  }
}

/** Human-readable environment block for PowerShell and POSIX shells. */
export function serverEnvScript(flow: Flow): { powershell: string; sh: string } {
  const env = serverEnv(flow)
  const ps = Object.entries(env).map(([k, v]) => `$env:${k} = '${v.replace(/'/g, "''")}'`).join('\n')
  const sh = Object.entries(env).map(([k, v]) => `export ${k}='${v.replace(/'/g, "'\\''")}'`).join('\n')
  return { powershell: ps + `\nt3 serve --base-dir $env:T3CODE_HOME --port 43127 --host 127.0.0.1 --no-browser`, sh: sh + `\nt3 serve --base-dir "$T3CODE_HOME" --port 43127 --host 127.0.0.1 --no-browser` }
}
