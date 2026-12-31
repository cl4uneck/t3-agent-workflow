// cli/doctor.ts — v1.1 environment readiness diagnostics (separate from candidate status).
// Every failed check reports a cause, a fix, the command to re-check and makes the exit code non-zero.
// Read-only except for an optional probe event in the run journal (never in the executor journal).
import { telemetryStatus, probe } from './telemetry.ts'
import { shimSources } from './install.ts'
import { CliCommandError } from './errors.ts'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import type { CliContext } from './main.ts'
import { redactStructured, redactSecrets } from '../engine/sanitize.ts'
import { loadProfile, profilePaths, detectLegacyV1, ProfileError } from '../engine/profile.ts'
import type { Profile } from '../engine/profile.ts'
import { verifyFlowManifest, readFlowVersion } from '../engine/flow-manifest.ts'
import { verifyTeamRulesAt, workingTreeRulesHash, TeamRulesError } from '../engine/team-rules.ts'
import { RunJournal, JournalUnavailableError } from '../engine/run-journal.ts'
import { effectiveFor, findT3Executable, t3Call, profileRootFrom, activeWork, writeServerPolicy } from './flow-context.ts'
import type { Flow } from './flow-context.ts'

export type Check = { id: string; status: 'ok' | 'warn' | 'fail' | 'skip'; message: string; fix?: string; retry?: string; project?: string; data?: Record<string, unknown> }

function nodeOk(): Check {
  const [maj] = process.versions.node.split('.').map(Number)
  let sqlite = false
  try { new DatabaseSync(':memory:').close(); sqlite = true } catch { /* missing */ }
  if (maj < 24 || !sqlite) return { id: 'env.node', status: 'fail', message: `Node.js ${process.versions.node}${sqlite ? '' : ' without node:sqlite'}; Flow needs Node.js 24+ (TypeScript stripping and node:sqlite)`, fix: 'Install Node.js 24 LTS and open a new terminal', retry: 'node cli/main.ts doctor' }
  return { id: 'env.node', status: 'ok', message: `Node.js ${process.versions.node}, SQLite ${process.versions.sqlite ?? 'built-in'}` }
}
function gitOk(): Check {
  try { const v = execFileSync('git', ['--version'], { encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] }).trim(); return { id: 'env.git', status: 'ok', message: v } }
  catch { return { id: 'env.git', status: 'fail', message: 'git is not on PATH', fix: 'Install Git and add it to PATH', retry: 'node cli/main.ts doctor' } }
}
function t3Ok(profile: Profile | null, requireT3: boolean): Check {
  const exe = findT3Executable(profile)
  if (!exe) return { id: 'env.t3', status: requireT3 ? 'fail' : 'warn', message: 'T3 Code CLI (t3) not found; local demo and CLI commands still work', fix: 'Install T3 Code, add its bin directory to PATH or set T3_EXECUTABLE', retry: 'node cli/main.ts doctor' }
  const r = t3Call(profile, ['--version'], 15000)
  const version = /\d+\.\d+\.\d+/.exec(r.stdout + r.stderr)?.[0] ?? 'unknown'
  if (!r.ok) return { id: 'env.t3', status: requireT3 ? 'fail' : 'warn', message: `t3 found at ${exe} but --version failed`, fix: 'Reinstall T3 Code', retry: 'node cli/main.ts doctor' }
  return { id: 'env.t3', status: version === '0.1.16' ? 'ok' : 'warn', message: `T3 Code ${version}${version === '0.1.16' ? '' : ' (tested with 0.1.16; compatibility not proven)'}`, data: { executable: exe, version } }
}

function isInsideGit(dir: string): boolean {
  let p = path.resolve(dir)
  while (true) { if (fs.existsSync(path.join(p, '.git'))) return true; const up = path.dirname(p); if (up === p) return false; p = up }
}

export function runDoctor(o: { root: string; repoRoot: string; projectFilter?: string; requireT3?: boolean; probeJournal?: boolean }): { ok: boolean; environmentReady: boolean; checks: Check[]; profile: Profile | null } {
  const checks: Check[] = [nodeOk(), gitOk()]
  let profile: Profile | null = null
  try { profile = loadProfile(o.root) }
  catch (e) { checks.push({ id: 'profile', status: 'fail', message: e instanceof ProfileError ? e.message : String(e), fix: e instanceof ProfileError ? e.fix : 'node cli/main.ts configure --rollback', retry: 'node cli/main.ts doctor' }) }
  checks.push(t3Ok(profile, o.requireT3 === true))
  if (!profile) {
    if (!checks.some(c => c.id === 'profile')) {
      const legacy = detectLegacyV1(path.join(o.root, 'state'))
      checks.push({ id: 'profile', status: 'fail', message: legacy.present ? 'v1 state found without a Flow profile (keys, journal and policy are kept)' : `No Flow profile at ${o.root}`, fix: legacy.present ? 'node cli/main.ts setup --update  (migrates v1 to Solo, keeps keys and history)' : 'node cli/main.ts setup  (or node cli/main.ts demo for the tutorial)', retry: 'node cli/main.ts doctor' })
    }
    return finalize(checks, null)
  }
  const paths = profilePaths(o.root, profile)
  const flow: Flow = { root: o.root, profile, paths }
  checks.push({ id: 'profile', status: 'ok', message: `Profile ${profile.installationId}, Flow ${profile.flow.version}, ${Object.keys(profile.projects).length} project(s)` })

  // Flow install and integrity.
  const integrity = verifyFlowManifest(o.repoRoot)
  checks.push(integrity.ok ? { id: 'flow.integrity', status: integrity.mode === 'verified' ? 'ok' : 'warn', message: integrity.mode === 'verified' ? `Release ${integrity.version} sources match flow-manifest.json; Ed25519 signature verified (key ${integrity.keyId ?? 'unknown'})` : `Development checkout (no flow-manifest.json); Flow ${integrity.version}` }
    : { id: 'flow.integrity', status: 'fail', message: `Flow release verification failed (flow-manifest.json / flow-manifest.sig signature): ${integrity.mismatches.slice(0, 3).join(', ')}`, fix: 'Re-extract the signed release artifact; never edit installed sources', retry: 'node cli/main.ts doctor' })
  const versionFile = path.join(paths.installRoot, 'workflows', 'VERSION.json')
  try {
    const v = JSON.parse(fs.readFileSync(versionFile, 'utf8'))
    const activeVersion = typeof v.bundleId === 'string' && /^[0-9a-f]{64}$/.test(v.bundleId)
      ? readFlowVersion(path.join(paths.installRoot, 'bundles', v.bundleId)) : null
    if (profile.flow.bundleId !== v.bundleId || profile.flow.version !== (v.flowVersion ?? 'v1') || profile.flow.version !== activeVersion)
      checks.push({ id: 'flow.profile-version', status: 'fail', message: 'Profile Flow version or bundle does not match VERSION.json and the active bundle',
        data: { profileVersion: profile.flow.version, installedVersion: v.flowVersion ?? 'v1', activeVersion },
        fix: 'node cli/main.ts setup --update', retry: 'node cli/main.ts doctor' })
    if (v.integrity === 'verified') {
      try {
        if (typeof v.bundleId !== 'string' || !/^[0-9a-f]{64}$/.test(v.bundleId)) throw new Error('invalid bundle ID')
        const bundle = path.join(paths.installRoot, 'bundles', v.bundleId)
        const check = verifyFlowManifest(bundle)
        if (!check.ok || check.mode !== 'verified' || check.signatureVerified !== true) throw new Error(`bundle signature or contents invalid: ${check.mismatches.join(', ')}`)
        const hash = (file: string) => createHash('sha256').update(fs.readFileSync(file)).digest('hex')
        for (const [file, expected] of [['flow-manifest.json', v.manifestSha256], ['flow-manifest.sig', v.manifestSigSha256]])
          if (hash(path.join(bundle, file)) !== expected) throw new Error(`${file} does not match installation record`)
        if (typeof v.signingKeyId !== 'string' || !/^[a-f0-9]{16}$/.test(v.signingKeyId) || v.signingKeyId !== check.keyId) throw new Error('signingKeyId does not match installation record')
        if (v.flowVersion !== check.version) throw new Error('bundle version does not match installation record')
        if (!v.shimHashes || typeof v.shimHashes !== 'object' || Array.isArray(v.shimHashes) || Object.getPrototypeOf(v.shimHashes) !== Object.prototype) throw new Error('invalid shim hashes')
        for (const rel of Object.keys(shimSources(bundle, String(v.sourceSha ?? '')))) {
          const expected = v.shimHashes[rel]
          const file = path.join(paths.installRoot, 'workflows', rel)
          if (!Object.hasOwn(v.shimHashes, rel) || typeof expected !== 'string' || !/^[a-f0-9]{64}$/.test(expected) || !fs.lstatSync(file, { throwIfNoEntry: false })?.isFile() || hash(file) !== expected) throw new Error(`shim ${rel} does not match installation record`)
        }
        checks.push({ id: 'flow.bundle', status: 'ok', message: `Installed bundle verified (key ${check.keyId}); shims checked` })
      } catch (e) {
        checks.push({ id: 'flow.bundle', status: 'fail', message: `Installed bundle verification failed: ${e instanceof Error ? e.message : String(e)}`, fix: 'Reinstall from the signed release: node cli/main.ts setup --update' })
      }
    }
    const pending = fs.existsSync(path.join(paths.installRoot, 'workflows', 'PENDING_UPDATE.json'))
    const current = readFlowVersion(o.repoRoot)
    const ok = v.managed === 't3-multi-agent-workflow managed shim' && fs.existsSync(path.join(paths.installRoot, 'bundles', String(v.bundleId), 'workflows', 'triage.ts'))
    checks.push(!ok ? { id: 'flow.install', status: 'fail', message: 'Installed workflow definitions are missing or unmanaged', fix: 'node cli/main.ts setup --update', retry: 'node cli/main.ts doctor' }
      : pending ? { id: 'flow.install', status: 'warn', message: `Update staged: active runs still use bundle ${String(v.bundleId).slice(0, 12)}`, fix: 'After active runs finish: node cli/main.ts setup --update' }
      : { id: 'flow.install', status: v.flowVersion === current || !v.flowVersion ? 'ok' : 'warn', message: `Workflows ${String(v.flowVersion ?? 'v1')} installed (bundle ${String(v.bundleId).slice(0, 12)})`, ...(v.flowVersion !== current ? { fix: 'node cli/main.ts setup --update' } : {}), data: { workflowsDir: path.join(paths.installRoot, 'workflows') } })
  } catch { checks.push({ id: 'flow.install', status: 'fail', message: 'Workflow definitions are not installed', fix: 'node cli/main.ts setup --update', retry: 'node cli/main.ts doctor' }) }

  // State directory and journals.
  const st = fs.lstatSync(paths.stateDir, { throwIfNoEntry: false })
  if (!st || !st.isDirectory() || st.isSymbolicLink()) checks.push({ id: 'state.dir', status: 'fail', message: 'State directory is missing or is a link', fix: 'node cli/main.ts setup --update', retry: 'node cli/main.ts doctor' })
  else if (isInsideGit(paths.stateDir)) checks.push({ id: 'state.dir', status: 'fail', message: 'State directory is inside a Git checkout', fix: 'Move the profile outside any repository (--profile <dir>)', retry: 'node cli/main.ts doctor' })
  else {
    const mode = st.mode & 0o777
    checks.push(process.platform !== 'win32' && (mode & 0o077) ? { id: 'state.dir', status: 'warn', message: `State directory permissions ${mode.toString(8)} allow other users`, fix: `chmod 700 '${paths.stateDir}'` } : { id: 'state.dir', status: 'ok', message: process.platform === 'win32' ? 'State directory outside Git (verify ACL with icacls)' : 'State directory outside Git, owner-only' })
  }
  try {
    const j = new RunJournal(paths.stateDir, profile.installationId)
    try {
      const v = j.verify()
      if (!v.ok) checks.push({ id: 'journal.local', status: 'fail', message: `Run journal chain broken at seq ${v.seq} (${v.reason})`, fix: 'Preserve the journal for investigation and restore from backup', retry: 'node cli/main.ts doctor' })
      else checks.push({ id: 'journal.local', status: 'ok', message: `Run journal writable, chain intact (${v.count} events)`, data: { file: j.file } })
    } finally { j.close() }
  } catch (e) {
    checks.push({ id: 'journal.local', status: 'fail', message: e instanceof JournalUnavailableError ? e.message : `Run journal unavailable: ${String(e)}`, fix: 'Check that the state journal directory exists, is a regular directory and is writable by you', retry: 'node cli/main.ts doctor' })
  }
  const execDb = path.join(paths.stateDir, 'executor.sqlite')
  if (fs.existsSync(execDb)) {
    try {
      const st = fs.lstatSync(execDb)
      if (!st.isFile() || st.nlink !== 1) throw new Error('Unsafe executor journal')
      const db = new DatabaseSync(execDb, { readOnly: true })
      try {
        const frozen = (db.prepare("SELECT value FROM journal_meta WHERE key='writes_frozen'").get() as { value?: string } | undefined)?.value === '1'
        checks.push(frozen ? { id: 'journal.executor', status: 'fail', message: 'Executor journal has writes_frozen', fix: 'Follow README «Восстановление и эксплуатация»: restore-check into a fresh directory', retry: 'node cli/main.ts status --json' } : { id: 'journal.executor', status: 'ok', message: 'Executor journal readable, writes not frozen' })
      } finally { db.close() }
    } catch { checks.push({ id: 'journal.executor', status: 'fail', message: 'Executor journal is not readable', fix: 'Restore from a verified backup (reconcile --restore-check)', retry: 'node cli/main.ts doctor' }) }
  } else checks.push({ id: 'journal.executor', status: 'ok', message: 'Executor journal not created yet (created at first approval)' })

  // Isolated T3 profile.
  const settings = path.join(paths.t3Home, 'userdata', 'settings.json')
  if (!fs.existsSync(paths.t3Home)) checks.push({ id: 't3.profile', status: 'fail', message: 'Isolated T3 profile directory is missing', fix: 'node cli/main.ts setup --update', retry: 'node cli/main.ts doctor' })
  else {
    let enabled = false
    try { enabled = JSON.parse(fs.readFileSync(settings, 'utf8')).workflowsEnabled === true } catch { /* missing */ }
    checks.push(enabled ? { id: 't3.profile', status: 'ok', message: 'Isolated T3 profile with Workflows enabled' } : { id: 't3.profile', status: 'warn', message: 'Workflows are not enabled in the isolated T3 profile (needed only for --via t3)', fix: 'Enable Settings → Labs → Workflows in the isolated profile' })
  }
  const policyCheck = { id: 'policy.server', fix: 'node cli/main.ts configure --apply', retry: 'node cli/main.ts doctor' }
  const hasProjects = Object.keys(profile.projects).length > 0
  if (!fs.existsSync(paths.policyFile)) checks.push({ ...policyCheck, status: hasProjects ? 'fail' : 'warn', message: 'Server policy file has not been generated' })
  else try {
    if (hasProjects && writeServerPolicy(flow, o.repoRoot, { dryRun: true }).changed)
      checks.push({ ...policyCheck, status: 'fail', message: 'Server policy differs from the effective profile', data: { drift: true, file: paths.policyFile } })
    else checks.push({ id: 'policy.server', status: 'ok', message: 'Server policy present', data: { file: paths.policyFile } })
  } catch (e) {
    checks.push({ ...policyCheck, status: 'fail', message: e instanceof Error ? e.message : 'Cannot verify server policy' })
  }

  // Per-project checks.
  for (const [id, pr] of Object.entries(profile.projects)) {
    if (o.projectFilter && id !== o.projectFilter) continue
    const add = (c: Omit<Check, 'project'>) => checks.push({ ...c, project: id })
    try {
      const top = execFileSync('git', ['-C', pr.targetRepo, 'rev-parse', '--show-toplevel'], { encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] }).trim()
      execFileSync('git', ['-C', pr.targetRepo, 'cat-file', '-e', `${pr.baseSha}^{commit}`], { windowsHide: true, stdio: 'ignore' })
      add(path.resolve(top) === path.resolve(fs.realpathSync.native(pr.targetRepo)) ? { id: 'project.repo', status: 'ok', message: `Repository bound at ${pr.baseSha.slice(0, 12)}` } : { id: 'project.repo', status: 'fail', message: 'Bound path is not the Git top level', fix: 'node cli/main.ts projects add --repo <top-level>', retry: `node cli/main.ts doctor --project ${id}` })
    } catch { add({ id: 'project.repo', status: 'fail', message: 'Repository or pinned commit is not available', fix: `Check the path or re-pin: node cli/main.ts configure --project ${id} --sha <commit>`, retry: `node cli/main.ts doctor --project ${id}` }) }
    if (pr.mode === 'team') {
      try {
        verifyTeamRulesAt(pr.targetRepo, pr.baseSha, pr.team!.rulesHash)
        const wt = workingTreeRulesHash(pr.targetRepo)
        add(wt && wt !== pr.team!.rulesHash ? { id: 'project.team-rules', status: 'warn', message: 'Working tree team.json differs from the pinned rules; it has no effect until committed and accepted', fix: `node cli/main.ts projects accept-rules --project ${id} (after commit)` } : { id: 'project.team-rules', status: 'ok', message: `Team rules ${pr.team!.rulesHash.slice(0, 12)} match the commit` })
      } catch (e) { add({ id: 'project.team-rules', status: 'fail', message: e instanceof TeamRulesError ? e.message : String(e), fix: e instanceof TeamRulesError ? e.fix.replace('<id>', id) : '', retry: `node cli/main.ts doctor --project ${id}` }) }
    }
    const eff = effectiveFor(flow, id, o.repoRoot)
    if (!eff.ok) for (const c of eff.conflicts) add({ id: `project.policy.${c.code}`, status: 'fail', message: c.message, fix: c.fix.replace('<id>', id), retry: `node cli/main.ts doctor --project ${id}`, data: { field: c.field, team: c.team, local: c.local } })
    else {
      add({ id: 'project.policy', status: 'ok', message: `${eff.effective.mode === 'team' ? 'Team' : 'Solo'} effective policy: ${eff.effective.allowedPaths.join(', ')}; actions ${eff.effective.allowedActions.join(', ')}` })
      for (const w of eff.warnings) add({ id: 'project.policy.warning', status: 'warn', message: w })
      const e = eff.effective
      if (e.executionModes.includes('agent')) {
        const m = e.models
        const need = ['research_reproduction', 'research_impact', 'reviewer'] as const
        const missing = need.filter(r => !m[r])
        add(missing.length ? { id: 'project.models', status: 'fail', message: `Agent mode needs models for ${missing.join(', ')}`, fix: `node cli/main.ts configure --project ${id} --model <role>=<model>:<family>`, retry: `node cli/main.ts models --project ${id}` } : { id: 'project.models', status: 'ok', message: 'Agent roles assigned (availability is declared in the catalog, not probed)' })
        add({ id: 'project.budget', status: 'warn', message: 'Model cost is reported as unknown unless the provider reports it; paid routes need an external hard limit (BL-17)' })
      }
      if (!e.review.independent) add({ id: 'project.review', status: 'fail', message: 'Independent review is disabled; READY is impossible', fix: `node cli/main.ts configure --project ${id} --independent-review on`, retry: `node cli/main.ts doctor --project ${id}` })
      if (!e.requiredTestSuites.length) add({ id: 'project.tests', status: 'warn', message: 'No required test suite: proposals stay research notes', fix: `node cli/main.ts configure --project ${id} --tests <suite>` })
    }
  }
  const active = activeWork(flow)
  checks.push({ id: 'runs.active', status: active.executorIntegrityFailed ? 'fail' : 'ok',
    ...(active.executorIntegrityFailed ? { fix: 'Check the executor journal and reconcile outstanding locks', retry: 'node cli/main.ts doctor' } : {}), message: active.total ? `Active work: ${active.details.join('; ')}` : 'No active runs', data: { ...active } })
  return finalize(checks, profile)
}

function finalize(checks: Check[], profile: Profile | null) {
  const ok = !checks.some(c => c.status === 'fail')
  const environmentReady = !checks.some(c => c.status === 'fail' && (c.id.startsWith('env.') || c.id.startsWith('flow.') || c.id.startsWith('state.') || c.id.startsWith('journal.') || c.id === 'profile'))
  return { ok, environmentReady, checks, profile }
}

export function renderChecks(checks: Check[]): string {
  const mark = { ok: '✔', warn: '!', fail: '✖', skip: '-' } as const
  const lines: string[] = []
  for (const c of checks) {
    lines.push(`${mark[c.status]} ${c.id}${c.project ? ` [${c.project}]` : ''}: ${c.message}`)
    if (c.status !== 'ok' && c.fix) lines.push(`    fix:   ${c.fix}`)
    if (c.status === 'fail' && c.retry) lines.push(`    retry: ${c.retry}`)
  }
  return lines.join('\n')
}

/**
 * v1.2: delivery is reported separately from environment readiness. Solo: local only. Team with delivery:
 * one unique test event, durable ack, read back by ID (--offline skips the network). A pending delivery is a
 * warning (the local journal stays complete), a full queue or a conflict is a failure.
 */
async function telemetryChecks(root: string, repoRoot: string, projectFilter: string | undefined, offline: boolean): Promise<Check[]> {
  let profile
  try { profile = loadProfile(root) } catch { return [] }
  if (!profile) return []
  const flow = { root, profile, paths: profilePaths(root, profile) }
  let status
  try { status = telemetryStatus(flow, repoRoot) } catch (e) { return [{ id: 'telemetry', status: 'fail', message: e instanceof Error ? e.message : String(e), fix: e instanceof CliCommandError ? String(e.extra.fix) : 'node cli/main.ts telemetry status' }] }
  const out: Check[] = []
  for (const s of status.filter(x => !projectFilter || x.projectId === projectFilter)) {
    const id = `telemetry.${s.projectId}`
    if (s.mode !== 'team') { out.push({ id, status: 'ok', project: s.projectId, message: 'Solo: local journal only, nothing is sent' }); continue }
    if (s.error) {
      out.push({ id, status: 'fail', project: s.projectId, message: s.message ?? s.error, fix: s.fix, retry: `node cli/main.ts doctor --project ${s.projectId}` })
      continue
    }
    if (!s.enabled) { out.push(s.teamRequiresDelivery ? { id, status: 'warn', project: s.projectId, message: 'Team rules ask for delivery but it is not enabled; events stay in the local journal', fix: `node cli/main.ts telemetry contract --project ${s.projectId}` } : { id, status: 'ok', project: s.projectId, message: 'Team rules do not ask for delivery' }); continue }
    if (offline) {
      out.push({ id, status: s.queue?.queued ? 'warn' : 'skip', project: s.projectId,
        message: `Delivery probe skipped (--offline). ${s.queue?.queued ?? 0} pending${s.queue?.lastError ? ' · ' + s.queue.lastError : ''}`, data: s.queue })
      continue
    }
    try {
      const p = await probe(flow, s.projectId, repoRoot)
      const check = { id, project: s.projectId, data: { ...p.comparison, queue: p.stats } }
      if (!p.ok) out.push({ ...check, status: p.error ? 'fail' : 'warn', message: p.message ?? `Test event ${p.eventId} is ${p.status}`, fix: p.fix ?? 'Check the receiver, then retry', retry: `node cli/main.ts telemetry test --project ${s.projectId}` })
      else if (!p.comparison?.matches) out.push({ ...check, status: 'warn', message: 'Probe verified. Local and receiver Team totals differ for this installation', fix: `Check the receiver and start telemetry watch --project ${s.projectId}` })
      else out.push({ ...check, status: 'ok', message: `Test event ${p.eventId} stored and read back from ${s.endpointHost}. Team totals match` })
    } catch (e) { out.push({ id, status: 'fail', project: s.projectId, message: `Delivery probe failed: ${e instanceof Error ? e.message : String(e)}`, fix: e instanceof CliCommandError ? String(e.extra.fix) : 'Check the receiver and token', retry: `node cli/main.ts telemetry test --project ${s.projectId}` }) }
  }
  return out
}

export async function doctor(ctx: CliContext): Promise<number> {
  const root = profileRootFrom(ctx)
  const r = runDoctor({ root, repoRoot: ctx.repoRoot, projectFilter: ctx.value('project') || undefined, requireT3: ctx.flag('require-t3') })
  r.checks.push(...await telemetryChecks(root, ctx.repoRoot, ctx.value('project') || undefined, ctx.flag('offline')))
  const failed = r.checks.filter(c => c.status === 'fail')
  const ok = r.ok && failed.length === 0
  const data = { profileRoot: root, environmentReady: r.environmentReady, ready: ok, failed: failed.map(c => c.id), checks: r.checks }
  if (ctx.json) process.stdout.write(JSON.stringify(redactStructured({ ok, command: 'doctor', ...data })) + '\n')
  else process.stdout.write(redactSecrets(`Flow doctor — profile ${root}\n${renderChecks(r.checks)}\n\n${ok ? 'Ready.' : `${failed.length} check(s) failed. Fix them and rerun: node cli/main.ts doctor`}\n`))
  return ok ? 0 : 1
}
