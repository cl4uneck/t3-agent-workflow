// cli/project-builder.ts — building, binding and validating local project entries (v1.1).
import { normalizeRepoPath } from '../engine/canonical.ts'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { CliCommandError } from './errors.ts'
import { ROLES } from '../shared/team-schema.ts'
import type { Role, TeamDeclaration } from '../shared/team-schema.ts'
import { ESCALATION_MODES, ESCALATION_TRIGGERS } from '../engine/model-escalation.ts'
import type { EscalationMode, EscalationTrigger, LocalProject, ModelChoice } from '../engine/team-policy.ts'
import type { TestSuiteDef } from '../engine/profile.ts'
import { buildScrubbedEnv } from '../engine/sanitize.ts'

export const CSV_REQUIRED_TESTS = [
  'headered input skips only its header and retains data rows',
  'headerless input keeps its first row',
  'UTF-8 BOM is removed without changing the first row',
  'UTF-8 BOM is stripped from parsed header and headerless first cell',
]
export const CSV_SUITE: TestSuiteDef = { command: 'node', args: ['--test', '--test-reporter=tap', 'tests/csv.test.ts'], entrypoint: 'tests/csv.test.ts', timeoutMs: 60000, maxOutputBytes: 1000000, requiredTests: CSV_REQUIRED_TESTS }

const gitEnv = () => ({ ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_TERMINAL_PROMPT: '0', GIT_NO_REPLACE_OBJECTS: '1' })
export function git(repo: string, args: string[], extra: NodeJS.ProcessEnv = {}): string {
  try { return execFileSync('git', args, { cwd: repo, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], env: { ...gitEnv(), ...extra } }).trim() }
  catch (e: any) { throw new CliCommandError('GIT_FAILED', `git ${args[0]} failed: ${String(e.stderr ?? e.message).split('\n')[0].slice(0, 300)}`) }
}

export function bindRepository(repoInput: string, shaInput: string | undefined): { repo: string; sha: string } {
  const abs = path.resolve(repoInput)
  if (!fs.existsSync(abs)) throw new CliCommandError('REPO_NOT_FOUND', `Repository not found: ${abs}`, { fix: 'Pass --repo <path to a Git checkout>' })
  const real = fs.realpathSync.native(abs)
  if (real !== abs && path.relative(real, abs) !== '') throw new CliCommandError('REPO_LINKED', 'Repository path contains a symlink or junction; pass the real path', { real })
  const top = git(real, ['rev-parse', '--show-toplevel'])
  if (path.relative(path.resolve(top), real) !== '') throw new CliCommandError('REPO_NOT_TOPLEVEL', `Pass the Git top level (${top}), not a subdirectory`)
  const sha = git(real, ['rev-parse', '--verify', `${shaInput && shaInput !== 'HEAD' ? shaInput : 'HEAD'}^{commit}`])
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sha)) throw new CliCommandError('INVALID_SHA', 'Could not resolve a full commit SHA')
  return { repo: real, sha }
}

/** Repository-relative paths only (a trailing '/' marks a directory); anything else is a usage error with a fix. */
export function validateRepoPaths(list: string[], field: string): string[] {
  for (const p of list) {
    try { normalizeRepoPath(p.replace(/\/+$/, '')) }
    catch { throw new CliCommandError('USAGE_PATH', `${field}: ${JSON.stringify(p.slice(0, 80))} is not a repository-relative path`, { fix: 'Use paths such as src/ or src/csv.ts: forward slashes, no leading /, no drive letter, no ..' }) }
  }
  return list
}

export function parseList(v: string | undefined, def: string[]): string[] {
  if (v === undefined || v === '') return def
  return v.split(',').map(s => s.trim()).filter(Boolean)
}

/** `role=model:family` (family required so reviewer independence can be checked). */
export function parseModelSpec(spec: string): [Role, ModelChoice] {
  const m = /^([a-z_]+)=([^:\s]+):([A-Za-z0-9._-]+)$/.exec(spec)
  if (!m || !(ROLES as readonly string[]).includes(m[1])) throw new CliCommandError('USAGE_MODEL', `--model expects role=model:family with role in ${ROLES.join(', ')}`)
  return [m[1] as Role, { model: m[2], family: m[3] }]
}

export function parseEscalationModeSpec(spec: string): [Role, EscalationMode] {
  const [role, mode, extra] = spec.split('=')
  if (extra !== undefined || !ROLES.includes(role as Role) || !ESCALATION_MODES.includes(mode as EscalationMode))
    throw new CliCommandError('USAGE_MODEL', '--escalation-mode expects role=auto|manual')
  return [role as Role, mode as EscalationMode]
}

export function parseEscalationTriggersSpec(spec: string): [Role, EscalationTrigger[]] {
  const [role, list, extra] = spec.split('=')
  const triggers = (list ?? '').split('+')
  if (extra !== undefined || !ROLES.includes(role as Role) || new Set(triggers).size !== triggers.length ||
      triggers.some(t => !ESCALATION_TRIGGERS.includes(t as EscalationTrigger)))
    throw new CliCommandError('USAGE_MODEL', `--escalation-triggers expects role=trigger[+trigger...] from ${ESCALATION_TRIGGERS.join(', ')}`)
  return [role as Role, triggers as EscalationTrigger[]]
}

export type ProjectAnswers = {
  id?: string; mode?: 'solo' | 'team'; repo?: string; sha?: string
  allowedPaths?: string[]; blockedPaths?: string[]; snapshotPaths?: string[]; actions?: string[]; testSuites?: string[]
  executionModes?: Array<'deterministic' | 'agent'>
  models?: Partial<Record<Role, ModelChoice>>; review?: Partial<LocalProject['review']>; limits?: Partial<LocalProject['limits']>
  repository?: { host: string; repoId: string }
}

export function buildLocalProject(a: ProjectAnswers & { id: string; repo: string; sha: string }): LocalProject {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(a.id)) throw new CliCommandError('INVALID_PROJECT_ID', 'Project id: letters, digits, . _ : - (max 128)')
  const mode = a.mode ?? 'solo'
  if (mode !== 'solo' && mode !== 'team') throw new CliCommandError('INVALID_MODE', 'Mode must be solo or team')
  const limits = { maxCalls: 4, maxDurationMs: 300000, maxConcurrency: 4, approvalTtlSec: 3600, ...(a.limits ?? {}) }
  for (const [k, v] of Object.entries(limits)) if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || (k !== 'maxCostUsd' && (!Number.isSafeInteger(v) || v < 1))) throw new CliCommandError('INVALID_LIMIT', `Limit ${k} must be a positive integer`)
  validateRepoPaths(a.allowedPaths ?? [], 'allowedPaths'); validateRepoPaths(a.blockedPaths ?? [], 'blockedPaths'); validateRepoPaths(a.snapshotPaths ?? [], 'snapshotPaths')
  const executionModes = a.executionModes ?? ['deterministic']
  if (!executionModes.length || executionModes.some(m => m !== 'deterministic' && m !== 'agent')) throw new CliCommandError('INVALID_EXEC_MODE', 'Execution modes: deterministic and/or agent')
  return {
    projectId: a.id, mode, targetRepo: a.repo, baseSha: a.sha, ...(a.repository ? { repository: a.repository } : {}),
    allowedPaths: a.allowedPaths ?? ['src/'], blockedPaths: a.blockedPaths ?? [], allowedActions: a.actions ?? ['propose', 'research_note', 'apply_local_patch'],
    snapshotPaths: a.snapshotPaths ?? ['src/', 'tests/'], testSuites: a.testSuites ?? [], executionModes, syntheticFixture: false,
    models: a.models ?? {}, review: { independent: true, distinctModelFamily: true, minReviewers: 1, ...(a.review ?? {}) }, limits,
  }
}

export function tutorialTeamDeclaration(flowVersion: string): TeamDeclaration {
  return {
    schemaVersion: 1, kind: 't3-flow-team', projectId: 'csv-demo', flowVersion: `^${flowVersion.replace(/-.*$/, '')}${flowVersion.includes('-') ? flowVersion.slice(flowVersion.indexOf('-')) : ''}`,
    roles: { required: ['research_reproduction', 'research_impact', 'author', 'reviewer'] }, models: {},
    paths: { allowed: ['src/'], blocked: ['secrets/'] }, actions: { allowed: ['propose', 'research_note', 'apply_local_patch'] },
    tests: { required: ['csv'] }, review: { independent: true, distinctModelFamily: true, minReviewers: 1 },
    journal: { local: 'required', delivery: 'none', retentionDays: 30 }, limits: { maxCalls: 4, maxDurationMs: 300000, maxConcurrency: 4, approvalTtlSec: 3600 },
  }
}

const TUTORIAL_MARKER = 'Synthetic tutorial repository created by node cli/main.ts demo/setup\n'

/** A marker in a working tree is not proof that the commit contains the bundled tests.
 * Compare every blob (including the marker and optional declaration) and reject extra files. */
export function verifyTutorial(repo: string, sha: string, repoRoot: string, team?: TeamDeclaration | null): void {
  const source = path.join(repoRoot, 'examples', 'csv-first-row', 'repo')
  const expected = new Map<string, Buffer>()
  for (const file of fs.readdirSync(source, { recursive: true, encoding: 'utf8' })) {
    const local = path.join(source, file)
    if (fs.lstatSync(local).isFile()) expected.set(file.split(path.sep).join('/'), fs.readFileSync(local))
  }
  expected.set('.t3-flow-tutorial', Buffer.from(TUTORIAL_MARKER))
  if (team) expected.set('.orchestration/team.json', Buffer.from(JSON.stringify(team, null, 2) + '\n'))
  const reject = () => { throw new CliCommandError('TUTORIAL_CHANGED', 'The tutorial commit differs from the bundled CSV fixture', { fix: 'Use a fresh profile for the tutorial, or register the changed repository with --method manual' }) }
  const entries = git(repo, ['ls-tree', '-rz', sha]).split('\0').filter(Boolean)
  if (entries.length !== expected.size) reject()
  for (const entry of entries) {
    const match = /^100(?:644|755) blob ([a-f0-9]+)\t(.+)$/.exec(entry)
    if (!match || !expected.has(match[2])) return reject()
    const hash = execFileSync('git', ['hash-object', '--stdin'], { cwd: repo, env: gitEnv(), input: expected.get(match[2]), encoding: 'utf8', windowsHide: true }).trim()
    if (hash !== match[1]) reject()
  }
}

/** Creates (or reuses) the synthetic CSV repository used by the tutorial. Never touches other repos. */
export function ensureTutorialRepo(dir: string, repoRoot: string, opts: { team?: TeamDeclaration | null } = {}): { repo: string; sha: string; created: boolean } {
  const target = path.resolve(dir)
  if (fs.existsSync(path.join(target, '.git'))) {
    const marker = path.join(target, '.t3-flow-tutorial')
    if (!fs.existsSync(marker)) throw new CliCommandError('TUTORIAL_DIR_FOREIGN', `${target} is a Git repository that was not created by the tutorial`)
    const bound = bindRepository(target, 'HEAD')
    verifyTutorial(bound.repo, bound.sha, repoRoot, opts.team)
    return { ...bound, created: false }
  }
  if (fs.existsSync(target) && fs.readdirSync(target).length) throw new CliCommandError('TUTORIAL_DIR_NOT_EMPTY', `${target} exists and is not empty`)
  fs.mkdirSync(target, { recursive: true })
  fs.cpSync(path.join(repoRoot, 'examples', 'csv-first-row', 'repo'), target, { recursive: true })
  fs.writeFileSync(path.join(target, '.t3-flow-tutorial'), TUTORIAL_MARKER)
  if (opts.team) { fs.mkdirSync(path.join(target, '.orchestration'), { recursive: true }); fs.writeFileSync(path.join(target, '.orchestration', 'team.json'), JSON.stringify(opts.team, null, 2) + '\n') }
  git(target, ['init', '-q', '-b', 'main'])
  git(target, ['-c', 'core.autocrlf=false', 'add', '-A'])
  git(target, ['-c', 'user.name=Synthetic Owner', '-c', 'user.email=owner@example.invalid', '-c', 'core.autocrlf=false', 'commit', '-q', '-m', 'synthetic base'])
  const bound = bindRepository(target, 'HEAD')
  verifyTutorial(bound.repo, bound.sha, repoRoot, opts.team)
  return { ...bound, created: true }
}

export function tutorialProjectAnswers(mode: 'solo' | 'team'): ProjectAnswers {
  return { id: 'csv-demo', mode, allowedPaths: ['src/'], blockedPaths: [], snapshotPaths: ['src/', 'tests/', 'fixtures/'], actions: ['propose', 'research_note', 'apply_local_patch'], testSuites: ['csv'], executionModes: ['deterministic'] }
}
