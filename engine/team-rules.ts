// engine/team-rules.ts — v1.1 reading, pinning and verifying the Team declaration.
//
// The declaration is read from a COMMIT (`git show <sha>:.orchestration/team.json`), never from the
// working tree, so an uncommitted edit cannot change what a run sees. The owner pins an accepted
// version into the trusted profile (<state>/config/team/<project>/<hash>.json, write-once). Before
// every run the declaration at the run's base SHA must hash to the pinned value; any difference
// stops the run until the owner explicitly accepts the new rules. Pinned copies are re-hashed on load.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { buildScrubbedEnv } from './sanitize.ts'
import { canonicalJson } from './canonical.ts'
import { TEAM_FILE, teamRulesHash, validateTeamDeclaration, TeamSchemaError } from '../shared/team-schema.ts'
import type { TeamDeclaration } from '../shared/team-schema.ts'

export class TeamRulesError extends Error {
  code: string
  fix: string
  constructor(code: string, message: string, fix: string) { super(message); this.name = 'TeamRulesError'; this.code = code; this.fix = fix }
}

const MAX_RULES_BYTES = 64 * 1024

function git(repo: string, args: string[]): Buffer {
  return execFileSync('git', ['--no-optional-locks', ...args], {
    cwd: repo, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, maxBuffer: MAX_RULES_BYTES + 1024,
    env: { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_TERMINAL_PROMPT: '0' },
  })
}

export type RulesAtSha = { present: false } | { present: true; decl: TeamDeclaration; hash: string }

export function readTeamRulesAtSha(repo: string, sha: string): RulesAtSha {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sha)) throw new TeamRulesError('INVALID_SHA', 'base SHA must be a full hex commit id', 'Pin the project to a full commit SHA')
  let raw: Buffer
  try {
    const type = git(repo, ['cat-file', '-t', `${sha}:${TEAM_FILE}`]).toString('utf8').trim()
    if (type !== 'blob') throw new TeamRulesError('TEAM_RULES_INVALID', `${TEAM_FILE} at ${sha.slice(0, 12)} is not a file`, 'Commit a regular JSON file')
    const mode = git(repo, ['ls-tree', sha, '--', TEAM_FILE]).toString('utf8').split(/\s/)[0]
    if (mode === '120000') throw new TeamRulesError('TEAM_RULES_INVALID', `${TEAM_FILE} is a symlink`, 'Commit a regular JSON file')
    raw = git(repo, ['show', `${sha}:${TEAM_FILE}`])
  } catch (e) {
    if (e instanceof TeamRulesError) throw e
    return { present: false }
  }
  if (raw.length > MAX_RULES_BYTES) throw new TeamRulesError('TEAM_RULES_INVALID', `${TEAM_FILE} exceeds ${MAX_RULES_BYTES} bytes`, 'Shrink the declaration')
  let parsed: unknown
  try { parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)) } catch { throw new TeamRulesError('TEAM_RULES_INVALID', `${TEAM_FILE} is not valid UTF-8 JSON`, 'Fix the JSON and commit it') }
  try {
    const decl = validateTeamDeclaration(parsed)
    return { present: true, decl, hash: teamRulesHash(decl) }
  } catch (e) {
    if (e instanceof TeamSchemaError) throw new TeamRulesError('TEAM_RULES_INVALID', e.message, 'Fix the declaration according to docs/TEAM.md and commit it')
    throw e
  }
}

/** Working-tree copy, for diagnostics only (never used to decide permissions). */
export function workingTreeRulesHash(repo: string): string | null {
  try {
    const file = path.join(repo, TEAM_FILE)
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (!st || !st.isFile()) return null
    return teamRulesHash(validateTeamDeclaration(JSON.parse(fs.readFileSync(file, 'utf8'))))
  } catch { return 'invalid' }
}

function pinFile(teamDir: string, projectId: string, hash: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(projectId) || !/^[a-f0-9]{64}$/.test(hash)) throw new TeamRulesError('TEAM_PIN_INVALID', 'invalid project id or hash', '')
  return path.join(teamDir, projectId.replace(/:/g, '_'), `${hash}.json`)
}

/** Write-once pinned copy. Re-pinning the same rules is a no-op. */
export function pinTeamRules(teamDir: string, projectId: string, decl: TeamDeclaration): { hash: string; file: string } {
  const hash = teamRulesHash(decl)
  const file = pinFile(teamDir, projectId, hash)
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  if (fs.existsSync(file)) { loadPinnedRules(teamDir, projectId, hash); return { hash, file } }
  fs.writeFileSync(file, canonicalJson(decl) + '\n', { flag: 'wx', mode: 0o400 })
  return { hash, file }
}

export function loadPinnedRules(teamDir: string, projectId: string, hash: string): TeamDeclaration {
  const file = pinFile(teamDir, projectId, hash)
  const st = fs.lstatSync(file, { throwIfNoEntry: false })
  if (!st || !st.isFile() || st.isSymbolicLink()) throw new TeamRulesError('TEAM_PIN_MISSING', 'pinned team rules are missing from the trusted profile', 'Accept the rules again: node cli/main.ts projects accept-rules --project <id>')
  let decl: TeamDeclaration
  try { decl = validateTeamDeclaration(JSON.parse(fs.readFileSync(file, 'utf8'))) } catch { throw new TeamRulesError('TEAM_PIN_CORRUPT', 'pinned team rules are not a valid declaration', 'Restore the profile from backup or accept the rules again') }
  if (teamRulesHash(decl) !== hash) throw new TeamRulesError('TEAM_PIN_CORRUPT', 'pinned team rules do not match their recorded hash (tampered?)', 'Restore the profile from backup or accept the rules again')
  return decl
}

/** Mandatory pre-run check for Team projects. */
export function verifyTeamRulesAt(repo: string, sha: string, pinnedHash: string): { ok: true; hash: string } {
  const at = readTeamRulesAtSha(repo, sha)
  if (!at.present) throw new TeamRulesError('TEAM_RULES_MISSING_AT_SHA', `${TEAM_FILE} is absent at ${sha.slice(0, 12)}; Team mode never falls back to Solo`, 'Commit the declaration or explicitly switch the project to Solo with configure --mode solo')
  if (at.hash !== pinnedHash) throw new TeamRulesError('TEAM_RULES_CHANGED', `${TEAM_FILE} at ${sha.slice(0, 12)} (hash ${at.hash.slice(0, 12)}) differs from the pinned rules (${pinnedHash.slice(0, 12)})`, 'Review the change, then accept it explicitly: node cli/main.ts projects accept-rules --project <id>')
  return { ok: true, hash: at.hash }
}
