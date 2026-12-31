// Run this verifier from a protected revision. The CI collector supplies the evidence file.
// No checkout modules, profile, local success marker, test commands or hooks are loaded here.
import { execFileSync } from 'node:child_process'
import { lstatSync, readFileSync, realpathSync } from 'node:fs'
import { isAbsolute, relative, sep } from 'node:path'
import { parseArgs } from 'node:util'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { readTeamRulesAtSha, TeamRulesError } from '../engine/team-rules.ts'

export type TrustedPolicy = {
  schemaVersion: 1; projectId: string; rulesHash: string; requiredTests: string[]
  review: { independent: true; minReviewers: number; distinctModelFamily: boolean }
}
export type CIReport = {
  schemaVersion: 1; sha: string; authorId: string; authorModelFamily?: string
  tests: { name: string; status: 'pass' | 'fail' | 'skip' }[]
  reviews: { sha: string; reviewerId: string; reviewerModel: string; reviewerModelFamily: string; verdict: 'clean' | 'changes_requested' }[]
}
export type Verdict = { sha: string; rulesHash: string | null; verdict: 'pass' | 'fail'; reasons: string[] }
export type VerificationFiles = { repo: string; sha: string; trustedPolicy: string; report: string }

function git(repo: string, args: string[]) {
  return execFileSync('git', ['--no-optional-locks', '--no-replace-objects', ...args], {
    cwd: repo, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], timeout: 10_000,
    env: { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '', GIT_NO_LAZY_FETCH: '1' },
  }).trim()
}

function readEvidence(repo: string, file: string) {
  const path = realpathSync(file)
  const rel = relative(repo, path)
  if (!isAbsolute(rel) && !rel.startsWith('..' + sep)) throw new Error('Input inside candidate checkout')
  const stat = lstatSync(path)
  if (!stat.isFile() || stat.size > 1024 * 1024) throw new Error('Invalid evidence file')
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path)))
}

const id = (x: unknown): x is string => typeof x === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(x)
function exact(x: unknown, names: string[], optional: string[] = []) {
  return x !== null && typeof x === 'object' && !Array.isArray(x) && names.every(k => Object.hasOwn(x, k)) &&
    Object.keys(x).every(k => names.includes(k) || optional.includes(k))
}

function validPolicy(p: TrustedPolicy) {
  return exact(p, ['schemaVersion', 'projectId', 'rulesHash', 'requiredTests', 'review']) &&
    p.schemaVersion === 1 && id(p.projectId) && typeof p.rulesHash === 'string' && /^[a-f0-9]{64}$/.test(p.rulesHash) &&
    Array.isArray(p.requiredTests) && p.requiredTests.every(id) && new Set(p.requiredTests).size === p.requiredTests.length &&
    exact(p.review, ['independent', 'minReviewers', 'distinctModelFamily']) && p.review.independent === true &&
    Number.isSafeInteger(p.review.minReviewers) && p.review.minReviewers >= 1 && typeof p.review.distinctModelFamily === 'boolean'
}

function validReport(r: CIReport) {
  return exact(r, ['schemaVersion', 'sha', 'authorId', 'tests', 'reviews'], ['authorModelFamily']) &&
    r.schemaVersion === 1 && id(r.authorId) && Array.isArray(r.tests) && Array.isArray(r.reviews) &&
    (r.authorModelFamily === undefined || id(r.authorModelFamily)) &&
    r.tests.every(t => exact(t, ['name', 'status']) && id(t.name) && ['pass', 'fail', 'skip'].includes(t.status)) &&
    new Set(r.tests.map(t => t.name)).size === r.tests.length &&
    r.reviews.every(v => exact(v, ['sha', 'reviewerId', 'reviewerModel', 'reviewerModelFamily', 'verdict']) &&
      id(v.reviewerId) && id(v.reviewerModelFamily) && typeof v.reviewerModel === 'string' &&
      /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/.test(v.reviewerModel) &&
      (v.reviewerModel === 'human') === (v.reviewerModelFamily === 'human') &&
      ['clean', 'changes_requested'].includes(v.verdict))
}

export function verifyCI({ repo, sha, trustedPolicy, report }: VerificationFiles): Verdict {
  const reasons = new Set<string>()
  let rulesHash: string | null = null
  function done(reason?: string): Verdict {
    if (reason) reasons.add(reason)
    return { sha, rulesHash, verdict: reasons.size ? 'fail' : 'pass', reasons: [...reasons] }
  }
  if (typeof sha !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sha)) return done('INVALID_SHA')
  let policy: TrustedPolicy, evidence: CIReport
  try {
    repo = realpathSync(git(repo, ['rev-parse', '--show-toplevel']))
    if (git(repo, ['cat-file', '-t', sha]) !== 'commit') return done('INVALID_SHA')
    if (git(repo, ['for-each-ref', '--count=1', 'refs/replace'])) return done('GIT_REPLACEMENT_REF')
  } catch { return done('INVALID_SHA') }
  try {
    policy = readEvidence(repo, trustedPolicy)
    if (!validPolicy(policy)) return done('INVALID_POLICY')
  } catch { return done('INVALID_POLICY') }
  try {
    evidence = readEvidence(repo, report)
    if (!validReport(evidence)) return done('INVALID_REPORT')
  } catch { return done('INVALID_REPORT') }
  if (evidence.sha !== sha || evidence.reviews.some(v => v.sha !== sha)) reasons.add('STALE_SHA')
  try {
    const at = readTeamRulesAtSha(repo, sha)
    if (!at.present) return done('TEAM_RULES_MISSING_AT_SHA')
    rulesHash = at.hash
    if (rulesHash !== policy.rulesHash) return done('TEAM_RULES_CHANGED')
    const team = at.decl
    if (team.projectId !== policy.projectId) return done('TEAM_PROJECT_MISMATCH')
    const tests = new Map(evidence.tests.map(t => [t.name, t.status]))
    const required = new Set([...policy.requiredTests, ...team.tests.required])
    if (!required.size) reasons.add('NO_REQUIRED_TESTS')
    for (const name of required) {
      if (!tests.has(name)) reasons.add('MISSING_REQUIRED_TEST:' + name)
      else if (tests.get(name) !== 'pass') reasons.add('TEST_NOT_PASSED:' + name)
    }
    const distinct = team.review.distinctModelFamily || policy.review.distinctModelFamily
    const allowed = team.models.reviewer
    const reviewers = new Set<string>()
    for (const review of evidence.reviews) {
      const who = review.reviewerId.toLowerCase()
      // "human" is a reserved model/family pair. It confers no exemption from pinned rules.
      if (allowed && !allowed.allowed.includes(review.reviewerModel)) reasons.add('REVIEWER_MODEL_NOT_ALLOWED')
      if (allowed?.families && !allowed.families.includes(review.reviewerModelFamily)) reasons.add('REVIEWER_FAMILY_NOT_ALLOWED')
      if (review.verdict !== 'clean') reasons.add('REVIEW_NOT_CLEAN')
      if (who === evidence.authorId.toLowerCase() || (distinct && (!review.reviewerModelFamily ||
          !evidence.authorModelFamily || review.reviewerModelFamily.toLowerCase() === evidence.authorModelFamily.toLowerCase()))) {
        reasons.add('REVIEW_NOT_INDEPENDENT')
      }
      reviewers.add(who)
    }
    if (reviewers.size < Math.max(team.review.minReviewers, policy.review.minReviewers)) reasons.add('REVIEW_REQUIRED')
    return done()
  } catch (error) {
    return done(error instanceof TeamRulesError ? error.code : 'VERIFICATION_ERROR')
  }
}

if (import.meta.main) {
  let result: Verdict
  try {
    const { values } = parseArgs({ options: {
      repo: { type: 'string' }, sha: { type: 'string' }, 'trusted-policy': { type: 'string' }, report: { type: 'string' },
    } })
    const { repo, sha, 'trusted-policy': trustedPolicy, report } = values
    if (!repo || !sha || !trustedPolicy || !report) throw new Error('Missing arguments')
    result = verifyCI({ repo, sha, trustedPolicy, report })
  } catch {
    result = { sha: '', rulesHash: null, verdict: 'fail', reasons: ['INVALID_ARGUMENTS'] }
  }
  console.log(JSON.stringify(result))
  process.exitCode = result.verdict === 'pass' ? 0 : 1
}
