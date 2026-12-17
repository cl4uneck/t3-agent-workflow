// Check the owner's intended triage input before starting T3. No model dispatch.
import { existsSync, statSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { isAbsolute } from 'node:path'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { projectPolicy, trustedPolicy } from '../workflows/lib/snapshot.ts'
import { researchModels } from '../workflows/triage.ts'
import { agentBudget } from '../workflows/lib/research.ts'

function check() {
  const [projectId, targetRepo, baseSha, mode, ...extra] = process.argv.slice(2)
  if (!projectId || !targetRepo || !baseSha || !['agent', 'deterministic'].includes(mode) || extra.length) {
    throw Error('Usage: node tools/check-policy.mjs <projectId> <absoluteTarget> <baseSha> <deterministic|agent>')
  }
  // The runtime may initialize missing state directories. Require existing inputs here.
  const { T3_WORKFLOW_STATE_DIR: state, T3_WORKFLOW_POLICY_FILE: file } = process.env
  if (!state || !file || !isAbsolute(state) || !isAbsolute(file) || !existsSync(state) || !existsSync(file)) {
    throw Error('Set T3_WORKFLOW_STATE_DIR and T3_WORKFLOW_POLICY_FILE to existing absolute paths')
  }
  const policy = projectPolicy({ projectId, targetRepo, baseSha, mode })
  if (policy.pinnedSyntheticFixtureSha !== baseSha) throw Error('Pin the approved synthetic commit in policy')
  const head = execFileSync('git', ['--no-optional-locks', 'rev-parse', '--verify', 'HEAD'], {
    cwd: policy.targetRepo, encoding: 'utf8', windowsHide: true, stdio: 'pipe',
    env: { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '' }
  }).trim()
  if (head !== baseSha) throw Error('Target HEAD differs from the approved commit')
  if (mode === 'agent') {
    const project = trustedPolicy().agentProject
    const exe = project?.t3Executable
    const home = project?.t3Home
    if (!exe || !home || !isAbsolute(exe) || !isAbsolute(home) ||
        !statSync(exe).isFile() || !statSync(home).isDirectory()) {
      throw Error('Check agentProject.t3Executable and agentProject.t3Home')
    }
    researchModels(policy)
    // Exercise the same in-memory reservations as the two lanes and their reviewer.
    const budget = agentBudget(policy, 'setup-check')
    const first = budget.reserve(policy.models.reproduction)
    if (budget.maxConcurrency === 1) first.settle()
    const second = budget.reserve(policy.models.impact)
    if (budget.maxConcurrency > 1) first.settle()
    second.settle()
    budget.reserve(policy.researchReviewerModel).settle()
  }
  return { ok: true, check: 'triage-policy', mode, syntheticTestsEnabled: policy.allowSyntheticFixtureTests === true }
}

try {
  console.log(JSON.stringify(check()))
} catch (error) {
  const message = error instanceof SyntaxError ? 'Invalid policy JSON' : error.message
  console.error(JSON.stringify({ ok: false, error: message }))
  process.exitCode = 1
}
