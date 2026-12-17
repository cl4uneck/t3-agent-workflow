import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const checkout = resolve(import.meta.dirname, '..')

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 't3 setup '))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const target = join(root, 'target')
  const state = join(root, 'state')
  const file = join(state, 'config', 'policy.json')
  mkdirSync(target)
  mkdirSync(join(state, 'config'), { recursive: true })
  const git = (...args) => execFileSync('git', args, { cwd: target, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
    '-c', 'commit.gpgSign=false', 'commit', '-q', '--allow-empty', '-m', 'fixture')
  const sha = git('rev-parse', 'HEAD')
  const project = { targetRepo: target, pinnedSyntheticFixtureSha: sha,
    allowDeterministicMode: true, allowedSnapshotPaths: ['src/'] }
  const policy = { projects: { demo: project } }
  function check(mode, base = sha, valid = true) {
    const json = JSON.stringify(policy)
    writeFileSync(file, json)
    const result = spawnSync(process.execPath, ['tools/check-policy.mjs', 'demo', target, base, mode], {
      cwd: checkout, encoding: 'utf8', timeout: 15000,
      env: { ...process.env, T3_WORKFLOW_STATE_DIR: state, T3_WORKFLOW_POLICY_FILE: file }
    })
    assert.equal(result.status, valid ? 0 : 1, result.stderr)
    assert.equal(readFileSync(file, 'utf8'), json)
    assert.deepEqual(readdirSync(state), ['config'])
    const output = JSON.parse(valid ? result.stdout : result.stderr)
    assert.equal(output.ok, valid)
    return output
  }
  return { project, policy, root, check }
}

test('setup checks the owner pin against both the input and Git HEAD', t => {
  const { project, check } = fixture(t)
  assert.equal(check('deterministic').syntheticTestsEnabled, false)
  delete project.pinnedSyntheticFixtureSha
  assert.match(check('deterministic', undefined, false).error, /Pin the approved/)
  project.pinnedSyntheticFixtureSha = 'a'.repeat(40)
  assert.match(check('deterministic', undefined, false).error, /untrusted fixture SHA/)
  assert.match(check('deterministic', project.pinnedSyntheticFixtureSha, false).error, /Target HEAD/)
})

test('all presets allow three unmetered research calls and reject unsafe routes offline', t => {
  const { project, policy, root, check } = fixture(t)
  policy.agentProject = { t3Home: root, t3Executable: process.execPath }
  project.models = { reproduction: 'a', impact: 'b', reproductionModelFamily: 'one', impactModelFamily: 'one' }
  project.researchReviewerModel = 'c'
  project.researchReviewerModelFamily = 'two'
  project.modelProfiles = { a: { paid: false }, b: { paid: false }, c: { paid: false } }
  for (const name of ['economical', 'balanced', 'quality']) {
    const preset = JSON.parse(readFileSync(join(checkout, 'presets', name + '.json'), 'utf8'))
    assert.deepEqual(Object.keys(preset), ['budget'])
    assert.equal(preset.budget.maxCostUsd, 0)
    project.budget = preset.budget
    check('agent')
  }
  project.researchReviewerModelFamily = ' ONE '
  assert.match(check('agent', undefined, false).error, /independent/)
  project.researchReviewerModelFamily = 'two'
  project.modelProfiles.a = { paid: true }
  assert.match(check('agent', undefined, false).error, /paid_route_blocked/)
  project.modelProfiles.a = { paid: false, available: false }
  assert.match(check('agent', undefined, false).error, /model_unavailable/)
  project.modelProfiles.a = { paid: false }
  project.modelProfiles.c = { paid: true, providerHardLimitEnforced: true, costPerCallUsd: 1 }
  assert.match(check('agent', undefined, false).error, /budget_exhausted/)
  for (const invalid of ['$0', '0', -1, null, false]) {
    project.budget.maxCostUsd = invalid
    assert.match(check('agent', undefined, false).error, /maxCostUsd must be/)
  }
  project.budget.maxCostUsd = 1
  check('agent')
})
