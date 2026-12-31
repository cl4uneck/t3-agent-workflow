import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'

const repo = path.resolve(import.meta.dirname, '..')
function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'flow wizard '))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 }))
  const profile = path.join(root, 'profile')
  const file = path.join(profile, 'profile.json')
  function setup(args: string[], lines?: string[], status = 0, env: NodeJS.ProcessEnv = {}) {
    const r = spawnSync(process.execPath, [path.join(repo, 'cli', 'main.ts'), 'setup', '--profile', profile, ...args], {
      windowsHide: true, encoding: 'utf8', timeout: 120_000, input: lines && lines.join('\n') + '\n',
      env: { ...process.env, TMP: root, TEMP: root, TMPDIR: root, T3_WORKFLOW_STATE_DIR: '', T3_FLOW_SKIP_AUTO_DEMO: '',
        T3_FLOW_TEST_TTY: lines ? '1' : '', ...env },
    })
    assert.ifError(r.error)
    assert.equal(r.status, status, r.stdout + r.stderr)
    assert.deepEqual(fs.readdirSync(root).filter(s => s.startsWith('t3-flow-check-')), [])
    return { stdout: r.stdout, prompts: r.stderr, json: args.includes('--json') ? JSON.parse(r.stdout) : null }
  }
  return { root, file, setup, read: () => JSON.parse(fs.readFileSync(file, 'utf8')) }
}

function checkDemo(report: any, mode: string) {
  assert.equal(report.ok, true)
  const d = report.demoCheck
  assert.match(d.runId, /\S/)
  assert.deepEqual(d, { ok: true, mode, match: true, runId: d.runId, journalVerified: true, signed: false })
}

test('tutorial setup verifies an unsigned isolated demo and terminates without recursion', t => {
  const { setup } = fixture(t)
  checkDemo(setup(['--method', 'tutorial', '--mode', 'solo', '--yes', '--json']).json, 'solo')
})

for (const mode of ['solo', 'team']) test(`update verifies a ${mode} demo in JSON and human reports`, t => {
  const { setup } = fixture(t)
  const init = setup(['--method', 'tutorial', '--mode', mode, '--accept-team-rules', '--yes', '--skip-demo', '--json'])
  assert.equal(init.json.demoCheck, null)
  checkDemo(setup(['--update', '--json']).json, mode)
  assert.match(setup(['--update']).stdout, /demo: MATCH \(run \S+, journal verified, unsigned\)/)
})

test('interactive Solo saves a trusted suite, independent role models and custom limits', t => {
  const { setup, read } = fixture(t)
  const { prompts } = setup(['--skip-demo'], [
    'manual', 'solo', repo, 'sample', '', 'src/', 'private/', 'src/,tests/',
    'y', 'unit', 'tests/unit.test.ts', 'first,second',
    'y', 'writer:a', '', '', 'writer:a', '', '', 'writer:a', 'backup:b', 'expert:c', 'auto', 'reader:d', '', '',
    '8', '90000', '3', '600', '1.5', 'y',
  ])
  for (let i = 1; i <= 8; i++) assert.ok(prompts.includes(`Step ${i}/8`))
  assert.doesNotMatch(prompts, /\.orchestration\/team\.json|Team rules can only/)
  for (const text of ['Define a new local node --test suite now? (y/n) [n]', 'Configure AI models for agent mode now? (y/n) [n]',
    'author escalation mode (manual/auto) [manual]', 'maxCalls (', 'maxDurationMs (', 'maxConcurrency (', 'approvalTtlSec (', 'maxCostUsd ('])
    assert.ok(prompts.includes(text), text)
  const profile = read()
  const p = profile.projects.sample
  assert.equal(p.mode, 'solo')
  assert.deepEqual(p.blockedPaths, ['private/'])
  assert.deepEqual(p.testSuites, ['unit'])
  assert.deepEqual(profile.testSuites.unit.args, ['--test', '--test-reporter=tap', 'tests/unit.test.ts'])
  assert.deepEqual(profile.testSuites.unit.requiredTests, ['first', 'second'])
  assert.deepEqual(p.executionModes, ['deterministic', 'agent'])
  assert.deepEqual(profile.modelCatalog.sort(), ['backup', 'expert', 'reader', 'writer'])
  assert.deepEqual(p.models.author, { model: 'writer', family: 'a', fallback: { model: 'backup', family: 'b' },
    escalation: { model: 'expert', family: 'c' }, escalationMode: 'auto' })
  assert.deepEqual(p.models.reviewer, { model: 'reader', family: 'd' })
  assert.deepEqual(p.limits, { maxCalls: 8, maxDurationMs: 90000, maxConcurrency: 3, approvalTtlSec: 600, maxCostUsd: 1.5 })
  const second = setup(['--skip-demo', '--no-active-t3-runs'], ['', '', repo, 'another', '', '', '', '', 'unit', '', '', '', '', '', '', 'y'])
  assert.match(second.prompts, /unit: node --test --test-reporter=tap tests\/unit.test.ts/)
  assert.deepEqual(read().projects.another.testSuites, ['unit'])
  assert.deepEqual(read().projects.another.executionModes, ['deterministic'])
})

test('interactive Team explains the declaration only after choosing the mode', t => {
  const { setup, read } = fixture(t)
  const { prompts } = setup(['--skip-demo'], ['tutorial', 'team', '', '', '', '', '', 'y', 'y'])
  assert.match(prompts, /Project mode \(solo\/team\)[\s\S]*\.orchestration\/team\.json[\s\S]*Step 4\/8/)
  assert.equal(read().projects['csv-demo'].mode, 'team')
})

test('answers cannot confirm, accept rules, select models or enable execution', t => {
  const { setup, root, file } = fixture(t)
  const answers = path.join(root, 'answers.json')
  for (const value of [{ confirm: true }, { acceptTeamRules: true }, { t3Executable: 'x' }, { project: { models: {} } },
    { project: { executionModes: ['agent'] } }, { project: { syntheticFixture: true } }, { project: { review: {} } }]) {
    fs.writeFileSync(answers, JSON.stringify(value))
    assert.equal(setup(['--answers', answers, '--yes', '--json'], undefined, 1).json.code, 'ANSWERS_HUMAN_ONLY_FIELD')
  }
  assert.equal(fs.existsSync(file), false)
})

test('empty method flag rejects tutorial answers before creating a tutorial repository', t => {
  const { setup, root, file } = fixture(t)
  const answers = path.join(root, 'answers.json')
  fs.writeFileSync(answers, JSON.stringify({ method: 'tutorial' }))
  assert.equal(setup(['--method=', '--answers', answers, '--yes', '--json'], undefined, 1).json.code, 'USAGE')
  assert.equal(fs.existsSync(file), false)
  assert.equal(fs.existsSync(path.join(root, 'profile', 'tutorial')), false)
})

test('model flags use the effective policy including alternate reviewer families', t => {
  const { setup, read } = fixture(t)
  const args = ['--method', 'manual', '--repo', repo, '--project', 'flags', '--yes', '--skip-demo', '--json',
    '--model', 'research_reproduction=writer:a,research_impact=writer:a,author=writer:a,reviewer=reader:b', '--model-fallback', 'author=backup:c',
    '--escalation-mode', 'author=auto', '--escalation-triggers', 'author=high_risk+test_failure', '--model-escalation']
  assert.equal(setup([...args, 'author=expert:b'], undefined, 1).json.code, 'POLICY_CONFLICT')
  const result = setup([...args, 'author=expert:d']).json
  assert.deepEqual(result.effective.models.author.escalationTriggers, ['high_risk', 'test_failure'])
  assert.deepEqual(read().modelCatalog.sort(), ['backup', 'expert', 'reader', 'writer'])
})

test('demo failure rolls back both setup and update and removes temporary profiles', t => {
  const { setup, file } = fixture(t)
  const crash = { T3_FLOW_TEST_CRASH_AFTER: 'branch-reproduction' }
  const args = ['--method', 'manual', '--repo', repo, '--yes', '--json']
  assert.equal(setup(args, undefined, 1, crash).json.code, 'DEMO_CHECK_FAILED')
  assert.equal(fs.existsSync(file), false)
  setup([...args, '--skip-demo'])
  const before = fs.readFileSync(file)
  assert.equal(setup(['--update', '--json'], undefined, 1, crash).json.code, 'DEMO_CHECK_FAILED')
  assert.deepEqual(fs.readFileSync(file), before)
})

test('non-ASCII repo folder derives a valid default project id; explicit invalid --project still fails', t => {
  const { setup, read } = fixture(t)
  const cyr = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'flow cyr ')), '\u043e\u043a\u0435\u0441\u0442\u0440\u0430\u0446\u0438\u044f')
  t.after(() => fs.rmSync(path.dirname(cyr), { recursive: true, force: true, maxRetries: 3 }))
  fs.mkdirSync(cyr)
  const git = (...a: string[]) => spawnSync('git', ['-C', cyr, ...a], { encoding: 'utf8', windowsHide: true })
  assert.equal(git('init', '-q').status, 0)
  fs.writeFileSync(path.join(cyr, 'a.txt'), 'a')
  assert.equal(git('add', '.').status, 0)
  assert.equal(git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'init').status, 0)
  const args = ['--method', 'manual', '--repo', cyr, '--yes', '--skip-demo', '--json']
  assert.equal(setup([...args, '--project=---'], undefined, 1).json.code, 'INVALID_PROJECT_ID')
  setup(args)
  const ids = Object.keys(read().projects)
  assert.equal(ids.length, 1)
  assert.match(ids[0], /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/)
})
