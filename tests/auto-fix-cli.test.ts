import assert from 'node:assert/strict'
import { execFile, execFileSync, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { listen, send } from '../collab/loopback.ts'
import { sha256Hex } from '../engine/canonical.ts'
import { aggregateUsage } from '../engine/usage-adapter.ts'
import { activeWork } from '../cli/flow-context.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { startClaimsServer } from '../server/claims-server.ts'

const cli = resolve(import.meta.dirname, '../cli/main.ts')
const json = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'))
const sign = (r: any) => ['approve', '--run-id', r.runId, '--proposal', r.proposalFile, '--digest', r.digest]
const apply = (r: any) => ['fix', '--run-id', r.runId, '--apply', '--approval-id', r.approvalId, '--nonce', r.nonce]

async function fixture(t: TestContext, team = false) {
  const profile = fs.mkdtempSync(join(tmpdir(), 'flow-fix-'))
  t.after(() => fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 }))
  const run = (args: string[], preload: string[] = []) => new Promise<any>((resolve, reject) => {
    execFile(process.execPath, [...preload, cli, ...args, '--project', 'csv-demo', '--profile', profile, '--json'], {
      timeout: 120000, windowsHide: true, env: { ...process.env, T3_FLOW_PROFILE: profile,
        T3_WORKFLOW_STATE_DIR: '', T3_WORKFLOW_POLICY_FILE: '', T3_FLOW_SKIP_AUTO_DEMO: '1', T3_EXECUTABLE: '', T3CODE_LAUNCHER_PATH: '' },
    }, (err, stdout, stderr) => {
      try { assert.ok(stdout, stderr || String(err)); resolve({ ...JSON.parse(stdout), exit: err?.code ?? 0 }) }
      catch (error) { reject(error) }
    })
  })
  const ok = async (args: string[], preload?: string[]) => {
    const out = await run(args, preload)
    assert.equal(out.exit, 0, JSON.stringify(out))
    assert.equal(out.ok, true)
    return out
  }
  // setup copies only examples/csv-first-row/repo, verifying the synthetic pin.
  const setup = await ok(['setup', '--method', 'tutorial', '--yes', '--mode', ...(team ? ['team', '--accept-team-rules'] : ['solo'])])
  return { profile, run, ok, repo: setup.summary.repo, installationId: setup.installationId }
}

function ready(r: any) {
  assert.equal(r.phase, 'READY')
  assert.match(r.receipt.candidateSha, /^[a-f0-9]{40}$/)
  for (const e of [r.testReport, r.review]) {
    assert.equal(e.candidateSha, r.receipt.candidateSha)
    assert.equal(e.patchHash, r.receipt.patchHash)
  }
  assert.equal(r.testReport.complete, true)
  assert.equal(r.review.verdict, 'clean')
  assert.equal(r.targetWrites, 0)
}

test('CLI verifies exact CSV patch before signing and applying, with no source or remote writes', async t => {
  const { run, ok, repo, profile, installationId } = await fixture(t)
  const git = (...args: string[]) => execFileSync('git', ['--no-optional-locks', ...args], { cwd: repo, encoding: 'utf8', windowsHide: true }).trim()
  assert.equal(fs.readdirSync(repo, { recursive: true }).some(p => /\.(patch|diff)$/i.test(String(p))), false)
  const remote = join(profile, 'origin.git')
  git('clone', '--bare', '--quiet', '.', remote)
  git('remote', 'add', 'origin', remote)
  const state = () => ({
    sha: git('rev-parse', 'HEAD'), refs: git('ls-remote', 'origin'), status: git('status', '--porcelain'),
    index: fs.readFileSync(join(repo, '.git/index')), tree: git('ls-files', '-z').split('\0').filter(Boolean)
      .map(p => [p, sha256Hex(fs.readFileSync(join(repo, p)))]),
  })
  const before = state()
  const regression = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'tests/csv.test.ts'], { cwd: repo, encoding: 'utf8', env: { ...process.env, NODE_TEST_CONTEXT: undefined } })
  assert.equal(regression.status, 1)
  assert.match(regression.stdout, /not ok .*headerless input keeps its first row/)
  const first = await ok(['start', '--tutorial', '--auto-fix'])
  assert.equal(first.baseSha, before.sha)
  assert.equal(first.phase, 'AWAITING_APPROVAL')
  assert.equal(first.patchHash, sha256Hex(first.patch))
  assert.match(first.approveCommand, /node cli\/main.ts approve/)
  assert.equal(first.attempt, 1)
  const stateDir = join(profile, 'state')
  const active = () => activeWork({ paths: { stateDir }, profile: { installationId } } as any, { probeT3: false }).localRuns
  assert.equal(active(), 1)
  assert.equal((await ok(['status', '--run', first.runId])).flow.runs[0].status, 'awaiting_approval')
  assert.equal((await run(apply({ runId: first.runId, approvalId: 'none', nonce: 'none' }))).code, 'APPROVAL_NOT_FOUND')
  const file = join(profile, 'manual.patch')
  fs.writeFileSync(file, first.patch.replace('true', 'trUe'))
  assert.equal((await run([...sign(first), '--patch', file])).code, 'PATCH_BINDING_MISMATCH')
  const signed = await ok(sign(first))
  assert.equal(signed.patch, first.patch)
  const original = fs.readFileSync(first.proposalFile, 'utf8')
  const tampered = JSON.parse(original)
  tampered.patch = fs.readFileSync(file, 'utf8')
  fs.writeFileSync(first.proposalFile, JSON.stringify(tampered))
  assert.equal((await run(apply(signed))).code, 'PATCH_BINDING_MISMATCH')
  fs.writeFileSync(first.proposalFile, original)
  const alternate = git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit-tree', 'HEAD^{tree}', '-m', 'alternate')
  git('update-ref', 'HEAD', alternate, before.sha)
  try { assert.equal((await run(apply(signed))).code, 'BASE_CHANGED') }
  finally { git('update-ref', 'HEAD', before.sha, alternate) }
  ready(await ok(apply(signed)))
  assert.equal(active(), 0)
  const journal = new RunJournal(stateDir, installationId)
  try {
    const completed = journal.getRun(first.runId)
    assert.equal(completed?.currentStage, 'fix-ready')
    assert.equal(completed?.status, 'completed')
    for (const args of [['fix', '--run-id', first.runId, '--auto-fix'], apply({ ...signed, nonce: 'wrong' }), apply(signed)]) {
      assert.equal((await run(args)).code, 'RUN_NOT_APPROVED')
      assert.deepEqual(journal.getRun(first.runId), completed)
      assert.equal(active(), 0)
    }
    const events = journal.events({ runId: first.runId }).filter(e => e.stage.startsWith('usage-'))
    assert.equal(events.length, 2)
    assert.ok(events.every(e => e.metrics.model === 'deterministic' && e.metrics.costUsd === 0))
    const totals = aggregateUsage(events)
    assert.deepEqual([totals.calls, totals.unknownCostEvents], [0, 0])
  } finally { journal.close() }
  const competing = await ok(['start', '--tutorial', '--auto-fix'])
  assert.match(competing.warning, /--supersede-same-revision/)
  assert.match(competing.approveCommand, /--supersede-same-revision/)
  assert.deepEqual(state(), before)
  fs.writeFileSync(file, first.patch)
  assert.equal((await run(['start', '--tutorial', '--patch', file, '--auto-fix'])).code, 'USAGE')
  const note = await ok(['start', '--tutorial'])
  const decision = await ok(['start', '--decide', note.run.runId, '--choice', 'research_note_only'])
  assert.equal(decision.decision.grantsWriteAuthority, false)
  assert.equal((await run(['fix', '--run-id', note.run.runId, '--auto-fix'])).code, 'RUN_NOT_APPROVED')
  const card = join(profile, 'manual.json')
  fs.writeFileSync(card, JSON.stringify({ title: 'Repair CSV', uuid: '9acaa015-441a-4d7e-943c-c48d617b60d1' }))
  const manual = await ok(['start', '--issue', card, '--score', 'impact=3,urgency=3,confidence=3,effort=0', '--patch', file])
  assert.equal(manual.mode, 'manual')
  ready(await ok(apply(await ok([...sign(manual), '--patch', file]))))
  assert.deepEqual(state(), before)
})

test('Team rework keeps the original claim generation and refuses a transferred lease', async t => {
  const { profile, run, ok, installationId } = await fixture(t, true)
  const token = join(profile, 'claim.token'), secret = randomBytes(24).toString('hex')
  fs.writeFileSync(token, secret, { mode: 0o600 })
  const repository = { host: 'github.com', repoId: '314' }
  const registry = await startClaimsServer({ dbPath: ':memory:', projects: { 'csv-demo': { repository, tokenHash: sha256Hex(secret) } } })
  const github = await listen(0, (req, res) => {
    res.setHeader('connection', 'close')
    if (req.url === '/repos/example/project') return send(res, 200, { id: repository.repoId })
    send(res, 200, { number: 7, id: '2007', title: 'CSV first row', body: 'Keep all rows', labels: [], state: 'open',
      updated_at: '2026-12-01T00:00:00Z', user: { login: 'author' }, html_url: 'https://github.com/example/project/issues/7',
      assignees: [{ login: 'Alice' }] })
  })
  t.after(async () => { await Promise.all([registry.close(), github.close()]) })
  await ok(['claims', 'configure', '--claims-url', registry.url, '--token-file', token, '--actor', 'Alice',
    '--host', repository.host, '--repo-id', 'example/project', '--github-url', github.url, '--yes'])
  await ok(['claims', 'claim', '--issue', '7'])
  // Only the first child gets a deliberately incomplete snapshot author. Real tests must trigger rework.
  const hook = join(profile, 'first-author.mjs')
  fs.writeFileSync(hook, `import { registerHooks } from 'node:module'
    registerHooks({ load(url, context, next) {
      const loaded = next(url, context)
      if (url.endsWith('/cli/fix.ts')) loaded.source = String(loaded.source).replace(".replace('input.replace',", ".replace('never-matches',")
      return loaded
    } })`)
  const first = await ok(['start', '--claim-issue', '7', '--score', 'impact=3,urgency=3,confidence=3,effort=0', '--auto-fix'],
    ['--import', pathToFileURL(hook).href])
  const signed = await ok(sign(first))
  const second = await ok(apply(signed))
  assert.equal(second.attempt, 2)
  assert.match(second.approveCommand, /--supersede-same-revision/)
  assert.equal(json(second.proposalFile).proposal.policy.patchBinding.parentDigest, first.digest)
  assert.deepEqual(json(second.proposalFile).proposal.source.claim, json(first.proposalFile).proposal.source.claim)
  const journal = new RunJournal(join(profile, 'state'), installationId)
  try {
    assert.ok(journal.verify().ok)
    const events = journal.events({ runId: first.runId })
    assert.deepEqual(events.filter(e => e.stage === 'fix-revision').map(e => e.code), [first, second].map(r => 'sha256:' + r.digest))
  } finally { journal.close() }
  assert.equal((await run(sign(second))).code, 'SUPERSEDE_REQUIRED')
  await ok(['claims', 'transfer', '--issue', '7', '--to', 'Bob', '--to-alias', 'bob', '--yes'])
  const refused = await run([...sign(second), '--supersede-same-revision'])
  assert.notEqual(refused.exit, 0)
  assert.match(refused.code, /CLAIM|LEASE|ASSIGNEE|FENCING/)
})
