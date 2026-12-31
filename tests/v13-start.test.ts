// tests/v13-start.test.ts — `start --claim-issue` through the real CLI: work starts only with a confirmed
// exclusive claim that matches the GitHub assignee; a change of assignee stops the run; no external writes.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { startGitHubDouble } from '../collab/github-double.ts'
import { sha256Hex } from '../engine/canonical.ts'
import { startClaimsServer } from '../server/claims-server.ts'

const CLI = path.resolve(import.meta.dirname, '..', 'cli', 'main.ts')
type Res = { status: number; stdout: string; stderr: string; json: any }
const cli = (args: string[]): Promise<Res> => new Promise(resolve => execFile(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 180_000, env: { ...process.env, T3_WORKFLOW_STATE_DIR: '' } }, (err, stdout, stderr) => {
  let json: any = null
  try { json = JSON.parse(stdout) } catch { /* human */ }
  resolve({ status: err ? Number((err as any).code ?? 1) : 0, stdout, stderr, json })
}))

test('v1.3 start --claim-issue: confirmed claim required, second actor sees the holder, assignee change stops work, zero GitHub writes', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'v13 start '))
  const key = randomBytes(24).toString('hex')
  const repo = { host: 'github.com', repoId: '314' }
  const registry = await startClaimsServer({ dbPath: path.join(root, 'claims.sqlite'), port: 0, projects: { 'csv-demo': { repository: repo, tokenHash: sha256Hex(key) } } })
  const github = await startGitHubDouble({ source: { ...repo, repoPath: 'example/project' }, issues: [{ number: 7, id: '2007', title: 'CSV first row', state: 'open', assignees: [{ login: 'Alice' }], body: 'synthetic' }] })
  try {
    const tokenFile = path.join(root, 'registry.token'); fs.writeFileSync(tokenFile, key)
    const profiles: Record<string, string> = {}
    for (const actor of ['Alice', 'Bob']) {
      const p = path.join(root, actor)
      assert.equal((await cli(['setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--yes', '--profile', p, '--json'])).status, 0)
      const c = await cli(['claims', 'configure', '--project', 'csv-demo', '--claims-url', registry.url, '--token-file', tokenFile, '--actor', actor, '--host', 'github.com', '--repo-id', 'example/project', '--github-url', github.url, '--yes', '--profile', p, '--json'])
      assert.equal(c.status, 0, c.stdout + c.stderr)
      assert.ok(!c.stdout.includes(key), 'token never printed')
      profiles[actor] = p
    }
    const startFor = (profile: string) => ['start', '--project', 'csv-demo', '--score', 'impact=3,urgency=3,confidence=3,effort=0', '--claim-issue', '7', '--profile', profile, '--json']
    const noClaim = await cli(startFor(profiles.Alice))
    assert.equal(noClaim.status, 1, 'no claim → no start'); assert.ok(noClaim.json?.code, noClaim.stdout)
    const a = await cli(['claims', 'claim', '--project', 'csv-demo', '--issue', '7', '--profile', profiles.Alice, '--json'])
    assert.equal(a.status, 0, a.stdout + a.stderr)
    const b = await cli(['claims', 'claim', '--project', 'csv-demo', '--issue', '7', '--profile', profiles.Bob, '--json'])
    assert.equal(b.status, 1); assert.equal(b.json.code, 'CLAIM_CONFLICT'); assert.match(b.stdout, /Alice/)
    const run = await cli(startFor(profiles.Alice))
    assert.equal(run.status, 0, run.stdout + run.stderr); assert.equal(run.json.run.status, 'waiting_owner')
    const bobRun = await cli(startFor(profiles.Bob))
    assert.equal(bobRun.status, 1, 'the second developer cannot start the same task')
    github.setAssignees(7, ['Bob'])
    const changed = await cli(startFor(profiles.Alice))
    assert.equal(changed.status, 1); assert.match(String(changed.json.code), /CLAIM_MISMATCH|ASSIGNEE_CHANGED/)
    assert.deepEqual(github.writes, [], 'no external GitHub writes')
  } finally { await registry.close(); await github.close(); fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }) }
})
