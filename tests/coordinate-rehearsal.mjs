// Run with a verified release directory. No real repository, credentials or services.
import assert from 'node:assert/strict'
import { execFile, execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join, resolve, dirname } from 'node:path'
import { randomBytes, createHash } from 'node:crypto'
import { promisify } from 'node:util'

const root = mkdtempSync(join(tmpdir(), 'flow team rehearsal '))
const release = resolve(process.argv[2])
const node = process.execPath
const env = { HOME: root, PATH: [dirname(node), '/usr/bin', '/bin'].join(':'), GIT_CONFIG_NOSYSTEM:'1',
  GIT_AUTHOR_NAME:'Fixture', GIT_COMMITTER_NAME:'Fixture', GIT_AUTHOR_EMAIL:'a@example.invalid', GIT_COMMITTER_EMAIL:'a@example.invalid' }
const json = (name, obj) => { writeFileSync(name, JSON.stringify(obj), { mode: 0o600 }); return name }
const digest = s => createHash('sha256').update(s).digest('hex')
const git = (dir, ...args) => execFileSync('git', args, { cwd:dir, env, encoding:'utf8' }).trim()
const profile = actor => join(root, actor)
const users = {}, project = 'csv-demo'
let port = 0, server
async function cli(actor, args, expect = true) {
  const opts = { cwd:release, env, timeout:60000 }
  const result = await promisify(execFile)(node, ['cli/main.ts', ...args, '--profile', profile(actor), '--json'], opts)
    .catch(e => ({stdout:e.stdout, code:e.code, stderr:e.stderr}))
  const data = JSON.parse(result.stdout || '{}')
  assert.equal(data.ok, expect, JSON.stringify([actor, args.slice(0,3), data.error, data.code, result.stderr]))
  assert.equal(result.code ?? 0, expect ? 0 : 1)
  return data
}
const dir = join(root, 'assigned worktree')
async function action(actor, op, input = {}, error) {
  const file = json(join(root, randomBytes(10).toString('hex')), input)
  const result = await cli(actor, ['coordinate','--op',op,'--project',project,'--input',file,
    ...(['start','run','submit'].includes(op) ? ['--worktree', dir] : []), ...(op === 'run' ? ['--synthetic'] : [])], !error)
  if (error) assert.equal(result.code, error, JSON.stringify(result))
  return result
}
async function boot() {
  server = spawn(node, ['server/coordinator.ts',join(root,'policy'),join(root,'queue.db'),String(port)], {cwd:release,env,stdio:['ignore','pipe','inherit']})
  const [line] = await Promise.race([once(server.stdout,'data'), once(server,'exit')])
  port = JSON.parse(String(line)).port
  for (const a in users) json(join(profile(a), 'coordinator.json'), { endpoint:'http://127.0.0.1:' + port, tokenFile:join(root,a+'.secret') })
}
async function stop() {
  if (server && server.exitCode === null && !server.signalCode) {
    const exited = once(server,'exit')
    server.kill()
    await exited
  }
}
try {
  for (const [actor, role] of Object.entries({sam:'member',lee:'member',pat:'member',owner:'human',ci:'evidence',admin:'admin'})) {
    const key = randomBytes(32).toString('hex')
    writeFileSync(join(root,actor+'.secret'),key,{mode:0o600})
    users[actor] = { role, slots: 1, digest:digest(key) }
    await cli(actor,['setup','--method','tutorial','--mode','team','--accept-team-rules','--yes'])
  }
  const {rulesHash} = await action('admin','doctor')
  const policy = { users, project, repo:'example/synthetic', maxActive:2, ttlMs:120000, checks:['parallel-tests'], rulesHash }
  json(join(root,'policy'),policy)
  await boot()
  const id = 'SYNTHETIC'
  const card = { id:10001,number:42,title:'[SYNTHETIC] $(exit 9)', state:'open', labels:['status:ready'],
    user:{login:'fixture'}, html_url:'https://github.com/example/synthetic/issues/42',updated_at:'2026-12-19T00:00:00Z',
    body:'<!-- swarm:task {"id":"SYNTHETIC","depends_on":[],"files":["tools/demo.py"],"required_checks":["integration-gate"],"exclusive_zones":["src/core/*"]} -->' }
  const item = json(join(root,'issue.json'),card)
  for (let i=0;i<2;i++) {
    const result = await cli('admin',['ingest','--input',item,'--project',project,'--repo-id','999001','--host','github.com','--state-dir',join(root,'staging')])
    assert.equal(result.totals.inQueue,1)
    assert.equal(result.identities[0].revision,1)
    assert.equal(Object.keys(JSON.parse(readFileSync(result.queuePath)).records).length,1)
    assert.equal((await action('admin','migrate',{issues:[card]})).imported,1-i)
  }
  await action('sam','next',{},'PAUSED')
  await action('admin','activate',{legacyStopped:true})
  const clients = ['sam','lee']
  const race = await Promise.all(clients.map(async actor => {
    const r = await promisify(execFile)(node, ['cli/main.ts','coordinate','--op','next','--project',project,'--profile',profile(actor),'--json'],
      {cwd:release,env}).catch(e=>e)
    return JSON.parse(r.stdout)
  }))
  assert.equal(race.filter(r=>r.ok).length,1,JSON.stringify(race))
  assert.equal(race.find(r=>!r.ok).code,'NO_TASK')
  const worker = race.find(r=>r.ok).actor, peer = clients.find(a=>a!==worker)
  const lease = {id, fence:1}
  await action(peer,'renew',lease,'NOT_OWNER')
  const usage = {outcome:'ok',provider:'openai',model:'gpt-6',calls:2,retries:1,durationMs:20,tokensIn:5,tokensOut:3,costUsd:0}
  await action(worker,'checkpoint',{...lease,checkpoint:'never send',usage:{...usage,prompt:'SECRET'}},'INVALID_USAGE')
  await action(worker,'checkpoint',{...lease, checkpoint:'first milestone',usage})
  const active = JSON.parse(readFileSync(join(profile(worker),'profile.json')))
  const ledger = new DatabaseSync(join(active.paths.stateDir,'journal','runs.sqlite'),{readOnly:true})
  const rows = ledger.prepare("SELECT stage,outcome,metrics FROM events ORDER BY seq DESC LIMIT 3").all()
  ledger.close()
  assert.deepEqual(rows.map(r=>r.stage),['coordinate-checkpoint','agent-result','preflight'])
  assert.equal(JSON.parse(rows[1].metrics).tokensIn,5)
  assert.ok(!JSON.stringify(rows).includes('first milestone'))
  await stop()
  await action(worker,'renew',lease,'COORDINATOR_UNREACHABLE')
  await boot()
  assert.equal((await action(worker,'resume',lease)).task.checkpoint,'first milestone')
  const repo = join(profile(worker),'tutorial','csv-team')
  git(repo,'worktree','add','-q','-b','task/42-probe',dir,'HEAD')
  await action(worker,'start',lease)
  const run = await action(worker,'run',lease)
  assert.equal(run.status,'waiting_owner')
  function commit(content) {
    writeFileSync(join(dir,'result.txt'),content)
    git(dir,'add','result.txt')
    git(dir,'commit','-qm','Update synthetic fixture')
    return git(dir,'rev-parse','HEAD')
  }
  const pr = 10, old = commit('version one')
  await action(worker,'submit',{...lease,pr,sha:old})
  await action(peer,'review',{id,sha:old,verdict:'changes'})
  lease.fence = (await action(worker,'resume',lease)).task.fence
  assert.equal(lease.fence,2)
  // A clean branch with the accepted policy and the right issue number is
  // insufficient if it dropped the reviewed head. Preserve it when syncing.
  git(dir,'switch','-q','-c','task/42-sibling',old+'^')
  git(dir,'commit','-qm','Advance synthetic baseline','--allow-empty')
  await action(worker,'start',lease,'STALE_SHA')
  git(dir,'switch','-q','task/42-probe')
  git(dir,'merge','--no-ff','-qm','Synchronize synthetic baseline','task/42-sibling')
  const synced = git(dir,'rev-parse','HEAD')
  const restarted = (await action(worker,'start',lease)).task
  assert.equal(restarted.sha,old)
  assert.equal(restarted.baseSha,synced)
  await action(worker,'submit',{...lease,pr,sha:synced},'NEW_SHA_REQUIRED')
  const sha = commit('version two')
  await action(worker,'submit',{...lease,pr,sha:old},'STALE_SHA')
  await action(worker,'submit',{...lease,pr,sha})
  await action(peer,'review',{id,sha:old,verdict:'approve'},'STALE_SHA')
  await action(worker,'review',{id,sha,verdict:'approve'},'SELF_REVIEW')
  await action(peer,'review',{id,sha,verdict:'approve'})
  const evidence = {id,sha,pr,checks:['parallel-tests'],merged:false}
  await action('ci','evidence',{...evidence,sha:old},'STALE_SHA')
  await action('ci','evidence',evidence,'CHECKS_REQUIRED')
  evidence.checks.push('integration-gate')
  await action('ci','evidence',evidence)
  await action(worker,'finish',lease,'PROOFS_REQUIRED')
  await action('owner','approve',{id,sha})
  await action(worker,'finish',lease,'PROOFS_REQUIRED')
  await action('ci','evidence',{...evidence,merged:true})
  const finished = (await action(worker,'finish',lease)).task
  assert.equal(finished.status,'done')
  assert.ok(finished.evidence.checks.includes('integration-gate'))
  assert.deepEqual(finished.zones, ['src/core/*'])
  const replay = await action('admin','migrate',{issues:[card]})
  assert.equal(replay.imported,0)
  assert.equal(replay.tasks[0].status,'done')
  // Reviews can outnumber slots when switching a live team. Neither the
  // import nor the confirmed handoff may allocate an implicit worker.
  await action('admin','pause')
  const reviews = Array.from({length: 4}, (_, index) => ({
    id: 'HELD' + index, number: 80 + index, issueId: String(7000 + index),
    status: 'review', owner: 'pat', sha, pr: 90 + index, extraChecks: [],
    zones: [], depends: [id], priority: 0,
  }))
  assert.equal((await action('admin','migrate',{tasks:reviews})).imported,4)
  await action('admin','activate',{legacyStopped:true},'HANDOFF_REQUIRED')
  for (const row of reviews) {
    const receipt = {id:row.id, fence:0, to:'pat', proof:'fixture-confirmation'}
    const held = (await action('admin','defer-handoff',receipt)).task
    assert.equal(held.expiresAt,0)
    assert.equal(held.sha,sha)
  }
  assert.equal((await action('admin','migrate',{tasks:reviews})).imported,0)
  await action('admin','activate',{legacyStopped:true})
  await action(worker,'next',{id:'HELD0'},'INVALID_STAGE')
  await action('pat','resume',{id:'HELD0',fence:0},'INVALID_STAGE')
  for (const id of ['HELD0','HELD1']) await action(worker,'review',{id,sha,verdict:'changes'})
  assert.equal((await action('pat','resume',{id:'HELD0',fence:0})).task.fence,1)
  await action('pat','resume',{id:'HELD1',fence:0},'CAPACITY')
  await action('pat','release',{id:'HELD0',fence:1})
  // A second lease exercises real wall-clock expiry with independent CLI clients.
  await stop()
  policy.ttlMs = 4000
  json(join(root,'policy'),policy)
  await boot()
  const second = { id:'LEASE', number:43, issueId:'10002', depends:[id], zones:[], extraChecks:[], priority:1, status:'ready' }
  await action('admin','migrate',{tasks:[second]})
  const fresh = (await action(worker,'next')).task
  const first = {id:fresh.id, fence:fresh.fence}
  await new Promise(resolve => setTimeout(resolve,policy.ttlMs + 50))
  await action(worker,'renew',first,'LEASE_EXPIRED')
  // Restore the normal operator policy after the expiry probe. A replacement
  // must not inherit the deliberately short lease used to expire its predecessor.
  await stop()
  policy.ttlMs = 120000
  json(join(root,'policy'),policy)
  await boot()
  await action(worker,'renew',first,'LEASE_EXPIRED')
  const replacement = (await action(peer,'next')).task
  assert.ok(replacement.fence > fresh.fence)
  const handed = (await action(peer,'transfer',{id:fresh.id, fence:replacement.fence, to:worker})).task
  assert.ok(handed.fence > replacement.fence)
  await action(worker,'renew',first,'STALE_FENCE')
  await action(peer,'renew',{id:fresh.id,fence:replacement.fence},'NOT_OWNER')
  console.log(JSON.stringify({expiredFence:first.fence,finalFence:handed.fence, worker, contenders:2, winners:1, run:run.runId, old, sha, status:'done', duplicates:0}))
} finally {
  await stop()
  rmSync(root,{recursive:true,force:true})
}
