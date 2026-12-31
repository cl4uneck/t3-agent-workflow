import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { createHash, randomBytes, generateKeyPairSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { createInterface } from 'node:readline'
import { userInfo } from 'node:os'
import { buildLocalProject, CSV_SUITE, ensureTutorialRepo, tutorialProjectAnswers, tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { newInstallationId, profilePaths, saveProfile } from '../engine/profile.ts'
import { pinTeamRules } from '../engine/team-rules.ts'
import { buildFlowManifest, releaseKeyId, RUNTIME_DIRS, RUNTIME_FILES, signFlowManifest } from '../engine/flow-manifest.ts'
import { chmodSync, existsSync, linkSync, mkdtempSync, rmSync, cpSync, writeFileSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'
import { startCoordinator, type CoordinatorPolicy } from '../server/coordinator.ts'
import { collectEvidenceRound, createHttpEvidenceClient } from '../collab/evidence-collector.ts'

const id = 'CORE', pr = 12, branch = 'task/7-core', bot = 'ci-bot'
const sha = 'a'.repeat(40), base = 'b'.repeat(40), merge = 'c'.repeat(40)
const before = 'd'.repeat(40), after = 'e'.repeat(40)
const repo = 'example/rehearsal', project = 'demo', rulesHash = '1'.repeat(64)
const checks = ['tests', 'security-gate']
const lease = {id, fence:1}
const roles = {admin:'admin', alice:'member', bob:'member', carol:'human', [bot]:'evidence'}
const tokens = Object.fromEntries(Object.keys(roles).map(actor => [actor, randomBytes(32).toString('hex')]))
const users = Object.fromEntries(Object.entries(roles).map(([actor, role]) =>
  [actor, {role, slots:1, digest:createHash('sha256').update(tokens[actor]).digest('hex')}]))

async function githubDouble() {
  const tip = '2'.repeat(40), tipTree = '3'.repeat(40)
  const state = {tip:base, overlap:false, gatedBase:false, disjointHead:false, merged:false, approved:true, head:sha, security:true, additional:[] as string[], methods:[] as string[], writeAttempts:0,
    onRead:undefined as undefined | ((path:string) => Promise<void>)}
  const server = createServer(async (req, res) => {
    state.methods.push(req.method!)
    if (req.method !== 'GET') {
      state.writeAttempts++
      res.writeHead(405).end()
      return
    }
    const path = req.url!.slice(('/repos/' + repo).length)
    await state.onRead?.(path)
    const {merged, head, approved, security} = state
    const runs = checks.slice(0, security ? 2 : 1).concat(state.additional).map(name =>
      ({name, head_sha:sha, status:'completed', conclusion:'success', app:{id:10}}))
    const data:Record<string,unknown> = {
      ['/pulls/' + pr]:{number:pr, user:{login:'alice'}, draft:false, mergeable:true, merged,
        state:merged ? 'closed' : 'open', merge_commit_sha:merge, base:{repo:{id:1}, ref:'main', sha:base},
        head:{repo:{id:1}, ref:branch, sha:head}},
      ['/pulls/' + pr + '/reviews?per_page=100']:approved
        ? [{id:1, user:{login:'bob', type:'User'}, state:'APPROVED', commit_id:sha}] : [],
      '/branches/main':{name:'main', protected:true, commit:{sha:merged ? merge : state.tip}},
      ['/commits/' + sha + '/check-runs?filter=latest&per_page=100']:{total_count:runs.length, check_runs:runs},
      ['/compare/' + tip + '...' + sha + '?per_page=100&page=100']:{merge_base_commit:{sha:base}},
      ['/git/commits/' + tip]:{sha:tip, tree:{sha:tipTree}, parents:[{sha:base}]},
      ['/git/trees/' + tipTree + '?recursive=1']:{sha:tipTree, truncated:false, tree:state.overlap || state.gatedBase ? [
        {path:'engine', type:'tree', mode:'040000', sha:tip},
        {path:'engine/core.ts', type:'blob', mode:'100644', sha:tip},
      ] : [{path:'README.md', type:'blob', mode:'100644', sha:tip}]},
      ['/git/commits/' + sha]:{sha, tree:{sha:after}, parents:[{sha:base}]},
      ['/git/commits/' + base]:{sha:base, tree:{sha:before}, parents:[]},
      ['/git/commits/' + merge]:{sha:merge, tree:{sha:state.tip === tip ? '4'.repeat(40) : after}, parents:[{sha:state.tip},{sha}]},
      ['/git/trees/' + '4'.repeat(40) + '?recursive=1']:{sha:'4'.repeat(40), truncated:false, tree:[
        {path:'README.md', type:'blob', mode:'100644', sha:tip},
        {path:'engine', type:'tree', mode:'040000', sha:base},
        {path:'engine/core.ts', type:'blob', mode:'100644', sha},
      ]},
      ['/git/trees/' + before + '?recursive=1']:{sha:before, truncated:false, tree:[]},
      ['/git/trees/' + after + '?recursive=1']:{sha:after, truncated:false, tree:state.disjointHead ? [{path:'docs.md', type:'blob', mode:'100644', sha}] : [
        {path:'engine', type:'tree', mode:'040000', sha:base},
        {path:'engine/core.ts', type:'blob', mode:'100644', sha},
      ]},
    }
    if (!Object.hasOwn(data, path)) return res.writeHead(404).end()
    res.end(JSON.stringify(data[path]))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  return {state, url:'http://127.0.0.1:' + address.port, server}
}

async function setup(t:TestContext, overrides:Partial<CoordinatorPolicy> = {}, extraChecks:string[] = [], allowDisjointBase = false) {
  const root = mkdtempSync(join(tmpdir(), 'stage6-'))
  const dbPath = join(root, 'tasks.db')
  const {state, url, server} = await githubDouble()
  const policy:CoordinatorPolicy = {project, repo, users, rulesHash, handles:{bob:'bob'}, maxActive:2,
    ttlMs:120000, checks:['tests'], evidencePollMs:3600000,
    hosted:{allowDisjointBase, apiBase:url, repoId:1, base:'main', checks:[{name:'tests', appId:10}],
      pathGates:[{prefixes:['engine/'], check:'security-gate'}]}, ...overrides}
  const coordinators = new Set<Awaited<ReturnType<typeof startCoordinator>>>()
  t.after(async () => {
    for (const c of coordinators) await c.close()
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(root, {recursive:true, force:true})
    assert.equal(state.writeAttempts, 0)
    assert.ok(state.methods.every(m => m === 'GET'))
  })
  async function boot(changes:Partial<CoordinatorPolicy> = {}) {
    const coordinator = await startCoordinator({policy:{...policy,...changes}, dbPath})
    coordinators.add(coordinator)
    return coordinator
  }
  const c = await boot()
  async function call(actor:string, op:string, args = {}, error?:string) {
    const response = await fetch(c.url + '/v1/coordinate', {method:'POST',
      headers:{authorization:'Bearer ' + tokens[actor]},
      body:JSON.stringify({project, rulesHash:policy.rulesHash, request:{op,...args}})})
    const data = await response.json()
    assert.equal(response.status, error ? 409 : 200, op + ' ' + JSON.stringify(data))
    if (error) assert.equal(data.error, error)
    else assert.equal(data.evidenceMode, c.evidenceMode)
    return data
  }
  function query(sql:string) {
    const db = new DatabaseSync(dbPath, {readOnly:true})
    try { return db.prepare(sql).get()! } finally { db.close() }
  }
  const events = () => query("SELECT count(*) n FROM dispatch_events WHERE op='evidence'").n
  const mode = () => query("SELECT json_extract(scope,'$[5]') mode FROM binding").mode
  const task = async () => (await call('alice','list')).tasks[0]
  await call('admin','migrate',{tasks:[{id, number:7, issueId:'17', status:'ready', priority:1, depends:[], zones:[], extraChecks}]})
  await call('admin','activate',{legacyStopped:true})
  await call('alice','next')
  await call('alice','start',{...lease, branch, baseSha:base})
  await call('alice','submit',{...lease, sha, pr})
  await call('bob','review',{id, sha, verdict:'approve'})
  return {c, policy, state, boot, call, query, mode, events, task, dbPath}
}

test('default auto polls independently, avoids duplicate events and verifies a two-parent merge', async t => {
  const {c, state, mode, events, task, call} = await setup(t, {evidencePollMs:100})
  assert.equal(mode(), 'auto')
  assert.equal(c.evidenceActor, bot)
  const deadline = Date.now() + 5000
  while (!(await task()).evidence && Date.now() < deadline) await delay(20)
  const first = await task()
  assert.equal(first.status, 'human')
  assert.equal(first.expiresAt, 0)
  assert.deepEqual(first.evidence, {actor:bot, sha, pr, merged:false, checks:[...checks].sort()})
  const again = await c.triggerEvidenceCollection()
  assert.equal(again.items[0].reason, 'ALREADY_COLLECTED')
  assert.equal(events(), 1)
  await call('carol','approve',{id, sha})
  state.merged = true
  for (let i=0; i<3 && !(await task()).evidence.merged; i++) await c.triggerEvidenceCollection()
  assert.equal((await task()).evidence.merged, true)
  assert.equal(events(), 2)
  assert.equal((await call('alice','finish',lease)).task.status, 'done')
})

test('auto evidence accepts only stable disjoint advances with the gated exact head', async t => {
  const {c, state, events, task} = await setup(t, {}, [], true)
  const tip = '2'.repeat(40)
  state.tip = tip
  state.overlap = true
  assert.equal((await c.triggerEvidenceCollection()).items[0].reason, 'HOSTED_MERGE_MISMATCH')
  state.overlap = false
  let reads = 0
  state.onRead = async path => {
    if (path === '/branches/main' && ++reads === 3) state.tip = base
  }
  assert.equal((await c.triggerEvidenceCollection()).items[0].reason, 'RECHECK_REQUIRED')
  state.onRead = undefined
  state.tip = tip
  state.security = false
  assert.equal((await c.triggerEvidenceCollection()).submitted, 0)
  assert.equal(events(), 0)
  state.security = true
  assert.equal((await c.triggerEvidenceCollection()).submitted, 1)
  assert.equal(events(), 1)
  assert.deepEqual((await task()).evidence, {actor:bot, sha, pr, merged:false, checks:[...checks].sort()})
})

test('round propagates a mode mismatch during evidence submission', async t => {
  const {policy, task} = await setup(t)
  const row = await task()
  await assert.rejects(collectEvidenceRound({evidenceMode:'auto', evidenceActor:bot, repo, hosted:policy.hosted!,
    requiredChecks:policy.checks, listTasks:() => [row],
    submitEvidence:async () => { throw Error('EVIDENCE_MODE_MISMATCH') }}), /EVIDENCE_MODE_MISMATCH/)
})

test('startup collects immediately and shutdown drains the in-flight round', async t => {
  const {c, policy, dbPath} = await setup(t)
  await c.close()
  const entered = Promise.withResolvers<void>()
  const release = Promise.withResolvers<void>()
  const restarted = await startCoordinator({policy, dbPath, request:async (url, init) => {
    entered.resolve()
    await release.promise
    return fetch(url, init)
  }})
  try {
    await Promise.race([entered.promise, delay(5000).then(() => { throw Error('collector did not start') })])
    let closed = false
    const closing = restarted.close().then(() => { closed = true })
    await delay(20)
    assert.equal(closed, false)
    release.resolve()
    await closing
    assert.equal(closed, true)
  } finally {
    release.resolve()
    await restarted.close()
  }
  const fast = await startCoordinator({policy, dbPath})
  await fast.close()
})

test('auto rejects missing path check, stale head and missing review', async t => {
  const {c, state, task, events} = await setup(t)
  for (const [changes, reason] of [
    [{security:false}, 'PATH_GATE_REQUIRED'],
    [{security:true, head:base}, 'HOSTED_PR_MISMATCH'],
    [{head:sha, approved:false}, 'HOSTED_REVIEW_REQUIRED'],
  ] as const) {
    Object.assign(state, changes)
    const result = await c.triggerEvidenceCollection()
    assert.equal(result.items[0].reason, reason)
    assert.equal(result.submitted, 0)
    assert.equal((await task()).status, 'review')
    assert.equal(events(), 0)
  }
})

test('manual is bound, silent and accepts only explicit authorized, verified evidence', async t => {
  const {c, state, mode, task, call, events} = await setup(t, {evidenceMode:'manual', evidencePollMs:100})
  assert.equal(mode(), 'manual')
  assert.equal((await call(bot,'list')).evidenceMode, 'manual')
  assert.deepEqual(await c.triggerEvidenceCollection(), {mode:'manual', skipped:true, reason:'EVIDENCE_MODE_MANUAL',
    actor:'', checked:0, submitted:0, idempotent:0, items:[]})
  await delay(150)
  assert.equal((await task()).status, 'review')
  const proof = {id, sha, pr, checks, merged:false}
  for (const actor of ['alice','bob','carol']) await call(actor,'evidence',proof,'FORBIDDEN')
  assert.equal(state.methods.length, 0)
  state.approved = false
  await call(bot,'evidence',proof,'HOSTED_REVIEW_REQUIRED')
  state.approved = true
  assert.equal((await call(bot,'evidence',proof)).task.status, 'human')
  assert.equal((await call(bot,'evidence',proof)).idempotent, true)
  assert.equal(events(), 1)
  assert.ok(state.methods.length > 0)
})

for (const evidenceMode of ['auto','manual'] as const) {
  test('external HTTP collector honors ' + evidenceMode + ' and role separation', async t => {
    const {c, policy, state, task, events} = await setup(t, {evidenceMode,
      users:{...users, backup:{role:'evidence', slots:0, digest:'2'.repeat(64)}}})
    assert.equal(c.evidenceActor, null)
    const client = createHttpEvidenceClient({coordinatorUrl:c.url, project, rulesHash, token:tokens[bot]})
    async function round(evidenceActor:string) {
      const {tasks, evidenceMode, active} = await client.listTasks()
      return collectEvidenceRound({active, evidenceMode, evidenceActor, repo, hosted:policy.hosted!,
        requiredChecks:policy.checks, listTasks:() => tasks, submitEvidence:client.submitEvidence})
    }
    if (evidenceMode === 'manual') {
      const result = await round(bot)
      assert.equal(result.skipped, true)
      assert.equal(result.reason, 'EVIDENCE_MODE_MANUAL')
      assert.equal(state.methods.length, 0)
      assert.equal(events(), 0)
    } else {
      for (const actor of ['alice','bob']) assert.equal((await round(actor)).items[0].reason, 'EVIDENCE_ROLE_SEPARATION')
      assert.equal(state.methods.length, 0)
      assert.equal((await round(bot)).submitted, 1)
      assert.equal((await task()).status, 'human')
      assert.equal(events(), 1)
    }
  })
}

test('serialized trigger rejects transfer during hosted re-verification', async t => {
  const {c, state, call, events} = await setup(t)
  let reads = 0
  state.onRead = async path => {
    // Discovery takes three snapshots. Transfer during the coordinator's own verification.
    if (path === '/branches/main' && ++reads === 4) await call('alice','transfer',{...lease, to:'bob'})
  }
  const round = c.triggerEvidenceCollection()
  assert.equal(round, c.triggerEvidenceCollection())
  assert.equal((await round).items[0].status, 'error')
  assert.equal(reads, 5)
  assert.equal(events(), 0)
})

test('migration requires explicit consent, pause and drained leases, then audits the change', async t => {
  const {c, boot, call, mode, query} = await setup(t)
  const change = {evidenceMode:'manual' as const, migrateEvidenceMode:true}
  await call('admin','migrate',{tasks:[{id:'WORK', number:8, issueId:'18', status:'ready', priority:1, depends:[], zones:[]}]})
  const work = (await call('alice','next')).task
  assert.equal(work.status, 'working')
  assert.ok(work.expiresAt > Date.now())
  await call('admin','pause')
  await c.close()
  await assert.rejects(boot({evidenceMode:'manual'}), /without migrateEvidenceMode/)
  await assert.rejects(boot(change), /drain every lease/)
  const prior = await boot()
  for (const [actor, request] of [
    ['admin',{op:'activate', legacyStopped:true}], ['alice',{op:'release', id:work.id, fence:work.fence}], ['admin',{op:'pause'}],
  ] as const) {
    const response = await fetch(prior.url + '/v1/coordinate', {method:'POST',
      headers:{authorization:'Bearer ' + tokens[actor]}, body:JSON.stringify({project, rulesHash, request})})
    assert.equal(response.status, 200, await response.text())
  }
  await prior.close()
  assert.equal((await boot(change)).evidenceMode, 'manual')
  assert.equal(mode(), 'manual')
  const audit = query("SELECT actor,detail FROM dispatch_events WHERE op='evidence-mode-change'")
  assert.equal(audit.actor, 'system')
  assert.deepEqual(JSON.parse(String(audit.detail)), {previousEvidenceMode:'auto', evidenceMode:'manual',
    previousRulesHash:rulesHash, rulesHash})
})

test('rejects unsafe bind, invalid polling and non-evidence actors', async t => {
  const {boot, policy} = await setup(t)
  for (const evidencePollMs of [99,3600001,100.5]) await assert.rejects(boot({evidencePollMs}), /INVALID_POLICY/)
  for (const evidenceActor of ['alice','unknown']) await assert.rejects(boot({evidenceActor}), /INVALID_POLICY/)
  await assert.rejects(startCoordinator({policy, dbPath:':memory:', host:'0.0.0.0'}), /LOOPBACK_REQUIRED/)
})

test('coordinator rechecks root and task checks at evidence, approval and finish', async t => {
  const {c, call, state, events} = await setup(t, {checks:['tests','root']}, ['extra'])
  const proof = {id, sha, pr, checks:[...checks,'root','extra'], merged:false}
  for (const only of ['root','extra']) {
    state.additional = [only]
    assert.equal((await c.triggerEvidenceCollection()).items[0].reason, 'HOSTED_CHECK_FAILED')
    await call(bot,'evidence',proof,'HOSTED_CHECK_FAILED')
  }
  assert.equal(events(), 0)
  state.additional = ['root','extra']
  await call(bot,'evidence',proof)
  state.additional = ['root']
  await call('carol','approve',{id,sha},'HOSTED_CHECK_FAILED')
  state.additional = ['root','extra']
  await call('carol','approve',{id,sha})
  state.merged = true
  await call(bot,'evidence',{...proof,merged:true})
  state.additional = ['extra']
  await call('alice','finish',lease,'HOSTED_CHECK_FAILED')
})

test('coordinator rejects invalid and conflicting explicit modes before dispatch', async t => {
  const {c, state} = await setup(t)
  for (const evidenceMode of ['manual', 'unknown', null, false]) {
    const response = await fetch(c.url + '/v1/coordinate', {method:'POST',
      headers:{authorization:'Bearer ' + tokens[bot]},
      body:JSON.stringify({project, rulesHash, evidenceMode, request:{op:'list'}})})
    assert.equal(response.status, 409)
    assert.deepEqual(await response.json(), {error:'EVIDENCE_MODE_MISMATCH'})
  }
  assert.equal(state.methods.length, 0)
})

test('malformed evidence checks fail before any hosted request', async t => {
  const {call, state, events} = await setup(t, {evidenceMode:'manual'})
  for (const invalid of [null, [], ['tests','tests'], [' tests'], [''], [42]])
    await call(bot,'evidence',{id, sha, pr, checks:invalid, merged:false},'PROOF_MISMATCH')
  assert.equal(state.methods.length, 0)
  assert.equal(events(), 0)
})

test('paused review skips built-in collection and is reported to HTTP collectors', async t => {
  const {c, call, state, events, task} = await setup(t)
  await call('admin','pause')
  assert.equal((await task()).expiresAt, 0)
  await call(bot,'evidence',{id, sha, pr, checks, merged:false},'PAUSED')
  await call('carol','approve',{id, sha},'PAUSED')
  await call('alice','finish',lease,'PAUSED')
  const client = createHttpEvidenceClient({coordinatorUrl:c.url, project, rulesHash, token:tokens[bot]})
  assert.equal((await client.listTasks()).active, false)
  assert.deepEqual(await c.triggerEvidenceCollection(), {mode:'auto', skipped:true, reason:'PAUSED',
    actor:bot, checked:0, submitted:0, idempotent:0, items:[]})
  assert.equal(state.methods.length, 0)
  assert.equal(events(), 0)
})

function signedRelease(root:string) {
  const source = join(import.meta.dirname, '..')
  const release = join(root, 'release')
  for (const entry of [...RUNTIME_DIRS, ...RUNTIME_FILES])
    cpSync(join(source,entry), join(release,entry), {recursive:true})
  const {privateKey, publicKey} = generateKeyPairSync('ed25519')
  const pem = publicKey.export({type:'spki', format:'pem'}).toString()
  const engine = join(release, 'engine/flow-manifest.ts')
  const keys = JSON.stringify({[releaseKeyId(pem)]:pem})
  writeFileSync(engine, readFileSync(engine,'utf8').replace(/\/\/ BEGIN PINNED_RELEASE_KEYS[\s\S]*?\/\/ END PINNED_RELEASE_KEYS/,
    'export const PINNED_RELEASE_KEYS = Object.freeze(' + keys + ')'))
  const manifest = buildFlowManifest(release, base)
  const bytes = Buffer.from(JSON.stringify(manifest))
  writeFileSync(join(release,'flow-manifest.json'), bytes)
  writeFileSync(join(release,'flow-manifest.sig'), JSON.stringify(signFlowManifest(bytes,
    privateKey.export({type:'pkcs8',format:'pem'}).toString())))
  return {release, version:manifest.version}
}

function privateFile(file:string, contents:string) {
  writeFileSync(file, contents, {mode:0o600})
  if (process.platform === 'win32')
    execFileSync('icacls', [file,'/inheritance:r','/grant:r',userInfo().username + ':F'], {windowsHide:true})
}

test('empty FLOW_GITHUB_TOKEN_FILE prevents coordinator startup even with a fallback token', t => {
  const root = mkdtempSync(join(tmpdir(),'stage6-env-'))
  t.after(() => rmSync(root, {recursive:true, force:true}))
  const {release} = signedRelease(root)
  const config = join(root,'config.json'), db = join(root,'tasks.db')
  privateFile(config, JSON.stringify({project, repo:'example/synthetic', users, rulesHash,
    maxActive:2, ttlMs:120000, checks}))
  const result = spawnSync(process.execPath, ['server/coordinator.ts', config, db], {
    cwd:release, windowsHide:true, timeout:10000, encoding:'utf8',
    env:{...process.env, FLOW_GITHUB_TOKEN_FILE:'', FLOW_COORDINATOR_GITHUB_TOKEN:'fallback'},
  })
  assert.equal(result.status, 1, result.stderr)
  assert.match(result.stderr, /Error: Private GitHub token file required \(0600\)/)
  assert.equal(existsSync(db), false)
})

async function cliFixture(t:TestContext, declared:'auto'|'manual', evidenceMode:'auto'|'manual') {
  const root = mkdtempSync(join(tmpdir(),'stage6-cli-'))
  t.after(() => rmSync(root, {recursive:true, force:true}))
  const {release, version} = signedRelease(root)
  const profile = join(root,'profile'), target = join(root,'target')
  const team = {...tutorialTeamDeclaration(version), projectId:project, evidenceMode:declared}
  const bound = ensureTutorialRepo(target, release, {team})
  const local = buildLocalProject({...tutorialProjectAnswers('team'), id:project, repo:bound.repo, sha:bound.sha})
  const paths = profilePaths(profile)
  const now = new Date().toISOString()
  const {hash} = pinTeamRules(paths.teamDir, project, team)
  local.team = {rulesHash:hash, acceptedAt:now, acceptedFromSha:bound.sha, flowVersion:team.flowVersion}
  saveProfile(profile, {schemaVersion:1, kind:'t3-flow-profile', installationId:newInstallationId(),
    createdAt:now, updatedAt:now, setupMethod:'manual', flow:{version, sourceSha:base},
    paths:{stateDir:paths.stateDir, t3Home:paths.t3Home, installRoot:paths.installRoot},
    projects:{[project]:local}, testSuites:{csv:CSV_SUITE}, t3:{}, modelCatalog:[]})
  const fixture = await setup(t, {rulesHash:hash, evidenceMode})
  const tokenFile = join(root,'token'), hosted = join(root,'hosted.json')
  privateFile(tokenFile, tokens[bot])
  privateFile(hosted, JSON.stringify(fixture.policy.hosted))
  async function cli(args:string[], signal?:'SIGINT'|'SIGTERM', expected = 0) {
    // Windows kill() terminates Node outright. Deliver the signal event over stdin there.
    const relay = signal && expected === 0 && process.platform === 'win32'
    const preload = relay ? ['--import','data:text/javascript,' + encodeURIComponent(
      "process.stdin.once('data', s => { process.stdin.pause(); process.emit(s.toString()) })")] : []
    const child = spawn(process.execPath, [...preload,'cli/main.ts',...args,'--profile',profile,'--json'],
      {cwd:release, windowsHide:true, timeout:30000, killSignal:'SIGKILL'})
    if (!relay) child.stdin.end()
    const exited = once(child,'close')
    let stderr = ''
    child.stderr.on('data', chunk => { stderr += chunk })
    const rows = []
    for await (const line of createInterface({input:child.stdout})) {
      rows.push(JSON.parse(line))
      if (signal && rows.length === 1 && rows[0].ok) {
        if (relay) child.stdin.end(signal)
        else child.kill(signal)
      }
    }
    const [code] = await exited
    assert.equal(code, expected, JSON.stringify(rows) + stderr)
    return rows
  }
  privateFile(join(profile,'coordinator.json'), JSON.stringify({endpoint:fixture.c.url, tokenFile}))
  const run = (signal?:'SIGINT'|'SIGTERM', expected = 0, extra:string[] = []) => cli(['coordinate','--project',project,
    '--op',signal ? 'evidence-watch' : 'evidence-collect','--repo',repo,'--checks','tests',
    '--hosted-policy-file',hosted,'--interval-ms','60000',...extra], signal, expected)
  return {...fixture, run, hosted}
}

test('CLI rejects shared and hard-linked hosted policy files', async t => {
  const {run, hosted, state} = await cliFixture(t,'auto','auto')
  const link = hosted + '.link'
  linkSync(hosted, link)
  assert.equal((await run(undefined, 1))[0].code, 'PRIVATE_FILE_REQUIRED')
  rmSync(link)
  if (process.platform === 'win32')
    execFileSync('icacls', [hosted,'/grant','*S-1-1-0:R'], {windowsHide:true})
  else chmodSync(hosted, 0o644)
  assert.equal((await run(undefined, 1))[0].code, 'PRIVATE_FILE_REQUIRED')
  assert.equal(state.methods.length, 0)
})

test('CLI requires explicit consent before using a token with a custom remote API base', async t => {
  const {run, hosted, policy, state} = await cliFixture(t,'manual','manual')
  const token = hosted + '.token'
  privateFile(token, randomBytes(32).toString('hex'))
  const auth = ['--github-token-file',token]
  const setBase = (apiBase?:string) => writeFileSync(hosted, JSON.stringify({...policy.hosted, apiBase}), {mode:0o600})
  for (const apiBase of [policy.hosted!.apiBase, undefined]) {
    setBase(apiBase)
    assert.equal((await run(undefined, 0, auth))[0].reason, 'EVIDENCE_MODE_MANUAL')
  }
  setBase('https://api.github.com.example/api/v3')
  assert.equal((await run(undefined, 1, auth))[0].code, 'CUSTOM_API_BASE_REQUIRES_OPT_IN')
  assert.equal((await run(undefined, 0, [...auth,'--allow-custom-api-base']))[0].reason, 'EVIDENCE_MODE_MANUAL')
  assert.equal((await run())[0].reason, 'EVIDENCE_MODE_MANUAL')
  assert.equal(state.methods.length, 0)
})

test('CLI auto collects once, watch drains on both signals and pause prevents reads', async t => {
  const {run, events, call, state} = await cliFixture(t,'auto','auto')
  assert.equal((await run())[0].submitted, 1)
  assert.equal((await run())[0].items[0].reason, 'ALREADY_COLLECTED')
  for (const signal of ['SIGINT','SIGTERM'] as const) {
    const [round, done] = await run(signal)
    assert.equal(round.checked, 1)
    assert.equal(done.stopped, true)
  }
  assert.equal(events(), 1)
  await call('admin','pause')
  const reads = state.methods.length
  assert.equal((await run())[0].reason, 'PAUSED')
  assert.equal(state.methods.length, reads)
})

test('CLI confirmed manual skips GitHub', async t => {
  const {run, state} = await cliFixture(t,'manual','manual')
  const [result] = await run()
  assert.equal(result.skipped, true)
  assert.equal(result.reason, 'EVIDENCE_MODE_MANUAL')
  assert.equal(state.methods.length, 0)
})

for (const declared of ['auto','manual'] as const) {
  test('CLI rejects a coordinator disagreeing with pinned ' + declared, async t => {
    const {run, state, events} = await cliFixture(t,declared,declared === 'auto' ? 'manual' : 'auto')
    assert.equal((await run(undefined, 1))[0].code, 'EVIDENCE_MODE_MISMATCH')
    if (declared === 'manual') assert.equal((await run('SIGTERM', 1))[0].code, 'EVIDENCE_MODE_MISMATCH')
    assert.equal(state.methods.length, 0)
    assert.equal(events(), 0)
  })
}


test('auto evidence rejects gated disjoint base drift and accepts a verified disjoint merge', async t => {
  const {c, state, events, task, call} = await setup(t, {}, ['security-gate'], true)
  state.tip = '2'.repeat(40)
  state.disjointHead = true
  state.gatedBase = true
  const rejected = await c.triggerEvidenceCollection()
  assert.equal(rejected.items[0].reason, 'HOSTED_BRANCH_UNPROTECTED_OR_STALE')
  assert.equal(rejected.submitted, 0)
  assert.equal(events(), 0)
  assert.ok(!(await task()).evidence)
  state.gatedBase = false
  state.disjointHead = false
  assert.equal((await c.triggerEvidenceCollection()).submitted, 1)
  await call('carol', 'approve', {id, sha})
  state.merged = true
  assert.equal((await c.triggerEvidenceCollection()).submitted, 1)
  assert.equal((await task()).evidence.merged, true)
  assert.equal(events(), 2)
})
