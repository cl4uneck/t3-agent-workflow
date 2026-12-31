import { test } from 'node:test'
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir, userInfo } from 'node:os'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { githubRequest } from '../server/github-request.ts'
import { startCoordinator, type CoordinatorPolicy } from '../server/coordinator.ts'
import { DatabaseSync } from 'node:sqlite'
import { bindPolicy } from '../server/policy-binding.ts'
import assert from 'node:assert/strict'
import { collectEvidenceRound, createHttpEvidenceClient, startEvidenceCollectorLoop } from '../collab/evidence-collector.ts'
import { discoverHostedEvidence, verifyHostedGate, validateHostedPolicy } from '../collab/hosted-gate.ts'
import { importIssues } from '../collab/cutover.ts'

const sha = 'a'.repeat(40), base = 'b'.repeat(40), merge = 'c'.repeat(40)
const newTree = 'd'.repeat(40), oldTree = 'e'.repeat(40), blob = 'f'.repeat(40)
const task = { sha, number: 10, pr: 13, branch: 'task/10-branch' }
const repo = {id:123}
const policy = {repoId:repo.id, base:'main', checks:[{name:'python',appId:42}], pathGates:[{prefixes:['src/'], extensions:['.rs','.py','.sql'], check:'integration-gate'}]}
const attestation = { reviewerLogin:'reviewer', checks:['python'] }
const review = {id:1,user:{login:'Reviewer',type:'User'},state:'APPROVED',commit_id:sha}
const file = {path:'README.md',type:'blob',mode:'100644',sha:blob}
const directory = {path:'src',type:'tree',mode:'040000',sha:'1'.repeat(40)}
const gatedFile = { ...file, path:'src/test.txt' }

function fixture(merged = false, overrides: {requireBranchProtection?: boolean, allowDisjointBase?: boolean} = {}) {
  const pr = {
    number:13, base:{repo,ref:'main',sha:base},head:{repo,ref:task.branch,sha},
    user:{login:'author'}, draft:false, merged, state:merged ? 'closed':'open',
    mergeable:!merged, merge_commit_sha:merge, updated_at:'2026-01-01T00:00:00Z',
  }
  const routes:Record<string,any> = {
    '/pulls/13':pr,
    '/branches/main':{name:'main',protected:true,commit:{sha:base}},
    ['/git/commits/' + base]:{sha:base,tree:{sha:oldTree},parents:[]},
    ['/git/commits/' + sha]:{sha,tree:{sha:newTree},parents:[{sha:base}]},
    ['/git/commits/' + merge]:{sha:merge,tree:{sha:newTree},parents:[{sha:base},{sha}]},
    ['/git/trees/' + oldTree + '?recursive=1']:{sha:oldTree,truncated:false,tree:[]},
    ['/git/trees/' + newTree + '?recursive=1']:{sha:newTree,truncated:false,tree:[file]},
    ['/commits/' + sha + '/check-runs?filter=latest&per_page=100']:{
      total_count:1,check_runs:[{name:'python',app:{id:42},status:'completed',conclusion:'success',head_sha:sha}]
    },
    '/pulls/13/reviews?per_page=100':[review],
  }
  const calls:string[] = []
  const api = 'https://api.github.com/repos/fixture/demo'
  const state = {
    routes, pr, branch:routes['/branches/main'], finalPR:{}, finalBranch:{}, actualMerged:merged, submitted:{...task},
    mergeCommit:routes['/git/commits/' + merge],
    before:routes['/git/trees/' + oldTree + '?recursive=1'],
    after:routes['/git/trees/' + newTree + '?recursive=1'],
    checks:routes['/commits/' + sha + '/check-runs?filter=latest&per_page=100'],
    reviews:routes['/pulls/13/reviews?per_page=100'], calls, paginated:'',
    request: async (url: Parameters<typeof fetch>[0], options?: RequestInit) => {
      assert.equal(options?.method,'GET')
      assert.equal(options?.redirect,'error')
      assert.equal((options?.headers as Record<string,string>).accept,'application/vnd.github+json')
      assert.ok(String(url).startsWith(api))
      const path = String(url).slice(api.length)
      assert.ok(Object.hasOwn(routes,path), 'unexpected endpoint ' + path)
      const recheck = path === '/pulls/13' && calls.includes(path)
      const recheckBranch = path === '/branches/main' && calls.includes(path)
      calls.push(path)
      const headers = new Headers()
      if (path === state.paginated) headers.set('Link','<https://example.invalid>; rel="next"')
      return Response.json(recheck ? {...pr,...state.finalPR} : recheckBranch ? {...routes[path],...state.finalBranch} : routes[path], {headers})
    },
    verify: (proof?: typeof attestation | null) =>
      verifyHostedGate('fixture/demo',{...policy,...overrides},state.submitted,state.actualMerged,state.request,
        proof === null ? undefined : proof ?? attestation),
  }
  return state
}

function privateFile(file:string, contents:string) {
  writeFileSync(file, contents, {mode:0o600})
  if (process.platform === 'win32')
    execFileSync('icacls', [file,'/inheritance:r','/grant:r',userInfo().username + ':F'], {windowsHide:true})
}

test('only an omitted token file permits the original unauthenticated fetch', async () => {
  const request: typeof fetch = async (_, init) => {
    assert.equal(new Headers(init?.headers).has('authorization'), false)
    return new Response()
  }
  const read = githubRequest('fixture/demo', undefined, request)
  assert.equal(read, request)
  await read('https://api.github.com/repos/fixture/demo/pulls/13')
  for (const tokenFile of ['', '  ', '\t\r\n']) {
    assert.throws(() => githubRequest('fixture/demo', tokenFile, request), /Private GitHub token file/)
    assert.throws(() => githubRequest('fixture/demo', tokenFile, request, {githubToken:'fallback'}), /Private GitHub token file/)
  }
})

test('an invalid GitHub credential fails during startup, before any request', t => {
  const root = mkdtempSync(join(tmpdir(), 'flow token '))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const tokenFile = join(root, 'credential')
  const load = () => githubRequest('fixture/demo', tokenFile)
  assert.throws(load, { message: 'Private GitHub token file required (0600)' })
  assert.throws(() => githubRequest('fixture/demo', root), /Private GitHub token file/)
  privateFile(tokenFile, 'a'.repeat(4096))
  assert.doesNotThrow(load)
  for (const size of [0, 4097]) {
    writeFileSync(tokenFile, 'a'.repeat(size), {mode:0o600})
    assert.throws(load, { message: 'Private GitHub token file required (0600)' })
  }
  for (const value of [' \r\n', 'a b', 'a\tb', 'a\nb', 'a\0b', 'a\x7fb']) {
    writeFileSync(tokenFile, value, { mode: 0o600 })
    assert.throws(load, { message: 'Invalid GitHub token file' })
  }
  if (process.platform !== 'win32') {
    writeFileSync(tokenFile, randomBytes(32).toString('hex'))
    chmodSync(tokenFile, 0o640)
    assert.throws(load, /Private GitHub token file/)
  }
  const target = join(root, 'target')
  writeFileSync(target, randomBytes(32).toString('hex'), { mode: 0o600 })
  unlinkSync(tokenFile)
  try {
    symlinkSync(target, tokenFile)
    assert.throws(load, /Private GitHub token file/)
  } catch (error) {
    if (process.platform !== 'win32' || (error as NodeJS.ErrnoException).code !== 'EPERM') throw error
  }
})

test('authenticated hosted reads reject other origins, repos and traversal before sending', async t => {
  const root = mkdtempSync(join(tmpdir(), 'flow token '))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const tokenFile = join(root, 'credential'), token = randomBytes(32).toString('hex')
  privateFile(tokenFile, ' ' + token + '\r\n')
  const api = 'https://api.github.com/repos/fixture/demo/'
  let calls = 0
  const read = githubRequest('fixture/demo', tokenFile, async (url, init) => {
    calls++
    assert.equal(url, api + 'branches/release%2Fnext')
    assert.equal(init?.redirect, 'error')
    const headers = new Headers(init?.headers)
    assert.equal(headers.get('authorization'), 'Bearer ' + token)
    assert.equal(headers.get('user-agent'), 't3-flow-coordinator')
    assert.equal(headers.get('accept'), 'application/vnd.github+json')
    return new Response()
  })
  for (const url of [
    api.replace('https:', 'http:'), api.replace('github.com', 'github.com.invalid'),
    api.replace('github.com', 'github.com:8443'), api.replace('api.', 'user:pass@api.'),
    api.replace('fixture/demo', 'other/demo'), api.replace('demo/', 'demo-other/'),
    api + '../other/pulls', api + 'a/../pulls', api + 'a/%2e%2e/pulls', api + '%2e%2e%2fother',
    api + 'a\\b', api + 'a%5cb', api + '%252e%252e/other', api + '%ZZ',
  ]) await assert.rejects(read(url), /INVALID_HOSTED_REQUEST/)
  await assert.rejects(read(api, { method: 'POST' }), /INVALID_HOSTED_REQUEST/)
  assert.equal(calls, 0)
  const headers = new Headers({ accept: 'application/vnd.github+json', 'user-agent': 'override' })
  await read(api + 'branches/release%2Fnext', { headers, redirect: 'follow' })
  assert.equal(headers.has('authorization'), false)
  assert.equal(calls, 1)
  await read(api + 'branches/release%2Fnext', { headers: { authorization: 'Bearer caller', accept: 'application/vnd.github+json' } })
  assert.equal(calls, 2)
})

test('runtime token stays on the configured API path and transport errors cannot expose it', async () => {
  const githubToken = randomBytes(32).toString('hex'), apiBase = 'https://ghe.example/api/v3/'
  let authorized = false
  const read = githubRequest('fixture/demo', undefined, async (_, init) => {
    authorized = new Headers(init?.headers).get('authorization') === 'Bearer ' + githubToken
    throw Error(githubToken)
  }, {apiBase, githubToken})
  await assert.rejects(read('https://ghe.example/repos/fixture/demo/pulls/13'), /INVALID_HOSTED_REQUEST/)
  assert.equal(authorized, false)
  await assert.rejects(read(apiBase + 'repos/fixture/demo/pulls/13'), {message:'HOSTED_GATE_UNAVAILABLE'})
  assert.equal(authorized, true)
})

test('HTTP coordinator verifies open and merged hosted proofs for a lease-free review', { timeout: 15000 }, async t => {
  const root = mkdtempSync(join(tmpdir(), 'hosted coordinator '))
  let close: (() => Promise<void>) | undefined
  t.after(async () => {
    await close?.()
    rmSync(root, {recursive:true, force:true, maxRetries:3})
  })
  const project = 'fixture', rulesHash = 'd'.repeat(64)
  const tokens: Record<string, string> = {}
  const users = Object.fromEntries(Object.entries({
    admin: 'admin', author: 'member', reviewer: 'member', human: 'human', ci: 'evidence',
  }).map(([actor, role]) => {
    tokens[actor] = randomBytes(32).toString('hex')
    return [actor, { role, slots: role === 'member' ? 1 : 0, digest: createHash('sha256').update(tokens[actor]).digest('hex') }]
  }))
  const apiBase = 'https://ghe.example/api/v3'
  const config: CoordinatorPolicy = { project, rulesHash, users, repo: 'fixture/demo', hosted: {...policy, apiBase},
    checks: attestation.checks, handles: { reviewer: 'reviewer' }, ttlMs: 60000, maxActive: 1, evidenceMode: 'manual' }
  const dbPath = join(root, 'queue.db'), githubTokenFile = join(root, 'credential')
  await assert.rejects(startCoordinator({policy: config, dbPath, githubTokenFile}), /Private GitHub token file/)
  assert.equal(existsSync(dbPath), false)
  const token = randomBytes(32).toString('hex')
  privateFile(githubTokenFile, token)
  let routes = fixture().routes
  const reads: string[] = []
  const prefix = apiBase + '/repos/fixture/demo'
  const server = await startCoordinator({policy: config, dbPath, githubTokenFile, request: async (url, init) => {
    const path = String(url).slice(prefix.length)
    const headers = new Headers(init?.headers)
    assert.equal(headers.get('authorization'), 'Bearer ' + token)
    assert.equal(headers.get('user-agent'), 't3-flow-coordinator')
    assert.equal(init?.redirect, 'error')
    assert.equal(init?.method, 'GET')
    assert.ok(String(url).startsWith(prefix) && Object.hasOwn(routes, path))
    reads.push(path)
    return Response.json(routes[path])
  }})
  close = server.close
  unlinkSync(githubTokenFile) // The credential must have been loaded at startup.
  async function call(actor: string, op: string, fields = {}, expectedError?: string) {
    const response = await fetch(server.url + '/v1/coordinate', {
      method: 'POST', headers: { authorization: 'Bearer ' + tokens[actor] },
      body: JSON.stringify({ project, rulesHash, request: { op, ...fields } }),
    })
    const result = await response.json()
    if (expectedError) {
      assert.equal(response.status, 409)
      assert.deepEqual(result, {error:expectedError})
      return
    }
    assert.equal(response.status, 200, op + ' ' + JSON.stringify(result))
    assert.ok(!JSON.stringify(result).includes(token))
    return result.task
  }
  const id = 'T10', proof = { id, sha, pr: task.pr, checks: attestation.checks }
  await call('admin', 'migrate', { tasks: [{ id, number: task.number, issueId: '10', depends: [], zones: ['src'],
    priority: 1, extraChecks: [], status: 'review', owner: 'author', sha, pr: task.pr }] })
  const held = await call('admin', 'defer-handoff', { id, fence: 0, to: 'author', proof: 'confirmed' })
  assert.equal(held.expiresAt, 0)
  await call('admin', 'activate', { legacyStopped: true })
  await call('reviewer', 'review', { id, sha, verdict: 'approve' })
  await call('ci', 'evidence', { ...proof, merged: false })
  await call('human', 'approve', { id, sha })
  routes['/pulls/13'].mergeable = false
  assert.equal((await call('reviewer', 'review', {id, sha, verdict:'approve'})).approvedBy, undefined)
  routes['/pulls/13'].mergeable = true
  const approved = await call('human', 'approve', { id, sha })
  routes = fixture(true).routes
  await call('reviewer', 'review', {id, sha, verdict:'changes'}, 'ALREADY_MERGED')
  await call('author', 'transfer', {id, fence:0, to:'reviewer'}, 'ALREADY_MERGED')
  const reconciled = await call('ci', 'evidence', { ...proof, merged: true })
  assert.deepEqual(reconciled.history.slice(0, -1), approved.history)
  assert.equal(reconciled.history.at(-1).actor, 'ci')
  assert.equal((await call('author', 'finish', { id, fence: 0 })).status, 'done')
  await server.close()
  assert.ok(!readFileSync(dbPath).includes(token))
  assert.equal(reads.filter(p => p === '/pulls/13').length, 13)
})

for (const op of ['review', 'transfer']) {
  test('auto reconciles an external merge before ' + op + ' can revoke approval', async t => {
    const tokens:Record<string,string> = {}
    const users = Object.fromEntries(Object.entries({
      admin:'admin', author:'member', reviewer:'member', human:'human', ci:'evidence',
    }).map(([actor, role]) => {
      tokens[actor] = randomBytes(32).toString('hex')
      return [actor, {role, slots:1, digest:createHash('sha256').update(tokens[actor]).digest('hex')}]
    }))
    const project = 'demo', rulesHash = '1'.repeat(64), id = 'T10'
    let hosted = fixture()
    const server = await startCoordinator({dbPath:':memory:', request:(url, init) => hosted.request(url, init),
      policy:{project, rulesHash, users, repo:'fixture/demo', hosted:policy, handles:{reviewer:'reviewer'},
        checks:attestation.checks, ttlMs:60000, maxActive:1, evidencePollMs:3600000}})
    t.after(server.close)
    async function call(actor:string, request:object, error?:string) {
      const res = await fetch(server.url + '/v1/coordinate', {
        method:'POST', headers:{authorization:'Bearer ' + tokens[actor]},
        body:JSON.stringify({project, rulesHash, request}),
      })
      const result = await res.json()
      assert.equal(res.status, error ? 409 : 200, JSON.stringify(result))
      assert.equal(result.error, error)
      return result
    }
    await call('admin', {op:'migrate', tasks:[{id, number:task.number, issueId:'10', depends:[], zones:['src'],
      priority:1, status:'review', owner:'author', sha, pr:task.pr}]})
    await call('admin', {op:'defer-handoff', id, fence:0, to:'author', proof:'confirmed'})
    await call('admin', {op:'activate', legacyStopped:true})
    await call('reviewer', {op:'review', id, sha, verdict:'approve'})
    assert.equal((await server.triggerEvidenceCollection()).submitted, 1)
    const approved = (await call('human', {op:'approve', id, sha})).task
    const revoke = (error:string) => op === 'review'
      ? call('reviewer', {op, id, sha, verdict:'changes'}, error)
      : call('author', {op, id, fence:0, to:'reviewer'}, error)
    hosted = fixture(true)
    hosted.pr.head.sha = base
    await revoke('HOSTED_PR_MISMATCH')
    hosted.pr.head.sha = sha
    hosted.checks.check_runs[0].conclusion = 'failure'
    await revoke('HOSTED_CHECK_FAILED')
    assert.deepEqual((await call('author', {op:'list'})).tasks[0], approved)
    hosted.checks.check_runs[0].conclusion = 'success'
    await revoke('ALREADY_MERGED')
    await revoke('PROOF_MISMATCH')
    const current = (await call('author', {op:'list'})).tasks[0]
    assert.deepEqual(current.history.slice(0, -1), approved.history)
    assert.equal(current.history.at(-1).op, 'evidence')
    assert.equal(current.history.at(-1).actor, 'ci')
    assert.deepEqual(current.evidence, {...approved.evidence, merged:true})
    assert.equal(current.approvedBy, 'human')
    assert.equal(current.reviewer, 'reviewer')
    assert.equal((await server.triggerEvidenceCollection()).submitted, 0)
    assert.equal((await call('author', {op:'finish', id, fence:0})).task.status, 'done')
  })
}

test('hosted verification uses a fixed budget of metadata-only GETs for open and merged PRs', async () => {
  for (const merged of [false,true]) {
    const f = fixture(merged)
    if (merged) f.branch.commit.sha = f.pr.base.sha = '2'.repeat(40) // Later work landed on main.
    await f.verify()
    assert.equal(f.calls.length,11)
    assert.deepEqual(f.calls.slice(-2), ['/pulls/13','/branches/main'])
    assert.equal(new Set(f.calls).size,9)
  }
})

test('hosted gate rejects missing proof, issue mismatch, cross-repository, draft and stale PRs', async () => {
  await assert.rejects(fixture().verify(null),/INVALID_HOSTED_GATE/)
  await assert.rejects(fixture().verify({reviewerLogin:'reviewer'} as any),/INVALID_HOSTED_GATE/)
  for (const mutate of [
    (f:any) => f.pr.base.repo = {id:456},
    (f:any) => f.pr.head.repo = {id:456},
    (f:any) => f.pr.base.ref = 'other',
    (f:any) => f.pr.draft = true,
    (f:any) => f.pr.mergeable = null,
    (f:any) => f.pr.merge_commit_sha = null,
    (f:any) => f.pr.head.ref = 'task/10-other',
    (f:any) => f.pr.head.ref = f.submitted.branch = 'task/101-other',
    (f:any) => { delete f.submitted.branch; f.pr.head.ref = 'task/010-other' },
    (f:any) => f.actualMerged = true,
    (f:any) => f.finalPR = {head:{...f.pr.head,sha:base}},
    (f:any) => f.finalPR = {base:{...f.pr.base,sha:merge}},
    (f:any) => f.finalPR = {updated_at:'2026-01-02T00:00:00Z'},
    (f:any) => f.finalPR = {merge_commit_sha:base},
  ]) {
    const f = fixture()
    mutate(f)
    await assert.rejects(f.verify(),/HOSTED_PR_MISMATCH/)
  }
  for (const diff of [{protected:false},{name:'other'},{commit:{sha:merge}}]) {
    const f = fixture()
    Object.assign(f.branch,diff)
    await assert.rejects(f.verify(),/HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
  }
})

test('explicit server opt-out permits only a known unprotected branch with the same evidence', async () => {
  for (const merged of [false, true]) {
    const unprotected = (value: boolean) => {
      const f = fixture(merged, { requireBranchProtection:value })
      f.branch.protected = false
      return f
    }
    await unprotected(false).verify()
    await assert.rejects(unprotected(true).verify(),/HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
    await assert.rejects(unprotected('false' as any).verify(),/INVALID_HOSTED_GATE/)
    const missing = unprotected(false)
    delete missing.branch.protected
    await assert.rejects(missing.verify(),/HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
    const noReview = unprotected(false)
    noReview.reviews.splice(0)
    await assert.rejects(noReview.verify(),/HOSTED_REVIEW_REQUIRED/)
    const noCI = unprotected(false)
    noCI.checks.check_runs[0].conclusion = 'failure'
    await assert.rejects(noCI.verify(),/HOSTED_CHECK_FAILED/)
    const wrongTree = unprotected(false)
    wrongTree.mergeCommit.tree.sha = oldTree
    await assert.rejects(wrongTree.verify(),/HOSTED_MERGE_MISMATCH/)
    const gated = unprotected(false)
    gated.after.tree = [directory, gatedFile]
    await assert.rejects(gated.verify(),/PATH_GATE_REQUIRED/)
  }
  const stale = fixture(false, {requireBranchProtection:false})
  stale.branch.protected = false
  stale.branch.commit.sha = merge
  await assert.rejects(stale.verify(),/HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
})

// The base has advanced from `base` to `tip`. GitHub still reports the old base and test merge.
function drifted(merged = false, moved = [{ ...file, path:'docs/log.md' }], changed = [file]) {
  const tip = '2'.repeat(40), tipTree = '3'.repeat(40), mergedTree = '4'.repeat(40)
  const f = fixture(merged, { allowDisjointBase:true })
  const kept = { ...file, path:'kept.txt' }
  const tree = (id: string, items: any[]) => {
    const dirs = new Set(items.flatMap(i => i.path.split('/').slice(0, -1).map((_: string, n: number, all: string[]) => all.slice(0, n + 1).join('/'))))
    f.routes['/git/trees/' + id + '?recursive=1'] = { sha:id, truncated:false,
      tree:[...[...dirs].map(path => ({ ...directory, path })), ...items] }
  }
  f.branch.commit.sha = merged ? '5'.repeat(40) : tip
  f.routes['/compare/' + tip + '...' + sha + '?per_page=100&page=100'] = { merge_base_commit:{ sha:base } }
  f.routes['/git/commits/' + tip] = { sha:tip, tree:{ sha:tipTree }, parents:[{ sha:base }] }
  tree(oldTree, [kept])
  tree(newTree, [kept, ...changed])
  tree(tipTree, [kept, ...moved])
  tree(mergedTree, [kept, ...moved, ...changed])
  if (merged) {
    f.mergeCommit.parents[0].sha = tip
    f.mergeCommit.tree.sha = mergedTree
  }
  addRun(f)
  return Object.assign(f, {tree, kept, mergedTree})
}

test('an opted-in base may advance only in files the PR leaves alone', async () => {
  for (const merged of [false, true]) {
    await drifted(merged).verify()
    const overlap = drifted(merged, [{ ...file, sha:'6'.repeat(40) }])
    await assert.rejects(overlap.verify(), /HOSTED_MERGE_MISMATCH/)
    const nested = drifted(merged, [{ ...file, path:'README.md/child' }])
    await assert.rejects(nested.verify(), /HOSTED_MERGE_MISMATCH/)
    const gated = drifted(merged, undefined, [gatedFile])
    await assert.rejects(gated.verify(), /PATH_GATE_REQUIRED/)
    await gated.verify({ ...attestation, checks:['python', 'integration-gate'] })
    const unchanged = drifted(merged, undefined, [])
    await assert.rejects(unchanged.verify(), /INCOMPLETE_TREE/)
    const lost = drifted(merged)
    lost.routes['/compare/' + '2'.repeat(40) + '...' + sha + '?per_page=100&page=100'] = {}
    await assert.rejects(lost.verify(), /HOSTED_COMMIT_MISMATCH/)
    const noReview = drifted(merged)
    noReview.reviews.splice(0)
    await assert.rejects(noReview.verify(), /HOSTED_REVIEW_REQUIRED/)
  }
  const deleted = drifted()
  deleted.tree(newTree, [file])
  await deleted.verify()
  deleted.tree('3'.repeat(40), [{ ...file, path:'kept.txt', sha:'6'.repeat(40) }])
  await assert.rejects(deleted.verify(), /HOSTED_MERGE_MISMATCH/)
  await assert.rejects(fixture(false, { allowDisjointBase:'true' as any }).verify(), /INVALID_HOSTED_GATE/)
})

test('a path check does not cover newer gated content on an open base', async () => {
  const proof = { ...attestation, checks:['python', 'integration-gate'] }
  const moved = [{ ...file, path:'lib/other.RS' }]
  await assert.rejects(drifted(false, moved, [gatedFile]).verify(proof), /HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
  await assert.rejects(drifted(false, moved).verify(proof), /HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
  await drifted(false, moved).verify()
  // The merge already happened. Only its exact content is left to verify.
  await drifted(true, moved, [gatedFile]).verify(proof)
})

test('disjoint base drift rejects directory rename conflicts in both directions and nested subdirectories', async () => {
  const item = (path: string, id = blob) => ({ ...file, path, sha: id })
  const scenario = (merged: boolean, beforeItems: any[], baseItems: any[], headItems: any[], mergedItems?: any[]) => {
    const f = drifted(merged)
    f.tree(oldTree, beforeItems)
    f.tree('3'.repeat(40), baseItems)
    f.tree(newTree, headItems)
    if (merged && mergedItems) f.tree(f.mergedTree, mergedItems)
    return f
  }

  for (const merged of [false, true]) {
    // (a) main renames old/a -> new/a while PR adds old/extra (or nested old/sub/extra)
    await assert.rejects(
      scenario(merged,
        [item('kept.txt'), item('old/a.txt')],
        [item('kept.txt'), item('new/a.txt')],
        [item('kept.txt'), item('old/a.txt'), item('old/extra.txt')],
        [item('kept.txt'), item('new/a.txt'), item('old/extra.txt')],
      ).verify(),
      /HOSTED_MERGE_MISMATCH/,
    )
    await assert.rejects(
      scenario(merged,
        [item('kept.txt'), item('old/a.txt')],
        [item('kept.txt'), item('new/a.txt')],
        [item('kept.txt'), item('old/a.txt'), item('old/sub/extra.txt')],
        [item('kept.txt'), item('new/a.txt'), item('old/sub/extra.txt')],
      ).verify(),
      /HOSTED_MERGE_MISMATCH/,
    )

    // (b) PR renames old/a -> new/a while main adds old/extra (or nested old/sub/extra)
    await assert.rejects(
      scenario(merged,
        [item('kept.txt'), item('old/a.txt')],
        [item('kept.txt'), item('old/a.txt'), item('old/extra.txt')],
        [item('kept.txt'), item('new/a.txt')],
        [item('kept.txt'), item('new/a.txt'), item('old/extra.txt')],
      ).verify(),
      /HOSTED_MERGE_MISMATCH/,
    )
    await assert.rejects(
      scenario(merged,
        [item('kept.txt'), item('old/a.txt')],
        [item('kept.txt'), item('old/a.txt'), item('old/sub/extra.txt')],
        [item('kept.txt'), item('new/a.txt')],
        [item('kept.txt'), item('new/a.txt'), item('old/sub/extra.txt')],
      ).verify(),
      /HOSTED_MERGE_MISMATCH/,
    )

    // Nested subdirectory rename: old/sub/a -> new/sub/a while old/keep stays
    await assert.rejects(
      scenario(merged,
        [item('old/keep.txt'), item('old/sub/a.txt')],
        [item('old/keep.txt'), item('new/sub/a.txt')],
        [item('old/keep.txt'), item('old/sub/a.txt'), item('old/sub/extra.txt')],
        [item('old/keep.txt'), item('new/sub/a.txt'), item('old/sub/extra.txt')],
      ).verify(),
      /HOSTED_MERGE_MISMATCH/,
    )
    // Adding to surviving parent directory old/ while old/sub/ disappeared still succeeds
    await scenario(merged,
      [item('old/keep.txt'), item('old/sub/a.txt')],
      [item('old/keep.txt'), item('new/sub/a.txt')],
      [item('old/keep.txt'), item('old/sub/a.txt'), item('old/other.txt')],
      [item('old/keep.txt'), item('new/sub/a.txt'), item('old/other.txt')],
    ).verify()

    // Normal unrelated edits in different directories still pass
    await scenario(merged,
      [item('docs/a.md'), item('src/b.ts')],
      [item('docs/a.md'), item('docs/c.md'), item('src/b.ts')],
      [item('docs/a.md'), item('src/b.ts'), item('src/d.ts')],
      [item('docs/a.md'), item('docs/c.md'), item('src/b.ts'), item('src/d.ts')],
    ).verify({...attestation, checks:['python','integration-gate']})
  }
})

test('an actual merge onto an advanced base must contain exactly both sides', async () => {
  const moved = { ...file, path:'docs/log.md' }
  for (const items of [[file, moved], [file, { ...file, path:'kept.txt' }],
    [file, moved, { ...file, path:'kept.txt' }, { ...file, path:'extra' }],
    [{ ...file, sha:'6'.repeat(40) }, moved, { ...file, path:'kept.txt' }]]) {
    const f = drifted(true)
    f.tree(f.mergedTree, items)
    await assert.rejects(f.verify(), /HOSTED_MERGE_MISMATCH/)
  }
  const squashed = drifted(true)
  squashed.mergeCommit.parents.pop()
  await assert.rejects(squashed.verify(), /HOSTED_MERGE_MISMATCH/)
})

test('branch SHA and protection must remain stable throughout verification', async () => {
  for (const merged of [false,true]) {
    for (const f of [fixture(merged), drifted(merged)]) {
      f.finalBranch = {commit:{sha:'9'.repeat(40)}}
      await assert.rejects(f.verify(), /RECHECK_REQUIRED/)
      f.calls.length = 0
      f.finalBranch = {protected:false}
      await assert.rejects(f.verify(), /RECHECK_REQUIRED/)
      f.calls.length = 0
      f.finalBranch = {name:'other'}
      await assert.rejects(f.verify(), /HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
    }
    const f = fixture(merged, {requireBranchProtection:false})
    f.branch.protected = false
    f.finalBranch = {protected:true}
    await assert.rejects(f.verify(), /RECHECK_REQUIRED/)
  }
})

test('discovery rechecks the advanced base and trusts only the pinned path check app', async () => {
  const hosted = {...policy, allowDisjointBase:true, pathGates:[{...policy.pathGates[0], appId:77}]}
  const discover = (f:ReturnType<typeof fixture>) => discoverHostedEvidence('fixture/demo', hosted,
    {...task, reviewer:'reviewer'}, f.request)
  const f = drifted(false, undefined, [gatedFile])
  const proof = {...attestation, checks:['python','integration-gate']}
  const verify = () => verifyHostedGate('fixture/demo', hosted, task, false, f.request, proof)
  await assert.rejects(verify(), /HOSTED_CHECK_FAILED/)
  assert.equal((await discover(f)).ready, false)
  f.checks.check_runs[1].app.id = 77
  await verify()
  assert.deepEqual(await discover(f), {ready:true, merged:false, checks:['integration-gate','python']})
  const moving = drifted()
  moving.finalBranch = {protected:false}
  assert.deepEqual(await discover(moving), {ready:false, merged:false, checks:[], reason:'RECHECK_REQUIRED'})
  const changed = drifted()
  changed.finalBranch = {commit:{sha:'9'.repeat(40)}}
  assert.deepEqual(await discover(changed), {ready:false, merged:false, checks:[], reason:'RECHECK_REQUIRED'})
  assert.equal((await discover(drifted(false, [file]))).reason, 'HOSTED_MERGE_MISMATCH')
})

test('test and actual merges require the approved tree and exact two parents', async () => {
  for (const merged of [false,true]) {
    for (const diff of [{parents:[{sha:base}]},{parents:[{sha:base},{sha:blob}]},{tree:{sha:oldTree}}]) {
      const f = fixture(merged)
      Object.assign(f.mergeCommit,diff)
      await assert.rejects(f.verify(),/HOSTED_MERGE_MISMATCH/)
    }
  }
  const stale = fixture()
  stale.mergeCommit.parents[0].sha = blob
  await assert.rejects(stale.verify(),/HOSTED_MERGE_MISMATCH/)
})

test('require successful, unique check from trusted app on exact head', async () => {
  for (const bad of [{app:{id:2}},{head_sha:base},{status:'queued'},{conclusion:'skipped'},{name:'unrelated'}]) {
    const f = fixture()
    Object.assign(f.checks.check_runs[0],bad)
    await assert.rejects(f.verify(),/HOSTED_CHECK_FAILED/)
  }
  const f = fixture()
  f.checks.total_count++
  await assert.rejects(f.verify(),/INCOMPLETE_CHECKS/)
  f.checks.check_runs.push({...f.checks.check_runs[0],app:{id:7}})
  await assert.rejects(f.verify(),/HOSTED_CHECK_FAILED/)
})

test('require independent exact-login approval of current head without outstanding objections', async () => {
  for (const reviews of [
    [], [{...review,user:{...review.user,login:'Reviewer2'}}], [{...review,commit_id:base}],
    [{...review,user:{...review.user,type:'Bot'}}],
    [review,{...review,id:2,state:'DISMISSED'}],
    [review,{...review,id:2,state:'CHANGES_REQUESTED'}],
    [review,{...review,id:2,state:'CHANGES_REQUESTED',user:{login:'other'}}],
    [review,{...review,id:2,commit_id:base}],
  ]) {
    const f = fixture()
    f.reviews.splice(0,1,...reviews)
    await assert.rejects(f.verify(),/HOSTED_REVIEW_REQUIRED/)
  }
  const self = fixture()
  self.pr.user.login = 'REVIEWER'
  await assert.rejects(self.verify(),/HOSTED_PR_MISMATCH/)
  const resolved = fixture()
  resolved.reviews.splice(0,1,{...review,state:'CHANGES_REQUESTED'},{...review,id:2},{...review,id:3,state:'COMMENTED'})
  await resolved.verify()
  const incomplete = fixture()
  incomplete.paginated = '/pulls/13/reviews?per_page=100'
  await assert.rejects(incomplete.verify(),/HOSTED_GATE_UNAVAILABLE/)
})

function addRun(f:ReturnType<typeof fixture>, name = 'integration-gate', appId = 42) {
  f.checks.check_runs.push({...f.checks.check_runs[0], name, app:{id:appId}})
  f.checks.total_count++
}

test('derive integration attestation from added, removed, renamed, modified and mode-only paths', async () => {
  for (const [before,after] of [
    [[],[directory,gatedFile]],
    [[directory,gatedFile],[]],
    [[directory,gatedFile],[file]],
    [[directory,gatedFile],[directory,{...gatedFile,sha:base}]],
    [[directory,gatedFile],[directory,{...gatedFile,mode:'100755'}]],
    ...['test.RS','model.py','schema.sql'].map(path => [[],[{...file,path}]]),
  ]) {
    for (const merged of [false,true]) {
      const f = fixture(merged)
      f.before.tree = before
      f.after.tree = after
      await assert.rejects(f.verify(),/PATH_GATE_REQUIRED/)
      addRun(f)
      await f.verify({...attestation,checks:['python','integration-gate']})
    }
  }
})

test('incomplete, malformed or empty tree differences fail closed even with integration evidence', async () => {
  for (const diff of [{truncated:true},{truncated:undefined},{sha:oldTree},{tree:null},{tree:[]},
                      {tree:[file,file]},{tree:[gatedFile]},{tree:[{...file,sha:null}]},{tree:[{...file,path:'../x'}]}]) {
    const f = fixture()
    Object.assign(f.after,diff)
    await assert.rejects(f.verify({...attestation,checks:['integration-gate']}),/INCOMPLETE_TREE/)
  }
  const f = fixture()
  f.before.truncated = true
  await assert.rejects(f.verify(),/INCOMPLETE_TREE/)
})

test('export preserves issue identity, open review, dependencies, checkpoint and history without executing or forwarding text', () => {
  const repo = 'example/synthetic'
  const card = {
    id:'12345678901234567890',number:42,title:'[SW-DEMO] issue',state:'open',
    html_url:'https://github.com/example/synthetic/issues/42', updated_at:'2026-12-19T00:00:00Z',
    labels:['status:in-review'],assignees:[{login:'author'}],user:{login:'recipient'},
    body:'<!-- swarm:task {"id":"SW-DEMO","files":["src/main.rs"],"depends_on":["T1"],"required_checks":["integration-gate"]} --> $(exit 8)',
    flowState:{pr:7,sha:'a'.repeat(40),checkpoint:'ready for review',history:['created','claimed']},
  }
  const [row] = importIssues([card],repo)
  assert.equal(row.issueId, card.id)
  assert.equal(row.owner,'author')
  assert.equal(row.status,'review')
  assert.deepEqual(row.depends,['T1'])
  assert.deepEqual(row.history,card.flowState.history)
  assert.equal(row.pr,7)
  assert.equal(row.sha,card.flowState.sha)
  assert.equal(row.checkpoint,card.flowState.checkpoint)
  assert.deepEqual(row.extraChecks,['integration-gate'])
  assert.ok(!JSON.stringify(row).includes('exit 8'))
  assert.throws(()=>importIssues([{...card, title:'[OTHER] mismatch'}],repo))
  assert.throws(()=>importIssues([{...card,assignees:[{login:'a'},{login:'b'}]}],repo))
  assert.throws(()=>importIssues([{...card,sourceId:'fake'}],repo))
})

test('cancelled legacy human steps do not satisfy a dependency', () => {
  const issue = {id:123,number:2,title:'[H-2] decision',state:'closed',labels:['type:human','status:ready'],
    user:{login:'fixture'},html_url:'https://github.com/example/synthetic/issues/2',updated_at:'2026-12-19T00:00:00Z',
    body:'<!-- swarm:human {"id":"H-2","kind":"decision","for":null,"blocks":["T2"]} -->'}
  const [cancelled] = importIssues([{...issue,state_reason:'not_planned'}],'example/synthetic')
  assert.equal(cancelled.status,'blocked')
  assert.equal(cancelled.humanOnly,true)
  assert.deepEqual(cancelled.blocks,['T2'])
  assert.equal(importIssues([{...issue,state_reason:'completed'}],'example/synthetic')[0].status,'done')
})

test('path gate configuration fails closed and matches case insensitive paths', async () => {
  for (const gates of [[{}], [{check:'' , prefixes:['src/']}], [{check:'x'}], [{check:'x', prefixes:[]}], [{check:'x', extensions:[4]}], [{check:'x', prefixes:['src/'], unknown:true}]]) {
    const f = fixture(false, {pathGates:gates} as any)
    await assert.rejects(f.verify(), /INVALID_HOSTED_GATE/)
  }
  const f = fixture(false, {pathGates:[{check:'integration-gate', extensions:['.RS']}]} as any)
  f.after.tree = [{...file, path:'main.rs'}]
  await assert.rejects(f.verify(), /PATH_GATE_REQUIRED/)
  addRun(f)
  await f.verify({...attestation, checks:['python','integration-gate']})
})


test('hosted policy validates Git branch segments while allowing common target branches', () => {
  for (const base of ['main', 'master', 'release/v1.7-rc'])
    validateHostedPolicy({...policy, base})
  for (const base of ['HEAD', 'head', 'HeAd', 'refs/heads/main', 'x..y', 'x/.hidden', 'x/y.lock', 'x.lock/y', 'x//y', 'x/', 'x.', '-x'])
    assert.throws(() => validateHostedPolicy({...policy, base}), /INVALID_HOSTED_GATE/)
})

test('hosted policy rejects malformed path selectors', () => {
  for (const gate of [{check:'gate'}, {check:'gate',prefixes:[]}, {check:'gate',prefixes:['../src']},
    {check:'gate',extensions:['rs']}, {check:'gate',extensions:['.rs'],unknown:true}])
    assert.throws(() => validateHostedPolicy({...policy,pathGates:[gate]}), /INVALID_HOSTED_GATE/)
  validateHostedPolicy(policy)
})


test('hosted policy requires explicit path gates and bounded unique check names', () => {
  const {pathGates, ...missing} = policy
  for (const invalid of [missing, {...policy,pathGates:undefined}, {...policy,pathGates:null},
    {...policy,checks:[{name:'x'.repeat(201),appId:42}]},
    {...policy,pathGates:[{check:'x'.repeat(201),prefixes:['src/']}]},
    {...policy,checks:[{name:'same',appId:1},{name:'same',appId:2}]}])
    assert.throws(() => validateHostedPolicy(invalid), /INVALID_HOSTED_GATE/)
  validateHostedPolicy({...policy,pathGates:[]})
  assert.throws(() => validateHostedPolicy({...policy, checks:[{name:'gate',appId:42}],
    pathGates:[{check:'gate',appId:99,prefixes:['src/']}]}), /INVALID_HOSTED_GATE/)
})


test('migrated hosted path gates are enforced against changed paths', async () => {
  const db = new DatabaseSync(':memory:')
  try {
    const {pathGates, ...legacy} = policy
    const binding = {project:'fixture',repo:'fixture/demo',rulesHash:'1'.repeat(64),checks:['python'],hosted:policy}
    db.exec('CREATE TABLE binding (id INTEGER PRIMARY KEY, scope TEXT NOT NULL)')
    db.prepare('INSERT INTO binding VALUES(1,?)').run(JSON.stringify([binding.project,binding.repo,binding.rulesHash,binding.checks,legacy]))
    bindPolicy(db,{...binding,migrateHostedPolicy:true})
    const hosted = JSON.parse(String(db.prepare('SELECT scope FROM binding').get()?.scope))[4]
    const f = fixture(false,hosted)
    f.after.tree = [directory,gatedFile]
    await assert.rejects(f.verify(), /PATH_GATE_REQUIRED/)
    addRun(f)
    await f.verify({...attestation,checks:['python','integration-gate']})
  } finally { db.close() }
})

 test('duplicate path gate check names are invalid', () => {
  assert.throws(() => validateHostedPolicy({...policy, pathGates:[{check:'gate',prefixes:['src/']}, {check:'gate',extensions:['.ts']}]}), /INVALID_HOSTED_GATE/)
})

const discoveryTask = {...task, reviewer:'reviewer'}
const projectRepo = 'fixture/demo'

test('discovery and verification enforce the same trusted apps for additional checks', async () => {
  for (const appId of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => validateHostedPolicy({...policy,pathGates:[{...policy.pathGates[0],appId}]}), /INVALID_HOSTED_GATE/)
  for (const name of ['extra','integration-gate']) {
    const f = fixture()
    const gated = name === 'integration-gate'
    if (gated) f.after.tree = [directory,gatedFile]
    const requiredChecks = gated ? [] : [name]
    const proof = {...attestation, checks:['python', name]}
    addRun(f, name, 99)
    const discover = (hosted:typeof policy) => discoverHostedEvidence(projectRepo, hosted,
      {...discoveryTask, extraChecks:requiredChecks}, f.request)
    const verify = (hosted:typeof policy) => verifyHostedGate(projectRepo, hosted, task, false, f.request, proof, {requiredChecks})
    assert.equal((await discover(policy)).ready, false)
    await assert.rejects(verify(policy), /HOSTED_CHECK_FAILED/)
    await assert.rejects(f.verify(proof), /HOSTED_CHECK_FAILED/)
    const pinned = {...policy, pathGates:[{...policy.pathGates[0], appId:99}]}
    if (gated) {
      assert.equal((await discover(pinned)).ready, true)
      await verify(pinned)
    }
    f.checks.check_runs[1].app.id = 42
    assert.equal((await discover(policy)).ready, true)
    await verify(policy)
    if (gated) {
      assert.equal((await discover(pinned)).ready, false)
      await assert.rejects(verify(pinned), /HOSTED_CHECK_FAILED/)
    }
  }
})

test('hosted apiBase accepts HTTPS or literal loopback only and keeps the token scoped to repository GETs', async () => {
  for (const apiBase of ['http://127.0.0.1:4321','http://[::1]:4321','https://ghe.example/api/v3'])
    validateHostedPolicy({...policy, apiBase})
  for (const apiBase of ['http://example.com','http://localhost','http://127.1','https://u:p@ghe.example',
    'https://ghe.example?q','https://ghe.example#','file:///tmp',' https://ghe.example'])
    assert.throws(() => validateHostedPolicy({...policy, apiBase}), /INVALID_HOSTED_GATE/)
  assert.throws(() => validateHostedPolicy({...policy, githubToken:'test'}), /INVALID_HOSTED_GATE/)
  const apiBase = 'https://ghe.example/api/v3/'
  const f = fixture()
  const methods:string[] = []
  const result = await discoverHostedEvidence(projectRepo, {...policy, apiBase}, discoveryTask, async (url, init) => {
    methods.push(init?.method ?? '')
    assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer test')
    assert.ok(String(url).startsWith(apiBase + 'repos/fixture/demo/'))
    return f.request(String(url).replace(apiBase, 'https://api.github.com/'), init)
  }, {githubToken:'test'})
  assert.deepEqual(result, {ready:true, merged:false, checks:['python']})
  assert.equal(methods.length,19)
  assert.deepEqual([...new Set(methods)],['GET'])
})

test('discovery requires independent approval, trusted checks and explicit approval after merge', async () => {
  const discover = (f:ReturnType<typeof fixture>, extra = {}) =>
    discoverHostedEvidence(projectRepo, policy, {...discoveryTask,...extra}, f.request)
  const pending = fixture()
  pending.checks.check_runs[0].status = 'queued'
  assert.equal((await discover(pending)).reason,'HOSTED_CHECK_FAILED')
  const wrongApp = fixture()
  wrongApp.checks.check_runs[0].app.id++
  assert.equal((await discover(wrongApp)).reason,'HOSTED_CHECK_FAILED')
  const missing = fixture()
  missing.reviews.splice(0)
  assert.equal((await discover(missing)).reason,'HOSTED_REVIEW_REQUIRED')
  const incomplete = fixture()
  incomplete.checks.total_count++
  assert.equal((await discover(incomplete)).reason,'INCOMPLETE_CHECKS')
  const paginated = fixture()
  paginated.paginated = '/commits/' + sha + '/check-runs?filter=latest&per_page=100'
  await assert.rejects(discover(paginated), /HOSTED_GATE_UNAVAILABLE/)
  assert.equal((await discover(fixture(true))).ready,false)
  assert.deepEqual(await discover(fixture(true), {approvedBy:'human'}), {ready:true, merged:true, checks:['python']})
  for (const merged of [true,false]) {
    const evidence = {sha, pr:13, merged, checks:['python']}
    assert.deepEqual(await discover(fixture(merged), {approvedBy:'human',evidence}),
      {ready:false, merged, checks:[], reason:'ALREADY_COLLECTED'})
  }
})

test('discovery derives path, extra and required checks and rechecks them on the reviewed SHA', async () => {
  const f = fixture()
  f.after.tree = [directory,gatedFile]
  const run = f.checks.check_runs[0]
  const add = (name:string) => {
    f.checks.check_runs.push({...run,name})
    f.checks.total_count++
  }
  const discover = (request:typeof fetch = f.request) => discoverHostedEvidence(projectRepo, policy,
    {...discoveryTask,extraChecks:['extra']}, request, {requiredChecks:['ci']})
  assert.equal((await discover()).reason,'HOSTED_CHECK_FAILED')
  add('extra')
  add('ci')
  add('unrelated')
  assert.equal((await discover()).reason,'PATH_GATE_REQUIRED')
  add('integration-gate')
  assert.deepEqual(await discover(), {ready:true, merged:false, checks:['ci','extra','integration-gate','python']})
  let round = 0
  const changed = await discover(async (url, init) => {
    if (String(url).includes('/check-runs') && ++round === 2) f.checks.check_runs.at(-1).conclusion = 'failure'
    return f.request(url, init)
  })
  assert.equal(changed.reason,'HOSTED_CHECK_FAILED')
  add('integration-gate')
  assert.equal((await discover()).reason,'PATH_GATE_REQUIRED')
})

test('discovery excludes green path gates for untouched paths', async () => {
  const f = fixture()
  addRun(f)
  assert.deepEqual(await discoverHostedEvidence(projectRepo, policy, discoveryTask, f.request),
    {ready:true, merged:false, checks:['python']})
})

test('manual rounds do no work, auto separates roles, ignores review deadlines and isolates failures', async () => {
  const f = fixture()
  const row = {...discoveryTask, owner:'owner', status:'review', expiresAt:0}
  const submitted:string[] = []
  const opts = {
    evidenceActor:'collector', repo:projectRepo, hosted:policy, requiredChecks:['python'], request:f.request,
    listTasks:() => [
      {...row,id:'ownerless',owner:null},
      {...row,id:'expired',expiresAt:10}, {...row,id:'handoff',handoffRequired:true}, {...row,id:'done',status:'done'},
      {...row,id:'owner',owner:'collector'}, {...row,id:'reviewer',reviewer:'collector'},
      {...row,id:'bad'}, {...row,id:'ok'}, {...row,id:'repeat',status:'human'},
    ],
    submitEvidence:({id}:{id:string}) => {
      submitted.push(id)
      if (id === 'bad') throw Error('secret')
      return {idempotent:id === 'repeat'}
    },
  }
  assert.deepEqual(await collectEvidenceRound({...opts,evidenceMode:'manual',listTasks:()=>assert.fail()}),
    {mode:'manual',skipped:true,reason:'EVIDENCE_MODE_MANUAL',actor:'collector',checked:0,submitted:0,idempotent:0,items:[]})
  assert.equal(f.calls.length,0)
  const author = await collectEvidenceRound({...opts,evidenceMode:'auto',evidenceActor:'Author',
    listTasks:() => [{...row,id:'pr-author'}]})
  assert.equal(author.items[0].reason,'EVIDENCE_ROLE_SEPARATION')
  const result = await collectEvidenceRound({...opts,evidenceMode:'auto'})
  assert.deepEqual(submitted,['expired','bad','ok','repeat'])
  assert.deepEqual([result.checked,result.submitted,result.idempotent],[6,2,1])
  assert.deepEqual(result.items.map(i => i.status),['submitted','skipped','skipped','error','submitted','idempotent'])
  assert.ok(!JSON.stringify(result).includes('secret'))
})

test('HTTP evidence transport submits only coordinator operations and refuses unsafe URLs', async () => {
  const bodies:unknown[] = []
  const opts = {coordinatorUrl:'http://127.0.0.1:4321/',token:'test',project:'demo',rulesHash:'hash'}
  assert.throws(() => createHttpEvidenceClient({...opts,coordinatorUrl:'http://example.com'}))
  const client = createHttpEvidenceClient({...opts,request:async (url,init) => {
    assert.equal(url,opts.coordinatorUrl+'v1/coordinate')
    assert.equal(init?.method,'POST')
    assert.equal(init?.redirect,'error')
    assert.equal(new Headers(init?.headers).get('authorization'),'Bearer test')
    bodies.push(JSON.parse(String(init?.body)))
    return Response.json(bodies.length === 1 ? {tasks:[],evidenceMode:'auto',active:true} : {idempotent:true})
  }})
  assert.deepEqual(await client.listTasks(),{tasks:[],evidenceMode:'auto',active:true})
  const payload = {id:'task',sha,pr:13,checks:['python'],merged:false}
  assert.equal((await client.submitEvidence(payload)).idempotent,true)
  assert.deepEqual(bodies,[{op:'list'},{op:'evidence',...payload}].map(request => ({project:'demo',rulesHash:'hash',request})))
})

test('collector coalesces concurrent triggers and drains on close', async () => {
  let runs = 0
  const gate = Promise.withResolvers<void>()
  const loop = startEvidenceCollectorLoop({runRound:async () => {
    runs++
    await gate.promise
    return {mode:'auto',skipped:false,actor:'collector',checked:0,submitted:0,idempotent:0,items:[]}
  }})
  const first = loop.triggerNow()
  assert.equal(first,loop.triggerNow())
  let closed = false
  const closing = loop.close().then(() => { closed = true })
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(runs,1)
  assert.equal(closed,false)
  gate.resolve()
  await Promise.all([first,closing])
  await assert.rejects(loop.triggerNow(),/CLOSED/)
})


test('required checks activate path rules for newer gated base changes', async () => {
  for (const source of ['policy', 'task'] as const) {
    const f = drifted(false, [gatedFile])
    const hosted = {...policy, allowDisjointBase:true,
      checks:source === 'policy' ? [...policy.checks, {name:'integration-gate', appId:42}] : policy.checks}
    await assert.rejects(verifyHostedGate('fixture/demo', hosted, task, false, f.request, attestation,
      source === 'task' ? {requiredChecks:['integration-gate']} : undefined), /HOSTED_BRANCH_UNPROTECTED_OR_STALE/)
  }
})

test('discovery rejects gated open base drift and accepts the verified merged tree', async () => {
  const hosted = {...policy, allowDisjointBase:true}
  const moved = [gatedFile]
  const discover = (f:ReturnType<typeof drifted>, approvedBy?:string) =>
    discoverHostedEvidence('fixture/demo', hosted, {...task, reviewer:'reviewer', approvedBy}, f.request)
  assert.equal((await discover(drifted(false, moved, [gatedFile]))).reason, 'HOSTED_MERGE_MISMATCH')
  const open = drifted(false, moved, [{...file, path:'other.rs'}])
  assert.equal((await discover(open)).reason, 'HOSTED_BRANCH_UNPROTECTED_OR_STALE')
  const merged = drifted(true, moved, [{...file, path:'other.rs'}])
  assert.deepEqual(await discover(merged, 'human'), {ready:true, merged:true, checks:['integration-gate','python']})
})
