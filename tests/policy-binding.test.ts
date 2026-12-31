import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { tutorialTeamDeclaration } from '../cli/project-builder.ts'
import { teamRulesHash, validateTeamDeclaration, TeamSchemaError } from '../shared/team-schema.ts'
import { bindPolicy, strictBase } from '../server/policy-binding.ts'
import { dispatch } from '../collab/dispatch.ts'

const policy = {
  project:'fixture', repo:'fixture/repo', rulesHash:'1'.repeat(64), checks:['tests'],
  hosted:{ repoId:123, base:'main', checks:[{name:'tests', appId:42}], pathGates:[] },
  ttlMs:60000, maxActive:2, users:{ operator:{role:'admin', slots:0} },
}
const override = {...policy, rulesHash:'2'.repeat(64), hosted:{...policy.hosted, requireBranchProtection:false}}

test('the explicit protection exception can include the new Team hash only on a pristine strict binding', t => {
  for (const read of [true, false]) {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    bindPolicy(db, policy)
    if (read) dispatch(db, policy, 'operator', {op:'list'})
    assert.throws(() => bindPolicy(db, {...policy, rulesHash:override.rulesHash}), /another policy/)
    for (const change of [
      {project:'other'}, {repo:'fixture/other'}, {rulesHash:'invalid'}, {checks:['other']},
      {hosted:{...override.hosted, repoId:321}}, {hosted:{...override.hosted, base:'other'}},
      {hosted:{...override.hosted, checks:[]}},
    ]) assert.throws(() => bindPolicy(db, {...override,...change}), /another policy|INVALID_HOSTED_GATE/)
    assert.throws(() => bindPolicy(db, {...policy, hosted:{requireBranchProtection:'false' as any}}), /INVALID_HOSTED_GATE/)
    bindPolicy(db, override)
    bindPolicy(db, override)
    assert.throws(() => bindPolicy(db, policy), /another policy/)
  }
})

test('branch exception never rebinds a running, previously activated or occupied database', t => {
  for (const mode of ['active', 'paused', 'occupied']) {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    const call = (op:string, fields = {}) => dispatch(db, policy, 'operator', {op, ...fields})
    bindPolicy(db, policy)
    if (mode === 'occupied') {
      call('migrate', {tasks:[{id:'T', number:1, issueId:'77', status:'ready', priority:1, extraChecks:[], depends:[], zones:[]}]})
    } else {
      call('activate', {legacyStopped:true})
      if (mode === 'paused') call('pause')
    }
    const before = call('list')
    assert.throws(() => bindPolicy(db, override), /another policy/)
    bindPolicy(db, policy)
    assert.deepEqual(call('list'), before)
  }
})

test('a paused queue can change only its pinned rules, exactly once, after drain', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const upgraded = {...policy, previousRulesHash:policy.rulesHash, rulesHash:'a'.repeat(64)}
  bindPolicy(db, policy)
  const call = (op:string, fields = {}) => dispatch(db, policy, 'operator', {op,...fields})
  call('migrate',{tasks:[{id:'T', number:1, issueId:'77', status:'ready', priority:1, extraChecks:[], depends:[], zones:[]}]})
  call('activate',{legacyStopped:true})
  assert.throws(() => bindPolicy(db, upgraded), /Pause/)
  call('pause')
  for (const change of [{previousRulesHash:'b'.repeat(64)}, {hosted:override.hosted}])
    assert.throws(() => bindPolicy(db, {...upgraded,...change}), /another policy/)
  db.prepare("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',?)").run(Date.now()+60000)
  assert.throws(() => bindPolicy(db, upgraded), /drain/)
  db.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',0)")
  const saved = call('list')
  bindPolicy(db, upgraded)
  bindPolicy(db, upgraded)
  assert.deepEqual(call('list'), saved)
  assert.equal(db.prepare("SELECT count(*) AS n FROM dispatch_events WHERE op='rules-update'").get()?.n, 1)
  assert.throws(() => bindPolicy(db, policy), /another policy/)
})


test('invalid hosted gates do not create a binding', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  assert.throws(() => bindPolicy(db, {...policy, hosted:{...policy.hosted, pathGates:[{check:'gate'}]}}), /INVALID_HOSTED_GATE/)
  assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='binding'").get()?.n, 0)
  bindPolicy(db, {...policy, hosted:{...policy.hosted, pathGates:[{check:'gate', prefixes:['src/']}]}})
  assert.equal(db.prepare('SELECT count(*) AS n FROM binding').get()?.n, 1)
})


test('invalid hosted names and missing path gates fail before creating binding', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const {pathGates, ...missing} = policy.hosted
  for (const hosted of [missing, {...policy.hosted,checks:[{name:'x'.repeat(201),appId:42}]},
    {...policy.hosted,pathGates:[{check:'x'.repeat(201),prefixes:['src/']}]}]) {
    assert.throws(() => bindPolicy(db, {...policy,hosted}), /INVALID_HOSTED_GATE/)
    assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='binding'").get()?.n,0)
  }
})

test('legacy hosted policy migrates only when paused and drained and persists gates', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const {pathGates, ...legacy} = policy.hosted
  db.exec('CREATE TABLE binding (id INTEGER PRIMARY KEY, scope TEXT NOT NULL)')
  db.prepare('INSERT INTO binding VALUES(1,?)').run(JSON.stringify([policy.project,policy.repo,policy.rulesHash,policy.checks,legacy]))
  const hosted = {...policy.hosted,pathGates:[{check:'integration',prefixes:['src/']}]}
  const upgraded = {...policy,hosted,migrateHostedPolicy:true}
  const call = (op:string, fields = {}) => dispatch(db, policy, 'operator', {op,...fields})
  call('migrate',{tasks:[{id:'T',number:1,issueId:'77',status:'ready',priority:1,extraChecks:[],depends:[],zones:[]}]})
  call('activate',{legacyStopped:true})
  assert.throws(() => bindPolicy(db,{...policy,hosted}), /Legacy hosted policy lacks explicit pathGates/)
  assert.throws(() => bindPolicy(db,upgraded), /Pause/)
  call('pause')
  db.prepare("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',?)").run(Date.now()+60000)
  assert.throws(() => bindPolicy(db,upgraded), /drain/)
  db.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',0)")
  bindPolicy(db,upgraded)
  bindPolicy(db,{...policy,hosted})
  assert.deepEqual(JSON.parse(String(db.prepare('SELECT scope FROM binding').get()?.scope))[4],hosted)
  assert.deepEqual(JSON.parse(String(db.prepare("SELECT detail FROM dispatch_events WHERE op='policy-migrate'").get()?.detail)),
    {pathGatesCount:1,previousRulesHash:policy.rulesHash,rulesHash:policy.rulesHash})
  assert.throws(() => bindPolicy(db,{...policy,hosted:{...hosted,pathGates:[]}}), /another policy/)
})


test('pristine hosted migration records its audit event', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const {pathGates, ...legacy} = policy.hosted
  db.exec('CREATE TABLE binding (id INTEGER PRIMARY KEY, scope TEXT NOT NULL)')
  db.prepare('INSERT INTO binding VALUES(1,?)').run(JSON.stringify([policy.project,policy.repo,policy.rulesHash,policy.checks,legacy]))
  bindPolicy(db, {...policy, migrateHostedPolicy:true})
  assert.deepEqual(JSON.parse(String(db.prepare("SELECT detail FROM dispatch_events WHERE op='policy-migrate'").get()?.detail)),
    {pathGatesCount:0,previousRulesHash:policy.rulesHash,rulesHash:policy.rulesHash})
})

test('invalid root checks and duplicate path gates never create a binding', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  for (const checks of [[], ['x','x'], ['  '], [' tests '], ['tests','tests '], ['x'.repeat(201)], ['x\0y']])
    assert.throws(() => bindPolicy(db, {...policy, checks}), /INVALID_POLICY/)
  assert.throws(() => bindPolicy(db, {...policy, hosted:{...policy.hosted, checks:[{name:' tests ',appId:15368}]}}), /INVALID_HOSTED_GATE/)
  assert.throws(() => bindPolicy(db, {...policy, hosted:{...policy.hosted, pathGates:[{check:' gate ',prefixes:['src/']}]}}), /INVALID_HOSTED_GATE/)
  assert.throws(() => bindPolicy(db, {...policy, hosted:{...policy.hosted, pathGates:[
    {check:'gate',prefixes:['src/']}, {check:'gate',extensions:['.ts']},
  ]}}), /INVALID_HOSTED_GATE/)
  assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='binding'").get()?.n, 0)
})

test('only explicit evidence modes affect the Team declaration hash', () => {
  const raw = tutorialTeamDeclaration('1.1.0')
  const original = validateTeamDeclaration(raw)
  assert.equal(Object.hasOwn(original, 'evidenceMode'), false)
  const hashes = ['auto','manual'].map(evidenceMode => teamRulesHash(validateTeamDeclaration({...raw,evidenceMode})))
  assert.equal(new Set([teamRulesHash(original), ...hashes]).size, 3)
  assert.throws(() => validateTeamDeclaration({...raw,evidenceMode:'off'}), TeamSchemaError)
})

function scope(db: DatabaseSync) {
  return JSON.parse(String(db.prepare('SELECT scope FROM binding WHERE id=1').get()?.scope))
}

test('binding validates mode before DDL and requires explicit migration in both directions', t => {
  for (const initial of [undefined, 'manual'] as const) {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    for (const invalid of [null, false, 0, '', 'AUTO', 'manual ', {}])
      assert.throws(() => bindPolicy(db, {...policy,evidenceMode:invalid as any}), /INVALID_POLICY/)
    assert.equal(db.prepare("SELECT 1 FROM sqlite_schema WHERE name='binding'").get(), undefined)
    bindPolicy(db, {...policy,evidenceMode:initial})
    assert.equal(scope(db)[5], initial ?? 'auto')
    const evidenceMode = initial ? 'auto' : 'manual'
    assert.throws(() => bindPolicy(db, {...policy,evidenceMode}), /Cannot change evidenceMode without migrateEvidenceMode/)
    bindPolicy(db, {...policy,evidenceMode,migrateEvidenceMode:true})
    assert.equal(scope(db)[5], evidenceMode)
    assert.equal(db.prepare("SELECT count(*) AS n FROM dispatch_events WHERE op='evidence-mode-change'").get()?.n, 1)
  }
})

test('pristine mode migrations remain paused and audited without an intervening list', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  bindPolicy(db, policy)
  for (const evidenceMode of ['manual','auto'] as const) {
    bindPolicy(db, {...policy, evidenceMode, migrateEvidenceMode:true})
    assert.equal(scope(db)[5], evidenceMode)
    assert.equal(db.prepare('SELECT active FROM dispatch_projects WHERE project=? AND repo=?').get(policy.project, policy.repo)?.active, 0)
    assert.equal(db.prepare('SELECT count(*) n FROM dispatch_tasks').get()?.n, 0)
  }
  const rows = db.prepare("SELECT detail FROM dispatch_events WHERE op='evidence-mode-change' ORDER BY seq").all()
  assert.deepEqual(rows.map(r => JSON.parse(String(r.detail)).evidenceMode), ['manual','auto'])
})

test('legacy scope upgrades to auto even while active, real changes require pause and drain', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  bindPolicy(db, policy)
  db.exec("UPDATE binding SET scope=json_remove(scope,'$[5]')")
  const call = (op:string, fields = {}) => dispatch(db, policy, 'operator', {op,...fields})
  call('migrate',{tasks:[{id:'T',number:1,issueId:'77',status:'ready',priority:1,extraChecks:[],depends:[],zones:[]}]})
  call('activate',{legacyStopped:true})
  bindPolicy(db, policy)
  assert.equal(scope(db)[5], 'auto')
  const upgraded = {...policy, evidenceMode:'manual' as const, migrateEvidenceMode:true,
    previousRulesHash:policy.rulesHash, rulesHash:override.rulesHash}
  assert.throws(() => bindPolicy(db, upgraded), /Pause/)
  call('pause')
  db.prepare("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',?)").run(Date.now()+60000)
  assert.throws(() => bindPolicy(db, upgraded), /drain/)
  db.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',0)")
  for (const change of [{project:'other'}, {repo:'other'}, {checks:['other']}, {hosted:override.hosted},
    {previousRulesHash:undefined}, {previousRulesHash:'a'.repeat(64)}, {rulesHash:'bad'}])
    assert.throws(() => bindPolicy(db, {...upgraded,...change}), /another policy/)
  assert.throws(() => bindPolicy(db, {...upgraded,migrateEvidenceMode:false}), /migrateEvidenceMode/)
  assert.equal(scope(db)[5], 'auto')
  bindPolicy(db, upgraded)
  bindPolicy(db, upgraded)
  assert.equal(scope(db)[5], 'manual')
  assert.equal(dispatch(db, upgraded, 'operator', {op:'list'}).evidenceMode, 'manual')
  const events = db.prepare("SELECT detail FROM dispatch_events WHERE op='evidence-mode-change'").all()
  assert.deepEqual(events.map(row => JSON.parse(String(row.detail))), [{
    previousEvidenceMode:'auto', evidenceMode:'manual', previousRulesHash:policy.rulesHash, rulesHash:upgraded.rulesHash,
  }])
})

test('legacy hosted and evidence mode changes require both flags and both audit events', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  bindPolicy(db, policy)
  db.exec("UPDATE binding SET scope=json_remove(scope,'$[5]','$[4].pathGates')")
  const next = {...policy, evidenceMode:'manual' as const}
  assert.throws(() => bindPolicy(db, {...next,migrateHostedPolicy:true}), /migrateEvidenceMode/)
  assert.throws(() => bindPolicy(db, {...next,migrateEvidenceMode:true}), /migrateHostedPolicy/)
  bindPolicy(db, {...next,migrateHostedPolicy:true,migrateEvidenceMode:true})
  assert.deepEqual(scope(db).slice(4), [policy.hosted,'manual'])
  assert.deepEqual(db.prepare('SELECT op FROM dispatch_events ORDER BY seq').all().map(row => row.op),
    ['policy-migrate','evidence-mode-change'])
})

test('the pristine protection exception cannot change evidence mode', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  bindPolicy(db, policy)
  assert.throws(() => bindPolicy(db, {...override,evidenceMode:'manual'}), /migrateEvidenceMode/)
  assert.throws(() => bindPolicy(db, {...override,evidenceMode:'manual',migrateEvidenceMode:true,previousRulesHash:policy.rulesHash}), /another policy/)
  assert.equal(scope(db)[5], 'auto')
})

test('a drained queue can switch the base drift policy in both directions and nothing else', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const relaxed = {...policy, hosted:{...policy.hosted, allowDisjointBase:true}}
  bindPolicy(db, policy)
  const call = (op:string, fields = {}) => dispatch(db, policy, 'operator', {op,...fields})
  call('migrate',{tasks:[{id:'T', number:1, issueId:'77', status:'ready', priority:1, extraChecks:[], depends:[], zones:[]}]})
  call('activate',{legacyStopped:true})
  assert.throws(() => bindPolicy(db, relaxed), /Pause/)
  call('pause')
  db.prepare("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',?)").run(Date.now()+60000)
  assert.throws(() => bindPolicy(db, relaxed), /drain/)
  db.exec("UPDATE dispatch_tasks SET current=json_set(current,'$.expiresAt',0)")
  for (const change of [{rulesHash:'a'.repeat(64)}, {checks:['other']}, {hosted:{...relaxed.hosted, repoId:321}},
    {hosted:{...relaxed.hosted, requireBranchProtection:false}}])
    assert.throws(() => bindPolicy(db, {...relaxed,...change}), /another policy/)
  assert.throws(() => bindPolicy(db, {...policy, hosted:{...policy.hosted, allowDisjointBase:'true' as any}}), /Invalid base drift/)
  const saved = call('list')
  bindPolicy(db, relaxed)
  bindPolicy(db, relaxed)
  assert.deepEqual(call('list'), saved)
  assert.throws(() => bindPolicy(db, {...policy, hosted:undefined} as any), /another policy/)
  bindPolicy(db, policy)
  assert.deepEqual(db.prepare("SELECT detail FROM dispatch_events WHERE op='hosted-policy-update' ORDER BY rowid").all()
    .map(row => JSON.parse(String(row.detail))), [{allowDisjointBase:true}, {allowDisjointBase:false}])
})

test('strictBase preserves extended fields like evidenceMode and rejects unknown or malformed schemas', t => {
  const base5 = [policy.project, policy.repo, policy.rulesHash, policy.checks, policy.hosted]
  const base6 = [...base5, 'strict']
  const drifted6 = [policy.project, policy.repo, policy.rulesHash, policy.checks, { ...policy.hosted, allowDisjointBase: true }, 'strict']

  assert.deepEqual(strictBase(drifted6), base6)
  assert.notDeepEqual(strictBase(drifted6), strictBase(base5))
  assert.equal(strictBase(null), null)
  assert.equal(strictBase(base5.slice(0, 4)), null)
  assert.equal(strictBase([...base5.slice(0, 4), null]), null)
  assert.equal(strictBase([...base5.slice(0, 4), []]), null)

  // An unknown mode must never be overwritten.
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  bindPolicy(db, policy)
  const call = (op: string, fields = {}) => dispatch(db, policy, 'operator', { op, ...fields })
  call('activate', { legacyStopped: true })
  call('pause')
  const stored6 = JSON.stringify(base6)
  db.prepare('UPDATE binding SET scope=? WHERE id=1').run(stored6)

  const relaxed = { ...policy, hosted: { ...policy.hosted, allowDisjointBase: true } }
  assert.throws(() => bindPolicy(db, relaxed), /another policy/)
  assert.throws(() => bindPolicy(db, { ...policy, previousRulesHash: policy.rulesHash, rulesHash: 'a'.repeat(64) }), /another policy/)
  assert.equal(db.prepare('SELECT scope FROM binding WHERE id=1').get()?.scope, stored6)
})

test('explicit allowDisjointBase: false and omitted behave identically on a fresh DB without dispatch_projects', t => {
  const explicitFalse = { ...policy, hosted: { ...policy.hosted, allowDisjointBase: false } }

  // Case 1: explicit false first, then omitted
  const db1 = new DatabaseSync(':memory:')
  t.after(() => db1.close())
  bindPolicy(db1, explicitFalse)
  bindPolicy(db1, policy)
  assert.equal(db1.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name='dispatch_projects'").get(), undefined)

  // Case 2: omitted first, then explicit false
  const db2 = new DatabaseSync(':memory:')
  t.after(() => db2.close())
  bindPolicy(db2, policy)
  bindPolicy(db2, explicitFalse)
  assert.equal(db2.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name='dispatch_projects'").get(), undefined)

  // Case 3: legacy stored scope with explicit allowDisjointBase: false normalizes cleanly without dispatch_projects
  const db3 = new DatabaseSync(':memory:')
  t.after(() => db3.close())
  db3.exec('CREATE TABLE binding (id INTEGER PRIMARY KEY, scope TEXT NOT NULL)')
  db3.prepare('INSERT INTO binding VALUES(1,?)').run(
    JSON.stringify([policy.project, policy.repo, policy.rulesHash, policy.checks, explicitFalse.hosted])
  )
  bindPolicy(db3, policy)
  bindPolicy(db3, explicitFalse)

  // Case 4: switching to true on a fresh DB without dispatch_projects fails cleanly with Pause/drain error, not missing table
  assert.throws(
    () => bindPolicy(db2, { ...policy, hosted: { ...policy.hosted, allowDisjointBase: true } }),
    /Pause dispatch and drain every lease/
  )
})

test('legacy drift flags canonicalize without dispatch tables and malformed flags fail closed', t => {
  for (const allowDisjointBase of [false,true]) {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    const hosted = {...policy.hosted, allowDisjointBase}
    bindPolicy(db, policy)
    const prefix = scope(db).slice(0,4)
    const set = db.prepare('UPDATE binding SET scope=?')
    set.run(JSON.stringify([...prefix, hosted]))
    bindPolicy(db, {...policy, hosted})
    assert.deepEqual(scope(db), [...prefix, allowDisjointBase ? hosted : policy.hosted, 'auto'])
    assert.equal(db.prepare("SELECT 1 FROM sqlite_schema WHERE name LIKE 'dispatch_%'").get(), undefined)
    const invalid = [...prefix, {...hosted, allowDisjointBase:'false'}, 'auto']
    set.run(JSON.stringify(invalid))
    assert.throws(() => bindPolicy(db, policy), /another policy/)
    assert.deepEqual(scope(db), invalid)
  }
})

test('hosted, evidence and rules migrations preserve drift and reject combined toggles', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const relaxed = {...policy, hosted:{...policy.hosted, allowDisjointBase:true}}
  bindPolicy(db, relaxed)
  assert.throws(() => bindPolicy(db, override), /another policy/)
  db.exec("UPDATE binding SET scope=json_remove(scope,'$[5]','$[4].pathGates')")
  assert.throws(() => bindPolicy(db, {...policy,migrateHostedPolicy:true}), /another policy/)
  bindPolicy(db, {...relaxed,migrateHostedPolicy:true})
  assert.deepEqual(scope(db).slice(4), [relaxed.hosted,'auto'])
  const manual = {...relaxed, evidenceMode:'manual' as const, migrateEvidenceMode:true}
  assert.throws(() => bindPolicy(db, {...manual,hosted:policy.hosted}), /another policy/)
  bindPolicy(db, manual)
  const rotated = {...manual, previousRulesHash:policy.rulesHash, rulesHash:override.rulesHash}
  assert.throws(() => bindPolicy(db, {...rotated,hosted:policy.hosted}), /another policy/)
  bindPolicy(db, rotated)
  assert.deepEqual(scope(db).slice(2), [rotated.rulesHash, policy.checks, relaxed.hosted,'manual'])
  assert.deepEqual(db.prepare('SELECT op FROM dispatch_events ORDER BY seq').all().map(row => row.op),
    ['policy-migrate','evidence-mode-change','rules-update'])
})


test('optional undefined keys and explicit false survive binding migrations', t => {
  for (const migration of ['rules', 'mode', 'hosted', 'protection'] as const) {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    const hosted = {...policy.hosted, pathGates:[{check:'g', prefixes:['src/']}]}
    const initial = {...policy, hosted}
    bindPolicy(db, initial)
    if (migration === 'hosted') db.exec("UPDATE binding SET scope=json_remove(scope,'$[4].pathGates')")
    if (migration === 'rules') dispatch(db, initial, 'operator', {op:'list'})
    const optional = {...hosted, allowDisjointBase:false, requireBranchProtection:undefined, apiBase:undefined,
      pathGates:[{...hosted.pathGates[0], extensions:undefined}]}
    const next = {...initial, hosted:optional}
    if (migration === 'rules') bindPolicy(db, {...next, previousRulesHash:policy.rulesHash, rulesHash:override.rulesHash})
    if (migration === 'mode') bindPolicy(db, {...next, evidenceMode:'manual', migrateEvidenceMode:true})
    if (migration === 'hosted') bindPolicy(db, {...next, migrateHostedPolicy:true})
    if (migration === 'protection') bindPolicy(db, {...next, rulesHash:override.rulesHash,
      hosted:{...optional, requireBranchProtection:false}})
    assert.equal(scope(db)[4].allowDisjointBase, undefined)
    assert.deepEqual(scope(db)[4].pathGates, hosted.pathGates)
  }
})

test('rules rotation cannot simultaneously enable disjoint base', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  bindPolicy(db, policy)
  dispatch(db, policy, 'operator', {op:'list'})
  assert.throws(() => bindPolicy(db, {...policy, previousRulesHash:policy.rulesHash, rulesHash:override.rulesHash,
    hosted:{...policy.hosted, allowDisjointBase:true}}), /another policy/)
  assert.equal(scope(db)[2], policy.rulesHash)
})
