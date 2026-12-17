import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createCandidateBinding, verifyCandidateIntegrity } from '../engine/candidate.ts'
import { verifyTestSuiteReport, verifyIndependentReviewReport, evaluateReadiness } from '../engine/review.ts'
import { reconcileInterruptedIntent } from '../engine/reconcile.ts'
import { transition } from '../engine/state-machine.ts'
import childProcess from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
import { createT3Cli, parseWindowsLauncher, runT3Async } from '../engine/t3-cli.ts'
const h = (x: string) => x.repeat(64), sha = 'a'.repeat(40)
const binding = { digest: h('d'), patchHash: h('b'), candidateSha: sha, generation: 1 as const }
const receipt = createCandidateBinding({ ...binding, baseSha: 'c'.repeat(40), diffHash: h('e'), workspaceId: 'work', recordedAt: 'now' })
const expected = { ...binding, suiteId: 'suite-1', runnerToolSha256: h('f'), requiredTests: ['one'] }
const suite = { ...binding, suiteId: 'suite-1', runnerToolSha256: h('f'), exitCode: 0, complete: true, total: 1, passed: 1, failed: 0, skipped: 0, executedTests: [{ name: 'one', status: 'pass' }] }
const revExpected = { ...binding, auditId: 'audit-1', authorId: 'author', authorModelFamily: 'A', requireCrossFamily: true }
const review = { ...binding, auditId: 'audit-1', reviewerId: 'reviewer', reviewerModelFamily: 'B', verdict: 'clean', findings: [], evidenceSummary: 'diff inspected' }
const active = { phase: 'ACTIVE' as const, intent: 'done' as const, starts: 1, writes: 1, patch: binding.patchHash, sha, observed: sha }
const provenance = { trustedExecutor:true, collectedBy:'executor' }
const testEvent = verifyTestSuiteReport(suite, expected, provenance).event!
const reviewEvent = verifyIndependentReviewReport(review, revExpected, provenance).event!
test('candidate integrity checks all observations', () => {
 const observed = { receipt, observedBaseSha: receipt.baseSha, observedCandidateSha: sha, observedDiffHash: receipt.diffHash, observedPatchHash: receipt.patchHash }
 assert.equal(verifyCandidateIntegrity({ ...observed, collectorProvenance: provenance }).accepted, true)
 for (const key of ['observedBaseSha','observedCandidateSha','observedDiffHash','observedPatchHash']) assert.equal(verifyCandidateIntegrity({ ...observed, [key]: 'bad' }).accepted, false)
 assert.throws(() => createCandidateBinding({ ...receipt, generation: 2 as 1 }))
})
test('invalid suites and reviews cannot yield READY', () => {
 const badSuites = [{total:0,passed:0,executedTests:[]}, {complete:false}, {executedTests:[{name:'other',status:'pass'}]}, {total:0,passed:0,executedTests:[],exitCode:0}, {runnerToolSha256:h('0')}, {candidateSha:'f'.repeat(40)}]
 for (const patch of badSuites) { const result = verifyTestSuiteReport({ ...suite, ...patch }, expected, provenance); assert.equal(result.accepted, false); assert.equal(evaluateReadiness(active, binding.digest, [reviewEvent, ...(result.event ? [result.event] : [])]).ready, false) }
 for (const patch of [{reviewerId:'author'}, {reviewerModelFamily:'A'}, {findings:[{severity:'blocking'}]}, {candidateSha:'f'.repeat(40)}]) { const result = verifyIndependentReviewReport({ ...review, ...patch }, revExpected, provenance); assert.equal(result.accepted, false); assert.equal(evaluateReadiness(active, binding.digest, [testEvent, ...(result.event ? [result.event] : [])]).ready, false) }
 assert.equal(evaluateReadiness(active, binding.digest, [testEvent, reviewEvent]).ready, true)
})
test('conflicting reports block in both orders', () => {
 const failedTest = verifyTestSuiteReport({ ...suite, complete:false }, expected, provenance).event!
 const failedReview = verifyIndependentReviewReport({ ...review, verdict:'fail' }, revExpected, provenance).event!
 for (const [a,b,other] of [[testEvent,failedTest,reviewEvent],[failedTest,testEvent,reviewEvent],[reviewEvent,failedReview,testEvent],[failedReview,reviewEvent,testEvent]]) assert.equal(evaluateReadiness(active, binding.digest, [a,b,other]).phase, 'CONFLICT')
})
test('reconciliation requires fencing and exact clean evidence', () => {
 const fenceProof = { writerStopped:true, workspaceAccessRevoked:true, fenceEvidenceHash:h('1') }
 const absent = { exists:false, commitExists:false, artifactExists:false }
 const run = (workspaceInspection: any, f = fenceProof) => reconcileInterruptedIntent({ intent:receipt, fenceProof:f, workspaceInspection, trustedCollector:true, collectorProvenance: provenance })
 assert.equal(run(absent, { ...fenceProof, writerStopped:false }).outcome, 'blocked_unfenced')
 const state = { phase:'UNKNOWN' as const, intent:'pending' as const, starts:1, writes:1, patch:receipt.patchHash, observed:sha }
 const unsigned = reconcileInterruptedIntent({intent:receipt, fenceProof, workspaceInspection:absent, collectorProvenance:provenance})
 assert.equal(unsigned.canUnlock,false)
 assert.equal(run(absent,{...fenceProof,fenceEvidenceHash:h('0')}).canUnlock,false)
 const a = run(absent); assert.equal(a.canUnlock,true); assert.equal(transition({ ...state, observed:undefined }, a.proofEvent!, binding.digest).phase,'CLOSED')
 const exact = { exists:true, clean:true, unknownFiles:false, candidateSha:sha, baseSha:receipt.baseSha, patchHash:receipt.patchHash, diffHash:receipt.diffHash }
 const d = run(exact); assert.equal(d.outcome,'done'); assert.equal(transition(state,d.proofEvent!,binding.digest).phase,'ACTIVE')
 for (const patch of [{diffHash:h('0')},{clean:false},{unknownFiles:true},{candidateSha:undefined}]) assert.deepEqual(run({ ...exact, ...patch }), {outcome:'unresolved',canUnlock:false})
})
test('Windows launcher and arguments preserve Unicode and quoting', () => {
 const launcher = '"C:\\Program Files\\T3.exe" "C:\\тест\\bin.mjs" %*'
 assert.deepEqual(parseWindowsLauncher(launcher), { executable:'C:\\Program Files\\T3.exe', script:'C:\\тест\\bin.mjs' })
 assert.throws(() => parseWindowsLauncher('cmd /c %*'))
 let invocation: any
 const cli = createT3Cli({ executable:'C:\\T3\\t3.cmd', baseDir:'D:\\моя папка\\"x"', t3Home:'D:\\дом', platform:'win32', launcherContents:launcher, runner: (i) => { invocation=i; return { status:0 } as any } })
 const json = JSON.stringify({ text:'Кириллица "quote" \\ path' })
 cli.invoke('workflow','start',['--input',json])
 assert.deepEqual(invocation.args,['C:\\тест\\bin.mjs','workflow','start','--input',json,'--base-dir','D:\\моя папка\\"x"'])
 assert.equal(invocation.env.ELECTRON_RUN_AS_NODE,'1'); assert.equal(invocation.env.T3CODE_HOME,'D:\\дом')
})

test('provenance, identity normalization, duplicate tests, and foreign reports fail closed', () => {
 const untrustedSuite = verifyTestSuiteReport(suite, expected).event!
 const untrustedReview = verifyIndependentReviewReport(review, revExpected, {trustedExecutor:false, collectedBy:'x'}).event!
 assert.equal(untrustedSuite.trusted, false); assert.equal(untrustedReview.trusted, false)
 assert.equal(evaluateReadiness(active, binding.digest, [untrustedSuite, reviewEvent]).ready, false)
 assert.equal(evaluateReadiness(active, binding.digest, [testEvent, untrustedReview]).ready, false)
 const observed = { receipt, observedBaseSha:receipt.baseSha, observedCandidateSha:sha, observedDiffHash:receipt.diffHash, observedPatchHash:receipt.patchHash }
 assert.equal(verifyCandidateIntegrity(observed).event?.trusted, false)
 const proof = reconcileInterruptedIntent({intent:receipt, fenceProof:{writerStopped:true,workspaceAccessRevoked:true,fenceEvidenceHash:h('1')},workspaceInspection:{exists:false,commitExists:false,artifactExists:false}})
 assert.equal(proof.proofEvent?.trusted,false)
 assert.equal(proof.canUnlock,false)
 for (const changes of [{requiredTests:[]},{requiredTests:[' ']},{requiredTests:['one','one']}]) assert.equal(verifyTestSuiteReport(suite,{...expected,...changes},provenance).accepted,false)
 assert.equal(verifyTestSuiteReport({...suite,total:2,passed:2,executedTests:[suite.executedTests[0],suite.executedTests[0]]},expected,provenance).accepted,false)
 for (const changes of [{reviewerId:' AUTHOR '},{reviewerId:' '},{reviewerModelFamily:' a ' }]) assert.equal(verifyIndependentReviewReport({...review,...changes},revExpected,provenance).accepted,false)
 assert.equal(verifyIndependentReviewReport({...review,reviewerId:'é'}, {...revExpected,authorId:'e\u0301'},provenance).accepted,false)
 for (const changes of [{suiteId:'foreign'},{runnerToolSha256:h('0')},{patchHash:h('0')}]) assert.equal(verifyTestSuiteReport({...suite,...changes},expected,provenance).event,null)
 for (const changes of [{auditId:'foreign'},{generation:2}]) assert.equal(verifyIndependentReviewReport({...review,...changes},revExpected,provenance).event,null)
})
test('CLI isolates environment and handles process failures', () => {
 process.env.GH_TOKEN = 'secret'
 let invocation: any
 const base = {executable:'C:\\t3\\cli.cmd',baseDir:'C:\\base',t3Home:'C:\\home',platform:'win32', launcherContents:'"%~dp0T3.exe" "%~dp0bin.mjs" %*'}
 const cli = createT3Cli({...base,runner:(i) => {invocation=i; return {status:0} as any}})
 cli.invoke('workflow','list'); assert.equal(invocation.env.GH_TOKEN,undefined); assert.equal(invocation.timeoutMs,30000); assert.equal(invocation.maxBuffer,10485760); assert.equal(invocation.executable,'C:\\t3\\T3.exe')
 assert.throws(() => cli.invoke('project','list'))
 assert.throws(() => cli.invoke('toString','x')); assert.throws(() => createT3Cli({...base,t3Home:''})); assert.throws(() => createT3Cli({...base,baseDir:'relative'}))
 for (const result of [{status:1},{status:null,signal:'SIGTERM'},{status:null,error:new Error('spawn')}]) assert.throws(() => createT3Cli({...base,runner:() => result as any}).invoke('project','remove'))
 assert.equal(createT3Cli({...base,allowFailure:true,runner:() => ({status:2} as any)}).invoke('project','remove').status,2)
 delete process.env.GH_TOKEN
})

test('async T3 isolates env, redacts diagnostics, allows event loop progress and times out', async () => {
 const opts = { executable:process.execPath, t3Home:process.cwd() }
 await assert.rejects(runT3Async(['project','list'],opts), /Unsupported/)
 const original = childProcess.spawn
 let script = "setTimeout(() => { console.log('ready'); console.error('err: password=abc') }, 30)"
 try {
   childProcess.spawn = ((cmd:string,args:string[],options:any) => {
     if (cmd !== process.execPath) return original(cmd,args,options)
     assert.deepEqual(args,['project','add','repo','--base-dir',process.cwd()])
     assert.equal(options.env.NODE_OPTIONS,undefined)
     return original(cmd,['-e',script],options)
   }) as typeof original
   syncBuiltinESMExports()
   let progressed = false
   setImmediate(() => { progressed = true })
   const result = await runT3Async(['project','add','repo'],opts)
   assert.ok(progressed)
   assert.equal(result.stdout.trim(),'ready')
   assert.equal(result.stderr.trim(),'err: [REDACTED:env_assignment]')
   script = 'setTimeout(()=>{},10000)'
   await assert.rejects(runT3Async(['project','add','repo'],{...opts,timeoutMs:300}), /timeout/)
 } finally { childProcess.spawn = original; syncBuiltinESMExports() }
})

test('an unchanged base cannot produce an acknowledgement or unlock a fenced intent', () => {
 const intent = { ...receipt, candidateSha: receipt.baseSha }
 assert.throws(() => createCandidateBinding(intent))
 const fenceProof = { writerStopped: true, workspaceAccessRevoked: true, fenceEvidenceHash: h('1') }
 const workspaceInspection = { ...intent, exists: true, clean: true, unknownFiles: false }
 for (const binding of [receipt, intent]) {
   assert.deepEqual(reconcileInterruptedIntent({ intent: binding, fenceProof, workspaceInspection, trustedCollector: true, collectorProvenance: provenance }),
     { outcome: 'unresolved', canUnlock: false, reason: 'unchanged_base_sha' })
 }
})
