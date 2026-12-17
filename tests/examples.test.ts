import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, cp, rm, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { validateResearchNote, renderResearchNote } from '../paths/research-note.ts'
import { validateLocalFixCandidate, renderLocalFixCandidate } from '../paths/local-fix-candidate.ts'

test('research note rejects unsupported claims and renders a valid note', () => {
  const note = { title: 'CSV', sourceId: 'issue:1', reproduction: { steps: ['run fixture'], findings: [{ text: 'First row is dropped' }] }, impact: [{ text: 'Import loses a record', status: 'hypothesis' as const }], alternatives: ['Check caller options'], unknowns: ['Other encodings are untested'], disputedQuestions: ['Does BOM affect downstream matching?'], independentReview: { reviewer: 'reviewer-2', signOff: 'Confirmed independently' }, route: 'read_only' as const, targetWritePermissions: [] as const }
  assert.ok(validateResearchNote(note).some(x => x.includes('sourceRef')))
  const valid = { ...note, reproduction: { ...note.reproduction, findings: [{ text: 'First row is dropped', sourceRef: 'artifact:no-header.csv' }] } }
  assert.deepEqual(validateResearchNote(valid), []); assert.match(renderResearchNote(valid), /Независимое ревью/)
  for (const ref of ['TODO','http://example.com','abc#x']) assert.ok(validateResearchNote({...valid,reproduction:{...valid.reproduction,findings:[{text:'x',sourceRef:ref}]}}).length)
  for (const ref of ['https://example.com/a','src/file.ts:12','issue#123','commit:abcdef123','artifact:report']) assert.deepEqual(validateResearchNote({...valid,reproduction:{...valid.reproduction,findings:[{text:'x',sourceRef:ref}]}}),[])
  const rendered = renderResearchNote({...valid,title:'ok\n# forged', reproduction:{...valid.reproduction,steps:['```\ninjected']}}); assert.doesNotMatch(rendered,/\n# forged/); assert.doesNotMatch(rendered,/\n```/)
  const escaped = renderResearchNote({ ...valid, title: 'a\r*bold*\r\n_under_' })
  assert.ok(escaped.startsWith('# a \\*bold\\* \\_under\\_\n'))
  assert.ok(!escaped.includes('\r'))
  const untrusted = renderResearchNote({...valid, title:'![tracker](https://evil.example/p.png)', reproduction:{...valid.reproduction, steps:['<img src=x onerror=alert(1)>']}})
  assert.doesNotMatch(untrusted, /!\[tracker\]\(https:\/\/evil\.example\/p\.png\)/)
  assert.doesNotMatch(untrusted, /<img src=x onerror=alert\(1\)>/)

})

test('local fix proposal rejects omissions and renders a valid proposal', () => {
  const proposal = { schemaVersion: '1', projectId: 'csv-demo', sourceId: 'issue:1', sourceRevision: '2', baseSha: 'a'.repeat(40), revisionId: 'rev-1', goal: 'Preserve UTF-8 CSV first row', scope: ['src/csv.ts'], exclusions: ['Other encodings'], action: 'apply_local_patch' as const, allowedPaths: ['src/csv.ts'], requiredTests: ['node --test tests/csv.test.ts'], riskLevel: 'low' as const, limits: { maxFiles: 1, maxLines: 10, maxCalls: 2, timeoutSec: 30 }, rollbackPlan: 'Discard the isolated local worktree', expiresAt: '2030-01-01T00:00:00Z', evidenceSummary: { reproduction: 'Headerless fixture loses Ada', impact: 'First imported record is missing' } }
  assert.ok(validateLocalFixCandidate({ ...proposal, allowedPaths: [], baseSha: '', rollbackPlan: '' }).length >= 3)
  assert.deepEqual(validateLocalFixCandidate(proposal), []); assert.match(renderLocalFixCandidate(proposal), /Дайджест: [a-f0-9]{64}/)
  for (const patch of [{allowedPaths:['../etc']}, {allowedPaths:['.git/config']}, {allowedPaths:['.github/workflows']}, {allowedPaths:['package.json']}, {allowedPaths:['triage.ts']}, {baseSha:'ABC'}, {expiresAt:'not-a-date'}, {riskLevel:'urgent'}, {limits:{...proposal.limits,maxLines:1.5}}, {limits:{...proposal.limits,maxFiles:0}}, {requiredTests:[' ']}]) assert.ok(validateLocalFixCandidate({...proposal,...patch} as any).length)
})

test('CSV fixture fails before patch and passes after patch', async () => {
  const root = resolve(import.meta.dirname, '../examples/csv-first-row')
  const temp = await mkdtemp(join(tmpdir(), 'csv-first-row-'))
  try {
    const repo = join(temp, 'repo'); await cp(join(root, 'repo'), repo, { recursive: true })
    const childEnv = { ...process.env }; delete childEnv.NODE_TEST_CONTEXT
    const run = (args: string[]) => spawnSync(args[0]!, args.slice(1), { cwd: repo, env: childEnv, encoding: 'utf8', timeout: 30000 })
    let result = run(['git', 'init', '-q']); assert.equal(result.status, 0, result.stderr)
    result = run(['node', '--test', '--test-reporter=tap', 'tests/csv.test.ts']); assert.notEqual(result.status, 0, result.stdout + result.stderr); assert.match(result.stdout, /not ok.*headerless input keeps its first row/); assert.match(result.stdout, /not ok.*UTF-8 BOM/)
    const patch = await readFile(join(root, 'expected-fix.patch'), 'utf8')
    const patchPath = join(temp, 'expected-fix.patch'); await (await import('node:fs/promises')).writeFile(patchPath, patch)
    result = run(['git', 'apply', patchPath]); assert.equal(result.status, 0, result.stderr)
    result = run(['node', '--test', '--test-reporter=tap', 'tests/csv.test.ts']); assert.equal(result.status, 0, result.stdout + result.stderr); assert.match(result.stdout, /ok.*headerless input keeps its first row/); assert.match(result.stdout, /ok.*UTF-8 BOM/)
  } finally { await rm(temp, { recursive: true, force: true }) }
})
