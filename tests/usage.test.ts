import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { RunJournal } from '../engine/run-journal.ts'

test('usage counters are numeric and cannot conceal credentials', t => {
  const dir = mkdtempSync(join(tmpdir(),'usage-'))
  const j = new RunJournal(dir,'inst-'+'1'.repeat(32))
  t.after(()=>{ j.close(); rmSync(dir,{recursive:true,force:true}) })
  const runId='local-'+'1'.repeat(24)
  j.createRun({runId,projectId:'fixture',projectMode:'team',execMode:'deterministic',via:'local',sourceId:null,baseSha:'a'.repeat(40),flowVersion:'1.6.0',rulesHash:'2'.repeat(64)})
  const record = (metrics:Record<string,unknown>)=>j.append({runId,stage:'agent-result',outcome:'ok',metrics})
  for (const metrics of [{tokensIn:'password'}, {tokensOut:-1}, {tokensIn:1.2}, {token:123}, {provider:'not-approved'}])
    assert.throws(()=>record(metrics))
  const m={tokensIn:10,tokensOut:8,model:'deterministic',provider:'local',calls:1,retries:0,costUsd:'unknown'}
  assert.deepEqual(record(m).metrics,m)
  assert.ok(j.verify().ok)
})
