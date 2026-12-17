# First run on Windows

Prefer guided setup? [Give this prompt to your coding agent](../README.md#set-up-with-your-ai-agent). If setup already reached the owner question, [resume the existing run](#6-return-to-a-run).

This guide walks through a local, deterministic CSV example with **manual owner approval**. Use only synthetic data in the demo repository. Keep secrets out and leave the candidate local. This workflow does not provide OS isolation for arbitrary code. The `READY` candidate remains local. See the [CSV example](../examples/csv-first-row/README.md) for its fixture.

You need Windows, Node.js 24, Git, and T3 Code 0.1.16 with `t3.cmd` available on PATH. Clone this repository to `$HOME\t3-agent-workflow`, open PowerShell, and verify `node --version`, `git --version`, and `t3 --version`. No npm installation or build is needed.

## 1. Create a new isolated profile

In the server window, run the following. It creates a **new** synthetic environment outside the checkout, including a separate T3 profile and local Git repository. Choose a nonexistent local path without junctions or UNC paths. Never reuse an existing profile, state, keys, or witness for a new run.

```powershell
Set-Location -LiteralPath (Join-Path $HOME 't3-agent-workflow')
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Root = Join-Path $env:USERPROFILE 't3-synthetic-first-run'
if (Test-Path -LiteralPath $Root) { throw 'The pilot directory already exists. Choose a new location.' }
New-Item -ItemType Directory -Path $Root | Out-Null
$State = Join-Path $Root 'state'
$T3Base = Join-Path $Root 't3-home'
$Target = Join-Path $Root 'target'
$InstallRoot = Join-Path $Root 'install'
New-Item -ItemType Directory -Path $State, $T3Base, $Target | Out-Null
$Owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $State /inheritance:r /grant:r "${Owner}:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw 'Failed to restrict access to the state directory.' }
Copy-Item -Path '.\examples\csv-first-row\repo\*' -Destination $Target -Recurse
git -C $Target init -b main
if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the CSV repository.' }
git -C $Target -c core.autocrlf=false add -A
if ($LASTEXITCODE -ne 0) { throw 'Could not stage the CSV files.' }
git -C $Target -c user.name='Synthetic Owner' -c user.email='owner@example.invalid' -c commit.gpgSign=false -c core.autocrlf=false commit -m 'synthetic base'
if ($LASTEXITCODE -ne 0) { throw 'Could not commit the CSV baseline.' }
$BaseSha = (git -C $Target rev-parse HEAD).Trim()
$Target = (Get-Item -LiteralPath $Target).FullName
```

Confirm every Git command succeeded. The target is a local repository without a remote. The policy below pins its absolute path and base commit. Do not change the policy during a run.

```powershell
$Tests = @(
  'headered input skips only its header and retains data rows',
  'headerless input keeps its first row',
  'UTF-8 BOM is removed without changing the first row',
  'UTF-8 BOM is stripped from parsed header and headerless first cell'
)
$Policy = @{
  projects = @{ 'csv-demo' = @{
    targetRepo = $Target; pinnedSyntheticFixtureSha = $BaseSha
    allowSyntheticFixtureTests = $true; allowDeterministicMode = $true
    allowedSnapshotPaths = @('src/', 'tests/', 'fixtures/'); suiteId = 'csv'
  } }
  authorPolicy = @{ authorId = 'e2e-fixture-author'; authorModelFamily = 'e2e-fixture-model' }
  testSuites = @{ csv = @{
    command = 'node'; args = @('--test', '--test-reporter=tap', 'tests/csv.test.ts')
    entrypoint = 'tests/csv.test.ts'; timeoutMs = 60000; maxOutputBytes = 1000000; requiredTests = $Tests
  } }
}
New-Item -ItemType Directory -Path (Join-Path $State 'config') | Out-Null
$PolicyFile = Join-Path $State 'config\policy.json'
[System.IO.File]::WriteAllText($PolicyFile, ($Policy | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))
$env:T3_WORKFLOW_STATE_DIR = $State
$env:T3_WORKFLOW_POLICY_FILE = $PolicyFile
node tools/check-policy.mjs csv-demo $Target $BaseSha deterministic
if ($LASTEXITCODE -ne 0) { throw 'Check the synthetic target, SHA and policy.' }
$Settings = Join-Path $T3Base 'userdata\settings.json'
$Install = node cli/main.ts install --t3-workflows-dir $InstallRoot --settings-path $Settings --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$Install.ok -or !$Install.configValid -or !$Install.settingsUnchanged) { throw 'Check the installer output and configuration.' }
$Install | Select-Object workflowsDir, sourceSha, settingsUnchanged
$env:T3CODE_WORKFLOWS = $Install.workflowsDir
$env:T3CODE_HOME = $T3Base
```

Expect `settingsUnchanged: True`, a source SHA, and an `install\workflows` directory. The installer does not enable Workflows. Enable it explicitly in this **new synthetic profile only**. Never overwrite an existing profile's settings.

```powershell
if (Test-Path -LiteralPath $Settings) { throw 'Settings already exist. Check the profile before continuing.' }
New-Item -ItemType Directory -Path (Join-Path $T3Base 'userdata') -ErrorAction Stop | Out-Null
[System.IO.File]::WriteAllText($Settings, '{"workflowsEnabled":true}', [System.Text.UTF8Encoding]::new($false))
```

Check the state directory permissions and, after approval, inheritance on `keys`. Start the isolated server on a free port:

```powershell
t3 serve --base-dir $T3Base --port 43127 --host 127.0.0.1 --no-browser
```

Leave this window open. The server must receive these environment variables before starting. If workflows do not load, inspect server output and the isolated profile's Workflows setting.

## 2. Open an owner window

Open a second PowerShell window and run the remaining blocks in order. On an error, stop and inspect the result. Do not repeat a write command merely to check it.

```powershell
Set-Location -LiteralPath (Join-Path $HOME 't3-agent-workflow')
$Root = Join-Path $env:USERPROFILE 't3-synthetic-first-run'
$State = Join-Path $Root 'state'
$Target = Join-Path $Root 'target'
$T3Base = Join-Path $Root 't3-home'
$BaseSha = (git -C $Target rev-parse HEAD).Trim()
$env:T3CODE_HOME = $T3Base
$env:T3_EXECUTABLE = (Get-Command t3.cmd -ErrorAction Stop).Source
$env:T3_WORKFLOW_STATE_DIR = $State
$env:T3_WORKFLOW_POLICY_FILE = Join-Path $State 'config\policy.json'
$env:T3CODE_WORKFLOWS = Join-Path $Root 'install\workflows'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
t3 workflow list --base-dir $T3Base --json
```

**An empty list (`[]`) is expected on first use.** This command lists runs. Exit code 0 with JSON confirms that the server responded. Check that the installer created `triage.ts` and `fix.ts` under `$env:T3CODE_WORKFLOWS` and inspect the server window for loader errors. Reaching the owner question in section 3 verifies triage. The fix workflow is exercised separately in section 4.

The Node snippets use the project client to preserve JSON quoting. Paste each block in full, including the here-string delimiters.

Optionally import one synthetic issue into a training queue. This is separate from the manual issue used below:

```powershell
node cli/main.ts ingest --input examples/csv-first-row/issues/issue-1.json --project csv-inbox --state-dir $State --json
node cli/main.ts status --state-dir $State --json
```

The import should return `ok: true`, `totals.inQueue: 1`, and `queuePath`. Repeating it keeps one issue. In a fresh state, status should show `auditChainOk: true`, `writesFrozen: false`, and zero receipts. Importing does not start a workflow.

## 3. Review the proposal

The issue, scores, and scope below are explicit. The proposal expires one day after launch. These run keys are for one task in a new profile.

```powershell
$TriStart = @'
import fs from 'node:fs';
import { runT3Async } from './engine/t3-cli.ts';
const policy = JSON.parse(fs.readFileSync(process.env.T3_WORKFLOW_POLICY_FILE, 'utf8'));
const projectId = 'csv-demo', project = policy.projects[projectId];
const uuid = 'b3d26029-a3ff-4391-a614-80bc35cc2111';
const issue = JSON.parse(fs.readFileSync('examples/csv-first-row/issues/issue-1.json', 'utf8'));
const input = {
  mode: 'deterministic', executionPolicy: 'synthetic_trusted_fixture', projectId,
  targetRepo: project.targetRepo, baseSha: project.pinnedSyntheticFixtureSha,
  stateDir: process.env.T3_WORKFLOW_STATE_DIR,
  issue: { kind: 'manual', uuid, card: {
    title: issue.title, body: issue.body, labels: issue.labels, state: 'open',
    author: 'owner', url: 'https://example.invalid/issues/1', updatedAt: '2026-12-15T00:00:00Z'
  } },
  dimensions: {
    impact: { value: 3, evidence: 'owner: breaks CSV imports' },
    urgency: { value: 3, evidence: 'owner: silent data loss' },
    confidence: { value: 3, evidence: 'owner: fixture reproduced' },
    effort: { value: 0, evidence: 'owner: small change' }
  },
  proposalSpec: {
    schemaVersion: '1', projectId, sourceId: 'manual:' + uuid, sourceRevision: '1',
    revisionId: 'rev-csv-' + uuid, goal: 'Preserve the first row and strip the UTF-8 BOM',
    scope: ['src/csv.ts'], exclusions: ['Other encodings'], action: 'apply_local_patch',
    allowedPaths: ['src/csv.ts'], requiredTests: policy.testSuites.csv.requiredTests,
    riskLevel: 'low', limits: { maxFiles: 1, maxLines: 100, maxCalls: 2, timeoutSec: 60 },
    rollbackPlan: 'Discard the isolated candidate workspace',
    expiresAt: new Date(Date.now() + 86400000).toISOString()
  }
};
const r = await runT3Async(['workflow','start','t3_multi_agent_triage','--input',
  JSON.stringify(input),'--key','first-csv-triage','--json']);
process.stdout.write(r.stdout);
'@ | node --input-type=module - | ConvertFrom-Json
$TriRun = $TriStart.run.runId
if ($LASTEXITCODE -ne 0 -or !$TriRun) { throw 'Triage did not return a run ID.' }
$TriRun
Set-Content -LiteralPath (Join-Path $State 'triage-run.txt') -Value $TriRun -Encoding UTF8
t3 workflow questions --base-dir $T3Base --json
```

Wait for an `owner-proposal` question for `$TriRun`. Repeat only the final questions command to refresh. Inspect `request.data`, including the proposal, SHA, digest, and open questions. Only the owner should run the next block. Enter `proceed_local_approval` only if you accept the goal, `src/csv.ts` scope, tests, limits, and expiry. Enter `research_note_only` to keep the note, `defer` to postpone or `reject` to decline. A research-only run has no proposal and cannot proceed to a fix.

```powershell
$env:CSV_TRI_RUN = $TriRun
$env:CSV_OWNER_CHOICE = Read-Host 'Enter your decision for the reviewed run'
@'
import { runT3Async } from './engine/t3-cli.ts';
const id = process.env.CSV_TRI_RUN;
const q = JSON.parse((await runT3Async(['workflow','questions','--json'])).stdout)
  .find(x => x.runId === id && x.name === 'owner-proposal');
if (!q?.request?.data) throw Error('No pending owner question');
const choice = process.env.CSV_OWNER_CHOICE;
const allowed = ['research_note_only', 'defer', 'reject'];
if (q.request.data.proposal) allowed.push('proceed_local_approval');
if (!allowed.includes(choice)) throw Error('Invalid decision for this question');
await runT3Async(['workflow','signal',JSON.stringify({choice}),'--run',id,'--wait','owner-proposal']);
'@ | node --input-type=module -
if ($LASTEXITCODE -ne 0) { throw 'Check the pending owner question and run status.' }
t3 workflow show $TriRun --base-dir $T3Base --json
```

Repeat only `show` until `completed`. Check `run.result.decision`, `writes: 0` and `noteMarkdown`. Stop here for `research_note_only`, `defer` or `reject`. Continue only for `route: local_fix_proposal`, `decision: proceed_local_approval` and a digest matching the reviewed question. This choice does not authorize a write.

## 4. Prepare and manually approve the candidate

Read the prepared patch first. This block verifies the completed triage and digest, saves the proposal without overwriting it, and starts a separate fix run.

```powershell
Get-Content -Raw -Encoding UTF8 -LiteralPath 'examples/csv-first-row/expected-fix.patch'
$FixStart = @'
import fs from 'node:fs';
import path from 'node:path';
import { runT3Async } from './engine/t3-cli.ts';
import { computeProposalDigest } from './engine/canonical.ts';
const stateDir = process.env.T3_WORKFLOW_STATE_DIR;
const policy = JSON.parse(fs.readFileSync(process.env.T3_WORKFLOW_POLICY_FILE, 'utf8'));
const project = policy.projects['csv-demo'];
const {run} = JSON.parse((await runT3Async(['workflow','show',process.env.CSV_TRI_RUN,'--json'])).stdout);
const t = run.result;
if (run.status !== 'completed' || t?.route !== 'local_fix_proposal' || t.writes !== 0 ||
    t.decision !== 'proceed_local_approval' || t.baseSha !== project.pinnedSyntheticFixtureSha ||
    computeProposalDigest(t.proposal) !== t.digest) throw Error('Check triage result');
fs.writeFileSync(path.join(stateDir, 'proposal.json'), JSON.stringify(t.proposal, null, 2), {flag:'wx'});
const input = {
  mode: 'deterministic', stateDir, targetRepo: project.targetRepo, baseSha: t.baseSha,
  proposal: t.proposal, digest: t.digest, ...policy.authorPolicy,
  patch: fs.readFileSync('examples/csv-first-row/expected-fix.patch', 'utf8'),
  testSuite: { suiteId: 'csv', ...policy.testSuites.csv }
};
const r = await runT3Async(['workflow','start','t3_multi_agent_fix','--input',
  JSON.stringify(input),'--key','first-csv-fix','--json']);
process.stdout.write(r.stdout);
'@ | node --input-type=module - | ConvertFrom-Json
$FixRun = $FixStart.run.runId
if ($LASTEXITCODE -ne 0 -or !$FixRun) { throw 'Verify the saved proposal and fix run status.' }
$Proposal = Join-Path $State 'proposal.json'
Get-Content -Raw -Encoding UTF8 -LiteralPath $Proposal
$FixRun
Set-Content -LiteralPath (Join-Path $State 'fix-run.txt') -Value $FixRun -Encoding UTF8
t3 workflow show $FixRun --base-dir $T3Base --json
```

Repeat only `show` until the run waits for `local-approval-ref` after `prepare`. The fix run now expects a signal. Stop if the ID, SHA, digest, paths, tests, expiry, or patch differ from what you reviewed. **The next command signs the owner's authorization.** Use the ID of this fix run.

```powershell
$Approval = node cli/main.ts approve --proposal $Proposal --run-id $FixRun --action apply_local_patch --state-dir $State --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$Approval.ok -or !$Approval.approvalId -or !$Approval.nonce -or $Approval.runId -ne $FixRun) { throw 'Check the approval response before continuing.' }
$Approval | Select-Object runId, digest, action, expiresAt
```

Compare the digest with the triage result. To withdraw approval before proceeding, run `node cli/main.ts revoke --approval-id $Approval.approvalId --reason 'owner revoked' --state-dir $State` and stop. Revocation does not undo an action already performed. To continue, send only the approval reference. The private key stays in the owner state directory.

```powershell
@'
import { runT3Async } from './engine/t3-cli.ts';
const [id,approvalId,nonce] = process.argv.slice(2);
if (!id || !approvalId || !nonce) throw Error('Missing approval reference');
await runT3Async(['workflow','signal',JSON.stringify({approvalId,nonce}),
  '--run',id,'--wait','local-approval-ref']);
'@ | node --input-type=module - $FixRun $Approval.approvalId $Approval.nonce
if ($LASTEXITCODE -ne 0) { throw 'Check the run status before sending another signal.' }
t3 workflow show $FixRun --base-dir $T3Base --json
```

## 5. Check the result

Repeat only `show` until the run finishes. `completed` alone does not establish readiness. Check `ok: true`, `phase: READY`, `candidateWrites: 1`, `targetWrites: 0`, the digest and base SHA. In `testReport`, check all four required tests, `complete: true`, and zero failures or skips. Expect `review.verdict: clean`, no findings, and `review.reviewerId: independent-static-auditor`. The example uses a supplied patch and a deterministic review of the diff.

```powershell
$Done = t3 workflow show $FixRun --base-dir $T3Base --json | ConvertFrom-Json
$Result = $Done.run.result
$Result | ConvertTo-Json -Depth 30
if (!$Result.ok -or $Result.phase -ne 'READY' -or $Result.digest -ne $Approval.digest -or $Result.receipt.baseSha -ne $BaseSha) { throw 'Verify the final state, digest and receipt.' }
$Receipt = $Result.receipt
git -C $Receipt.workspacePath diff $Receipt.baseSha $Receipt.candidateSha
git -C $Target status --short
git -C $Target rev-parse HEAD
node cli/main.ts status --state-dir $State --json
```

The diff should contain only the `src/csv.ts` fix. Check `candidateSha`, `patchHash`, and `diffHash` in the receipt. The target's status should be empty and its HEAD should equal `$BaseSha`. A fresh audit has one receipt. The candidate stays local at `workspacePath`.

For `UNKNOWN`, `CONFLICT`, `WRITES_FROZEN`, or a mismatch, stop further writes and preserve the state. Inspect the evidence before retrying. After active runs finish, stop the server with Ctrl+C. Preserve the state directory and protect the keys. Keep a separate copy of the matching witness with any backup.

## 6. Return to a run

If the server has stopped, restore the same profile and policy in the first window. Use your actual root and port. Skip this block if the same server is still running.

```powershell
$Root = Join-Path $env:USERPROFILE 't3-synthetic-first-run'
$env:T3CODE_HOME = Join-Path $Root 't3-home'
$env:T3CODE_WORKFLOWS = Join-Path $Root 'install\workflows'
$env:T3_WORKFLOW_STATE_DIR = Join-Path $Root 'state'
$env:T3_WORKFLOW_POLICY_FILE = Join-Path $env:T3_WORKFLOW_STATE_DIR 'config\policy.json'
t3 serve --base-dir $env:T3CODE_HOME --port 43127 --host 127.0.0.1 --no-browser
```

In the second window, repeat the environment setup block in section 2 with the same root, then read the saved run IDs and results. If triage is waiting for you, inspect the matching question and return to the owner decision in section 3. Skip the triage start block.

```powershell
$TriRun = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $State 'triage-run.txt')
t3 workflow show $TriRun --base-dir $T3Base --json
if (Test-Path -LiteralPath (Join-Path $State 'fix-run.txt')) {
  $FixRun = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $State 'fix-run.txt')
  t3 workflow show $FixRun --base-dir $T3Base --json
}
```
