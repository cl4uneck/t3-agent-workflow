# Configuration reference

Use [First run](FIRST_RUN.md) for the deterministic synthetic walkthrough and [AI setup](AI_SETUP.md) for setup guidance. This reference describes the trusted workflow policy. Keep it owner-controlled and use synthetic data for the pilot.

## Configuration boundaries

The repository-root `triage.ts` exports a validated installation example, not the running server's policy file. Its `TriageConfig` has its own strict schema: all fields are required, unknown fields are rejected, and it requires exactly one GitHub repository and one route for each of `research_reproduction`, `research_impact`, `author`, and `reviewer`. Its `research.lanes[].timeoutMs`, `budget.maxDurationMs`, and `approvalTtlMs` are milliseconds; its example values are not runtime policy defaults. Editing it does not configure a workflow run.

The server reads JSON from `T3_WORKFLOW_POLICY_FILE`, an absolute path under `config` in the absolute `T3_WORKFLOW_STATE_DIR`. Set both in the server environment before starting it; keep state outside the target repository and protect it and the policy from untrusted edits. A payload may repeat `stateDir` only if it matches the server setting. A payload supplies a project ID, target path, base SHA, mode, issue and proposal details; it cannot select trusted models, model families, or a reusable review. Policy is loaded as top-level settings overlaid by the selected `projects[projectId]` object. This is a **shallow** overlay: a project-level object replaces the corresponding top-level object, rather than merging nested keys.

## Project and scope

Register an absolute `projects.<id>.targetRepo` that resolves to the Git top-level, with no symlinks in the path. The payload's `projectId` and `targetRepo` must match the binding. `baseSha` must be a full lowercase 40- or 64-hex commit ID; set `pinnedSyntheticFixtureSha` to the synthetic fixture commit to require an exact match. Keep the policy stable during a run.

`allowedSnapshotPaths` is a nonempty list of repository-relative allowed paths. A payload's optional `snapshotAllow` can narrow this list, never widen it. The exported snapshot comes from the specified commit, outside the target, without Git metadata; unsafe entries, secrets, skipped files, or files outside the allowed paths cause rejection. Choose a fixture whose complete exported tree satisfies the policy. Research agents are instructed to use static reading only, without writes, repository code execution, or network access. This is a constrained synthetic pilot, not OS isolation for arbitrary code.

For a local fix, pin `suiteId` to a trusted entry in `testSuites`, set `allowSyntheticFixtureTests: true`, and specify the trusted command, arguments, entrypoint, timeout, output limit and required test names as in [First run](FIRST_RUN.md). Policy and proposal required tests are both enforced. Pin `authorPolicy.authorId` and `authorPolicy.authorModelFamily`; payload values, if supplied, must match. A supplied patch, proposal scope, tests, digest and base commit remain subject to the separate owner approval and executor checks. Triage's owner choice alone does not authorize a write.

## Modes, models and budgets

An omitted payload `mode` means `deterministic`, which requires `allowDeterministicMode: true`. That mode uses deterministic research and review; the fix still uses a supplied patch. `agent` mode explicitly opts into model-backed research and independent review. It does not generate the fix patch. Both modes use the same trusted project binding and approval boundary.

For agent triage, configure `models.reproduction` and `models.impact` as model ID strings or objects with a `model` field. Give their families as `models.reproductionModelFamily` and `models.impactModelFamily` (or each model object's `modelFamily`). Set `researchReviewerModel` and `researchReviewerModelFamily` separately. The research reviewer ID and family must differ from both research authors' IDs and families, respectively. For agent fix review, set `reviewerModel` and `reviewerModelFamily`; both must be independent of the pinned author identity and family. Identity comparison trims, normalizes Unicode and ignores case. Research findings still require an independent review bound to the current findings and commit.

The agent budget reads `budget` (or, if absent, `limits`, or the policy itself). Defaults are `maxCalls: 3`, `maxConcurrency: 2`, and `maxDurationMs: 5400000` (90 minutes); `maxElapsedMs` is an alternative when `maxDurationMs` is absent. `maxCostUsd` is optional and in US dollars. Fix proposal `limits.maxCalls` and `limits.timeoutSec` can further reduce the call and duration limits; timeout is in seconds. Calls reserve time and concurrency before dispatch, and the ledger blocks exhausted budgets. These are per-workflow agent budget instances, not a provider spending cap.

`modelProfiles` is keyed by the exact model ID; otherwise a matching `providers` entry, then the model object, supplies its profile. `available: false` stops the route as unavailable; there is no silent provider switch. A profile is treated as paid unless `paid: false`. Paid routes require `providerHardLimitEnforced: true`, representing an actual external provider hard limit; declaring it does not create one. With a cost limit, unknown paid estimates or prior unknown paid actual costs can block further calls. Do not claim free access, a hard limit, or authorization without verifying it with the owner and provider.

Agent mode also requires top-level `agentProject.t3Executable` and `agentProject.t3Home`: existing absolute paths to the T3 launcher and isolated T3 data directory. The workflow registers the sanitized snapshot as a T3 project and dispatches agents against that snapshot path, not the target repository. Missing paths or failed registration stop the run.

## Budget presets

Use one of these optional JSON fragments for model-backed workflows. They set ceilings only. They do not select providers, change model quality, add retries or authorize spending.

| Preset | Maximum calls | Cumulative time | Concurrent calls | Cost budget |
| --- | ---: | ---: | ---: | ---: |
| [Economical](../presets/economical.json) | 3 | 5 minutes | 1 | $0 |
| [Balanced](../presets/balanced.json) | 4 | 10 minutes | 2 | $0 |
| [Quality](../presets/quality.json) | 6 | 20 minutes | 2 | $0 |

Triage normally needs three model calls, two research lanes and their reviewer. Economical runs the lanes sequentially. The other presets permit parallel work. The fix reviewer gets a separate budget constrained by the proposal. Set `maxCostUsd` to a finite, non-negative JSON number such as `0` or `1.50`. Strings such as `"$0"` are rejected. A zero cost budget is a local check based on declared profiles. Use verified unmetered routes for these examples. It cannot prevent a provider from charging an account.

In a **new** section 1 PowerShell session from [First run](FIRST_RUN.md), insert this after building `$Policy` and before writing `$PolicyFile`. Choose one preset. It replaces the whole project budget. For an existing policy, review each change and preserve stricter limits.

```powershell
$Preset = Get-Content -Raw -Encoding UTF8 -LiteralPath 'presets/balanced.json' | ConvertFrom-Json
$Policy.projects['csv-demo']['budget'] = $Preset.budget
```

## Check a prepared policy

From the checkout, use the walkthrough's environment, target and independently checked Git HEAD. Choose the mode you actually intend to run.

```powershell
node tools/check-policy.mjs csv-demo $Target $BaseSha deterministic
# Only after setting up the optional model routes
node tools/check-policy.mjs csv-demo $Target $BaseSha agent
```

Expect exit code 0 and JSON containing `"ok":true`. Inspect `syntheticTestsEnabled` against the agreed permission. On exit 1, stop and [diagnose the error](TROUBLESHOOTING.md). The check uses the workflow's project binding, requires the pin to match the input and current HEAD, and checks the requested mode. For agent triage it also checks launcher and home paths, research identities and three in-memory budget reservations. It does not start T3, call providers, run target tests, validate a fix, or establish provider availability, real costs or OS isolation.

## Example of an opt-in synthetic agent overlay

Start from the complete policy in [First run](FIRST_RUN.md), including its pinned synthetic project, author and test suite. Manually merge this JSON into it: merge the example project members into that project's existing object, preserving its path, SHA, suite and test opt-in. Keep `agentProject` at the top level. Replace every placeholder with owner-verified values before use; the model IDs and paths below are deliberately non-runnable and do not identify real providers. This overlay does not select `mode: agent` in a payload or grant approval.

```json
{
  "agentProject": {
    "t3Executable": "C:\\PLACEHOLDER\\t3.cmd",
    "t3Home": "C:\\PLACEHOLDER\\isolated-t3-home"
  },
  "projects": {
    "csv-demo": {
      "models": {
        "reproduction": "PLACEHOLDER-REPRO-MODEL",
        "impact": "PLACEHOLDER-IMPACT-MODEL",
        "reproductionModelFamily": "PLACEHOLDER-REPRO-FAMILY",
        "impactModelFamily": "PLACEHOLDER-IMPACT-FAMILY"
      },
      "researchReviewerModel": "PLACEHOLDER-RESEARCH-REVIEW-MODEL",
      "researchReviewerModelFamily": "PLACEHOLDER-RESEARCH-REVIEW-FAMILY",
      "reviewerModel": "PLACEHOLDER-FIX-REVIEW-MODEL",
      "reviewerModelFamily": "PLACEHOLDER-FIX-REVIEW-FAMILY",
      "budget": { "maxCalls": 4, "maxConcurrency": 2, "maxDurationMs": 600000, "maxCostUsd": 0 },
      "modelProfiles": {
        "PLACEHOLDER-REPRO-MODEL": { "paid": false },
        "PLACEHOLDER-IMPACT-MODEL": { "paid": false },
        "PLACEHOLDER-RESEARCH-REVIEW-MODEL": { "paid": false },
        "PLACEHOLDER-FIX-REVIEW-MODEL": { "paid": false }
      }
    }
  }
}
```

The `paid: false` values describe only hypothetical free routes. Replace them with truthful profiles and verify availability and any external spending limits before enabling agent mode. Do not use this example to bypass payment restrictions, owner approval, or scope checks.
