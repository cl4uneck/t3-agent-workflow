# Troubleshooting setup

Start at the first failed checkpoint in [First run](FIRST_RUN.md). Keep the same checkout, root, profile and port when resuming. Share the failing command, exit code and a redacted message with your assistant. Keep keys, account details, environment dumps, private paths and full logs out of chat and public issues.

## Before the server starts

| Symptom | What to check |
| --- | --- |
| Node cannot load TypeScript or Git is missing | Confirm `node --version` reports Node.js 24 and `git --version` works in the current shell. Reopen the shell after installing prerequisites. No npm install is needed in this project. |
| `t3.cmd` cannot be found | Use `Get-Command t3.cmd` and check the installed T3 version. The walkthrough uses T3 Code 0.1.16 on Windows. You can still run the [local example](../README.md#quick-start). |
| Unknown source SHA or `MISSING_SOURCE` | Use a complete Git clone with a commit and run commands from its root. A ZIP download lacks the Git history needed to verify the installed version. |
| Existing root, `UNSAFE_DESTINATION` or `UNMANAGED_FILE` | Resume a known run using section 6, or choose a new local directory without junctions. Do not overwrite or delete the old installation. |
| `CONFIG_INVALID` | Inspect the installer's validation details for the root installation example. Runtime project and model settings belong in the [server policy](CONFIGURATION.md). |
| `untrusted-policy`, `unregistered repository`, `untrusted fixture SHA` or mismatched HEAD | Confirm the absolute state directory, policy under its config directory, project ID, Git root and approved commit. Compare `git -C $Target rev-parse HEAD` to the original pin. Do not update a pin just to clear an error. |
| `snapshotAllow outside trusted policy` or snapshot rejected | Compare the synthetic commit and allowed paths. Use a clean fixture without secrets, links or unexpected files. Do not broaden permissions automatically. |

## Workflows and models

If the server is running, restore the environment in section 2 of the walkthrough and check whether it responds.

```powershell
t3 workflow list --base-dir $T3Base --json
```

- **Empty list** — `[]` with exit code 0 is normal before the first run. The list contains runs and cannot confirm which definitions loaded. Continue to section 3 for the approved demo.
- **Unknown workflow on start** — check the server log for loader errors, `triage.ts` and `fix.ts` in the installed `workflowsDir`, the isolated profile's `workflowsEnabled` setting and the server's launch environment. Installation leaves settings unchanged. Changing variables in a second terminal cannot reconfigure a running server.
- **Port occupied** — pick a free loopback port for your new profile. Leave unrelated services alone.
- **`research reviewer must be independent`** — choose a real reviewer whose model ID and family differ from both research authors. A fix review also needs independence from the patch author.
- **`model_unavailable` or registration failure** — verify the launcher, isolated home, provider login and model access in that profile. Let the owner authenticate directly. Never copy credentials from another profile.
- **`paid_route_blocked_no_provider_hard_limit`, `budget_exhausted`, `quota_exhausted` or `agent budget exhausted`** — review actual provider limits, known costs and the cumulative budget. Stop for the owner. Do not relabel a paid route, raise limits or switch providers automatically.

## A run already exists

Use the actual saved run ID in the owner shell. For a triage run:

```powershell
$TriRun = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $State 'triage-run.txt')
t3 workflow show $TriRun --base-dir $T3Base --json
t3 workflow questions --base-dir $T3Base --json
```

- **No owner question** — match the run ID, check for completion, a blocked route or a pending research branch. A queue import alone creates no workflow. If the start result is uncertain, inspect existing runs before doing anything else.
- **`owner-proposal`** — setup reached the owner decision. Inspect the proposal and unresolved questions. A research-only run can have a null proposal. Only the owner answers. The choice to proceed does not grant write permission.
- **`local-approval-ref`** — an owner-started fix is waiting for a separate signed approval. The owner should inspect section 4. Never sign for them or post key material. An expired, revoked or mismatched approval cannot be reused.
- **Completed without `READY`** — inspect `run.result`, including test failures and review findings. Only the fix path can produce a candidate. Check section 5 before accepting one.
- **`UNKNOWN`, `CONFLICT`, `WRITES_FROZEN` or a broken audit chain** — stop writers. Preserve the journal, matching witness, workspace and evidence. Inspect `node cli/main.ts status --state-dir $State --json` for the existing state. Never resend a write, delete state, or run reconciliation as a routine setup repair.
