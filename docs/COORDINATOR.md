# Flow Team coordinator

Use matching client and server releases. Review the Team version pin and explicitly accept the updated rules on every participating installation. Deployment alone does not activate dispatch.

The coordinator owns the queue, leases, transitions and event history. GitHub holds issues, PRs and checks. The service never writes GitHub. Do not use the older per-machine claims service for a coordinated project. Only the coordinator may dispatch work. A profile, a CLI receipt and a Git branch are not locks.

## Installation and isolation

Build from the reviewed commit using Node 24.24.0 and the [release and setup guide](../README.md). Check the supplied archive and manifest digests before running any file. Run from the extracted package. Use a dedicated external Team profile per principal. Run setup with the project's pinned SHA and review the declaration before accepting it. Run `node cli/main.ts coordinate --op doctor --profile PROFILE --project PROJECT --json` to find the accepted rules hash. This verifies the installed version, source SHA, effective policy and working tree. A different policy requires explicit acceptance and a coordinated database rebind while stopped. No automatic fallback is offered.

Use ONE trusted server process and a private local disk with SQLite WAL. Do not share a database over a network filesystem. Set umask 077. Place a TLS reverse proxy on the server, restrict access to team devices, disable body and authorization logging, rate-limit requests and expose only POST /v1/coordinate. Bind the application to loopback behind the proxy. An independent service per laptop will break exclusion. For an isolated test only, use 127.0.0.1 directly.

Run `node server/coordinator.ts CONFIG DATABASE PORT`. CONFIG is a private mode 0600 JSON object. Example fields below use placeholders. Generate a different random token of at least 32 random bytes for each account, distribute privately and store only the SHA-256 hex digest of its trimmed token on the server. No two roles should share an identity. Set slots and maxActive to team capacity. Use one canonical account per person. Member IDs must be their lowercase GitHub login and be listed in the handles map.

```json
{"project":"example","repo":"example/synthetic","rulesHash":"<accepted hash>","ttlMs":1800000,"maxActive":6,"checks":["parallel-tests"],"users":{"operator":{"role":"admin","slots":0,"digest":"<digest>"},"author":{"role":"member","slots":1,"digest":"<digest>"},"peer":{"role":"member","slots":1,"digest":"<digest>"},"owner":{"role":"human","slots":0,"digest":"<digest>"},"collector":{"role":"evidence","slots":0,"digest":"<digest>"}}}
```

For a GitHub repository add a mandatory `hosted` object with `repoId` (immutable numeric repository ID), `base` (target branch name) and `checks` (nonempty array of objects with exact check `name` and trusted numeric `appId`). Set `pathGates` to an explicit array of path rules, or `[]` when there are none. Pin all checks required by your project. Supply a `handles` mapping from legacy target letters to canonical member IDs for targeted tasks. Verify account ownership and the app IDs out of band. The coordinator reads GitHub metadata with GET requests only. Missing access, rate limits and incomplete check pages stop the gate. Only the reserved isolated fixture repository `example/synthetic` uses simulated evidence with no network calls. Never configure this name for real work.

For authenticated reads, set `FLOW_GITHUB_TOKEN_FILE` on the coordinator to a private, single-link file outside Git (0600 on POSIX, owner-only ACL on Windows). Use a separate read-only token scoped to the repository. The coordinator reads it once before opening the database and rejects unsafe, missing, empty or oversized files (maximum 4096 bytes). Restart after rotation. The file takes precedence over `FLOW_COORDINATOR_GITHUB_TOKEN`. An explicitly empty file path stops startup. Unset both variables for anonymous reads. Both evidence modes use the configured `hosted.apiBase` and repository path with redirects disabled. Keep credentials out of policy, logs and command arguments.

Branch protection is required by default. When the repository owner explicitly accepts direct-write risk, the operator can set `"requireBranchProtection": false` inside the private server-side `hosted` object. The exception allows a reported unprotected branch. Missing protection metadata, stale base tips under the default policy, invalid merge trees, mismatched SHAs, failed checks or missing reviews still stop verification. GitHub credentials can bypass local leases on unprotected refs. Restrict write access and verify the lease and exact head before publication.

By default an open PR must match the current base tip and its test merge must have the reviewed head tree. Set `hosted.allowDisjointBase` to `true` to permit unrelated base changes. The coordinator compares the common ancestor, base tip and reviewed head using Git tree metadata. It rejects overlapping paths, file/directory conflicts and additions under directories removed by the other side. For a merged PR it uses the merge commit's first parent as the base, requires the reviewed head as the second parent and verifies the entire combined tree.

For an open PR, a check on the head cannot cover newer base changes matching the same path rule. If a PR triggers a `pathGates` check or that check is otherwise required or attested, update the head and rerun checks when the base changes any matching path; otherwise verification returns `HOSTED_BRANCH_UNPROTECTED_OR_STALE`. In both modes the coordinator rechecks the target branch after verifying the PR. A change in tip or protection returns `RECHECK_REQUIRED` and the collector skips that round.

To enable or disable this option on an existing binding, pause dispatch, drain every lease and restart with only this flag changed. Verify the `hosted-policy-update` audit event before reactivating dispatch. Apply rules, hosted policy and evidence mode migrations separately from this toggle. Omitting the flag and setting it to `false` are equivalent.

Set the exception before importing any work. An existing strict database accepts this exception together with the updated Team rules hash at startup only when pristine and paused, with no tasks or event history. The project, repository, hosted identity, target branch and required checks must stay the same. A previous read-only list is safe. Once used, stop writers and reconcile the policy binding before changing it. Never delete the database to bypass a binding error.

Each profile needs a private `coordinator.json` containing `{"endpoint":"https://coordinator.example","tokenFile":"<absolute file outside Git>"}`. Use mode 0600 for both files. No token belongs in arguments, git or the database. Run `node cli/main.ts coordinate --project PROJECT --profile PROFILE --op list --json`. Stop on errors. Re-read state after an ambiguous network outcome.

## Operator transition

Freeze old assignment writers first. Capture the base commit, issue and PR exports, claims, checkpoints, reviews, history and policy. Keep a verified backup outside Git. Rehearse on synthetic data first. The database starts paused. Pass an external JSON object with `--input FILE`. Never send real source or task contents without approval.

* Admin `migrate` accepts `{"issues":[...]}` with GitHub issue fields, a single legacy or Flow task marker and reconciled `flowState` metadata (status, owner, PR number as pr, head as sha, checkpoint and history). Alternatively provide `{"tasks":[...]}` with id, number, issueId, depends, exclusive zones, extraChecks, priority (higher first), status and the same metadata. Include closed dependency records. Reject unresolved references and ambiguous owners before import. Do not supply executable content. Replaying the identical input retains progress. Changes to a known identity require reconciliation. The operator must compare IDs, owners, dependencies, open PRs and history against the frozen backup.
* Active imported work is held. Admin `transfer` uses id, fence 0 and to only after explicit agreement. For an agreed handoff back to the existing owner while paused, use admin `defer-handoff` with id, fence 0, to and a private confirmation reference as proof. It preserves the PR, ownership and stage without consuming a live slot. After activation, resume only `working` or `rework` tasks. Deferred reviews can proceed at fence 0. Do not use it to conceal an ambiguous assignment. Human-only markers remain blocked until a human principal calls `resolve` with id and proof. They are never assigned to workers. Only a completed closure satisfies a dependency. A cancellation or an ambiguous closure requires reconciliation. Preserve the informational blocks list and check actual depends_on edges separately. An administrator can resolve ordinary blocked work into the queue with documented proof. Admin `activate` requires legacyStopped true. Only one authority can run. Admin `pause` blocks assignment and worker updates. Stop the service before copying the database including WAL or use SQLite online backup. To roll back, pause, drain every worker, reconcile all changes since the backup, restore the reviewed previous version with matching state, verify it and only then enable one writer.
* For a legacy `review` or `human` task without an owner, pause dispatch, confirm the owner and use admin `transfer` with id, current fence and `to`. Transferring a PR advances the fence without taking a slot. If the recipient reviewed an open PR, obtain fresh independent review and human approval. Once merged evidence is recorded, the coordinator rejects further reviews and transfers to the reviewer. Choose another eligible owner.
* Members call `next` (optional id), then create a linked worktree on task/NUMBER-slug at the accepted base. Use `resume` with id and last fence, `renew` well before expiry and during long checks, `checkpoint` with checkpoint, `transfer` with to, or `release`. Author operations require id and the current numeric fence. On a lost heartbeat stop work, discard unverifiable output and re-read the lease. Reacquisition changes the fence. Keep a separate renewal process for long editor runs.
* `start` and `submit` take --worktree and verify the clean linked tree. Start records its branch and base. After `resolve` and `next`, an existing PR can start in `working` just as in `rework`. The worktree must contain both the accepted Team base and the exact previous PR head. Submit a new commit after start. Only an isolated tutorial can use `run --synthetic` to launch deterministic local triage. The proposal does not grant write permission. Other workers operate under the existing signed approval and human constraints. Submit requires the current sha and pr. It frees the coding slot and exclusive zones. Stop renewing the lease after submission. No pushing, owner signing or merge is performed.
* Another member sends `review` with id, sha and verdict changes or approve. Changes reserve rework for the owner. Call `resume` to reacquire capacity and zones, then use the returned fence for `start` and submit a new commit. The trusted evidence principal must verify the GitHub head, hosted checks and applicable author check report at that exact SHA. The reviewer must also approve the current head on GitHub. It sends `evidence` with id, sha, pr, checks (successful names only, including configured extraChecks when required), merged false. The human principal confirms id and sha using `approve`. After an authorized external merge the collector verifies it and sends evidence with merged true. The current owner can then `finish` with the current fence, even while working on another task. Review, evidence, approval and completion require no coding lease. Approval and completion require all dependencies to be done. The coordinator also re-reads the base repository, PR branch, exact head, trusted hosted checks and merge state before accepting evidence, human approval and completion. It checks remote branch protection by default, reviewer login and current approval. Git tree metadata determines additional configured pathGates requirements. No patch or blob content is required. Missing hosted evidence, incomplete trees and rate limits block progress. An external merge still requires confirmed ownership, human approval and the exact head. Never grant stale clients write access through unprotected remote refs. Local check results remain an authenticated attestation. Protect remote refs separately because possession of an ordinary GitHub write credential is outside the local lease protocol. Never issue collector credentials to authors or let untrusted checkout code submit evidence.

Provider execution remains outside this rehearsal. Linux bubblewrap and Windows AppContainer isolation, snapshot, approval and platform constraints remain in force. No setting here enables telemetry, real execution or external publication.

## Reproduction

Run `node --test --test-concurrency=1 tests/dispatch.test.ts tests/hosted-gate.test.ts tests/policy-binding.test.ts tests/stage6-evidence-auto.test.ts` for the state machine and read-only API double. From the clean source run `node tools/build-release.ts --out dist --signing-key <external-key.pem>`, verify its source and checksums, then `node tests/coordinate-rehearsal.mjs dist/t3-multi-agent-workflow-<version>` on Linux. The latter uses independent synthetic profiles, a real loopback service, temporary worktree, deterministic triage and injected review and CI events. No model, live GitHub or production account participates. All test credentials and working copies are disposable.


## Hosted policy migration

Before changing hosted policy, Team rules or evidence mode, check `list` for pre-1.6.1 `review` and `human` rows with a future `expiresAt`. These rows consume no coding slots but still block migration. Keep dispatch paused until those deadlines pass, then verify the list again before restarting.

For an existing database whose hosted policy lacks `pathGates`, pause dispatch, drain every live lease, stop the coordinator and back up the database. Add an explicit `pathGates` array to the otherwise unchanged hosted policy and set `migrateHostedPolicy: true` in the private coordinator configuration for one startup. If rotating the rules hash at the same time, also supply the exact old `previousRulesHash` and the new `rulesHash`. Confirm the new binding and `policy-migrate` event, then remove `migrateHostedPolicy` and `previousRulesHash` before normal restarts. Verify the configured path gates before reactivating dispatch.

## Live Team upgrades

1. Verify the archive and manifest against the trusted private release record. Rehearse with temporary profiles first. Upgrade the receiver to accept schemas 1 and 2. Keep existing legacy aliases bound to their original principals.
2. Announce the window. Stop new claims and reconcile any live lease with its holder. Record the operator list and compare every current task, dependency, fence, checkpoint, PR and owner with a restored SQLite online backup. Keep the old release, configuration and snapshot outside Git.
3. Admin calls `pause`. Check inactive state and zero live leases again. To rotate just the rules, supply `previousRulesHash` with the old 64-character pin and `rulesHash` with the hash returned by the verified client for the new reviewed rules. Keep the project, repository, checks and hosted policy identical. Stop the old coordinator and launch the new package on the same database. The transaction records one rules-update event. Remove the predecessor field after success. Unplanned changes fail closed.
4. Read back the inactive list with the new hash. The old hash must now receive HTTP 409. If legacy task records exist, while still paused run admin `migrate-schema` with the required `legacyFlagChecks` and/or `taskChecks` mappings. Compare the complete sorted inventory and confirm one writer, then call `activate` with `legacyStopped: true`. Verify the active list. Roll back only with all writers stopped, using a verified prior snapshot and reconciling any later writes first.
5. Issue separate coordinator and receiver credentials per participant outside Git. Rotate by replacing the principal digest and restarting the single writer after drain. Do not transfer an identity to another person. Each user reviews the new pinned rules and [data contract](OBSERVABILITY.md) independently. Run the client doctor and a delivery probe. Do not sign in or approve terms for someone else.

## Measuring agent work

The authenticated client records a preflight and the observed result of each coordinator request. A transport failure is a failed request, never proof of a rejected transition. Reconcile uncertain writes with list. The coordinator's private dispatch history remains authoritative. No dispatch payload is copied to telemetry.

Adapters can supply an optional structured `usage` object next to normal checkpoint, submit, review or evidence fields. It is removed before dispatch. For example, an instrumented local runner can report the following measurement.

```json
{"usage":{"provider":"local","model":"deterministic","outcome":"ok","durationMs":123,"calls":0,"retries":0,"checks":1,"warnings":0,"costUsd":0}}
```

Use actual counters only. Unknown spend remains unknown. A usage report never grants approval or verifies a test. Record the outcome of the real test via the existing evidence gate. Preflight marks a run start. An owner decision, close, blocked route, failed step or completed coordinator command records the corresponding outcome. A waiting run stays open.

Self-hosted maintainers must pin their own Ed25519 SPKI public key in `PINNED_RELEASE_KEYS` in [engine/flow-manifest.ts](../engine/flow-manifest.ts) before building. Keep the private signing key outside Git with owner-only permissions: `chmod 600 <external-key.pem>` on POSIX, or on Windows remove inherited ACLs and grant only the owner access with `icacls <external-key.pem> /inheritance:r /grant:r "%USERNAME%:F"`. Alternatively specify the key path with `FLOW_RELEASE_SIGNING_KEY_FILE`.

## Stage 6 — Automatic Team evidence collection (BL-33)

The Team coordinator's `evidenceMode` is `"auto"` by default. In this mode, the coordinator runs a trusted evidence collection round immediately at startup and then at the configured interval. Set `evidenceMode` to `"manual"` to disable automatic collection; evidence is then accepted only through an explicit `coordinate --op evidence` request from the trusted evidence principal. The selected mode is returned in coordinator responses.

The optional `evidenceMode` field in `.orchestration/team.json` accepts `"auto"` or `"manual"`; if omitted, it has no override and the coordinator default remains `"auto"`. The server policy binding includes the normalized mode. For an existing database, changing the mode requires setting `migrateEvidenceMode: true` for one startup. Pause dispatch and drain every lease first; the binding rejects a change unless dispatch is inactive and no lease remains live. The transaction records an `evidence-mode-change` event with the old and new modes and rules hashes. Remove `migrateEvidenceMode` after the successful migration.

In automatic mode, configure `evidenceActor` as a user with the `evidence` role. If omitted, the coordinator selects the sole evidence principal. Without exactly one candidate, automatic collection stays disabled. The evidence principal must be distinct from both the task author and reviewer. `evidencePollMs` sets the polling interval in milliseconds (default `15000`, allowed range `100` through `3600000`). The loop checks reviewed PRs with a confirmed owner in `review` or `human`, regardless of the former lease deadline, and submits evidence only after verification. Manual mode skips the round.

The collector re-verifies the hosted pull request, exact head, reviewer approval, branch protection, required and task-specific checks, merge state, and configured path gates through the hosted gate before submitting evidence. `hosted.apiBase` can point to a self-hosted GitHub Enterprise API or a loopback test double. It defaults to the GitHub API.

An `evidence` operation is idempotent when the same SHA, PR, merge state, and check set has already been recorded. The coordinator rejects a stale or mismatched proof and does not permit evidence to downgrade `merged: true` to `merged: false`. A later round may record merged evidence after the required human approval and an authorized external merge.

### External collector

Use a dedicated Team profile with an `evidence` identity. Save the reviewed `hosted` object alone in `hosted.json` and match `--repo` and the comma-separated `--checks` to the coordinator policy. Keep the policy, coordinator configuration and token files outside Git in private, single-link files (0600 on POSIX, owner-only ACL on Windows). Both commands check the pinned evidence mode against the coordinator and skip collection in `manual` mode.

Run one round against the default GitHub API with a repository-scoped read-only token.

```sh
node cli/main.ts coordinate --profile PROFILE --project PROJECT --op evidence-collect \
  --repo OWNER/REPO --hosted-policy-file /private/hosted.json --checks tests,lint \
  --github-token-file /private/github.token --json
```

For a self-hosted GitHub Enterprise API, verify the exact HTTPS endpoint in `apiBase` before allowing the collector to send the token. This example starts a round immediately and repeats every 30 seconds.

```sh
node cli/main.ts coordinate --profile PROFILE --project PROJECT --op evidence-watch \
  --repo OWNER/REPO --hosted-policy-file /private/hosted.json --checks tests,lint \
  --interval-ms 30000 --github-token-file /private/github.token --allow-custom-api-base --json
```

Omit `--github-token-file` for anonymous reads. With a token, both commands require `--allow-custom-api-base` for any endpoint outside the default `https://api.github.com` and loopback (`127.0.0.1`, `[::1]` or `localhost`). HTTP is allowed only for the two literal loopback addresses. The optional watch interval defaults to 15000 ms and accepts 100 through 3600000 ms. Use SIGINT or SIGTERM to stop after the current round.
