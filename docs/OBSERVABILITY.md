# Team delivery in Flow 1.7.0

Solo keeps its journal on the developer's computer. Team delivery needs both an accepted Team policy with `journal.delivery = "team-receiver"` and explicit consent from this installation's owner. A working coordinator does not imply a working receiver. Coordination and telemetry use separate credentials.

## Connect an installation

Use Node.js 24+ and the verified release. In these commands replace `PROJECT`, `PROFILE` and the example receiver with the values supplied by the team. Use absolute paths outside Git for the profile and credential file. First read the current terms and compare them with the saved agreement.

```sh
node cli/main.ts telemetry contract --project PROJECT --profile PROFILE
node cli/main.ts telemetry enable --project PROJECT --profile PROFILE --endpoint https://receiver.example.org --token-file TOKEN_FILE --recipient "Team operations" --dry-run
```

The participant decides whether to send these data. An installer or agent must wait for their decision. Only after agreement run the following commands.

```sh
node cli/main.ts telemetry enable --project PROJECT --profile PROFILE --endpoint https://receiver.example.org --token-file TOKEN_FILE --recipient "Team operations" --accept-data-contract --yes
node cli/main.ts telemetry test --project PROJECT --profile PROFILE --json
node cli/main.ts telemetry status --project PROJECT --profile PROFILE
```

An acknowledged and read-back test event has `status = "verified"`. Check `comparison.matches` separately. Run a permitted Team operation and check that the number of delivered events increases. Probes alone prove connectivity.

Each Team `start` (including resume, decision and close) and `coordinate` operation that records events attempts one delivery round on exit, including after failures. For retries while the CLI is idle, install the per-user worker on Windows, macOS or Linux. Reinstall it from the new verified release after an upgrade. For foreground operation use `telemetry watch` instead.

```sh
node tools/watch-service.ts install --project PROJECT --profile PROFILE
node cli/main.ts telemetry watch --project PROJECT --profile PROFILE
```

The foreground worker checks the project every five seconds. It exits on SIGINT or SIGTERM. With `--json` it emits a line on delivery state changes. Keep the checkout available. An unaccepted working tree policy stops automatic dispatch. Without a running worker, the next Team operation resumes delivery. An optional `telemetry flush --project PROJECT --profile PROFILE` runs one round immediately for diagnosis.

To withdraw consent, remove the worker and disable delivery. Local history and any pending events remain private.

```sh
node tools/watch-service.ts remove --project PROJECT --profile PROFILE
node cli/main.ts telemetry disable --project PROJECT --profile PROFILE --yes
```

## Data and consent

The HTTP routes stay at `/v1`. Upgrade receivers before clients. Both event versions remain readable. New clients emit schema 2 and require fresh consent. `telemetry contract --json` reports the current rules hash, added fields and metrics, previous retention and whether renewed consent is required. A changed policy, checkout binding, recipient or contract suspends the old agreement with `TELEMETRY_NOT_AGREED`. Review the changes, accept the new Team rules and repeat the consent procedure.

| Event data | Meaning |
| --- | --- |
| `schemaVersion`, `eventId`, `eventSeq`, `projectId`, `installationAlias`, `runId` | Stable event identity, position and project. The installation and run identifiers are pseudonyms derived with a local HMAC key. Each probe uses a random run ID. |
| `flowVersion`, `rulesHash`, `ts`, `durationMs` | Release, accepted rules, UTC time and measured duration when available. |
| `stage`, `outcome`, `code` | Fixed stage and outcome vocabulary, including coordinator operations, review verdicts and agent results. Unrecognized stages become `unknown` and arbitrary error messages are omitted. |
| `metrics` | Counts of calls, checks, warnings, input and output tokens, and cost in USD. Version 2 adds retries and a closed catalog of provider and model names. See `telemetry contract` for every allowed name. |

Missing measurements stay absent or `unknown`. Known zero cost is distinct from unknown cost. Deterministic steps report zero model calls. For externally executed agents, a trusted client can attach structured `usage` to a checkpoint, submission, review or evidence operation. Only supported counters, duration, result and catalog labels are accepted. Flow cannot infer spend from an unrelated local agent. Transport retries are recorded separately in the local outbox.

The event limit is 4 KiB. The client excludes code, diffs, prompts, model responses, issue content, credentials, personal paths, names, raw logs and arbitrary diagnostic text. The project ID must be a non-sensitive identifier. Installation secrets and the local repository fingerprint stay on the installation.

Each confirmation creates a new agreement and installation alias. Only runs with a matching Team preflight recorded after consent can enter that queue. Re-enabling, including token rotation, does not transfer earlier runs or pending probes. Drain the old queue while its authorization still holds if appropriate. The client stores a private credential file under `<state>/keys` and a credential ID in `<state>/config/telemetry.json`. Restrict Windows ACLs to the profile owner. On POSIX private files use mode `0600`. Files must be regular, outside Git and free of links.

## Delivery and diagnosis

The local journal in `<state>/journal/runs.sqlite` retains the event chain and a separate head witness. The SQLite outbox in `<state>/telemetry/outbox.sqlite` commits the cursor and queued events together. Each round reserves up to 50 due events before performing I/O. The client verifies HTTPS certificates and applies a five-second request timeout. Plain HTTP is limited to loopback. A receiver acknowledges only committed writes. Matching event ID and payload hash make retries idempotent, including a lost response or a client restart.

| Observation | Action |
| --- | --- |
| `status`, `telemetry status`, `doctor --offline` | Inspect local journal integrity, queued and delivered counts, queue age, last error, attempts and next retry. The offline check issues no probe. |
| `doctor`, `telemetry test` | Send a probe, verify the stored content by ID and compare non-probe event count, runs, duration, failures and known and unknown cost. Totals are scoped to one project and installation alias. The local comparison excludes receipts older than the agreed retention window. Clock differences, pending events and the hourly purge can cause temporary differences. |
| Receiver offline | Continue working locally. Pending rows survive restart and retry with exponential backoff and jitter. Start the worker for unattended recovery. |
| `TELEMETRY_ACCESS_DENIED` | Verify the participant's receiver credential and project authorization. Revoked credentials cannot submit or read events. |
| `TELEMETRY_QUEUE_FULL` | At 10,000 pending events per agreement the cursor stops before the first unqueued event. Restore connectivity and let the worker drain the backlog. Ingestion resumes as space becomes available. |
| `TELEMETRY_ID_CONFLICT` | Preserve the local journal and receiver records. Compare the conflicting ID and payload hashes with the administrator. Automatic retries cannot resolve divergent content. |

A disconnected receiver does not change the outcome of a task. A successful manual flush can leave pending rows. Check the queue and comparison before declaring delivery healthy. Event and probe conflicts are reported as failures.

## Operate a standalone receiver

Use a dedicated non-privileged account, private persistent local storage and a TLS reverse proxy for external clients. The standalone CLI binds only to loopback. Forward authenticated `/v1/events`, `/v1/events/<id>` and `/v1/stats` requests without logging headers or bodies. Enforce HTTPS on the public listener. Do not expose the plaintext port or share the SQLite file over a network.

Generate a separate high-entropy bearer token for each member and project. Distribute it privately. Store only SHA-256 digests of the token string without the final newline in a private JSON file outside Git. A project accepts an array of digests or one legacy digest. Every credential permits reads and writes within its own project. A token cannot belong to multiple projects.

```json
{"example-project":["<first-member-sha256-hex>","<second-member-sha256-hex>"]}
```

```sh
node server/telemetry-receiver.ts --db LIVE_DB --tokens PROJECT_HASHES_JSON --port 43180
```

Remove a digest and send SIGHUP to reload on POSIX, or restart the service. An invalid reload suspends access until a valid reload. The receiver commits with SQLite synchronous mode FULL. It removes events and their conflicts after 30 days by receipt time at startup and hourly. During migration of a legacy database with no receipt timestamps, event time capped at the upgrade time determines the initial age. Use this receiver with a matching 30-day Team policy.

Schedule private backups and test restoration regularly. Both operations require a new destination file. Each performs a SQLite integrity check and validates saved IDs, content hashes and conflict references. Check both exit codes and the reported event and conflict counts.

```sh
node server/telemetry-receiver.ts --db LIVE_DB --backup NEW_SNAPSHOT
node server/telemetry-receiver.ts --restore-check NEW_SNAPSHOT --out NEW_RESTORED_DB
```

Protect backups as strictly as the live database. Expire them under the team's deletion policy. For disaster recovery stop writes, preserve the failed database separately, start the service on the verified restored copy and check `telemetry test` and the totals before reopening access. A backup cannot recover later acknowledged writes. Keep a coordinated snapshot and recovery plan for the separate task coordinator.

The standalone receiver exposes authenticated data APIs. A team's dashboard and receiver may also run in a separate deployment that implements these routes. No shared domain, external dashboard or owner-managed service is required for Solo.

## Read-only dashboard

The receiver provides read-only `GET /v1/events`, `GET /v1/dashboard` and `GET /v1/projects` endpoints, alongside `GET /v1/stats`. Every request uses a Bearer token scoped to one project; the receiver rejects requests that ask for another project. `/v1/events` supports event filters and pagination. `/v1/dashboard` returns an aggregated snapshot, and `/v1/projects` lists only the authorized project. The receiver's existing `POST /v1/events` endpoint remains the event ingestion route.

Run the built-in dashboard through the CLI:

```sh
node cli/main.ts dashboard --mode team --project PROJECT --viewer-token-file VIEWER_TOKEN_FILE
node cli/main.ts dashboard --mode solo
```

The CLI checks the saved Team agreement and receiver address before loading the receiver credential. For a standalone connection, supply `--receiver-url RECEIVER_URL --token-file TOKEN_FILE` with `--mode team --project PROJECT`. Give viewers a separate random token from the private `--viewer-token-file`. Keep the receiver token on the server. A viewer signs in with the viewer token and receives an `HttpOnly` cookie with `SameSite=Strict`. The dashboard uses a strict Content Security Policy.

The Team dashboard reads runs, stages, failures, durations and model escalations through the receiver API. Team usage verification is `unknown` because receiver events omit local verification evidence. The dashboard reports known USD cost and events with unknown cost separately. It provides no workflow controls and creates no delivery queue. In Solo, `--project ID` limits access to that project. Omit it to browse all projects in the journal.

To run the dashboard as a separate process, use `node server/dashboard.ts` with a private JSON config, or provide a receiver URL and credential files:

```sh
node server/dashboard.ts --config DASHBOARD_CONFIG --host 127.0.0.1 --port 43181
node server/dashboard.ts --mode team --project PROJECT --receiver RECEIVER_URL --token-file TOKEN_FILE --viewer-tokens VIEWER_TOKENS_FILE --host 127.0.0.1 --port 43181
```

Standalone Team config and credential files must be private and kept outside Git. The dashboard supports `--snapshot` for non-interactive JSON output; the CLI form is `node cli/main.ts dashboard --mode team --project PROJECT --snapshot` (or `--mode solo --snapshot`).

Solo mode reads the local `runs.sqlite` journal read-only and verifies its hash chain against `head.json`. Its web listener is restricted to `127.0.0.1` or `::1`; it does not need a receiver or other external server and makes no network requests. The snapshot form also reads locally without starting a listener.
