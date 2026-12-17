<h1 align="center">
  <img src="docs/workflow.svg" width="100%" alt="T3 Multi-Agent Workflow — Investigate in parallel. Approve a local fix.">
</h1>

<p align="center">
  <a href="#set-up-with-your-ai-agent">Set up with AI</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="docs/FIRST_RUN.md">Windows walkthrough</a> &nbsp;·&nbsp;
  <a href="examples/csv-first-row">CSV example</a> &nbsp;·&nbsp;
  <a href="#trust-boundaries">Trust boundaries</a> &nbsp;·&nbsp;
  <a href="LICENSE">MIT license</a>
</p>

**T3 Multi-Agent Workflow** takes an issue through parallel research, an owner decision, and a tested local fix using [T3 Code](https://github.com/pingdotgg/t3code). Stop at a research note or supply a patch for review. Your original checkout stays untouched.

> [!IMPORTANT]
> **Trusted pilot for Windows.** Use synthetic data and a repository you explicitly allow and pin to a commit. The example uses a real T3 server with deterministic checks and a supplied patch. Running arbitrary code requires stronger isolation.

## Set up with your AI agent

**First time here?** Paste this into a coding agent that can read files and run commands on your Windows machine. You can start before cloning. Your agent can set up the demo even if you have no model provider connected to T3.

```text
Help me set up https://github.com/cl4uneck/t3-agent-workflow on this computer.
Read AGENTS.md and docs/AI_SETUP.md first. Use my language and ask one question at a time.
Check my tools, recommend a setup and show me the paths and costs before making changes.
Start with the synthetic CSV demo in a new isolated profile. Ask before writing or running it.
Keep my usual T3 profile intact. No paid calls, secrets, signing or approvals on my behalf.
Verify the result, tell me what is still missing and show me how to resume.
```

Choose a quick local test or connect an isolated T3 server. On the full demo, the agent stops when **T3 asks you to review the proposal**. You decide whether to continue. The default demo makes no model calls through T3. Your own coding assistant may have its own charges.

You can come back to the same assistant later. Try asking:

- “Resume my CSV demo and show me what T3 is waiting for.”
- “Set up research only. Keep repository tests off and leave the target unchanged.”
- “Check which of my T3 models can review independently. Show me the economical settings before saving anything.”

[Agent instructions](docs/AI_SETUP.md) · [Models and budgets](docs/CONFIGURATION.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Manual setup](docs/FIRST_RUN.md)

## Quick start

Try the [CSV example](examples/csv-first-row) with **Node.js 24** and **Git**. No package install, API key, or running T3 server is needed for this step.

```powershell
git clone https://github.com/cl4uneck/t3-agent-workflow.git "$HOME\t3-agent-workflow"
Set-Location -LiteralPath "$HOME\t3-agent-workflow"
node --test tests/examples.test.ts
```

**Expect three passing tests.** The example reproduces a missing first row, applies a two-line fix in a temporary repository, and verifies that the first record survives. It also checks the research note and proposal formats.

**Ready to try T3?** Follow the [owner walkthrough](docs/FIRST_RUN.md) to start an isolated T3 Code 0.1.16 profile, inspect the proposal, sign one action, and see the resulting Git diff. The walkthrough uses two PowerShell windows and keeps your existing profile intact.

## How it works

| Stage | What happens | What you get |
| --- | --- | --- |
| **Intake** | Import a GitHub issue snapshot or a manual card. Track revisions, flag related issues and check dependencies. | A local queue with stable identities |
| **Research** | Two branches examine reproduction and impact in parallel on a filtered snapshot. An independent check examines the findings. | A note with sources, hypotheses and open questions |
| **Decision** | Review the base commit, file scope, limits, tests and expiry. Continue, keep the note, defer or reject. | A proposal and its SHA-256 digest |
| **Approval** | Submit a patch to a separate fix run. Use your local Ed25519 key to sign an approval bound to that run and proposal. | A single-use approval reference |
| **Verification** | Apply the patch in a separate workspace. Run the configured tests and check the candidate independently. | A local commit, diff hashes, test report and review |

### Two workflows, one owner

[`t3_multi_agent_triage`](workflows/triage.ts) asks for a decision in T3. Choosing to proceed leaves the target unchanged. [`t3_multi_agent_fix`](workflows/fix.ts) waits for a separate signed approval before applying the supplied patch.

You control the handoff between steps. Importing an issue does not start a run. The fix workflow expects a patch as input. A successful candidate stays local for inspection. There is no automatic push, pull request, merge or deployment.

| Mode | Research and review | Setup |
| --- | --- | --- |
| `deterministic` | Reproduce the CSV bug and check the candidate with local rules. | Use the [included fixture](examples/csv-first-row) and walkthrough. |
| `agent` | T3 agents examine the snapshot and review evidence using explicit models. | Configure the [snapshot project, independent reviewers and budget](docs/CONFIGURATION.md) in trusted server policy. |

## Inspect the result

A completed T3 run can still contain a rejected proposal. Check `run.result` before accepting a candidate. A successful local run includes these fields.

```json
{
  "ok": true,
  "phase": "READY",
  "candidateWrites": 1,
  "targetWrites": 0,
  "testReport": { "complete": true, "failed": 0, "skipped": 0 },
  "review": { "verdict": "clean", "findings": [] }
}
```

Use `receipt.workspacePath`, `receipt.baseSha` and `receipt.candidateSha` to inspect the exact diff. The [last step of the walkthrough](docs/FIRST_RUN.md#5-check-the-result) shows the commands.

## Owner CLI

```sh
node cli/main.ts --help
```

| Command | Purpose |
| --- | --- |
| `install` | Validate configuration and install versioned workflow loaders without modifying global settings. |
| `ingest` | Import issue JSON or a manual card and report queue changes. |
| `calibrate` | Compare duplicate detection and priority ranking with owner labels. |
| `approve` · `revoke` | Sign an action for a specific fix run or revoke an approval. |
| `status` | Inspect the local journal, receipts, locks and audit chain. |
| `reconcile` | Back up the journal, verify a restore or reconcile an interrupted write with evidence. |

## Trust boundaries

- **Server policy** pins the target, base commit, allowed snapshot paths and test suite. Set `T3_WORKFLOW_STATE_DIR` and `T3_WORKFLOW_POLICY_FILE` before launching the server. Keep state and keys outside the repository.
- **Owner approval** binds the fix run ID, proposal digest, nonce, action and expiry. Review the patch before signing. The workflow receives the approval reference. Keep the private key local.
- **Local execution** uses a separate workspace and a filtered environment. These measures do not enforce OS-level filesystem or network isolation. Keep secrets out of the input, repository, logs and issue reports.
- **Recovery** uses a SQLite journal and a separate witness file. On `UNKNOWN`, `CONFLICT` or frozen writes, stop writers, preserve evidence and inspect `status` before taking further action. Keep a protected, independently stored copy of the matching witness when backing up.

<details>
<summary><strong>Repository map and test commands</strong></summary>

| Path | Contents |
| --- | --- |
| [`triage.ts`](triage.ts) | Validated example configuration |
| [`workflows/`](workflows) | T3 definitions, snapshot handling and research helpers |
| [`engine/`](engine) | Queue, policies, state transitions, executor, audit and recovery |
| [`cli/`](cli) | Local owner commands |
| [`paths/`](paths) | Research note and fix proposal formats |
| [`examples/`](examples) | Synthetic CSV project, issue, tests and patch |
| [`presets/`](presets) | Optional model budget limits |
| [`tools/check-policy.mjs`](tools/check-policy.mjs) | Local triage policy check before starting T3 |
| [`tests/`](tests) | Contract, unit, integration and recovery checks |

For the full suite, install T3 Code 0.1.16 on Windows and put `t3.cmd` on PATH. Run from the repository root.

```powershell
Remove-Item Env:SKIP_LIVE_T3 -ErrorAction SilentlyContinue
node --test --test-concurrency=1 tests/contract.test.mjs tests/m1-core.test.ts tests/m2-queue.test.ts tests/m3-workflows.test.ts tests/m4-executor.test.ts tests/m4-security.test.ts tests/m5-gates.test.ts tests/m6-recovery.test.ts tests/cli.test.ts tests/examples.test.ts tests/setup.test.mjs
```

The integration tests use isolated T3 profiles and temporary Git repositories. They cover forged approval rejection, signed local application, forced restart, workflow migration and a 24-hour simulation using a virtual clock.

</details>

## License

[MIT](LICENSE) · Independent project for T3 Code.
