# Set up with your own coding agent

Copy the [starter prompt](../README.md#set-up-with-your-ai-agent) into an assistant with local file and terminal access. It can prepare an isolated Windows demo, verify T3 and hand the decision back to you. A chat-only assistant can guide you through the same commands. You keep control of your accounts, service costs and approvals.

**Two different agents may be involved.** Your assistant helps configure your computer. The workflow's optional `agent` mode sends tasks to models configured in T3. You can use the assistant for every setup step while keeping T3 in `deterministic` mode.

## 1. Find the shortest path

**For the assistant** — use the owner's language, follow [AGENTS.md](../AGENTS.md) and ask only about choices that affect the next step. Start with the goal if it is unclear.

| Owner's goal | Prepare | Stop when |
| --- | --- | --- |
| “Just show me what it does” | Local CSV example, Node and Git | Three example tests pass |
| “Set up T3 for me” | New isolated deterministic CSV demo, recommended | T3 asks the owner to review the matching proposal |
| “I only need research” | Synthetic triage without a fix proposal | The owner can select `research_note_only` |
| “Use my models” | Explicit model routing and limits in an isolated policy | Local policy checks pass. Request separate consent before any model call |
| “I already started” | Restore the specified profile and inspect the saved run | The current state and next owner action are clear |

When starting without a checkout, read these instructions from the public repository first. If remote reading is unavailable, ask to clone into a fresh directory and read the local instructions before executing project code. Inspect an existing checkout's origin and changes locally. Do not print authenticated URLs, discard edits, pull over changes or run an unexpected checkout. If uncertain, offer a fresh clone.

## 2. Check prerequisites and agree on changes

Use PowerShell. Check locally installed tools without dumping the environment.

```powershell
node --version
git --version
# Only needed for the T3 path
Get-Command t3.cmd -ErrorAction Stop | Select-Object -ExpandProperty Source
t3.cmd --version
```

Use Windows with Node.js 24 and Git. The T3 walkthrough targets T3 Code 0.1.16. If a tool is missing, explain which step needs it and offer an approved installation method or the local example. Recheck after installation. Never silently replace an existing T3 version. No application dependencies need to be installed with npm.

Show a short plan before changes. Specify the checkout, new root directory, isolated profile, allowed local fixture, test execution, loopback port, model calls, cost exposure and stopping point. For example:

> I'll copy the synthetic CSV example into a new local Git repository, pin its first commit, run its tests and start an isolated T3 server on 127.0.0.1. I'll stop at the proposal. T3 will make no model calls. May I proceed?

Name the exact paths and port in the actual request. Confirm any change of scope. Never copy personal settings, credentials or keys into the new profile. If the user wants a different project, accept only an explicitly allowed, reviewed synthetic fixture. Agree on the Git root, full commit, allowed paths, trusted test suite and author identity. Never substitute a production repository for the CSV example.

## 3. Prepare and verify

Use [First run on Windows](FIRST_RUN.md) as the command source. Adapt the checkout, root and port consistently across shells. Keep the checkout available while using the installed workflows. Check native command exit codes as well as JSON results. Stop at the first failed checkpoint and use [troubleshooting](TROUBLESHOOTING.md).

1. After consent, clone if needed using the [quick start](../README.md#quick-start). **For static research, skip the example tests** and apply the research-only settings in section 4 before starting T3. If the owner forbids all code execution, stop at manual instructions. For the approved demo with tests, run `node --test tests/examples.test.ts` from the checkout. Expect 3 passes, 0 failures and 0 skips. The local-only path ends here. This verifies the example, not the T3 connection.
2. For T3, use section 1 of the walkthrough. Create a fresh root, owner-restricted state and local target. Check the target has no remote, a clean working tree and the intended HEAD. Build the policy outside the checkout. Apply any agreed changes from section 4 below **before** writing the policy and starting the server.
3. Check the policy, install the loaders and verify the reported source SHA against the checkout. Require `configValid` and `settingsUnchanged` to be true. Enable Workflows only in the fresh profile. Start the loopback server in a dedicated terminal with the four environment variables from section 1. Leave it available for the owner. If you cannot keep a server running, hand the owner the exact server block with their paths and wait for them to start it.
4. In the owner shell, restore the variables in section 2. Check that `workflow list` exits successfully with JSON. It lists runs, so `[]` is expected for a fresh profile. Check that the installer created both `triage.ts` and `fix.ts` under `workflowsDir` and inspect server output for loader errors. Skip the optional training queue unless requested. A queue import does not start triage.
5. For the approved CSV demo, run **only the first code block** of section 3. Confirm the saved triage run ID. Refresh only the questions list for up to a minute. Match both the run ID and `owner-proposal`. If missing, inspect `workflow show` for that ID, report the current state and stop. Never resend a start to check whether it succeeded.
6. For the default demo, verify the base SHA, proposal, digest, scope (`src/csv.ts`), tests, limits and expiry. Report disputed questions and confirm the original target is clean at the pinned HEAD. Stop before any owner signal. A pending question is a successful setup checkpoint. Only the later owner-led fix can produce a `READY` candidate.

## 4. Adapt the setup when requested

**Research only.** For the CSV example, omit `proposalSpec` from the section 3 input. For static inspection also set the project's `allowSyntheticFixtureTests` to `false` and remove `executionPolicy` from the input. Removing just the payload flag does not turn off deterministic test execution. Expect a question with no proposal and no option to proceed to a fix. The owner can enter `research_note_only` in section 3 themselves. After their decision check `run.result.noteMarkdown` and `writes: 0`.

**Model-backed research.** Ask whether the owner allows the synthetic issue and snapshot to be processed by their selected providers. Ask about available accounts, preferences, time, concurrency and spending only for this path. Use the isolated profile's model catalog if available, otherwise request non-secret model IDs and families. Have the owner complete any login directly. If routes, independence or billing cannot be verified, keep the model path blocked and offer the deterministic demo.

- Follow [Configuration](CONFIGURATION.md). Build the overlay from verified values, including the actual launcher and isolated T3 home. Preserve the fixture binding, author, suite and allowed paths. Show the model and family for each role and the selected [budget preset](CONFIGURATION.md#budget-presets). Confirm the proposed settings. Never insert example values as real model identities.
- In the walkthrough, use `agent` as the final argument of the policy check for this path. A local pass checks the configuration only. If the owner requested configuration only, stop before dispatch.
- With separate permission to run, change the section 3 input to `mode: 'agent'`. For a research note omit `proposalSpec`. Use a fresh run in a new demo profile. Never silently fall back or retry a model call. If the owner later wants agent review of a supplied patch, explain the independent fix reviewer, the separate budget and the matching mode in their section 4 fix input. Leave the decision, fix start and signing to them.

**Return or change settings.** Use section 6 for a known profile. Read only its existing run IDs. If none were saved, inspect the run list before considering a new start. Never reinstall to resume. For a change such as “switch to the economical preset”, identify the exact inactive profile and approved policy, show the proposed differences and preserve existing restrictions. Wait for active runs to finish. With consent, back up the policy within protected state, change only agreed fields, verify again and restart the isolated server. Retain the backup for rollback. Never reset state, keys, approvals or the witness.

## 5. Hand control back

Give the owner a short report in their language with:

- **Verified** — versions, test counts, mode, policy result, installed files and current checkpoint. The owner question verifies triage only. Label anything untested, especially provider access and the separate fix run.
- **Location** — checkout, root, isolated home, policy and port. Include the run ID if one exists. Avoid credentials, private key material, raw environment dumps and sensitive logs.
- **Next action** — give copyable PowerShell commands with the actual paths for [resuming](FIRST_RUN.md#6-return-to-a-run) and inspecting the matching question. Explain the available owner choices. Never preselect a decision.
- **Exit** — show how to stop the isolated server with Ctrl+C after active runs finish and how to return later. Remind the owner to keep state protected and the candidate local.
