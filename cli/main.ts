#!/usr/bin/env node
// cli/main.ts — Owner Trusted Local CLI dispatcher.
//
// Commands: approve, revoke, status, ingest, reconcile, calibrate, install.
// Erasable TypeScript only: no enum, no namespace, no parameter properties, explicit
// `.ts` import extensions, Node built-ins only. Runs as:
//   node cli/main.ts [--json] <command> [--flags...]
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { sign, verify, createPrivateKey, createPublicKey, randomBytes } from 'node:crypto'
import { createApprovalKeyPair, keyIdOf } from '../engine/approval.ts'
import { redactSecrets, redactStructured } from '../engine/sanitize.ts'
import { JournalDivergedError } from '../engine/run-journal.ts'
import { TrustedExecutor, readOwnerPublicKeySafe, readOwnerPrivateKeySafe, assertSafePathNoSymlinks } from '../engine/executor.ts'
import { fix } from './fix.ts'
import { approve } from './approve.ts'
import { revoke } from './revoke.ts'
import { status } from './status.ts'
import { ingest } from './ingest.ts'
import { coordinate } from './coordinate.ts'
import { reconcile } from './reconcile.ts'
import { calibrate } from './calibrate.ts'
import { install } from './install.ts'
import { setup } from './setup.ts'
import { doctor } from './doctor.ts'
import { start, demo } from './start.ts'
import { projects, configure, models } from './manage.ts'
import { autoDelivery, telemetry } from './telemetry.ts'
import { claims } from './claims.ts'
import { isolation } from './isolation.ts'
import { dashboard } from './dashboard.ts'

export type FlagBag = {
  positionals: string[]
  values: Map<string, string>
  booleans: Set<string>
}

export type JournalHandles = {
  stateDir: string
  dbPath: string
  workRoot: string
  witnessPath: string
  publicKeyPem: string
  privateKeyPem: string
  keyId: string
  exec: TrustedExecutor
}

export type CliContext = {
  command: string
  args: FlagBag
  json: boolean
  repoRoot: string
  value(name: string, o?: { def?: string; required?: boolean }): string
  flag(name: string): boolean
  has(name: string): boolean
  report(data: Record<string, unknown>, human?: (d: Record<string, unknown>) => string): number
  error(code: string, message: string, extra?: Record<string, unknown>): number
  openJournal(signing?: boolean): JournalHandles
  stateDir(): string
}

export { CliUsageError, CliCommandError } from './errors.ts'
import { CliUsageError, CliCommandError } from './errors.ts'

/** Flags that are booleans even when `--flag value` syntax would otherwise apply. */
const BOOLEAN_ONLY = new Set(['apply-pending', 'auto-fix', 'json', 'help', 'writer-stopped', 'workspace-revoked', 'allow-state-in-repo', 'unsafe-raw-digest', 'supersede-same-revision',
  'skip-demo', 'generate-backup-key', 'yes', 'update', 'defer', 'rollback', 'tutorial', 'accept-team-rules', 'dry-run', 'force', 'apply', 'replace', 'require-t3', 'server-env', 'no-active-t3-runs', 'dev', 'accept-data-contract', 'offline', 'synthetic', 'snapshot'])

function parseArgs(argv: string[]): { json: boolean; help: boolean; command: string | null; bag: FlagBag } {
  const positionals: string[] = []
  const values = new Map<string, string>()
  const booleans = new Set<string>()
  let json = false
  let help = false
  let i = 0
  while (i < argv.length) {
    const tok = argv[i]
    if (tok === '--') {
      positionals.push(...argv.slice(i + 1))
      break
    }
    if (!tok.startsWith('--')) {
      positionals.push(tok)
      i++
      continue
    }
    const body = tok.slice(2)
    const eq = body.indexOf('=')
    const name = eq >= 0 ? body.slice(0, eq) : body
    const inline = eq >= 0 ? body.slice(eq + 1) : undefined
    if (name === 'help') help = true
    if (name === 'json') json = inline === undefined ? true : inline === 'true'
    if (BOOLEAN_ONLY.has(name)) {
      if (inline === undefined || inline === 'true') booleans.add(name)
      else if (inline !== 'false') values.set(name, inline)
    } else if (inline !== undefined) {
      values.set(name, inline)
    } else {
      const next = argv[i + 1]
      if (next !== undefined && !next.startsWith('--')) {
        values.set(name, next)
        i++
      } else {
        booleans.add(name)
      }
    }
    i++
  }
  const command = positionals.shift() ?? null
  return { json, help, command, bag: { positionals, values, booleans } }
}

export function defaultStateDir(): string {
  return path.join(os.homedir(), '.t3-orchestration', 'state')
}

/** Owner Ed25519 keypair, generated once in <state-dir>/keys/. The private key never leaves disk here and is never echoed. */
export function loadOrCreateKeyPair(stateDir: string): { privateKeyPem: string; publicKeyPem: string; keyId: string } {
  const keysDir = path.join(stateDir, 'keys')
  assertSafePathNoSymlinks(keysDir)
  fs.mkdirSync(keysDir, { recursive: true })
  const privFile = path.join(keysDir, 'owner_ed25519.pem')
  const pubFile = path.join(keysDir, 'owner_ed25519.pub.pem')
  const hasPriv = fs.existsSync(privFile), hasPub = fs.existsSync(pubFile)
  if (hasPriv !== hasPub) throw new Error('partial owner keypair; refusing to regenerate')
  if (hasPriv && hasPub) {
    const privateKeyPem = readOwnerPrivateKeySafe(privFile, stateDir)
    const publicKeyPem = readOwnerPublicKeySafe(pubFile, stateDir)
    const probe = randomBytes(32)
    if (!verify(null, probe, createPublicKey(publicKeyPem), sign(null, probe, createPrivateKey(privateKeyPem)))) throw new Error('owner keypair mismatch')
    return { privateKeyPem, publicKeyPem, keyId: keyIdOf(publicKeyPem) }
  }
  const pair = createApprovalKeyPair()
  assertSafePathNoSymlinks(keysDir)
  fs.writeFileSync(privFile, pair.privateKeyPem, { mode: 0o600, flag: 'wx' })
  try { assertSafePathNoSymlinks(keysDir); fs.writeFileSync(pubFile, pair.publicKeyPem, { mode: 0o600, flag: 'wx' }) } catch (e) { fs.rmSync(privFile, { force: true }); throw e }
  if (process.platform === 'win32' && process.env.USERNAME) execFileSync('icacls', [keysDir, '/inheritance:r', '/grant:r', `${process.env.USERNAME}:(OI)(CI)F`], { windowsHide: true })
  return pair
}

function assertStateOutsideGit(stateDir: string): void {
  let p = path.resolve(stateDir)
  while (true) {
    if (fs.existsSync(path.join(p, '.git'))) throw new Error('state directory must be outside a Git checkout (use --allow-state-in-repo only for tests)')
    const parent = path.dirname(p); if (parent === p) return; p = parent
  }
}

/** --state-dir wins; otherwise --profile <dir> implies <dir>/state; otherwise the default profile state. */
function stateDirFor(ctx: CliContext): string {
  if (ctx.has('state-dir')) return path.resolve(ctx.value('state-dir'))
  // A Flow profile may keep a migrated v1 state outside <profile>/state (setup --update --state-dir).
  const root = ctx.has('profile') ? path.resolve(ctx.value('profile')) : process.env.T3_FLOW_PROFILE ? path.resolve(process.env.T3_FLOW_PROFILE) : null
  const profileFile = path.join(root ?? path.dirname(defaultStateDir()), 'profile.json')
  try { const p = JSON.parse(fs.readFileSync(profileFile, 'utf8')); if (p?.kind === 't3-flow-profile' && typeof p.paths?.stateDir === 'string' && path.isAbsolute(p.paths.stateDir)) return p.paths.stateDir } catch { /* no profile */ }
  return root ? path.join(root, 'state') : defaultStateDir()
}

function openJournal(ctx: CliContext, signing = false): JournalHandles {
  const stateDir = stateDirFor(ctx)
  if (!ctx.flag('allow-state-in-repo')) assertStateOutsideGit(stateDir)
  const pubFile = path.join(stateDir, 'keys', 'owner_ed25519.pub.pem')
  const privFile = path.join(stateDir, 'keys', 'owner_ed25519.pem')
  const hasPub = fs.existsSync(pubFile), hasPriv = fs.existsSync(privFile)
  if (!signing && !hasPub && hasPriv) throw new CliCommandError('INVALID_KEY', 'owner public key missing')
  let pair: { publicKeyPem: string; privateKeyPem: string; keyId: string }
  try {
    if (signing) pair = loadOrCreateKeyPair(stateDir)
    else if (hasPub) { const publicKeyPem = readOwnerPublicKeySafe(pubFile, stateDir); pair = { publicKeyPem, privateKeyPem: '', keyId: keyIdOf(publicKeyPem) } }
    else { const temporary = createApprovalKeyPair(); pair = { publicKeyPem: temporary.publicKeyPem, privateKeyPem: '', keyId: '' } }
  } catch { throw new CliCommandError('INVALID_KEY', 'owner key is invalid or unsafe') }
  const dbPath = path.join(stateDir, 'executor.sqlite')
  const workRoot = path.join(stateDir, 'work')
  const witnessPath = path.join(stateDir, 'witness.json')
  const exec = new TrustedExecutor({ dbPath, publicKeyPem: pair.publicKeyPem, workRoot, witnessPath })
  return { stateDir, dbPath, workRoot, witnessPath, publicKeyPem: pair.publicKeyPem, privateKeyPem: pair.privateKeyPem, keyId: pair.keyId, exec }
}

type CommandFn = (ctx: CliContext) => Promise<number>
const COMMANDS = new Map<string, CommandFn>([
  ['fix', fix],
  ['approve', approve],
  ['revoke', revoke],
  ['status', status],
  ['ingest', ingest],
  ['coordinate', coordinate],
  ['reconcile', reconcile],
  ['calibrate', calibrate],
  ['install', install],
  ['setup', setup],
  ['doctor', doctor],
  ['configure', configure],
  ['models', models],
  ['projects', projects],
  ['demo', demo],
  ['start', start],
  ['telemetry', telemetry],
  ['claims', claims],
  ['isolation', isolation],
  ['dashboard', dashboard],
])

const HELP = `t3-orchestration — T3 Multi-Agent Workflow (Flow) owner CLI

Start here (Node.js 24+, Git; T3 Code 0.1.16 only for --via t3):
  node cli/main.ts demo                 Synthetic CSV tutorial in an isolated temporary profile
  node cli/main.ts setup                Interactive 8-step setup (method: manual | agent | tutorial; mode: solo | team)
  node cli/main.ts setup --update       Install or update Flow; v1 state becomes Solo, Team stays Team
  node cli/main.ts doctor               Environment readiness with fixes and retry commands
  node cli/main.ts start --project <id> --issue <card.json> --score impact=3,urgency=2,confidence=2,effort=1
  node cli/main.ts status               Readiness, runs, owner actions, journal and executor state

Usage:
  node cli/main.ts [--json] <command> [flags]
  node cli/main.ts --help

Global flags:
  --help              Show this help and exit
  --json              Emit a single machine-readable JSON object on stdout (no secrets)
  --profile <dir>     Flow profile root (default ~/.t3-orchestration, env T3_FLOW_PROFILE); state is <dir>/state

Flow commands (v1.1):
  setup [--method manual|agent|tutorial] [--mode solo|team] [--repo <path>] [--sha <commit>] [--project <id>]
        [--allowed-paths a,b] [--blocked-paths a,b] [--snapshot-paths a,b] [--tests suite,..] [--model role=model:family]
        [--max-calls N] [--max-duration-ms N] [--max-concurrency N] [--approval-ttl-sec N] [--max-cost-usd N]
        [--accept-team-rules] [--answers <file.json>] [--t3-executable <path>] [--yes] [--replace] [--skip-demo]
        [--model-fallback role=model:family] [--model-escalation role=model:family]
        [--escalation-mode role=manual|auto] [--escalation-triggers role=trigger[+trigger...]]
    Setup and update verify an unsigned demo in a temporary profile unless you pass --skip-demo.
    --answers without --yes only prints the summary (exit 3). An answers file never confirms,
    accepts team rules or chooses the T3 launcher: those stay flags typed by the owner. It also cannot
    enable test execution (syntheticFixture), choose trusted reviewer models or replace an existing
    test suite; the summary lists every project and suite the save would change.
    8 steps: environment, method, project+mode+isolated T3 profile, repository+SHA, permissions+tests,
    models+independent review, limits, summary → confirm → save → self-check. Cancel writes nothing (exit 3).
  setup --update [--state-dir <v1 state>] [--t3-workflows-dir <v1 install>] [--t3-base-dir <dir>]
                 [--no-active-t3-runs] [--expect-manifest <sha256>] [--dev] [--skip-demo]
    Installs the pinned Flow version (integrity checked against flow-manifest.json in a release),
    keeps keys, journals, policies and project modes; with active runs — or when T3 cannot be
    asked about its runs — the update is staged until rerun (--no-active-t3-runs: owner confirms none).
  doctor [--project <id>] [--require-t3] [--offline]
  configure --project <id> [setup flags] [--mode solo] [--independent-review on|off] [--distinct-family on|off] [--yes]
  configure --add-suite <suite.json> --yes | --apply | --rollback --yes | --apply-pending [--yes]
    Use --yes --defer to stage blocked configuration or project changes. Review with configure --apply-pending.
    If T3 is unreachable, use --no-active-t3-runs only after confirming no T3 runs are active.
  models [--project <id>] | models --add <model,..> --yes | --remove <model,..> --yes
  projects [list] | projects add ... | projects remove --project <id> --yes
  projects accept-rules --project <id> [--sha <commit>] --yes      Pin .orchestration/team.json from a commit
  demo [--mode solo|team] [--profile <dir>]
  start --project <id> (--issue <card.json> | --tutorial) [--score ...] [--via local|t3]
  start --project <id> --claim-issue <n> --score ... [--via local]   Work on your claimed GitHub issue (see claims)
  start --resume <runId> | start --decide <runId> --choice proceed_local_approval|research_note_only|defer|reject
  start --tutorial [--auto-fix | --patch <file>]   Local triage and prepare a revision for owner review
  fix --run-id <local-id> (--auto-fix | --patch <file> | --apply --approval-id <id> --nonce <nonce>)
  start --close <runId> [--force]      End a run that no longer runs (T3 runs: from T3's terminal state)
  status [--run <id>] [--runs N] [--server-env]

Observability (v1.2, Team only; Solo sends nothing):
  dashboard [--mode solo|team] [--profile PATH] [--project ID] [--journal PATH] [--receiver-url URL]
            [--token-file PATH] [--viewer-token-file PATH] [--host 127.0.0.1] [--port N] [--snapshot]
    Team uses the receiver API and requires a separate --viewer-token-file for browser access.
    Solo reads runs.sqlite on localhost only and sends no network traffic.
  telemetry [status] | telemetry contract [--project <id>]
  telemetry enable --project <id> --endpoint <url> --token-file <f> --recipient <name> --accept-data-contract --yes
  telemetry disable --project <id> --yes | telemetry flush [--project <id>] | telemetry test --project <id>
  telemetry watch --project <id>   Foreground worker for unattended retries until SIGINT/SIGTERM
  node server/telemetry-receiver.ts --db <file> --tokens <file.json> [--port N]   Local test receiver (127.0.0.1)

Collaboration (v1.3; GitHub is read-only, no assign/comment/push/PR/merge/deploy):
  claims configure --project <id> --claims-url <url> --token-file <file> --actor <name>
        [--host <host> --repo-id owner/name] [--repo-path owner/name] [--github-url <url>] [--github-token-file <file>] [--yes]
  claims claim --project <id> --issue <n> [--run-id <id>]
  claims status|renew|release|cancel|recover --project <id> --issue <n>
  claims keep-alive --project <id> --issue <n> [--max-duration-ms <ms>]
  claims transfer --project <id> --issue <n> --to <actor> --to-alias <alias> --yes
  claims ci-verify --repo <path> --sha <sha> --trusted-policy <file> --report <file>
  node server/claims-server.ts --db <file> --projects <file.json> [--port N] [--lease-ms N]   Local claims registry (127.0.0.1)

OS Isolation (Linux bubblewrap / Windows AppContainer):
  isolation [status]                    Check OS isolation availability (Linux bubblewrap / Windows AppContainer; prepares local launcher cache on Windows)
  isolation probe                       Prove isolation with a disposable work directory

Owner commands (v1, unchanged):
  approve [--patch <file>] [--proposal <file> | --digest <sha256> --unsafe-raw-digest] [--run-id <id>] [--nonce <value>]
          [--action <name>] [--ttl-sec <sec>] [--owner <subject>] [--state-dir <dir>]
    Owner signs an approval claim (Ed25519 keypair generated in <state-dir>/keys and
    never echoed) and records it in the trusted SQLite journal. With --proposal the
    canonical digest is computed from the proposal revision; otherwise --digest is required.

  revoke --approval-id <id> [--reason <text>] [--actor <name>] [--state-dir <dir>]
    Records a revocation in the journal (BEGIN IMMEDIATE).

  status [--state-dir <dir>] [--json]
    Inspects the journal: approvals, revocations, intents, project locks, receipts,
    reconciliations, audit-chain verification and the writes_frozen flag.

  coordinate --project <id> --op <action> [--input <json>] [--worktree <path>] --profile <dir> --json
    Actions include evidence-collect and evidence-watch.
  ingest --input <issues.json> | --manual-title <text> [--manual-body <text>]
         [--manual-uuid <uuid>] [--project <name>] [--state-dir <dir>]
         [--host <host>] [--repo-id <id>] [--threshold <0..1>]
    Ingests, dedupes, scores, resolves dependencies and routes; persists normalized
    snapshots + cursor in <state-dir>/queues/<sha256(project)>.json. Duplicate pairs are advisory only —
    distinct identities are never auto-merged.

  reconcile --intent-id <id> [--writer-stopped] [--workspace-revoked] [--actor <name>]
            [--fence-hash <hash> | --evidence-hash <hash>] [--fenced-by <name>] [--stopped-at <time>]
            [--state-dir <dir>] [--target-repo <path>]
    Fenced reconciliation of an interrupted intent (refuses without the proof flags).
  reconcile --backup <dest-file> [--state-dir <dir>]
    Backs up the journal (SQLite backup API) and reports its checkpoint sequence.
  reconcile --encrypted-backup <file> --backup-key-file <file> [--generate-backup-key] [--witness-out <file>]
  reconcile --restore-encrypted <file> --restore-dir <dir> --backup-key-file <file> --witness-file <file>
  reconcile --restore-check <backup-file> --restore-dir <dir> [--witness-file <file>] [--witness-seq <n> --witness-hash <hash> --witness-state-hash <hash>]
    Restores a snapshot into a separate dir and reports rollbackDetected / writesFrozen.

  calibrate [--pairs <labeled-pairs.json>] [--cards <labeled-cards.json>]
    Dedup threshold calibration on 20 train / 10 test labeled pairs (needs >= 30),
    plus top-5 owner-ranking agreement on 20 scored cards.

  install --t3-workflows-dir <dir> [--check-config <triage.ts>] [--settings-path <file>] [--defer] [--rollback]
          [--t3-base-dir <dir>] [--no-active-t3-runs]
    Validates triage.ts, installs versioned loader shims for workflows/triage.ts,
    workflows/fix.ts and workflows/lib/ into <dir>/workflows. NEVER edits the user's
    global settings.json; prints manual Labs-verification instructions.

Exit codes: 0 ok · 1 failed check or error · 2 usage · 3 canceled by the owner.
See README.md and docs/FIRST_RUN.md.
`

const stdoutWrite = process.stdout.write.bind(process.stdout)
const stderrWrite = process.stderr.write.bind(process.stderr)
process.stdout.write = ((chunk: string | Uint8Array, ...args: unknown[]) => stdoutWrite(String(chunk), ...(args as []))) as typeof process.stdout.write
process.stderr.write = ((chunk: string | Uint8Array, ...args: unknown[]) => stderrWrite(redactSecrets(String(chunk)), ...(args as []))) as typeof process.stderr.write

async function main(argv: string[]): Promise<number> {
  const parsed = parseArgs(argv)
  if (parsed.help || parsed.command === 'help') {
    process.stdout.write(HELP)
    return 0
  }
  const command = parsed.command
  if (!command) {
    process.stderr.write('missing command; use --help\n')
    return 2
  }
  const fn = COMMANDS.get(command)
  if (!fn) {
    const msg = `unknown command: ${command}`
    if (parsed.json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command, code: 'UNKNOWN_COMMAND', error: msg })) + '\n')
    else process.stderr.write(msg + '\n')
    return 2
  }
  const json = parsed.json
  const ctx: CliContext = {
    command,
    args: parsed.bag,
    json,
    repoRoot: path.resolve(import.meta.dirname, '..'),
    value: (name, o) => {
      const v = parsed.bag.values.get(name)
      if (v !== undefined) return v
      if (o?.def !== undefined) return o.def
      if (o?.required) throw new CliUsageError(`missing required flag --${name}`)
      return ''
    },
    flag: (name: string) => parsed.bag.booleans.has(name),
    has: (name: string) => parsed.bag.values.has(name) || parsed.bag.booleans.has(name),
    report: (data, human) => {
      const out = human !== undefined && !json ? human(data) : JSON.stringify(redactStructured({ ok: true, command, ...data }))
      process.stdout.write((json ? out : redactSecrets(out)) + '\n')
      return 0
    },
    error: (code, message, extra) => {
      if (json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command, code, error: message, ...(extra ?? {}) })) + '\n')
      else process.stderr.write(`Error [${code}]: ${message}\n`)
      return 1
    },
    openJournal: (signing) => openJournal(ctx, signing),
    stateDir: () => stateDirFor(ctx),
  }
  try {
    try { return await fn(ctx) }
    finally {
      if (command === 'start' || command === 'coordinate') await autoDelivery(ctx)
    }
  } catch (e) {
    if (e instanceof CliUsageError) {
      if (json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command, code: 'USAGE', error: e.message })) + '\n')
      else process.stderr.write(`Usage error: ${e.message}\n`)
      return 2
    }
    if (e instanceof CliCommandError) {
      if (json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command, code: e.code, error: e.message, ...e.extra })) + '\n')
      else process.stderr.write(`Error [${e.code}]: ${e.message}\n`)
      return 1
    }
    if (e instanceof JournalDivergedError) {
      const fix = 'Stop and investigate: the run journal (state/journal/runs.sqlite) no longer contains the head recorded in journal/head.json. Restore both from the same backup; status shows the audit chain.'
      if (json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command, code: e.code, error: e.message, fix })) + '\n')
      else process.stderr.write(`Error [${e.code}]: ${e.message}\nFix: ${fix}\n`)
      return 1
    }
    const msg = e instanceof Error ? e.message : String(e)
    if (json) process.stdout.write(JSON.stringify(redactStructured({ ok: false, command, code: 'INTERNAL', error: msg })) + '\n')
    else process.stderr.write(msg + '\n')
    return 1
  }
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code },
  (e) => { process.stderr.write(`fatal: ${e instanceof Error ? e.message : String(e)}\n`); process.exitCode = 1 },
)
