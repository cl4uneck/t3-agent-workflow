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
import { TrustedExecutor, readOwnerPublicKeySafe, readOwnerPrivateKeySafe, assertSafePathNoSymlinks } from '../engine/executor.ts'
import { approve } from './approve.ts'
import { revoke } from './revoke.ts'
import { status } from './status.ts'
import { ingest } from './ingest.ts'
import { reconcile } from './reconcile.ts'
import { calibrate } from './calibrate.ts'
import { install } from './install.ts'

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

export class CliUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'CliUsageError'
  }
}

export class CliCommandError extends Error {
  readonly code: string
  readonly extra: Record<string, unknown>
  constructor(code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message)
    this.name = 'CliCommandError'
    this.code = code
    this.extra = extra
  }
}

/** Flags that are booleans even when `--flag value` syntax would otherwise apply. */
const BOOLEAN_ONLY = new Set(['json', 'help', 'writer-stopped', 'workspace-revoked', 'allow-state-in-repo', 'unsafe-raw-digest', 'supersede-same-revision'])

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

function openJournal(ctx: CliContext, signing = false): JournalHandles {
  const stateDir = path.resolve(ctx.value('state-dir', { def: defaultStateDir() }))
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
  ['approve', approve],
  ['revoke', revoke],
  ['status', status],
  ['ingest', ingest],
  ['reconcile', reconcile],
  ['calibrate', calibrate],
  ['install', install],
])

const HELP = `t3-orchestration — Owner Trusted Local CLI

Usage:
  node cli/main.ts [--json] <command> [flags]
  node cli/main.ts --help

Global flags:
  --help              Show this help and exit
  --json              Emit a single machine-readable JSON object on stdout

Commands and flags:
  approve [--proposal <file> | --digest <sha256> --unsafe-raw-digest] [--run-id <id>] [--nonce <value>]
          [--action <name>] [--ttl-sec <sec>] [--owner <subject>] [--state-dir <dir>]
    Owner signs an approval claim (Ed25519 keypair generated in <state-dir>/keys and
    never echoed) and records it in the trusted SQLite journal. With --proposal the
    canonical digest is computed from the proposal revision; otherwise --digest is required.

  revoke --approval-id <id> [--reason <text>] [--actor <name>] [--state-dir <dir>]
    Records a revocation in the journal (BEGIN IMMEDIATE).

  status [--state-dir <dir>] [--json]
    Inspects the journal: approvals, revocations, intents, project locks, receipts,
    reconciliations, audit-chain verification and the writes_frozen flag.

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
    Backs up the journal using SQLite VACUUM INTO and reports its checkpoint sequence.
  reconcile --restore-check <backup-file> --restore-dir <dir> [--witness-file <file>] [--witness-seq <n> --witness-hash <hash> --witness-state-hash <hash>]
    Restores a snapshot into a separate dir and reports rollbackDetected / writesFrozen.

  calibrate [--pairs <labeled-pairs.json>] [--cards <labeled-cards.json>]
    Dedup threshold calibration on 20 train / 10 test labeled pairs (needs >= 30),
    plus top-5 owner-ranking agreement on 20 scored cards.

  install --t3-workflows-dir <dir> [--check-config <triage.ts>] [--settings-path <file>]
    Validates triage.ts, installs versioned loader shims for workflows/triage.ts,
    workflows/fix.ts and workflows/lib/ into <dir>/workflows. NEVER edits the user's
    global settings.json; prints manual Labs-verification instructions.

See docs/FIRST_RUN.md for the owner approval walkthrough.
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
    stateDir: () => path.resolve(ctx.value('state-dir', { def: defaultStateDir() })),
  }
  try {
    return await fn(ctx)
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
