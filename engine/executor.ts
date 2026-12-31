// M4 Part 2 / M5.1-M5.2: Trusted local SQLite executor.
// Reserve -> Start -> detached apply -> independent diff re-check -> receipt, with crash-safe journal.
// Erasable TypeScript only, node built-ins only. No SQLite transaction spans awaits or tests.
// Short finalization and receipt transactions include synchronous Git checks to close TOCTOU gaps.
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomUUID, sign, verify, createPrivateKey, createPublicKey } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { canonicalJson, computeProposalDigest, sha256Hex } from './canonical.ts';
import { parsePatchBinding, verifyPatchMatchesBinding } from './patch-binding.ts';
import type { ProposalRevision } from './types.ts';
import { keyIdOf, verifyApprovalClaim } from './approval.ts';
import type { ApprovalExpectation, SignedApprovalClaim } from './approval.ts';
import { buildAuditEntry, verifyAuditChain, GENESIS_HASH } from './audit.ts';
import type { AuditEntry } from './audit.ts';
import { assertSafeRealPath, pathComponents, validateTreePaths, validateUnifiedPatch } from './paths-guard.ts';
import { runIsolated } from '../isolation/sandbox.ts';
import { windowsTestReporter } from '../isolation/windows.ts';
import type { PathPolicy } from './paths-guard.ts';
import { buildScrubbedEnv } from './sanitize.ts';
import { readExecutorWitness, runWitnessPath, writeExecutorWitness } from './run-journal.ts';

export const DEFAULT_WITNESS_FILENAME = 'witness.json';
export const DEFAULT_OWNER_KEY_FILES = { priv: 'owner_ed25519.pem', pub: 'owner_ed25519.pub.pem' } as const;

export type FaultStage = 'before_reserve' | 'after_reserve' | 'after_start' | 'after_write' | 'before_receipt';
export type IntentStatus = 'reserved' | 'started' | 'written' | 'unknown' | 'done' | 'absent' | 'canceled';
export type FaultHook = (stage: FaultStage) => void;

/** Thrown by test fault hooks to emulate a hard process kill: the executor leaves the journal exactly as is. */
export class SimulatedCrash extends Error {
  constructor(message = 'simulated crash') { super(message); this.name = 'SimulatedCrash'; }
}

export type TestSuitePolicy = {
  /** Executable; the literal 'node' is replaced by process.execPath. */
  command: string;
  args: string[];
  /** Additional trusted harness files, relative to the repository. */
  runnerFiles?: string[];
  /** Repo-relative test script. */
  entrypoint: string;
  timeoutMs: number;
  maxOutputBytes: number;
  /** Top-level test names that must be reported as passed for the run to count as complete. */
  requiredTests?: string[];
};

export type ExecutorOptions = {
  dbPath: string;
  /** Trusted owner public key (never taken from requests). */
  publicKeyPem: string;
  /** Directory under which fresh detached candidate workspaces are created. */
  workRoot: string;
  journalMode?: 'DELETE' | 'WAL';
  /** SQLite lock wait in milliseconds (default 8000, minimum 201). */
  sqliteBusyTimeoutMs?: number;
  /** Step D HEAD check budget (default 3000 ms). sqliteBusyTimeoutMs - receiptGitTimeoutMs must be >= 200. */
  receiptGitTimeoutMs?: number;
  /** Trusted synchronous HEAD reader for tests. Must honor the supplied deadline itself. */
  receiptGitCheck?: (targetRepo: string, timeoutMs: number) => string;
  /** External file holding the highest checkpoint ever observed (anti-rollback witness). */
  witnessPath?: string;
  testSuites?: Record<string, TestSuitePolicy>;
  /** Reloaded from trusted server state, never supplied by a workflow request. */
  currentPolicyDigest?: (req: Pick<ApplyRequest, 'proposal' | 'action'>, signedTtlSec: number) => string | null;
  /** Trusted time source, injectable for deterministic testing. */
  clock?: () => number;
};

export type ApplyRequest = {
  projectId: string;
  runId: string;
  digest: string;
  nonce: string;
  action: string;
  revisionId: string;
  targetRepo: string;
  baseSha: string;
  patch: string;
  policy: PathPolicy;
  /** Required: approvals issued under the legacy digest-only API cannot authorize an apply. */
  proposal: ProposalRevision;
  sourceId?: string;
  sourceRevision?: number;
  nowMs?: number;
  actor?: string;
};

export type Receipt = {
  receiptId: string;
  intentId: string;
  digest: string;
  action: string;
  generation: 1;
  patchHash: string;
  baseSha: string;
  candidateSha: string;
  diffHash: string;
  treeSha: string;
  diffSha256: string;
  workspaceId: string;
  workspacePath: string;
  createdAt: number;
};

export type ApplyFailureCode =
  | 'INVALID_SOURCE_BINDING' | 'NON_WRITE_ACTION' | 'PROPOSAL_EXPIRED' | 'WRITES_FROZEN' | 'APPROVAL_NOT_FOUND' | 'APPROVAL_REJECTED' | 'APPROVAL_REVOKED' | 'BASE_CHANGED' | 'PATCH_REJECTED'
  | 'PROJECT_LOCKED' | 'RECONCILIATION_REQUIRED' | 'UNKNOWN_OUTCOME' | 'ABORTED_BEFORE_RESERVE' | 'REVOKED_AFTER_START'
  | 'INVALID_PATCH_BINDING' | 'PATCH_BINDING_MISMATCH' | 'RECEIPT_CONFLICT';
export type ApplyResult =
  | { ok: true; replayed: boolean; receipt: Receipt }
  | { ok: false; code: ApplyFailureCode; detail?: string; intentId?: string };

export type FenceClaim = { schemaVersion: 1; intentId: string; projectId: string; workspaceId: string; writerStopped: true; workspaceAccessRevoked: true; fenceEvidenceHash: string; fencedBy: string; stoppedAt: number };
export type FenceProof = FenceClaim & { signature: string };
export function signFencingProof(claim: FenceClaim, privateKeyPem: string): FenceProof {
  if (createPrivateKey(privateKeyPem).asymmetricKeyType !== 'ed25519') throw new TypeError('Ed25519 private key required');
  return { ...claim, signature: sign(null, Buffer.from(canonicalJson(claim)), privateKeyPem).toString('base64') };
}
export function verifyFencingProof(proof: FenceProof, publicKeyPem: string, expected: { intentId: string; projectId: string; workspaceId: string; createdAt: number }, nowMs: number): boolean {
  return authenticFence(proof, publicKeyPem, expected.intentId) && boundFence(proof, expected, nowMs);
}

function boundFence(proof: FenceProof, expected: { projectId: string; workspaceId: string; createdAt: number }, nowMs: number): boolean {
  return Number.isFinite(nowMs) && Number.isFinite(expected.createdAt) && proof.projectId === expected.projectId &&
    proof.workspaceId === expected.workspaceId && proof.stoppedAt >= expected.createdAt && proof.stoppedAt <= nowMs + 60000;
}

function authenticFence(proof: FenceProof, publicKeyPem: string, intentId: string): boolean {
  try {
    const { signature, ...claim } = proof;
    if (claim.schemaVersion !== 1 || claim.intentId !== intentId ||
        [claim.intentId, claim.projectId, claim.workspaceId, claim.fencedBy].some(s => typeof s !== 'string' || !s.trim()) ||
        claim.writerStopped !== true || claim.workspaceAccessRevoked !== true ||
        typeof claim.fenceEvidenceHash !== 'string' || !/^[0-9a-f]{64}$/i.test(claim.fenceEvidenceHash) ||
        /^0+$/.test(claim.fenceEvidenceHash) || !Number.isFinite(claim.stoppedAt) || claim.stoppedAt <= 0 ||
        typeof signature !== 'string') return false;
    if (createPublicKey(publicKeyPem).asymmetricKeyType !== 'ed25519' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
    const bytes = Buffer.from(signature, 'base64');
    return bytes.toString('base64') === signature && verify(null, Buffer.from(canonicalJson(claim)), publicKeyPem, bytes);
  } catch { return false; }
}
export type ReconcileResult =
  | { ok: true; outcome: 'absent' | 'done' | 'unresolved'; receipt?: Receipt; detail?: string }
  | { ok: false; code: 'FENCE_REQUIRED' | 'INTENT_NOT_FOUND' | 'ALREADY_FINAL' | 'WRITES_FROZEN' };

export type IntentRow = {
  intent_id: string; project_id: string; run_id: string; digest: string; action: string; approval_id: string;
  base_sha: string; patch_hash: string; patch: string; target_repo: string; revision_id: string; workspace_path: string;
  status: IntentStatus; candidate_sha: string | null; diff_hash: string | null;
  created_at: number; started_at: number | null; finished_at: number | null;
};

export type TestReport = {
  suiteId: string; candidateSha: string; patchHash: string; generation: 1; exitCode: number | null; complete: boolean; invalid: boolean;
  total: number; passed: number; failed: number; skipped: number; failedTests: string[]; executedTests: string[];
  runnerToolSha256: string; outputHash: string; timedOut: boolean; truncated: boolean;
};

export type RestoreResult = {
  dbPath: string; integrity: string; checkpointSeq: number; witnessSeq?: number; witnessComplete: boolean; witnessMismatch: boolean;
  rollbackDetected: boolean; writesFrozen: boolean; auditChainOk: boolean;
};

const SCHEMA = `
CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, digest TEXT NOT NULL, nonce TEXT NOT NULL, action TEXT NOT NULL,
  claim_json TEXT NOT NULL, signature TEXT NOT NULL, key_id TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL, UNIQUE (run_id, digest, nonce, action));
CREATE TABLE IF NOT EXISTS source_revisions (
  project_id TEXT NOT NULL, source_id TEXT NOT NULL, latest_digest TEXT NOT NULL, latest_approval_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL, latest_revision INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (project_id, source_id));
CREATE TABLE IF NOT EXISTS approval_context (
  approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id), project_id TEXT, source_id TEXT, proposal_expires_at INTEGER, source_revision INTEGER NOT NULL DEFAULT 1, policy_digest TEXT);
CREATE TABLE IF NOT EXISTS revocations (
  approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id), reason TEXT NOT NULL, actor TEXT NOT NULL, revoked_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS intents (
  intent_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, run_id TEXT NOT NULL, digest TEXT NOT NULL, action TEXT NOT NULL,
  approval_id TEXT NOT NULL REFERENCES approvals(approval_id), base_sha TEXT NOT NULL, patch_hash TEXT NOT NULL, patch TEXT NOT NULL,
  target_repo TEXT NOT NULL, revision_id TEXT NOT NULL, workspace_path TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('reserved','started','written','unknown','done','absent','canceled')),
  candidate_sha TEXT, diff_hash TEXT, created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER,
  UNIQUE (digest, action));
CREATE TABLE IF NOT EXISTS project_locks (
  project_id TEXT PRIMARY KEY, intent_id TEXT NOT NULL UNIQUE REFERENCES intents(intent_id), acquired_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS receipts (
  receipt_id TEXT PRIMARY KEY, intent_id TEXT NOT NULL UNIQUE REFERENCES intents(intent_id), digest TEXT NOT NULL, action TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK (generation = 1), patch_hash TEXT NOT NULL, base_sha TEXT NOT NULL, candidate_sha TEXT NOT NULL,
  diff_hash TEXT NOT NULL, workspace_id TEXT NOT NULL, workspace_path TEXT NOT NULL, created_at INTEGER NOT NULL, tree_sha TEXT, diff_sha256 TEXT);
CREATE TABLE IF NOT EXISTS reconciliations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, intent_id TEXT NOT NULL REFERENCES intents(intent_id),
  outcome TEXT NOT NULL CHECK (outcome IN ('absent','done','unresolved')), actor TEXT NOT NULL, fence_json TEXT NOT NULL,
  detail_json TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, event TEXT NOT NULL, actor TEXT NOT NULL, payload TEXT NOT NULL,
  previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS journal_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT OR IGNORE INTO journal_meta (key, value) VALUES ('checkpoint_seq', '0'), ('writes_frozen', '0'), ('audit_head_hash', '${GENESIS_HASH}');
`;

const SHA_RE = /^[0-9a-f]{40}$/;
const ZERO_MODE = '000000';

type Row = Record<string, unknown>;
type JournalWitness = { checkpointSeq: number; auditHeadHash: string; stateCommitmentHash: string };
function readAuditEntries(db: DatabaseSync): AuditEntry[] {
    return (db.prepare('SELECT * FROM audit_log ORDER BY seq').all() as Row[]).map((r) => ({
      seq: Number(r.seq), ts: String(r.ts), event: String(r.event), actor: String(r.actor), payload: JSON.parse(String(r.payload)),
      previousHash: String(r.previous_hash), entryHash: String(r.entry_hash),
    }));
}

const COMMITTED_TABLES = ['approvals', 'source_revisions', 'approval_context', 'revocations', 'intents', 'project_locks', 'receipts', 'reconciliations'];
function stateCommitmentHash(db: DatabaseSync): string {
  const state: Record<string, unknown> = {};
  for (const table of COMMITTED_TABLES) state[table] = (db.prepare(`SELECT * FROM ${table}`).all() as Row[]).map(row => canonicalJson(row)).sort();
  state.writes_frozen = (db.prepare("SELECT value FROM journal_meta WHERE key = 'writes_frozen'").get() as Row | undefined)?.value ?? null;
  return sha256Hex(canonicalJson(state));
}

function pathKey(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function validSource(id: unknown, revision: unknown): boolean {
  return typeof id === 'string' && id.length > 0 && id.trim() === id && id.normalize('NFC') === id &&
    !/[\x00-\x1f\x7f]/.test(id) && Number.isSafeInteger(revision) && Number(revision) > 0;
}

type SourceBinding = { sourceId: string; sourceRevision: number };
function proposalSource(p?: ProposalRevision, explicit?: Partial<SourceBinding>): SourceBinding | undefined {
  const source = p?.source as SourceBinding | null;
  if (!source || typeof source !== 'object' || Array.isArray(source)) return;
  if (!Object.hasOwn(source, 'sourceId') || !Object.hasOwn(source, 'sourceRevision')) return;
  const { sourceId, sourceRevision } = source;
  if (!validSource(sourceId, sourceRevision) || (explicit?.sourceId !== undefined && explicit.sourceId !== sourceId) ||
      (explicit?.sourceRevision !== undefined && explicit.sourceRevision !== sourceRevision)) return;
  return { sourceId, sourceRevision: Number(sourceRevision) };
}

// Expand NTFS short names even when the destination and its parents do not exist yet.
function canonicalBackupPath(absolute: string): string {
  let ancestor = absolute;
  while (!tryStat(ancestor)) {
    const parent = path.dirname(ancestor);
    if (parent === ancestor) throw new Error('unsafe backup root');
    ancestor = parent;
  }
  return path.join(fs.realpathSync.native(ancestor), path.relative(ancestor, absolute));
}

function workingTreeSha(ws: string): string {
  // A fresh index has no cached stat data, assume-unchanged or skip-worktree flags.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'candidate-index-'));
  try {
    const tmpObjects = path.join(dir, 'objects');
    fs.mkdirSync(tmpObjects);
    const realObjectsDir = path.resolve(ws, gitSync(ws, ['rev-parse', '--git-path', 'objects']).trim());
    const env = {
      GIT_INDEX_FILE: path.join(dir, 'index'),
      GIT_OBJECT_DIRECTORY: tmpObjects,
      GIT_ALTERNATE_OBJECT_DIRECTORIES: realObjectsDir,
    };
    gitSync(ws, ['add', '-A', '--force'], env);
    return gitSync(ws, ['write-tree'], env).trim();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function gitEnv(): Record<string, string> {
  return {
    ...buildScrubbedEnv(process.env),
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '',
    GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1',
    GIT_PROTOCOL_FROM_USER: '0', GIT_ALLOW_PROTOCOL: 'file',
    GIT_AUTHOR_NAME: 'trusted-executor', GIT_AUTHOR_EMAIL: 'executor@local.invalid',
    GIT_COMMITTER_NAME: 'trusted-executor', GIT_COMMITTER_EMAIL: 'executor@local.invalid',
    GIT_AUTHOR_DATE: '2000-01-01T00:00:00Z', GIT_COMMITTER_DATE: '2000-01-01T00:00:00Z',
  };
}
const GIT_PREFIX = ['-c', 'core.quotepath=off', '-c', 'core.autocrlf=false', '-c', 'core.fsmonitor=false', '-c', 'commit.gpgsign=false', '--no-optional-locks'];

function binaryDiffHash(cwd: string, base: string, candidate: string): string {
  return sha256Hex(execFileSync('git', [...GIT_PREFIX, 'diff', '--binary', `${base}..${candidate}`],
    { cwd, env: gitEnv(), maxBuffer: 64 * 1024 * 1024, timeout: 60000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }));
}

function gitSync(cwd: string, args: string[], extraEnv: Record<string, string> = {}, timeoutMs = 60_000): string {
  return execFileSync('git', [...GIT_PREFIX, ...args], { cwd, env: { ...gitEnv(), ...extraEnv }, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: timeoutMs, killSignal: 'SIGKILL', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
}

type ProcResult = { code: number | null; stdout: string; stderr: string; timedOut: boolean; truncated: boolean };
function runProc(cmd: string, args: string[], o: { cwd: string; env: Record<string, string>; input?: string; timeoutMs?: number; maxBytes?: number }): Promise<ProcResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd: o.cwd, env: o.env, windowsHide: true, detached: process.platform !== 'win32', stdio: ['pipe', 'pipe', 'pipe'] });
    const max = o.maxBytes ?? 64 * 1024 * 1024;
    const out: Buffer[] = []; const err: Buffer[] = [];
    let size = 0; let timedOut = false; let truncated = false;
    const terminate = () => {
      if (!child.pid) return;
      try {
        if (process.platform === 'win32') execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore', timeout: 5000 });
        else process.kill(-child.pid, 'SIGKILL');
      } catch { child.kill('SIGKILL'); }
    };
    const take = (bucket: Buffer[]) => (b: Buffer) => {
      if (truncated || timedOut) return;
      const room = max - size;
      const piece = b.length > room ? b.subarray(0, room) : b;
      if (b.length > room) truncated = true;
      bucket.push(piece); size += piece.length;
      if (truncated) terminate();
    };
    child.stdout.on('data', take(out)); child.stderr.on('data', take(err));
    const timeout = o.timeoutMs ?? (cmd === 'git' ? 60000 : 0);
    const timer = timeout ? setTimeout(() => { timedOut = true; terminate(); }, timeout) : null;
    child.on('error', (e) => { if (timer) clearTimeout(timer); reject(e); });
    child.on('close', (code) => {
      if (timer) clearTimeout(timer);
      resolve({ code, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8'), timedOut, truncated });
    });
    child.stdin.on('error', () => {});
    child.stdin.end(o.input ?? '');
  });
}
async function git(cwd: string, args: string[], input?: string): Promise<string> {
  const r = await runProc('git', [...GIT_PREFIX, ...args], { cwd, env: gitEnv(), input });
  if (r.truncated || r.timedOut || r.code !== 0) throw new Error(`git ${args[0]} failed (${r.timedOut ? 'timeout' : r.truncated ? 'truncated' : r.code}): ${r.stderr.trim().slice(0, 400)}`);
  return r.stdout;
}

// Read raw blobs, avoiding checkout filters, archive attributes, ignored files
// and Git metadata. Never materialize links or submodules, even temporarily.
function exportCandidate(receipt: Receipt, dest: string): void {
  const cwd = receipt.workspacePath;
  const env = gitEnv();
  const tree = gitSync(cwd, ['rev-parse', receipt.candidateSha + '^{tree}'], env).trim();
  if (tree !== receipt.treeSha) throw new Error('candidate tree does not match receipt');
  const files = gitSync(cwd, ['ls-tree', '-rlz', tree], env).split('\0').filter(Boolean).map(line => {
    const m = /^(100644|100755) blob ([a-f0-9]{40}) +([0-9]+)\t(.+)$/.exec(line);
    if (!m || /[\\\uFFFD]/.test(m[4]) || /(^|\/)\.git(\/|$)/i.test(m[4])) throw new Error('unsafe candidate tree');
    return { name: m[4], id: m[2], size: Number(m[3]), mode: m[1] === '100755' ? 0o755 : 0o644 };
  });
  if (!validateTreePaths(pathComponents(files.map(f => f.name))).ok) throw new Error('unsafe candidate paths');
  fs.mkdirSync(dest);
  for (let start = 0; start < files.length;) {
    let end = start, bytes = 0;
    while (end < files.length && bytes < 8 * 1024 * 1024) bytes += files[end++].size + 64;
    const batch = files.slice(start, end);
    const data = execFileSync('git', [...GIT_PREFIX, 'cat-file', '--batch'], {
      cwd, env, windowsHide: true, timeout: 60000, maxBuffer: bytes, input: batch.map(f => f.id + '\n').join(''),
    });
    let offset = 0;
    for (const file of batch) {
      const header = file.id + ' blob ' + file.size + '\n';
      if (data.toString('ascii', offset, offset + header.length) !== header) throw new Error('invalid candidate blob');
      offset += header.length;
      if (data[offset + file.size] !== 10) throw new Error('incomplete candidate blob');
      const target = path.join(dest, file.name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, data.subarray(offset, offset + file.size), { flag: 'wx', mode: file.mode });
      offset += file.size + 1;
    }
    start = end;
  }
}

function repoFingerprint(repo: string): string {
  return sha256Hex(JSON.stringify({
    head: gitSync(repo, ['rev-parse', 'HEAD']).trim(),
    status: gitSync(repo, ['status', '--porcelain', '--ignored']),
    remotes: gitSync(repo, ['remote', '-v']),
    refs: gitSync(repo, ['for-each-ref']),
  }));
}

type RawEntry = { oldMode: string; newMode: string; status: string; path: string };
function parseRaw(z: string): RawEntry[] {
  const toks = z.split('\0');
  const out: RawEntry[] = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (!t.startsWith(':')) continue;
    const parts = t.slice(1).split(' ');
    out.push({ oldMode: parts[0], newMode: parts[1], status: parts[4], path: toks[++i] });
  }
  return out;
}

function tryStat(p: string): fs.Stats | null {
  try { return fs.lstatSync(p); } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw e;
  }
}

export function assertSafePathNoSymlinks(targetPath: string, stopAtDir?: string): void {
  const absolute = path.resolve(targetPath);
  if (stopAtDir !== undefined) {
    const rel = path.relative(stopAtDir, absolute);
    if (path.isAbsolute(rel) || rel === '..' || rel.startsWith('..' + path.sep)) throw new Error('unsafe path outside root');
  }
  let current = path.parse(absolute).root;
  for (const part of absolute.slice(current.length).split(path.sep)) {
    current = path.join(current, part);
    const st = tryStat(current);
    if (!st) break;
    if (st.isSymbolicLink() || (current !== absolute && !st.isDirectory()))
      throw new Error('unsafe path component (symlink or junction)');
  }
}

function readKeyFile(file: string, root?: string): string {
  assertSafePathNoSymlinks(file, root);
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.nlink !== 1) throw new Error('unsafe owner key file (hardlink or non-file)');
  const fd = fs.openSync(file, 'r');
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== st.dev || opened.ino !== st.ino)
      throw new Error('owner key changed during open');
    return fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
}

function assertPublicPem(pem: string): void {
  if (!pem.startsWith('-----BEGIN PUBLIC KEY-----') || !pem.trimEnd().endsWith('-----END PUBLIC KEY-----') ||
      pem.indexOf('-----BEGIN', 1) >= 0 || createPublicKey(pem).type !== 'public') throw new Error('invalid owner public key');
}

export function readOwnerPublicKeySafe(pubPath: string, rootDir?: string): string {
  const pem = readKeyFile(pubPath, rootDir);
  assertPublicPem(pem);
  return pem;
}

export function readOwnerPrivateKeySafe(privPath: string, rootDir?: string): string {
  const pem = readKeyFile(privPath, rootDir);
  if (!pem.startsWith('-----BEGIN PRIVATE KEY-----') || !pem.trimEnd().endsWith('-----END PRIVATE KEY-----') ||
      pem.indexOf('-----BEGIN', 1) >= 0 || createPrivateKey(pem).type !== 'private') throw new Error('invalid owner private key');
  return pem;
}

export class TrustedExecutor {
  readonly dbPath: string;
  readonly workRoot: string;
  private readonly db: DatabaseSync;
  private readonly publicKeyPem: string;
  private readonly keyId: string;
  readonly witnessPath: string;
  private readonly witnessTimeoutMs: number;
  private frozen = false;
  private readonly testSuites: Record<string, TestSuitePolicy>;
  private readonly currentPolicyDigest: ExecutorOptions['currentPolicyDigest'];
  private readonly clock: () => number;
  private readonly receiptGitTimeoutMs: number;
  private readonly receiptGitCheck: NonNullable<ExecutorOptions['receiptGitCheck']>;

  constructor(opts: ExecutorOptions) {
    const { sqliteBusyTimeoutMs = 8000, receiptGitTimeoutMs = 3000 } = opts;
    if (!Number.isInteger(sqliteBusyTimeoutMs) || sqliteBusyTimeoutMs < 201 || sqliteBusyTimeoutMs > 0x7fffffff)
      throw new RangeError('sqliteBusyTimeoutMs must be an integer between 201 and 2147483647');
    if (!Number.isInteger(receiptGitTimeoutMs) || receiptGitTimeoutMs <= 0 || sqliteBusyTimeoutMs - receiptGitTimeoutMs < 200)
      throw new RangeError('receiptGitTimeoutMs must be a positive integer at least 200 ms below sqliteBusyTimeoutMs');
    // Reserve 100 ms for verification, scheduling and COMMIT/ROLLBACK. Split
    // the remaining headroom across the two witness reservations in Step D.
    this.witnessTimeoutMs = Math.floor((sqliteBusyTimeoutMs - receiptGitTimeoutMs - 100) / 2);
    this.receiptGitTimeoutMs = receiptGitTimeoutMs;
    this.receiptGitCheck = opts.receiptGitCheck ?? ((repo, timeoutMs) => gitSync(repo, ['rev-parse', 'HEAD'], {}, timeoutMs));
    this.dbPath = path.resolve(opts.dbPath);
    this.workRoot = path.resolve(opts.workRoot);
    assertPublicPem(opts.publicKeyPem);
    this.publicKeyPem = opts.publicKeyPem;
    this.keyId = keyIdOf(opts.publicKeyPem);
    this.witnessPath = path.resolve(opts.witnessPath ?? path.join(path.dirname(opts.dbPath), DEFAULT_WITNESS_FILENAME));
    this.testSuites = structuredClone(opts.testSuites ?? {});
    this.currentPolicyDigest = opts.currentPolicyDigest;
    this.clock = opts.clock ?? (() => Date.now());
    fs.mkdirSync(path.dirname(opts.dbPath), { recursive: true });
    this.db = new DatabaseSync(opts.dbPath);
    this.db.exec('PRAGMA foreign_keys = ON');
    this.db.exec(`PRAGMA busy_timeout = ${sqliteBusyTimeoutMs}`);
    this.db.exec(`PRAGMA journal_mode = ${opts.journalMode === 'WAL' ? 'WAL' : 'DELETE'}`);
    this.db.exec('PRAGMA synchronous = FULL');
    this.db.exec(SCHEMA);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.verifyJournal();
      // Authenticate the old schema first. Never derive missing receipt hashes from a mutable workspace.
      let migrated = false;
      for (const [table, column, definition] of [
        ['receipts', 'tree_sha', 'TEXT'], ['receipts', 'diff_sha256', 'TEXT'],
        ['source_revisions', 'latest_revision', 'INTEGER NOT NULL DEFAULT 1'],
        ['approval_context', 'source_revision', 'INTEGER NOT NULL DEFAULT 1'],
        ['approval_context', 'policy_digest', 'TEXT'],
      ]) {
        if (this.db.prepare(`PRAGMA table_info(${table})`).all().some(r => r.name === column)) continue;
        this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
        migrated = true;
      }
      if (migrated) this.writeWitness(this.checkpointSeq());
      this.db.exec('COMMIT');
    } catch (err) {
      if (this.db.isTransaction) this.db.exec('ROLLBACK');
      if (isSqliteBusy(err)) { this.db.close(); throw err; }
      this.frozen = true; this.persistFreeze();
    }
  }

  close(): void { this.db.close(); }

  // ---------- low-level helpers ----------
  private persistFreeze(): void {
    try { this.db.exec("UPDATE journal_meta SET value = '1' WHERE key = 'writes_frozen'"); } catch { /* memory freeze still prevents writes */ }
  }
  private meta(key: string): string {
    const r = this.db.prepare('SELECT value FROM journal_meta WHERE key = ?').get(key) as Row | undefined;
    return r ? String(r.value) : '';
  }
  checkpointSeq(): number { return Number(this.meta('checkpoint_seq')); }
  writesFrozen(): boolean { return this.frozen || this.meta('writes_frozen') === '1'; }
  /** Read-only helper for inspection/tests. */
  query(sql: string, params: (string | number | null)[] = []): Row[] {
    if (!/^\s*select\b/i.test(sql)) throw new Error('query: select only');
    return this.db.prepare(sql).all(...params) as Row[];
  }

  /** Short BEGIN IMMEDIATE transaction. fn returns {write:false} to roll back without bumping the checkpoint. */
  private txn<T>(fn: (witness: JournalWitness) => { write: boolean; value: T }, opts: { allowFrozen?: boolean } = {}): T {
    this.db.exec('BEGIN IMMEDIATE');
    let seq = -1;
    let value: T;
    try {
      if (!opts.allowFrozen && this.writesFrozen()) throw new FrozenError();
      const witness = this.verifyJournal();
      const r = fn(witness);
      value = r.value;
      if (r.write) {
        this.db.prepare("UPDATE journal_meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'checkpoint_seq'").run();
        seq = this.checkpointSeq();
        this.writeWitness(seq);
        this.db.exec('COMMIT');
      } else this.db.exec('ROLLBACK');
    } catch (e) {
      try { this.db.exec('ROLLBACK'); } catch { /* already closed */ }
      if (this.frozen) this.persistFreeze();
      throw e;
    }
    return value;
  }

  private verifyJournalForRead(): void {
    // A SQLite read snapshot alone cannot pin the external witness against other writers.
    this.txn(() => ({ write: false, value: undefined }));
  }

  /** Caller holds BEGIN IMMEDIATE through the witness and commitment checks. */
  private verifyJournal(): JournalWitness {
    try {
      if (String((this.db.prepare('PRAGMA integrity_check').get() as Row).integrity_check) !== 'ok') throw new Error('integrity');
      const seq = this.checkpointSeq();
      if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('checkpoint');
      const entries = this.auditEntries();
      if (entries.length !== seq || !verifyAuditChain(entries, seq === 0 ? { allowEmpty: true } : undefined).ok) throw new Error('audit');
      const head = entries.length ? entries[entries.length - 1].entryHash : GENESIS_HASH;
      if (this.meta('audit_head_hash') !== head) throw new Error('audit head');
      const witness = readExecutorWitness(this.witnessPath, this.witnessTimeoutMs);
      if (!witness) {
        if (seq !== 0 || entries.length !== 0 || this.meta('writes_frozen') !== '0' || COMMITTED_TABLES.some(table => Number((this.db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as Row).n) !== 0)) throw new Error('missing witness');
        return this.writeWitness(0);
      }
      if (!Number.isSafeInteger(witness.checkpointSeq) || witness.checkpointSeq < 0 || !/^[0-9a-f]{64}$/.test(witness.auditHeadHash) || witness.checkpointSeq !== seq || witness.auditHeadHash !== head || witness.stateCommitmentHash !== stateCommitmentHash(this.db)) throw new Error('witness mismatch');
      return witness;
    } catch (err) {
      if (isSqliteBusy(err)) throw err;
      this.frozen = true; throw new FrozenError();
    }
  }

  private writeWitness(seq: number): JournalWitness {
    try {
      const witness = { checkpointSeq: seq, auditHeadHash: this.meta('audit_head_hash'), stateCommitmentHash: stateCommitmentHash(this.db) };
      writeExecutorWitness(this.witnessPath, witness, this.witnessTimeoutMs);
      return witness;
    } catch (err) {
      if (isSqliteBusy(err)) throw err;
      this.frozen = true; throw new FrozenError();
    }
  }

  private audit(event: string, actor: string, payload: unknown, nowMs: number): void {
    const last = this.db.prepare('SELECT * FROM audit_log ORDER BY seq DESC LIMIT 1').get() as Row | undefined;
    const prev: AuditEntry | null = last ? { seq: Number(last.seq), ts: String(last.ts), event: String(last.event), actor: String(last.actor), payload: JSON.parse(String(last.payload)), previousHash: String(last.previous_hash), entryHash: String(last.entry_hash) } : null;
    const e = buildAuditEntry(prev, { ts: new Date(nowMs).toISOString(), event, actor, payload });
    this.db.prepare('INSERT INTO audit_log (seq, ts, event, actor, payload, previous_hash, entry_hash) VALUES (?,?,?,?,?,?,?)')
      .run(e.seq, e.ts, e.event, e.actor, JSON.stringify(e.payload), e.previousHash, e.entryHash);
    this.db.prepare("UPDATE journal_meta SET value = ? WHERE key = 'audit_head_hash'").run(e.entryHash);
  }

  auditEntries(): AuditEntry[] {
    return readAuditEntries(this.db);
  }
  verifyAudit(): boolean { return verifyAuditChain(this.auditEntries()).ok; }

  getIntent(intentId: string): IntentRow | undefined { return this.db.prepare('SELECT * FROM intents WHERE intent_id = ?').get(intentId) as IntentRow | undefined; }
  getIntentByDigest(digest: string, action: string): IntentRow | undefined { return this.db.prepare('SELECT * FROM intents WHERE digest = ? AND action = ?').get(digest, action) as IntentRow | undefined; }
  lockHolder(projectId: string): string | null {
    const r = this.db.prepare('SELECT intent_id FROM project_locks WHERE project_id = ?').get(projectId) as Row | undefined;
    return r ? String(r.intent_id) : null;
  }
  private rowToReceipt(r: Row): Receipt {
    return { receiptId: String(r.receipt_id), intentId: String(r.intent_id), digest: String(r.digest), action: String(r.action), generation: 1, patchHash: String(r.patch_hash), baseSha: String(r.base_sha), candidateSha: String(r.candidate_sha), diffHash: String(r.diff_hash), treeSha: String(r.tree_sha ?? ''), diffSha256: String(r.diff_sha256 ?? ''), workspaceId: String(r.workspace_id), workspacePath: String(r.workspace_path), createdAt: Number(r.created_at) };
  }
  getReceipt(intentId: string): Receipt | undefined {
    const r = this.db.prepare('SELECT * FROM receipts WHERE intent_id = ?').get(intentId) as Row | undefined;
    return r ? this.rowToReceipt(r) : undefined;
  }

  private transition(intentId: string, projectId: string, from: IntentStatus, setClause: string, params: (string | number | null)[]): void {
    // setClause is supplied exclusively by the executor, never by a request.
    const result = this.db.prepare(`UPDATE intents SET ${setClause} WHERE intent_id = ? AND status = ? AND EXISTS (SELECT 1 FROM project_locks WHERE project_id = ? AND intent_id = ?)`)
      .run(...params, intentId, from, projectId, intentId);
    if (Number(result.changes) !== 1) throw new Error('intent transition lost lock or changed status');
  }

  // ---------- approvals ----------
  recordApproval(a: { signedClaim: SignedApprovalClaim; publicKeyPem: string; expected: ApprovalExpectation; nowMs: number; policyDigest?: string; proposal?: ProposalRevision & { projectId?: string; sourceId?: string }; projectId?: string; sourceId?: string; sourceRevision?: number; supersedeSameRevision?: boolean; metadata?: { projectId: string; sourceId: string; sourceRevision?: number } }):
    { ok: true; approvalId: string } | { ok: false; code: string; reason?: string } {
    let kid: string;
    try { kid = keyIdOf(a.publicKeyPem); } catch { return { ok: false, code: 'APPROVAL_REJECTED', reason: 'unknown_key' }; }
    if (kid !== this.keyId) return { ok: false, code: 'APPROVAL_REJECTED', reason: 'untrusted_key' };
    const v = verifyApprovalClaim(a.signedClaim, a.publicKeyPem, a.expected, a.nowMs);
    if (!v.ok) return { ok: false, code: 'APPROVAL_REJECTED', reason: v.reason };
    const c = v.claim;
    const project = a.proposal?.project ?? a.proposal?.projectId ?? a.projectId ?? a.metadata?.projectId;
    const binding = proposalSource(a.proposal);
    const source = binding?.sourceId ?? a.sourceId ?? a.metadata?.sourceId;
    const revision = binding?.sourceRevision ?? a.sourceRevision ?? a.metadata?.sourceRevision ?? 1;
    if ((a.proposal !== undefined && !binding) || !source || !validSource(source, revision) ||
        [a.sourceId, a.metadata?.sourceId, a.proposal?.sourceId].some(id => id !== undefined && id !== source) ||
        [a.sourceRevision, a.metadata?.sourceRevision].some(r => r !== undefined && r !== revision))
      return { ok: false, code: 'INVALID_SOURCE_BINDING' };
    try {
      if (a.proposal && (computeProposalDigest(a.proposal) !== c.digest || !Number.isFinite(Date.parse(a.proposal.expiresAt)))) throw new Error();
      if ([a.projectId, a.metadata?.projectId, a.proposal?.projectId].some(id => id !== undefined && id !== project) ||
          !project?.trim()) throw new Error();
    } catch { return { ok: false, code: 'APPROVAL_REJECTED', reason: 'proposal binding mismatch' }; }
    try {
      return this.txn<ReturnType<TrustedExecutor['recordApproval']>>(() => {
        const prior = this.db.prepare('SELECT latest_revision, latest_digest FROM source_revisions WHERE project_id=? AND source_id=?').get(project!, source);
        if (prior && revision < Number(prior.latest_revision))
          return { write: false, value: { ok: false, code: 'STALE_SOURCE_REVISION' } };
        if (prior && revision === prior.latest_revision && prior.latest_digest !== c.digest && a.supersedeSameRevision !== true)
          return { write: false, value: { ok: false, code: 'COMPETING_REVISION_PROPOSAL' } };
        this.db.prepare('INSERT INTO approvals (approval_id, run_id, digest, nonce, action, claim_json, signature, key_id, issued_at, expires_at, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
          .run(c.approvalId, c.runId, c.digest, c.nonce, c.action, JSON.stringify(c), a.signedClaim.signature, c.keyId, c.issuedAt, c.expiresAt, a.nowMs);
        // The external witness commits this binding in the same transaction as the signed claim.
        this.db.prepare('INSERT INTO approval_context (approval_id,project_id,source_id,proposal_expires_at,source_revision,policy_digest) VALUES (?,?,?,?,?,?)')
          .run(c.approvalId, project || null, source || null, a.proposal ? Date.parse(a.proposal.expiresAt) : null, revision, a.policyDigest ?? null);
        const superseded: string[] = [];
        if (project && source) {
          const rows = this.db.prepare(`INSERT INTO revocations (approval_id, reason, actor, revoked_at)
            SELECT a.approval_id, 'superseded_by_newer_revision', ?, ? FROM approvals a
            JOIN approval_context x USING (approval_id) LEFT JOIN revocations r USING (approval_id)
            WHERE x.project_id = ? AND x.source_id = ? AND (a.digest <> ? OR x.source_revision < ?) AND r.approval_id IS NULL
            RETURNING approval_id`).all(c.ownerSubject, a.nowMs, project, source, c.digest, revision);
          for (const row of rows) superseded.push(String(row.approval_id));
          this.db.prepare(`INSERT INTO source_revisions (project_id,source_id,latest_digest,latest_approval_id,updated_at,latest_revision) VALUES (?,?,?,?,?,?)
            ON CONFLICT(project_id,source_id) DO UPDATE SET latest_digest=excluded.latest_digest,
            latest_approval_id=excluded.latest_approval_id, updated_at=excluded.updated_at, latest_revision=excluded.latest_revision`)
            .run(project, source, c.digest, c.approvalId, a.nowMs, revision);
        }
        this.audit('approval.recorded', c.ownerSubject, { approvalId: c.approvalId, runId: c.runId, digest: c.digest, action: c.action,
          ...(superseded.length ? { superseded, reason: 'superseded_by_newer_revision' } : {}) }, a.nowMs);
        return { write: true, value: { ok: true as const, approvalId: c.approvalId } };
      });
    } catch (e) {
      if (e instanceof FrozenError) return { ok: false, code: 'WRITES_FROZEN' };
      return { ok: false, code: 'APPROVAL_EXISTS', reason: String((e as Error).message) };
    }
  }

  revokeApproval(a: { approvalId: string; reason: string; actor: string; nowMs: number }): { ok: true; alreadyRevoked: boolean } | { ok: false; code: string } {
    try {
      return this.txn(() => {
        const ap = this.db.prepare('SELECT approval_id FROM approvals WHERE approval_id = ?').get(a.approvalId);
        if (!ap) return { write: false, value: { ok: false as const, code: 'APPROVAL_NOT_FOUND' } };
        const ex = this.db.prepare('SELECT approval_id FROM revocations WHERE approval_id = ?').get(a.approvalId);
        if (ex) return { write: false, value: { ok: true as const, alreadyRevoked: true } };
        this.db.prepare('INSERT INTO revocations (approval_id, reason, actor, revoked_at) VALUES (?,?,?,?)').run(a.approvalId, a.reason, a.actor, a.nowMs);
        this.audit('approval.revoked', a.actor, { approvalId: a.approvalId, reason: a.reason }, a.nowMs);
        return { write: true, value: { ok: true as const, alreadyRevoked: false } };
      });
    } catch (e) {
      if (e instanceof FrozenError) return { ok: false, code: 'WRITES_FROZEN' };
      throw e;
    }
  }

  private revokedIds(): string[] { return (this.db.prepare('SELECT approval_id FROM revocations').all() as Row[]).map((r) => String(r.approval_id)); }

  private superseded(project: string, source: string, digest: string, revision: number): boolean {
    return !this.db.prepare('SELECT 1 FROM source_revisions WHERE project_id=? AND source_id=? AND latest_digest=? AND latest_revision=?').get(project, source, digest, revision);
  }

  private approvalPolicyError(proposal: ProposalRevision | undefined, claim: SignedApprovalClaim['claim'], recorded: unknown): string | null {
    if (!this.currentPolicyDigest && recorded === null) return null; // Unmanaged v1 executor.
    if (!proposal || !this.currentPolicyDigest) return 'Approval policy or proposal is unavailable';
    try {
      const current = this.currentPolicyDigest({ proposal, action: claim.action }, (claim.expiresAt - claim.issuedAt) / 1000);
      return current === recorded ? null : 'Effective policy changed or is unavailable; obtain a new approval';
    } catch (e) {
      return e instanceof Error && e.message ? e.message : 'Policy check failed';
    }
  }

  /** Re-verifies the stored approval against the TRUSTED key (never the DB copy of any key). */
  private checkApproval(req: ApplyRequest, nowMs: number): { ok: true; approvalId: string } | { ok: false; code: ApplyFailureCode; detail: string } {
    if (!(Date.parse(req.proposal.expiresAt) > nowMs)) return { ok: false, code: 'PROPOSAL_EXPIRED', detail: 'proposal expired' };
    const row = this.db.prepare('SELECT * FROM approvals WHERE run_id = ? AND digest = ? AND nonce = ? AND action = ?').get(req.runId, req.digest, req.nonce, req.action) as Row | undefined;
    if (!row) return { ok: false, code: 'APPROVAL_NOT_FOUND', detail: 'no approval for tuple' };
    const context = this.db.prepare('SELECT * FROM approval_context WHERE approval_id=?').get(String(row.approval_id));
    const source = proposalSource(req.proposal, req);
    if (!source || !context || context.project_id !== req.projectId || source.sourceId !== context.source_id || source.sourceRevision !== context.source_revision)
      return { ok: false, code: 'INVALID_SOURCE_BINDING', detail: 'source binding mismatch' };
    if (this.superseded(req.projectId, source.sourceId, req.digest, source.sourceRevision))
      return { ok: false, code: 'APPROVAL_REVOKED', detail: 'superseded_by_newer_revision' };
    const signed: SignedApprovalClaim = { claim: JSON.parse(String(row.claim_json)), signature: String(row.signature) };
    const v = verifyApprovalClaim(signed, this.publicKeyPem, { runId: req.runId, digest: req.digest, nonce: req.nonce, action: req.action, keyId: this.keyId }, nowMs, { revokedApprovalIds: this.revokedIds() });
    if (!v.ok) return { ok: false, code: v.reason === 'revoked' ? 'APPROVAL_REVOKED' : 'APPROVAL_REJECTED', detail: v.reason };
    const policyError = this.approvalPolicyError(req.proposal, v.claim, context.policy_digest);
    if (policyError) return { ok: false, code: 'APPROVAL_REJECTED', detail: policyError };
    return { ok: true, approvalId: v.claim.approvalId };
  }

  // ---------- apply ----------
  async applyLocalCandidate(req: ApplyRequest, options: { faultHook?: FaultHook } = {}): Promise<ApplyResult> {
    // Capture the complete input before any asynchronous operations; caller-owned
    // objects must not be mutable while the candidate is being constructed.
    try {
      const defined = (obj: object) => {
        if (![Object.prototype, null].includes(Object.getPrototypeOf(obj)) || Object.getOwnPropertySymbols(obj).length)
          throw new TypeError('Expected plain object');
        return Object.fromEntries(Object.entries(obj).filter(([, value]) => value !== undefined));
      };
      const proposal = defined(req.proposal);
      // Reject malformed or hidden fields before JSON capture can discard them.
      try { parsePatchBinding(proposal.policy); }
      catch { return { ok: false, code: 'INVALID_PATCH_BINDING' }; }
      for (const key of ['limits', 'policy']) {
        const value = proposal[key];
        if (value && typeof value === 'object' && !Array.isArray(value)) proposal[key] = defined(value);
      }
      req = JSON.parse(canonicalJson({ ...defined(req), policy: defined(req.policy), proposal })) as ApplyRequest;
    } catch { return { ok: false, code: 'APPROVAL_REJECTED', detail: 'invalid request' }; }
    const verified = verifyPatchMatchesBinding(req.proposal, req.patch);
    if (!verified.ok) return verified;
    if (!proposalSource(req.proposal, req)) return { ok: false, code: 'INVALID_SOURCE_BINDING' };
    if (req.action !== 'apply_local_patch') return { ok: false, code: 'NON_WRITE_ACTION' };
    let proposalPolicy: PathPolicy;
    try {
      const proposal = req.proposal;
      const limits = proposal.limits as Record<string, unknown>;
      const policy = proposal.policy as Record<string, unknown>;
      if (computeProposalDigest(proposal) !== req.digest || proposal.project !== req.projectId || proposal.baseSha !== req.baseSha || proposal.revisionId !== req.revisionId || !proposal.allowedActions.includes(req.action)) throw new Error('proposal binding mismatch');
      for (const k of ['maxFiles', 'maxBytes', 'maxLines']) if (limits && typeof limits === 'object' && k in limits && (!Number.isSafeInteger(limits[k]) || Number(limits[k]) < 0)) throw new Error('invalid proposal limit');
      proposalPolicy = { allow: proposal.allowedPaths, ...(policy && typeof policy === 'object' && Array.isArray(policy.deny) ? { deny: policy.deny as string[] } : {}), ...(policy && typeof policy === 'object' && Array.isArray(policy.override) ? { override: policy.override as string[] } : {}), ...(limits && typeof limits === 'object' ? Object.fromEntries(['maxFiles', 'maxBytes', 'maxLines'].filter(k => typeof limits[k] === 'number').map(k => [k, limits[k]])) : {}) };
      if (canonicalJson(req.policy) !== canonicalJson(proposalPolicy)) throw new Error('proposal policy mismatch');
    } catch (e) { return { ok: false, code: 'APPROVAL_REJECTED', detail: (e as Error).message }; }
    const actor = req.actor ?? 'trusted-executor';
    const hook = (s: FaultStage) => { options.faultHook?.(s); };
    const patchHash = sha256Hex(req.patch);
    let intentId: string | undefined;
    let workspace = '';
    try {
      // Both lookup paths run under the same reservation as witness verification.
      const replay = (intent: IntentRow): ApplyResult => {
        const receipt = this.getReceipt(intent.intent_id);
        const conflict = { ok: false, code: 'RECEIPT_CONFLICT' } as const;
        if (!receipt || intent.run_id !== req.runId || intent.project_id !== req.projectId ||
            intent.base_sha !== req.baseSha || intent.patch_hash !== patchHash ||
            receipt.baseSha !== req.baseSha || receipt.patchHash !== patchHash ||
            receipt.digest !== req.digest || receipt.action !== req.action) return conflict;
        try {
          if (pathKey(intent.target_repo) !== pathKey(fs.realpathSync.native(req.targetRepo))) return conflict;
        } catch { return conflict; }
        const ck = this.checkApproval(req, this.clock());
        if (!ck.ok) return ck.code === 'APPROVAL_NOT_FOUND' ? conflict : ck;
        if (intent.approval_id !== ck.approvalId) return conflict;
        return { ok: true, replayed: true, receipt };
      };
      const prior = this.txn(() => {
        const intent = this.getIntentByDigest(req.digest, req.action);
        return { write: false, value: intent?.status === 'done' ? replay(intent) : undefined };
      });
      if (prior) return prior;

      // Preflight outside any DB transaction (sync so that reserve is atomic w.r.t. concurrent callers).
      if (!SHA_RE.test(req.baseSha)) return { ok: false, code: 'BASE_CHANGED', detail: 'malformed baseSha' };
      req.targetRepo = fs.realpathSync.native(req.targetRepo);
      const head = gitSync(req.targetRepo, ['rev-parse', 'HEAD']).trim();
      if (head !== req.baseSha) return { ok: false, code: 'BASE_CHANGED', detail: `HEAD ${head} != ${req.baseSha}` };
      const existing = gitSync(req.targetRepo, ['ls-tree', '-r', '-z', '--name-only', req.baseSha]).split('\0').filter(Boolean);
      const tree = validateTreePaths(existing);
      if (!tree.ok) return { ok: false, code: 'PATCH_REJECTED', detail: tree.errors.join(';') };
      const pv = validateUnifiedPatch(req.patch, proposalPolicy, existing);
      if (!pv.ok) return { ok: false, code: 'PATCH_REJECTED', detail: pv.errors.join(';') };
      const patchPaths = pv.paths;
      if (verified.binding && canonicalJson([...patchPaths].sort()) !== canonicalJson(verified.binding.touchedPaths))
        return { ok: false, code: 'PATCH_BINDING_MISMATCH' };

      hook('before_reserve');

      // Step A: verify + atomically reserve intent and project lock.
      workspace = '';
      const A = this.txn<ApplyResult | { ok: 'reserved'; intentId: string; approvalId: string }>(() => {
        const ex = this.getIntentByDigest(req.digest, req.action);
        if (ex?.status === 'done') return { write: false, value: replay(ex) };
        const nowMs = this.clock();
        const ck = this.checkApproval(req, nowMs);
        if (!ck.ok) return { write: false, value: { ok: false, code: ck.code, detail: ck.detail } };
        if (ex) {
          return { write: false, value: { ok: false, code: 'RECONCILIATION_REQUIRED', detail: `intent ${ex.intent_id} is ${ex.status}`, intentId: ex.intent_id } };
        }
        const lock = this.db.prepare('SELECT intent_id FROM project_locks WHERE project_id = ?').get(req.projectId) as Row | undefined;
        if (lock) return { write: false, value: { ok: false, code: 'PROJECT_LOCKED', detail: String(lock.intent_id) } };
        this.db.prepare('UPDATE approval_context SET proposal_expires_at=? WHERE approval_id=?')
          .run(Date.parse(req.proposal.expiresAt), ck.approvalId);
        const id = randomUUID();
        const ws = path.join(this.workRoot, id);
        this.db.prepare('INSERT INTO intents (intent_id, project_id, run_id, digest, action, approval_id, base_sha, patch_hash, patch, target_repo, revision_id, workspace_path, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
          .run(id, req.projectId, req.runId, req.digest, req.action, ck.approvalId, req.baseSha, patchHash, req.patch, req.targetRepo, req.revisionId, ws, 'reserved', nowMs);
        this.db.prepare('INSERT INTO project_locks (project_id, intent_id, acquired_at) VALUES (?,?,?)').run(req.projectId, id, nowMs);
        this.audit('intent.reserved', actor, { intentId: id, projectId: req.projectId, digest: req.digest, action: req.action, patchHash }, nowMs);
        return { write: true, value: { ok: 'reserved', intentId: id, approvalId: ck.approvalId } };
      });
      if (A.ok !== 'reserved') return A as ApplyResult;
      intentId = A.intentId;
      workspace = path.join(this.workRoot, intentId);

      hook('after_reserve');

      // Step B: re-check approval/base, reserved -> started (a revoked, still-reserved intent never starts).
      const headB = gitSync(req.targetRepo, ['rev-parse', 'HEAD']).trim();
      const id1 = intentId;
      const B = this.txn<ApplyResult | { ok: 'started' }>(() => {
        const nowMs = this.clock();
        const ck = this.checkApproval(req, nowMs);
        const fail = !ck.ok ? { code: ck.code, detail: ck.detail } : headB !== req.baseSha ? { code: 'BASE_CHANGED' as ApplyFailureCode, detail: `HEAD ${headB}` } : null;
        if (fail) {
          this.transition(id1, req.projectId, 'reserved', "status = 'canceled', finished_at = ?", [nowMs]);
          this.db.prepare('DELETE FROM project_locks WHERE intent_id = ?').run(id1);
          this.audit('intent.canceled_before_start', actor, { intentId: id1, reason: fail.detail }, nowMs);
          return { write: true, value: { ok: false, code: fail.code, detail: fail.detail, intentId: id1 } };
        }
        this.transition(id1, req.projectId, 'reserved', "status = 'started', started_at = ?", [nowMs]);
        this.audit('intent.started', actor, { intentId: id1 }, nowMs);
        return { write: true, value: { ok: 'started' } };
      });
      if (B.ok !== 'started') { intentId = undefined; return B as ApplyResult; }

      hook('after_start');
      const requireCurrentApproval = () => {
        const nowMs = this.clock();
        const ck = this.checkApproval(req, nowMs);
        if (ck.ok) {
          if (ck.approvalId !== A.approvalId) throw new LateRevoked();
          return nowMs;
        }
        if (ck.code === 'PROPOSAL_EXPIRED') throw new ProposalExpired();
        if (ck.detail === 'superseded_by_newer_revision') throw new Superseded(ck.detail);
        throw new LateRevoked();
      };
      requireCurrentApproval();

      // Step C: fresh detached workspace, outside any DB transaction.
      const targetBefore = repoFingerprint(req.targetRepo);
      fs.mkdirSync(this.workRoot, { recursive: true });
      const emptyHooks = path.join(this.workRoot, '.empty-hooks');
      fs.mkdirSync(emptyHooks, { recursive: true });
      await git(this.workRoot, ['clone', '--no-checkout', '--no-hardlinks', '--local', '--', req.targetRepo, workspace]);
      await git(workspace, ['config', 'core.hooksPath', emptyHooks]);
      await git(workspace, ['remote', 'remove', 'origin']);
      await git(workspace, ['checkout', '-q', '--detach', req.baseSha]);
      if ((await git(workspace, ['remote'])).trim() !== '') throw new Error('remotes not stripped');
      for (const p of patchPaths) assertSafeRealPath(workspace, p);
      await git(workspace, ['apply', '--check', '--whitespace=nowarn', '-'], req.patch);
      requireCurrentApproval();
      await git(workspace, ['apply', '--whitespace=nowarn', '-'], req.patch);
      for (const p of patchPaths) assertSafeRealPath(workspace, p);
      this.txn(() => {
        this.transition(id1, req.projectId, 'started', "status = 'written'", []);
        this.audit('intent.written', actor, { intentId: id1 }, this.clock());
        return { write: true, value: undefined };
      });

      hook('after_write');
      requireCurrentApproval();

      // Independent re-check of what is actually staged.
      await git(workspace, ['add', '-A', '-f']);
      const raw = parseRaw(await git(workspace, ['diff', '--cached', '--raw', '-z', '--no-renames', '--no-abbrev', req.baseSha]));
      if (raw.length === 0) throw new Error('empty candidate diff');
      if (verified.binding && canonicalJson(raw.map(e => e.path).sort()) !== canonicalJson(verified.binding.touchedPaths))
        throw new Error('candidate paths differ from patch binding');
      const allowed = new Set(patchPaths);
      for (const e of raw) {
        if (!allowed.has(e.path)) throw new Error(`unauthorized path in diff: ${e.path}`);
        for (const m of [e.oldMode, e.newMode]) if (m !== ZERO_MODE && m !== '100644' && m !== '100755') throw new Error(`forbidden mode ${m} for ${e.path}`);
        assertSafeRealPath(workspace, e.path);
      }
      const num = (await git(workspace, ['diff', '--cached', '--numstat', '-z', '--no-renames', req.baseSha])).split('\0').filter(Boolean);
      for (const n of num) if (n.startsWith('-\t-\t')) throw new Error('binary change in diff');
      await git(workspace, ['commit', '--no-verify', '-q', '-m', `candidate: ${req.revisionId}`]);
      const candidateSha = (await git(workspace, ['rev-parse', 'HEAD'])).trim();
      // Independently reconstruct the approved patch in a fresh index. Checking paths
      // alone cannot detect tampering with the contents of an allowed file.
      const tmpIdx = path.join(this.workRoot, `.idx-${randomUUID()}`);
      try {
        const run = async (args: string[], input?: string) => {
          const result = await runProc('git', [...GIT_PREFIX, ...args], { cwd: workspace, env: { ...gitEnv(), GIT_INDEX_FILE: tmpIdx }, input });
          if (result.truncated || result.timedOut || result.code !== 0) throw new Error(`scratch index failed: ${result.stderr.slice(0, 300)}`);
          return result.stdout.trim();
        };
        await run(['read-tree', req.baseSha]);
        await run(['apply', '--cached', '--whitespace=nowarn', '-'], req.patch);
        const expectedTree = await run(['write-tree']);
        const actualTree = (await git(workspace, ['rev-parse', `${candidateSha}^{tree}`])).trim();
        if (expectedTree !== actualTree) throw new Error('candidate tree mismatch');
      } finally { fs.rmSync(tmpIdx, { force: true }); }
      const treeSha = gitSync(workspace, ['rev-parse', 'HEAD^{tree}']).trim();
      const diffSha256 = binaryDiffHash(workspace, req.baseSha, candidateSha);
      const diffHash = sha256Hex(await git(workspace, ['diff', '--no-ext-diff', '--no-color', `${req.baseSha}..${candidateSha}`]));
      if (repoFingerprint(req.targetRepo) !== targetBefore) throw new Error('target repository was modified');
      if (gitSync(req.targetRepo, ['rev-parse', 'HEAD']).trim() !== req.baseSha) throw new Error('target HEAD moved');

      hook('before_receipt');
      requireCurrentApproval();

      // Step D: receipt, done, release lock.
      const receipt = this.txn<Receipt>(() => {
        requireCurrentApproval();
        // Keep the final HEAD check under BEGIN IMMEDIATE. Its timeout must be strictly
        // below busy_timeout, leaving the difference (5 s by default) for journal
        // verification, scheduling and commit/rollback before a peer stops waiting.
        const started = performance.now();
        const head = this.receiptGitCheck(req.targetRepo, this.receiptGitTimeoutMs);
        if (performance.now() - started >= this.receiptGitTimeoutMs) throw new Error('receipt Git check timed out');
        if (head.trim() !== req.baseSha) throw new Error('target HEAD moved before receipt');
        const receiptId = randomUUID();
        const nowMs = requireCurrentApproval();
        this.db.prepare('INSERT INTO receipts (receipt_id, intent_id, digest, action, generation, patch_hash, base_sha, candidate_sha, diff_hash, workspace_id, workspace_path, created_at, tree_sha, diff_sha256) VALUES (?,?,?,?,1,?,?,?,?,?,?,?,?,?)')
          .run(receiptId, id1, req.digest, req.action, patchHash, req.baseSha, candidateSha, diffHash, path.basename(workspace), workspace, nowMs, treeSha, diffSha256);
        this.transition(id1, req.projectId, 'written', "status = 'done', candidate_sha = ?, diff_hash = ?, finished_at = ?", [candidateSha, diffHash, nowMs]);
        this.db.prepare('DELETE FROM project_locks WHERE intent_id = ?').run(id1);
        this.audit('intent.done', actor, { intentId: id1, candidateSha, diffHash, patchHash }, nowMs);
        return { write: true, value: this.getReceiptInTxn(receiptId) };
      });
      return { ok: true, replayed: false, receipt };
    } catch (e) {
      if (e instanceof FrozenError) return { ok: false, code: 'WRITES_FROZEN', intentId };
      if (e instanceof SimulatedCrash) throw e; // process "died": journal stays as-is
      if (!intentId) return { ok: false, code: 'ABORTED_BEFORE_RESERVE', detail: (e as Error).message };
      const id = intentId;
      try {
        this.txn(() => {
          const current = this.getIntent(id);
          if (!current || !['reserved', 'started', 'written'].includes(current.status)) throw new Error('invalid intent state');
          this.transition(id, current.project_id, current.status, "status = 'unknown'", []);
          this.audit('intent.unknown', actor, { intentId: id, error: (e as Error).message.slice(0, 300) }, this.clock());
          return { write: true, value: undefined };
        });
      } catch { /* best effort; lock stays held either way */ }
      return { ok: false, code: e instanceof ProposalExpired ? 'PROPOSAL_EXPIRED' : e instanceof Superseded ? 'APPROVAL_REVOKED' : e instanceof LateRevoked ? 'REVOKED_AFTER_START' : 'UNKNOWN_OUTCOME', detail: (e as Error).message, intentId: id };
    }
  }

  private getReceiptInTxn(receiptId: string): Receipt {
    return this.rowToReceipt(this.db.prepare('SELECT * FROM receipts WHERE receipt_id = ?').get(receiptId) as Row);
  }

  verifyFinalizationGuard(params: { intentId: string; expectedDigest: string; targetRepo: string; expectedBaseSha: string; nowMs?: number; proposal?: ProposalRevision; sourceId?: string; sourceRevision?: number }):
    { ok: true; receipt: Receipt; auditHeadHash: string; stateCommitmentHash: string } | { ok: false; code: string; reason: string } {
    const fail = (code: string, reason = code) => ({ ok: false as const, code, reason });
    try {
      // txn verifies the witness and gives all authorization reads one consistent snapshot.
      return this.txn<ReturnType<TrustedExecutor['verifyFinalizationGuard']>>(() => {
        const receipt = this.getReceipt(params.intentId);
        const intent = this.getIntent(params.intentId);
        if (!receipt || !intent || intent.status !== 'done') return { write: false, value: fail('RECEIPT_NOT_FOUND') };
        if (receipt.digest !== params.expectedDigest || intent.digest !== receipt.digest ||
            pathKey(intent.target_repo) !== pathKey(params.targetRepo) || receipt.baseSha !== params.expectedBaseSha)
          return { write: false, value: fail('RECEIPT_MISMATCH') };
        const requireCurrentApproval = () => {
          const row = this.db.prepare('SELECT * FROM approvals JOIN approval_context USING (approval_id) WHERE approval_id=?').get(intent.approval_id);
          if (!row) return fail('APPROVAL_NOT_FOUND');
          const now = Math.max(this.clock(), params.nowMs ?? -Infinity);
          const v = verifyApprovalClaim({ claim: JSON.parse(String(row.claim_json)), signature: String(row.signature) }, this.publicKeyPem,
            { runId: intent.run_id, digest: intent.digest, action: intent.action, nonce: String(row.nonce), keyId: this.keyId }, now,
            { revokedApprovalIds: this.revokedIds() });
          if (!v.ok) return fail(v.reason === 'revoked' ? 'APPROVAL_REVOKED' : 'APPROVAL_REJECTED', v.reason);
          if (row.project_id !== intent.project_id || !validSource(row.source_id, row.source_revision) ||
              (params.sourceId !== undefined && params.sourceId !== row.source_id) ||
              (params.sourceRevision !== undefined && params.sourceRevision !== row.source_revision))
            return fail('INVALID_SOURCE_BINDING');
          if (params.proposal !== undefined) {
            const source = proposalSource(params.proposal, params);
            if (!source || source.sourceId !== row.source_id || source.sourceRevision !== row.source_revision)
              return fail('INVALID_SOURCE_BINDING');
            if (computeProposalDigest(params.proposal) !== intent.digest)
              return fail('RECEIPT_MISMATCH');
          }
          const policyError = this.approvalPolicyError(params.proposal, v.claim, row.policy_digest);
          if (policyError) return fail('APPROVAL_REJECTED', policyError);
          if (this.superseded(intent.project_id, row.source_id as string, intent.digest, Number(row.source_revision))) return fail('APPROVAL_REVOKED', 'superseded_by_newer_revision');
          if (!(Number(row.proposal_expires_at) > now)) return fail('PROPOSAL_EXPIRED');
        };
        const denied = requireCurrentApproval();
        if (denied) return { write: false, value: denied };
        let head;
        try { head = gitSync(params.targetRepo, ['rev-parse', 'HEAD']).trim(); } catch { head = null; }
        if (head !== params.expectedBaseSha) return { write: false, value: fail('BASE_SHA_MOVED') };
        try {
          const ws = receipt.workspacePath;
          assertSafePathNoSymlinks(path.join(ws, '.git'));
          if (!fs.statSync(ws).isDirectory() || !fs.lstatSync(path.join(ws, '.git')).isDirectory() ||
              receipt.candidateSha === params.expectedBaseSha ||
              gitSync(ws, ['status', '--porcelain', '--ignored=matching', '--untracked-files=all']).trim() ||
              gitSync(ws, ['rev-parse', '--abbrev-ref', 'HEAD']).trim() !== 'HEAD' ||
              gitSync(ws, ['rev-parse', 'HEAD']).trim() !== receipt.candidateSha ||
              gitSync(ws, ['rev-parse', 'HEAD^{tree}']).trim() !== receipt.treeSha ||
              workingTreeSha(ws) !== receipt.treeSha ||
              binaryDiffHash(ws, params.expectedBaseSha, receipt.candidateSha) !== receipt.diffSha256)
            return { write: false, value: fail('CANDIDATE_STALE') };
        } catch { return { write: false, value: fail('CANDIDATE_STALE') }; }
        const commitment = stateCommitmentHash(this.db);
        const expired = requireCurrentApproval();
        if (expired) return { write: false, value: expired };
        return { write: false, value: { ok: true, receipt, auditHeadHash: this.meta('audit_head_hash'), stateCommitmentHash: commitment } };
      });
    } catch { return fail('WRITES_FROZEN'); }
  }

  // ---------- isolated test runner ----------
  async runCandidateTests(a: { suiteId: string; candidateDir: string; candidateSha: string; patchHash: string; policyRequiredTests?: string[]; policySuiteConfigHash?: string }): Promise<TestReport> {
    this.verifyJournalForRead();
    const pol = this.testSuites[a.suiteId];
    if (!pol) throw new Error(`unknown test suite: ${a.suiteId}`);
    const row = this.db.prepare('SELECT * FROM receipts WHERE candidate_sha = ? AND patch_hash = ? AND workspace_path = ?').get(a.candidateSha, a.patchHash, a.candidateDir) as Row | undefined;
    if (!row) throw new Error('candidate does not match a trusted receipt');
    const receipt = this.rowToReceipt(row);
    const head = gitSync(receipt.workspacePath, ['rev-parse', 'HEAD']).trim();
    if (head !== receipt.candidateSha || gitSync(receipt.workspacePath, ['status', '--porcelain']).trim() !== '') throw new Error('candidate does not match receipt');
    if (pol.command !== 'node' || !pol.args.includes('--test')) throw new Error('only node test suites are supported');
    if (a.policySuiteConfigHash !== undefined && a.policySuiteConfigHash !== sha256Hex(canonicalJson(pol))) throw new Error('suite config hash mismatch');
    const required = [...(pol.requiredTests ?? []), ...(a.policyRequiredTests ?? [])];
    const touched = gitSync(receipt.workspacePath, ['diff', '--no-renames', '--name-only', '-z', receipt.baseSha, receipt.candidateSha, '--']).split('\0').filter(Boolean);
    const protectedFiles = [pol.entrypoint, ...pol.args.flatMap(arg => arg.split('=')), ...(pol.runnerFiles ?? [])]
      .map(p => pathKey(path.resolve(receipt.workspacePath, p)));
    if (touched.some(p => {
      const file = pathKey(path.resolve(receipt.workspacePath, p));
      return protectedFiles.some(pattern => file === pattern || path.matchesGlob(file, pattern));
    })) throw new Error('candidate modified trusted test runner or entrypoint');
    const reporter = fileURLToPath(new URL('./test-reporter.mjs', import.meta.url));
    const runnerToolSha256 = sha256Hex(fs.readFileSync(reporter));
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'executor-test-'));
    try {
      const candidateDir = path.join(tmp, 'candidate');
      exportCandidate(receipt, candidateDir);
      assertSafeRealPath(candidateDir, pol.entrypoint);
      const runtime = path.join(tmp, 'runtime');
      fs.mkdirSync(runtime);
      const copy = path.join(runtime, 'test-reporter.mjs');
      fs.copyFileSync(reporter, copy, fs.constants.COPYFILE_EXCL);
      if (sha256Hex(fs.readFileSync(copy)) !== runnerToolSha256) throw new Error('reporter hash mismatch');
      const adapter = path.join(runtime, 'windows-reporter.mjs');
      if (process.platform === 'win32') fs.writeFileSync(adapter, windowsTestReporter, { flag: 'wx' });
      const args = pol.args.filter((arg, i, all) => arg !== '--test-reporter' && !arg.startsWith('--test-reporter=') && !(i > 0 && all[i - 1] === '--test-reporter'));
      const testIndex = args.indexOf('--test');
      args.splice(testIndex + 1, 0, '--test-reporter=' + pathToFileURL(process.platform === 'win32' ? adapter : copy).href);
      const r = await runIsolated({
        cmd: process.execPath, args, workDir: candidateDir, readOnly: [runtime], env: {}, network: false,
        stateDir: path.dirname(this.dbPath), projectDir: this.getIntent(receipt.intentId)?.target_repo,
        timeoutMs: pol.timeoutMs, maxOutputBytes: pol.maxOutputBytes,
      });
      const output = r.stdout + '\n--stderr--\n' + r.stderr;
      const records: Array<{ type: string; name: string; nesting: number; testType: string | null; skip: boolean }> = [];
      let invalid = /Bail out!/i.test(output);
      for (const line of r.stdout.split(/\r?\n/).filter(Boolean)) {
        try {
          const event = JSON.parse(line);
          if (event.type === 'test:pass' || event.type === 'test:fail') records.push(event);
          else if (!['test:start', 'test:diagnostic', 'test:stdout', 'test:stderr'].includes(event.type)) invalid = true;
          if (typeof event.message === 'string' && /Bail out!/i.test(event.message)) invalid = true;
        } catch { invalid = true; }
      }
      const leaves = records.filter((r, index) => r.testType === 'test' && !(index > 0 && records[index - 1].nesting > r.nesting));
      const names = leaves.map(r => r.name);
      const passedNames = leaves.filter(r => r.type === 'test:pass' && !r.skip).map(r => r.name);
      const failedTests = leaves.filter(r => r.type === 'test:fail' && !r.skip).map(r => r.name).sort();
      const failed = failedTests.length;
      const skipped = records.filter(r => r.skip).length;
      const complete = !invalid && r.code === 0 && !r.timedOut && !r.truncated && leaves.length > 0 && failed === 0 && skipped === 0 && required.every(n => passedNames.includes(n));
      return { suiteId: a.suiteId, candidateSha: receipt.candidateSha, patchHash: receipt.patchHash, generation: 1, exitCode: r.code, complete, invalid, total: leaves.length, passed: passedNames.length, failed, skipped, failedTests, executedTests: names, runnerToolSha256, outputHash: sha256Hex(output), timedOut: r.timedOut, truncated: r.truncated };
    } finally {
      try { fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5 }); }
      catch (error) { throw Object.assign(error as Error, { stage: 'cleanup' }); }
    }
  }

  // ---------- fenced reconciliation ----------
  private async inspectWorkspace(i: IntentRow): Promise<{ kind: 'absent' } | { kind: 'matched'; candidateSha: string; diffHash: string; treeSha: string; diffSha256: string } | { kind: 'unresolved'; reason: string }> {
    const ws = i.workspace_path;
    if (pathKey(path.dirname(path.resolve(ws))) !== pathKey(this.workRoot)) return { kind: 'unresolved', reason: 'workspace_outside_work_root' };
    let st: fs.Stats | null;
    try { st = tryStat(ws); } catch (e) { return { kind: 'unresolved', reason: `stat_error:${(e as NodeJS.ErrnoException).code ?? 'unknown'}` }; }
    if (!st) return { kind: 'absent' };
    if (!st.isDirectory() || st.isSymbolicLink()) return { kind: 'unresolved', reason: 'workspace_not_a_directory' };
    if (!fs.existsSync(path.join(ws, '.git'))) return { kind: 'unresolved', reason: 'existing_workspace_at_base' };
    try {
      const status = (await git(ws, ['status', '--porcelain', '--ignored'])).trim();
      const head = (await git(ws, ['rev-parse', 'HEAD'])).trim();
      if (status !== '') return { kind: 'unresolved', reason: 'dirty_workspace' };
      if (head === i.base_sha) return { kind: 'unresolved', reason: 'existing_workspace_at_base' };
      const parent = (await git(ws, ['rev-parse', 'HEAD^'])).trim();
      const count = (await git(ws, ['rev-list', '--count', `${i.base_sha}..HEAD`])).trim();
      if (parent !== i.base_sha || count !== '1') return { kind: 'unresolved', reason: 'unexpected_history' };
      if ((await git(ws, ['remote'])).trim() !== '') return { kind: 'unresolved', reason: 'remote_present' };
      // Expected tree = base tree + stored patch, computed in a scratch index.
      const tmpIdx = path.join(this.workRoot, `.idx-${randomUUID()}`);
      let expectedTree: string;
      try {
        const env = { GIT_INDEX_FILE: tmpIdx };
        const run = async (args: string[], input?: string) => {
          const r = await runProc('git', [...GIT_PREFIX, ...args], { cwd: ws, env: { ...gitEnv(), ...env }, input });
          if (r.truncated || r.timedOut || r.code !== 0) throw new Error(r.stderr.trim().slice(0, 300));
          return r.stdout;
        };
        await run(['read-tree', i.base_sha]);
        await run(['apply', '--cached', '--whitespace=nowarn', '-'], i.patch);
        expectedTree = (await run(['write-tree'])).trim();
      } finally { fs.rmSync(tmpIdx, { force: true }); }
      const actualTree = (await git(ws, ['rev-parse', 'HEAD^{tree}'])).trim();
      if (expectedTree !== actualTree) return { kind: 'unresolved', reason: 'tree_mismatch' };
      if (sha256Hex(i.patch) !== i.patch_hash) return { kind: 'unresolved', reason: 'patch_hash_mismatch' };
      const diffHash = sha256Hex(await git(ws, ['diff', '--no-ext-diff', '--no-color', `${i.base_sha}..${head}`]));
      return { kind: 'matched', candidateSha: head, diffHash, treeSha: actualTree, diffSha256: binaryDiffHash(ws, i.base_sha, head) };
    } catch (e) {
      return { kind: 'unresolved', reason: `inspect_error:${(e as Error).message.slice(0, 120)}` };
    }
  }

  async reconcileIntent(a: { intentId: string; fenceProof: FenceProof; actor: string; nowMs: number }): Promise<ReconcileResult> {
    if (this.writesFrozen()) return { ok: false, code: 'WRITES_FROZEN' };
    if (!a.fenceProof || typeof a.fenceProof !== 'object') return { ok: false, code: 'FENCE_REQUIRED' };
    a = { ...a, fenceProof: { ...a.fenceProof } };
    if (!authenticFence(a.fenceProof, this.publicKeyPem, a.intentId)) return { ok: false, code: 'FENCE_REQUIRED' };
    const intent = this.getIntent(a.intentId);
    if (!intent) return { ok: false, code: 'INTENT_NOT_FOUND' };
    if (!boundFence(a.fenceProof, { projectId: intent.project_id, workspaceId: intent.workspace_path, createdAt: intent.created_at }, a.nowMs)) return { ok: false, code: 'FENCE_REQUIRED' };
    if (!['reserved', 'started', 'written', 'unknown'].includes(intent.status)) return { ok: false, code: 'ALREADY_FINAL' };
    const fence = JSON.stringify(a.fenceProof);
    const insp = await this.inspectWorkspace(intent);
    try { return this.txn<ReconcileResult>(() => {
      const cur = this.getIntent(a.intentId);
      if (!cur || !['reserved', 'started', 'written', 'unknown'].includes(cur.status)) return { write: false, value: { ok: false, code: 'ALREADY_FINAL' } };
      const rec = (outcome: string, detail: unknown) => this.db.prepare('INSERT INTO reconciliations (intent_id, outcome, actor, fence_json, detail_json, created_at) VALUES (?,?,?,?,?,?)').run(a.intentId, outcome, a.actor, fence, JSON.stringify(detail), a.nowMs);
      if (insp.kind === 'absent') {
        rec('absent', {});
        this.transition(a.intentId, cur.project_id, cur.status, "status = 'absent', finished_at = ?", [a.nowMs]);
        this.db.prepare('DELETE FROM project_locks WHERE intent_id = ?').run(a.intentId);
        this.audit('intent.reconciled', a.actor, { intentId: a.intentId, outcome: 'absent' }, a.nowMs);
        return { write: true, value: { ok: true, outcome: 'absent' } };
      }
      if (insp.kind === 'matched') {
        rec('done', { candidateSha: insp.candidateSha, diffHash: insp.diffHash });
        const receiptId = randomUUID();
        this.db.prepare('INSERT INTO receipts (receipt_id, intent_id, digest, action, generation, patch_hash, base_sha, candidate_sha, diff_hash, workspace_id, workspace_path, created_at, tree_sha, diff_sha256) VALUES (?,?,?,?,1,?,?,?,?,?,?,?,?,?)')
          .run(receiptId, a.intentId, cur.digest, cur.action, cur.patch_hash, cur.base_sha, insp.candidateSha, insp.diffHash, path.basename(cur.workspace_path), cur.workspace_path, a.nowMs, insp.treeSha, insp.diffSha256);
        this.transition(a.intentId, cur.project_id, cur.status, "status = 'done', candidate_sha = ?, diff_hash = ?, finished_at = ?", [insp.candidateSha, insp.diffHash, a.nowMs]);
        this.db.prepare('DELETE FROM project_locks WHERE intent_id = ?').run(a.intentId);
        this.audit('intent.reconciled', a.actor, { intentId: a.intentId, outcome: 'done', candidateSha: insp.candidateSha }, a.nowMs);
        return { write: true, value: { ok: true, outcome: 'done', receipt: this.getReceiptInTxn(receiptId) } };
      }
      rec('unresolved', { reason: insp.reason });
      this.transition(a.intentId, cur.project_id, cur.status, "status = 'unknown'", []);
      this.audit('intent.reconciled', a.actor, { intentId: a.intentId, outcome: 'unresolved', reason: insp.reason }, a.nowMs);
      return { write: true, value: { ok: true, outcome: 'unresolved', detail: insp.reason } };
    }); } catch (e) { if (e instanceof FrozenError) return { ok: false, code: 'WRITES_FROZEN' }; throw e; }
  }

  // ---------- backup / restore ----------
  /** Retry only when a verified writer has advanced past the snapshot (five attempts by default). */
  async backupJournal(destPath: string, { maxAttempts = 5 }: { maxAttempts?: number } = {}): Promise<JournalWitness & { path: string }> {
    if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1) throw new RangeError('maxAttempts must be a positive integer');
    const requested = path.resolve(destPath);
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const result = this.backupAttempt(requested);
      if (result) return result;
      if (attempt < maxAttempts) await delay(10);
    }
    throw Object.assign(new Error(`backup witness mismatch after concurrent write retries (${maxAttempts} attempts)`),
      { code: 'BACKUP_CONCURRENT_WRITE' });
  }

  private backupAttempt(requested: string): (JournalWitness & { path: string }) | undefined {
    if (process.platform === 'win32' && requested.slice(path.parse(requested).root.length).split(path.sep).some(part => /[. ]$|:/.test(part)))
      throw new Error('unsafe backup path');
    assertSafePathNoSymlinks(requested);
    const dest = canonicalBackupPath(requested);
    const witnesses = [this.witnessPath, runWitnessPath(this.witnessPath)];
    const protectedPaths = [this.dbPath, ...witnesses, ...witnesses.map(p => p + '.lock')]
      .flatMap(p => ['', '-wal', '-shm', '-journal'].map(suffix => p + suffix));
    if (protectedPaths.some(p => pathKey(canonicalBackupPath(path.resolve(p))) === pathKey(dest))) throw new Error('protected journal path');
    const stateDir = fs.realpathSync.native(path.dirname(this.dbPath));
    const backups = path.join(stateDir, 'backups');
    assertSafePathNoSymlinks(backups);
    const backupsDir = canonicalBackupPath(backups);
    const rel = path.relative(stateDir, dest);
    const inState = !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep);
    const inBackups = pathKey(dest).startsWith(pathKey(backupsDir) + path.sep);
    if ((inState && !inBackups) || /(?:\.pem$|^(?:version\.json|witness\.json)$|^(?:executor\.sqlite|journal\.db))/i.test(path.basename(dest)))
      throw new Error('protected backup path');
    const parent = path.dirname(dest);
    const checkDestination = () => {
      for (let dir = parent; ; dir = path.dirname(dir)) {
        const st = tryStat(dir);
        if (st && (!st.isDirectory() || st.isSymbolicLink() || (process.platform === 'win32' && st.nlink > 1))) throw new Error('unsafe backup parent');
        if (dir === path.dirname(dir)) break;
      }
      const st = tryStat(dest);
      if (st && (st.isSymbolicLink() || !st.isFile() || st.nlink > 1)) throw new Error('unsafe backup destination');
    };
    checkDestination();
    this.verifyJournalForRead();
    fs.mkdirSync(parent, { recursive: true });
    const tmp = dest + '.tmp.' + randomBytes(6).toString('hex');
    fs.closeSync(fs.openSync(tmp, 'wx', 0o600));
    try {
      this.db.prepare('VACUUM INTO ?').run(tmp);
      const copy = new DatabaseSync(tmp, { readOnly: true });
      let result: JournalWitness & { path: string };
      try {
        if (copy.prepare('PRAGMA integrity_check').get()?.integrity_check !== 'ok') throw new Error('backup integrity failure');
        const meta = copy.prepare('SELECT value FROM journal_meta WHERE key=?');
        const checkpointSeq = Number(meta.get('checkpoint_seq')?.value);
        const auditHeadHash = String(meta.get('audit_head_hash')?.value);
        const entries = readAuditEntries(copy);
        if (entries.length !== checkpointSeq || !verifyAuditChain(entries, checkpointSeq === 0 ? { allowEmpty: true } : undefined).ok ||
            auditHeadHash !== (entries.at(-1)?.entryHash ?? GENESIS_HASH)) throw new Error('backup audit failure');
        result = { path: dest, checkpointSeq, auditHeadHash, stateCommitmentHash: stateCommitmentHash(copy) };
      } finally { copy.close(); }
      // Pin the exact witness verified by txn until publication. VACUUM and copy
      // verification stay outside the lock. A higher checkpoint must extend our chain.
      const published = this.txn(witness => {
        if (witness.checkpointSeq > result.checkpointSeq) {
          const prefix = result.checkpointSeq === 0 ? GENESIS_HASH :
            this.db.prepare('SELECT entry_hash FROM audit_log WHERE seq = ?').get(result.checkpointSeq - 1)?.entry_hash;
          if (prefix !== result.auditHeadHash) throw new Error('backup audit divergence');
          return { write: false, value: false };
        }
        if (witness.checkpointSeq !== result.checkpointSeq || witness.auditHeadHash !== result.auditHeadHash ||
            witness.stateCommitmentHash !== result.stateCommitmentHash) throw new Error('backup witness mismatch');
        checkDestination();
        if (pathKey(canonicalBackupPath(dest)) !== pathKey(dest)) throw new Error('unsafe backup path change');
        fs.renameSync(tmp, dest);
        return { write: false, value: true };
      });
      return published ? result : undefined;
    } finally { fs.rmSync(tmp, { force: true }); }
  }

  readWitness(): number {
    try { return Number(readExecutorWitness(this.witnessPath, this.witnessTimeoutMs)?.checkpointSeq ?? 0); } catch { return 0; }
  }
}

// A competing anchor publisher can exhaust its wait budget without corrupting either database.
function isSqliteBusy(err: unknown): boolean { return (err as { errcode?: number })?.errcode === 5; }
class FrozenError extends Error { constructor() { super('WRITES_FROZEN'); this.name = 'FrozenError'; } }
class ProposalExpired extends Error {}
class Superseded extends Error {}
class LateRevoked extends Error { constructor() { super('approval revoked after start'); this.name = 'LateRevoked'; } }

/** Restores a snapshot into a separate directory, checks integrity, and freezes writes on rollback vs the witness. */
export function verifyAndRestoreJournal(a: { snapshotPath: string; restoreDir: string; witnessSeq?: number; witnessAuditHeadHash?: string; witnessStateCommitmentHash?: string }): RestoreResult {
  const restoreDir = path.resolve(a.restoreDir);
  assertSafePathNoSymlinks(restoreDir);
  const dbPath = path.join(restoreDir, 'journal.db');
  if (['', '-wal', '-shm', '-journal'].some(suffix => tryStat(dbPath + suffix))) throw new Error('RESTORE_TARGET_EXISTS');
  fs.mkdirSync(restoreDir, { recursive: true });
  assertSafePathNoSymlinks(restoreDir);
  fs.copyFileSync(a.snapshotPath, dbPath, fs.constants.COPYFILE_EXCL);
  const db = new DatabaseSync(dbPath);
  try {
    const integrity = String((db.prepare('PRAGMA integrity_check').get() as Row).integrity_check);
    const seqRow = db.prepare("SELECT value FROM journal_meta WHERE key = 'checkpoint_seq'").get() as Row | undefined;
    const checkpointSeq = seqRow ? Number(seqRow.value) : -1;
    let auditChainOk = false;
    let auditHead = GENESIS_HASH;
    try {
      const entries = (db.prepare('SELECT * FROM audit_log ORDER BY seq').all() as Row[]).map((r) => ({
        seq: Number(r.seq), ts: String(r.ts), event: String(r.event), actor: String(r.actor), payload: JSON.parse(String(r.payload)),
        previousHash: String(r.previous_hash), entryHash: String(r.entry_hash),
      }));
      auditChainOk = entries.length === checkpointSeq && verifyAuditChain(entries, checkpointSeq === 0 ? { allowEmpty: true } : undefined).ok;
      auditHead = entries.length ? entries[entries.length - 1].entryHash : GENESIS_HASH;
      auditChainOk = auditChainOk && String((db.prepare("SELECT value FROM journal_meta WHERE key = 'audit_head_hash'").get() as Row | undefined)?.value) === auditHead;
    } catch { auditChainOk = false; }
    const validSeq = Number.isSafeInteger(a.witnessSeq) && Number(a.witnessSeq) >= 0;
    const witnessComplete = validSeq && [a.witnessAuditHeadHash, a.witnessStateCommitmentHash]
      .every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/.test(hash));
    const witnessMismatch = (validSeq && checkpointSeq > Number(a.witnessSeq)) ||
      (a.witnessAuditHeadHash !== undefined && a.witnessAuditHeadHash !== auditHead) ||
      (a.witnessStateCommitmentHash !== undefined && a.witnessStateCommitmentHash !== stateCommitmentHash(db));
    const rollbackDetected = integrity !== 'ok' || !Number.isSafeInteger(checkpointSeq) || !auditChainOk ||
      (validSeq && checkpointSeq < Number(a.witnessSeq)) || witnessMismatch;
    const alreadyFrozen = db.prepare("SELECT value FROM journal_meta WHERE key = 'writes_frozen'").get()?.value !== '0';
    const writesFrozen = !witnessComplete || rollbackDetected || alreadyFrozen;
    if (writesFrozen) db.exec("INSERT INTO journal_meta (key, value) VALUES ('writes_frozen','1') ON CONFLICT(key) DO UPDATE SET value = '1'");
    return { dbPath, integrity, checkpointSeq, witnessSeq: a.witnessSeq, witnessComplete, witnessMismatch, rollbackDetected, writesFrozen, auditChainOk };
  } finally { db.close(); }
}

export { TrustedExecutor as ExecutorJournal };

