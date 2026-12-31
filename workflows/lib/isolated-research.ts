import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { sha256Hex } from '../../engine/canonical.ts';
import { resolveRealNode } from '../../engine/node-runtime.ts';
import { matchesAllowedPath, validateRelPath } from '../../engine/paths-guard.ts';
import { redactSecrets, type ManifestEntry } from '../../engine/sanitize.ts';
import { isTrustedSandboxedAgentAdapter } from '../../isolation/agent-tool.ts';
import { runIsolated } from '../../isolation/sandbox.ts';
import { blockedSnapshotPaths, projectPolicy, safeStateFile, snapshotReadPolicy, trustedStateDir } from './snapshot.ts';

export { unavailable as isolationUnavailable };
function unavailable(): never {
  throw Object.assign(new Error('ISOLATION_UNAVAILABLE'), { code: 'ISOLATION_UNAVAILABLE' });
}

// T3 currently offers no attestation covering tool execution. Registration, policy
// flags and workflow data cannot establish this contract. Only local simulations
// (no agent mode) may use the model selection machinery without an adapter.
export function assertAgentIsolationContract(mode: unknown, adapter?: unknown): void {
  if (mode === 'agent' && !isTrustedSandboxedAgentAdapter(adapter)) unavailable();
}

function receiptPath(snapshotDir: string): string {
  const root = trustedStateDir();
  const id = path.basename(snapshotDir);
  if (!/^[a-zA-Z0-9_-]+$/.test(id) || path.relative(path.join(root, 'snapshots', id), snapshotDir)) unavailable();
  return safeStateFile(root, 'snapshots/' + id + '.manifest.json');
}

// The CLI can resume after export in another process. Keep the trusted export
// record outside the tree being copied and never accept a manifest from payload.
export function recordResearchSnapshot(snapshotDir: string, policy: any, baseSha: string, manifest: ManifestEntry[]) {
  const file = receiptPath(snapshotDir);
  const tmp = file + '.' + randomUUID();
  try {
    fs.writeFileSync(tmp, JSON.stringify({ projectId: policy.projectId, targetRepo: policy.targetRepo,
      baseSha, synthetic: policy.allowSyntheticFixtureTests === true, manifest }), { flag: 'wx', mode: 0o600 });
    fs.renameSync(tmp, file);
  } finally { fs.rmSync(tmp, { force: true }); }
}

function readPlainFile(file: string, st: fs.Stats) {
  if (!st.isFile() || st.nlink !== 1 || path.relative(file, fs.realpathSync.native(file))) unavailable();
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== st.dev || opened.ino !== st.ino ||
        opened.size !== st.size || path.relative(file, fs.realpathSync.native(file))) unavailable();
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}

function researchSnapshot(p: any, snapshotDir: string) {
  let record;
  try {
    const receipt = receiptPath(snapshotDir);
    const st = fs.lstatSync(receipt);
    assertNoReparsePoints(snapshotDir, receipt);
    record = JSON.parse(readPlainFile(receipt, st).toString('utf8'));
  } catch (error: any) {
    if (error?.code === 'ENOENT') throw Object.assign(
      new Error('Snapshot manifest missing. Start a new run without --resume.'),
      { code: 'SNAPSHOT_MANIFEST_MISSING' });
    return unavailable();
  }
  if (record?.projectId !== p.projectId || record.baseSha !== p.baseSha ||
      typeof record.targetRepo !== 'string' ||
      path.relative(record.targetRepo, p.targetRepo) || !Array.isArray(record.manifest)) unavailable();
  return { synthetic: record.synthetic === true, manifest: record.manifest as ManifestEntry[] };
}

function assertNoReparsePoints(root: string, receipt: string) {
  // lstat detects junctions but does not expose all Windows reparse tags.
  if (process.platform === 'win32') {
    const system = process.env.SystemRoot!;
    execFileSync(path.join(system, 'System32/WindowsPowerShell/v1.0/powershell.exe'),
      ['-NoProfile', '-NonInteractive', '-Command', `
        $ErrorActionPreference = 'Stop'
        function Assert-PlainEntry($p) {
          if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw 'reparse point' }
        }
        function Test-PlainTree($p) {
          Assert-PlainEntry $p
          if ([IO.Directory]::Exists($p)) {
            foreach ($child in [IO.Directory]::GetFileSystemEntries($p)) { Test-PlainTree $child }
          }
        }
        $parent = [IO.Directory]::GetParent($env:SNAPSHOT)
        while ($parent) { Assert-PlainEntry $parent.FullName; $parent = $parent.Parent }
        Assert-PlainEntry $env:RECEIPT
        Test-PlainTree $env:SNAPSHOT
      `], { env: { SystemRoot: system, SNAPSHOT: root, RECEIPT: receipt }, windowsHide: true, stdio: 'ignore', timeout: 15000 });
  }
}

function visitVerified(root: string, manifest: ManifestEntry[], policy: any, accept: (key: string, bytes: Buffer) => void) {
  const blocked = blockedSnapshotPaths(policy).map(b => b.replace(/\\/g, '/').replace(/\/$/, '').normalize('NFC').toLowerCase());
  for (const entry of manifest) {
    if (!validateRelPath(entry.path).ok || !matchesAllowedPath(entry.path, policy.snapshotAllow)) unavailable();
    const key = entry.path.normalize('NFC').toLowerCase();
    if (blocked.some(b => key === b || key.startsWith(b + '/'))) unavailable();
  }
  const pending = new Map(manifest.map(entry => [entry.path, entry]));
  if (pending.size !== manifest.length) unavailable();
  function visit(dir: string, rel: string) {
    if (!fs.lstatSync(dir).isDirectory() || path.relative(dir, fs.realpathSync.native(dir))) unavailable();
    for (const name of fs.readdirSync(dir)) {
      const file = path.join(dir, name);
      const key = rel + name;
      const st = fs.lstatSync(file);
      if (!validateRelPath(key).ok || st.isSymbolicLink()) unavailable();
      if (st.isDirectory()) { visit(file, key + '/'); continue; }
      const entry = pending.get(key);
      if (!entry || st.size !== entry.bytes) unavailable();
      const bytes = readPlainFile(file, st);
      if (bytes.length !== entry.bytes || sha256Hex(bytes) !== entry.sha256) unavailable();
      accept(key, bytes);
      pending.delete(key);
    }
  }
  visit(root, '');
  if (pending.size) unavailable();
}

export const fixtureTest = /(^|\/)[^/]+\.test\.(?:ts|mjs|js|cjs)$/;

// Static analysis needs every verified path but only the contents of tests.
// Never reopen a snapshot path after authenticating its bytes.
export function readVerifiedSnapshotFiles(p: any, snapshotDir: string) {
  const record = researchSnapshot(p, snapshotDir);
  const testSources = new Map<string, string>();
  visitVerified(snapshotDir, record.manifest, snapshotReadPolicy(p), (key, bytes) => {
    if (fixtureTest.test(key)) testSources.set(key, bytes.toString('utf8'));
  });
  return { ...record, testSources };
}

export function parseReproductionTap(stdout: string, code: 0 | 1) {
  function incomplete(): never {
    throw Object.assign(new Error('Incomplete or inconsistent TAP results'), { code: 'REPRODUCTION_INCOMPLETE' });
  }
  if (!/^TAP version 13\r?\n/.test(stdout)) incomplete();
  const counters = new Map<string, number>();
  const failing: string[] = [];
  let plan: number | undefined, count = 0;
  for (const line of stdout.split(/\r?\n/)) {
    if (/^(?:not\s+)?ok\b/.test(line)) {
      const result = /^(not ok|ok) ([1-9]\d*) - (\S.*)$/.exec(line);
      if (!result || Number(result[2]) !== count + 1 || /\s#\s*(?:skip|todo)\b/i.test(line)) incomplete();
      count++;
      if (result[1] === 'not ok') failing.push(redactSecrets(result[3]));
    } else if (/^\d+\.\./.test(line)) {
      const match = /^1\.\.([1-9]\d*)$/.exec(line);
      if (!match || plan !== undefined) incomplete();
      plan = Number(match[1]);
    } else if (/^# (?:tests|pass|fail|cancelled|skipped|todo)\b/.test(line)) {
      const match = /^# (\w+) (\d+)$/.exec(line);
      if (!match || counters.has(match[1])) incomplete();
      counters.set(match[1], Number(match[2]));
    }
  }
  if (!count || plan !== count || counters.get('tests') !== count || counters.get('pass') !== count - failing.length ||
      counters.get('fail') !== failing.length || counters.get('cancelled') !== 0 || counters.get('skipped') !== 0 ||
      counters.get('todo') !== 0 || code !== (failing.length ? 1 : 0)) incomplete();
  return { exitCode: code, failing, reproduced: code === 1 };
}

export async function runIsolatedReproduction(p: any, snapshotDir: string) {
  let workDir: string | undefined;
  try {
    const policy = projectPolicy(p);
    const { synthetic, manifest } = researchSnapshot(p, snapshotDir);
    const tests = manifest.map(m => m.path).filter(f => fixtureTest.test(f));
    if (!synthetic || policy.allowSyntheticFixtureTests !== true || !tests.length) unavailable();
    const stateDir = trustedStateDir(p.stateDir);
    const temp = fs.realpathSync.native(os.tmpdir());
    for (const parent of [stateDir, policy.targetRepo]) {
      const rel = path.relative(fs.realpathSync.native(parent), temp);
      if (!path.isAbsolute(rel) && rel.split(path.sep)[0] !== '..') unavailable();
    }
    workDir = fs.mkdtempSync(path.join(temp, 't3-research-'));
    const work = workDir;
    visitVerified(snapshotDir, manifest, policy, (key, bytes) => {
      const dest = path.join(work, key);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, bytes, { flag: 'wx', mode: 0o600 });
    });
    const cmd = resolveRealNode();
    const result = await runIsolated({
      // AppContainer protects the whole runner. Avoid a second Node process per
      // file, which can stall during startup inside the restricted Windows job.
      cmd,
      args: [
        ...(process.platform === 'win32' && cmd !== process.execPath ? ['--preserve-symlinks', '--preserve-symlinks-main'] : []),
        '--test', '--test-isolation=none', '--test-reporter=tap', '--', ...tests.map(f => './' + f),
      ],
      workDir, stateDir, projectDir: policy.targetRepo, readOnly: cmd === process.execPath ? [] : [cmd],
      network: false, env: {}, timeoutMs: 60000, maxOutputBytes: 4 * 1024 * 1024,
    });
    const { code, stdout } = result;
    if (result.timedOut || result.truncated || result.signal || (code !== 0 && code !== 1)) unavailable();
    return parseReproductionTap(stdout, code);
  } catch (error: any) {
    if (error?.code === 'REPRODUCTION_INCOMPLETE' || error?.code === 'SNAPSHOT_MANIFEST_MISSING') throw error;
    return unavailable();
  }
  finally { if (workDir) fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 3 }); }
}
