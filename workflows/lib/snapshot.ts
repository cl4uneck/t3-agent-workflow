import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { runT3Async } from '../../engine/t3-cli.ts';
import { buildScrubbedEnv, redactSecrets, redactStructured, validateSnapshotTree } from '../../engine/sanitize.ts';
import type { SnapshotPolicy, ManifestEntry } from '../../engine/sanitize.ts';
import { assertSafePathNoSymlinks } from '../../engine/executor.ts';
import { isPatternAllowedByPolicy, validateTreePaths, matchesAllowedPath, validateRelPath } from '../../engine/paths-guard.ts';

/** The operator sets the root in the server environment; callers cannot select it. */
export function trustedStateDir(payloadStateDir?: unknown): string {
  const configured = process.env.T3_WORKFLOW_STATE_DIR;
  if (!configured || !path.isAbsolute(configured)) throw new Error('T3_WORKFLOW_STATE_DIR must be absolute');
  const root = path.resolve(configured);
  if (payloadStateDir !== undefined && (typeof payloadStateDir !== 'string' || !path.isAbsolute(payloadStateDir) || path.resolve(payloadStateDir) !== root)) throw new Error('untrusted stateDir');
  ensureTrustedParent(root, path.join(root, 'state'));
  return root;
}

export function ensureTrustedParent(root: string, dest: string): void {
  assertSafePathNoSymlinks(path.dirname(dest), root);
  const relative = path.relative(root, path.dirname(dest));
  if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) throw new Error('destination outside trusted root');
  const absolute = path.resolve(root);
  let current = path.parse(absolute).root;
  for (const part of path.relative(current, path.dirname(dest)).split(path.sep).filter(Boolean)) {
    current = path.join(current, part);
    try {
      const st = fs.lstatSync(current);
      if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('symlink in trusted path');
    }
    catch (e: any) { if (e?.code !== 'ENOENT') throw e; fs.mkdirSync(current); }
  }
}

export function trustedPolicy(): any {
  const root = trustedStateDir();
  const file = process.env.T3_WORKFLOW_POLICY_FILE;
  if (!file) throw new Error('trusted policy required');
  if (!path.isAbsolute(file)) throw new Error('policy file must be absolute');
  const config = path.join(root, 'config');
  const relative = path.relative(config, path.resolve(file));
  if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) throw new Error('policy file outside trusted config directory');
  ensureTrustedParent(root, file);
  if (!fs.lstatSync(file).isFile()) throw new Error('policy file is a symlink');
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

export function safeStateFile(root: string, relative: string): string {
  const file = path.join(root, relative);
  ensureTrustedParent(root, file);
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  if (st && (!st.isFile() || st.isSymbolicLink())) throw new Error('unsafe state file');
  return file;
}

export function workflowOutput<T>(value: T): T {
  return redactStructured(value, { workflowTransport: true });
}

export function constrainedPaths(request: unknown, allowed: string[]): string[] {
  if (!Array.isArray(allowed) || !allowed.length || !Array.isArray(request)) throw new Error('allowedSnapshotPaths required');
  for (const item of request) {
    if (typeof item !== 'string' || !validateRelPath(item.replace(/\/$/, '')).ok ||
        !isPatternAllowedByPolicy(item, allowed))
      throw new Error('snapshotAllow outside trusted policy');
  }
  return request;
}

function offlineGitEnv() {
  return { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '',
    GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1', GIT_PROTOCOL_FROM_USER: '0', GIT_ALLOW_PROTOCOL: '' };
}

export function assertGitRoot(repoPath: string): string {
  assertSafePathNoSymlinks(repoPath);
  const repo = fs.realpathSync.native(repoPath);
  const top = execFileSync('git', ['--no-optional-locks', 'rev-parse', '--show-toplevel'], {
    cwd: repo, encoding: 'utf8', stdio: 'pipe', windowsHide: true,
    env: offlineGitEnv(),
  }).replace(/\r?\n$/, '');
  if (!path.isAbsolute(top) || path.relative(repo, fs.realpathSync.native(top)) !== '')
    throw new Error('registered repository must equal Git top-level');
  return repo;
}

/** All workflow entry points resolve this binding before using Git or dispatching agents. */
export function projectPolicy(p: any) {
  const policy = snapshotReadPolicy(p);
  assertGitRoot(policy.targetRepo);
  return policy;
}

/** Recheck the current binding and path policy for static reads without launching Git. */
export function snapshotReadPolicy(p: any) {
  trustedStateDir(p.stateDir);
  const config = trustedPolicy();
  const id = p.projectId ?? p.proposal?.project;
  if (typeof id !== 'string' || !id.trim() || (p.proposal && p.proposal.project !== id)) throw new Error('invalid project');
  const bindings = config.projects ?? config.allowedRepos;
  const entry = Array.isArray(bindings) ? (config.projectId === id && bindings.every(x => typeof x === 'string')
    ? { allowedRepos: bindings } : bindings.find(x => x?.projectId === id))
    : bindings && Object.hasOwn(bindings, id) ? bindings[id] : undefined;
  if (!entry || !path.isAbsolute(p.targetRepo)) throw new Error('unregistered project or repo');
  const project = typeof entry === 'string' ? { targetRepo: entry } : Array.isArray(entry) ? { allowedRepos: entry } : entry;
  if (project.projectId !== undefined && project.projectId !== id) throw new Error('project binding mismatch');
  const repos = project.allowedRepos ?? [project.targetRepo ?? project.repo ?? project.repoPath ?? project.realpath ?? project.path];
  assertSafePathNoSymlinks(p.targetRepo);
  const targetRepo = fs.realpathSync.native(p.targetRepo);
  if (!Array.isArray(repos) || !repos.some(repo => typeof repo === 'string' && path.isAbsolute(repo) &&
      path.relative(path.resolve(repo), targetRepo) === '') || path.relative(path.resolve(p.targetRepo), targetRepo) !== '')
    throw new Error('unregistered repository');
  const policy = { ...config, ...project, projectId: id, targetRepo };
  if (project.managedBy === 't3-flow') {
    if (project.baseSha !== p.baseSha) throw new Error('untrusted project SHA');
    if (project.allowSyntheticFixtureTests === true) {
      const root = config.flowProfile?.profileRoot;
      if (typeof root !== 'string' || !path.isAbsolute(root) || project.pinnedSyntheticFixtureSha !== p.baseSha ||
          !['csv-solo', 'csv-team'].some(name => path.relative(path.join(root, 'tutorial', name), targetRepo) === ''))
        throw new Error('untrusted tutorial repository or SHA');
    }
    if (p.mode === 'agent' && project.allowAgentMode !== true) throw new Error('workflow mode not permitted');
  }
  const stateRelative = path.relative(targetRepo, trustedStateDir());
  if (stateRelative.split(path.sep)[0] !== '..' && !path.isAbsolute(stateRelative)) throw new Error('state must be outside target');
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(p.baseSha) ||
      (policy.pinnedSyntheticFixtureSha !== undefined && policy.pinnedSyntheticFixtureSha !== p.baseSha))
    throw new Error('untrusted fixture SHA');
  const mode = p.mode === undefined ? 'deterministic' : p.mode;
  if (mode !== 'agent' && !(mode === 'deterministic' && policy.allowDeterministicMode === true))
    throw new Error('workflow mode not permitted');
  if (p.researchReviewerModel !== undefined || p.models !== undefined || p.researchReview !== undefined || p.reviewerModel !== undefined ||
      Object.keys(p).some(k => k.endsWith('ModelFamily') && (k !== 'authorModelFamily' || !p.proposal)) ||
      (mode === 'agent' && p.independentReview !== undefined)) throw new Error('payload models or review not trusted');
  if ((p.allowSyntheticFixtureTests || p.executionPolicy === 'synthetic_trusted_fixture') && policy.allowSyntheticFixtureTests !== true)
    throw new Error('synthetic tests not permitted');
  policy.snapshotAllow = constrainedPaths(p.snapshotAllow === undefined ? policy.allowedSnapshotPaths : p.snapshotAllow, policy.allowedSnapshotPaths);
  return policy;
}

/**
 * Registers an isolated snapshot directory as a read-only T3 project so `agent.try` branches
 * (triage research lanes / fix independent reviewer) can run against it with no write authority.
 * The operator must configure `agentProject.t3Executable` (absolute T3 launcher) and
 * `agentProject.t3Home` (absolute isolated data dir) in the trusted server policy. Any absence,
 * mismatch, or registration failure fails closed so the caller can refuse agent mode.
 */
export async function registerSnapshotProject(snapshotDir: string): Promise<string> {
  const agentProject = trustedPolicy().agentProject;
  const t3Executable = String(agentProject?.t3Executable ?? '');
  const t3Home = String(agentProject?.t3Home ?? '');
  if (!t3Executable || !t3Home || !path.isAbsolute(t3Executable) || !path.isAbsolute(t3Home)) throw new Error('agentProject.t3Executable and agentProject.t3Home must be absolute paths in the trusted policy file');
  if (!fs.existsSync(t3Executable) || !fs.existsSync(t3Home)) throw new Error('agentProject t3Executable/t3Home do not exist on disk');
  assertSafePathNoSymlinks(snapshotDir);
  const resolved = fs.realpathSync.native(snapshotDir);
  if (!path.isAbsolute(resolved) || !fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) throw new Error('snapshot project directory does not exist or is not a directory');
  const result = await runT3Async(['project', 'add', resolved, '--title', 't3-multi-agent-' + path.basename(resolved).slice(0, 48)],
    { executable: t3Executable, baseDir: t3Home, t3Home, allowFailure: true });
  if (result.status !== 0 && !/\bProjectAlreadyExistsError\b/.test(result.stderr + result.stdout))
    throw new Error('snapshot registration failed: ' + redactSecrets(result.stderr).slice(0, 500));
  return resolved;
}

/** Blocked paths from the trusted server policy (v1.1 entries); absent in hand-written v1 policies. */
export function excludedSnapshotPaths(policy: any): string[] {
  const paths = [policy?.excludedPaths, policy?.autoFix?.excludedPaths];
  if (paths.some(value => value !== undefined &&
      (!Array.isArray(value) || Array.from(value).some(item => typeof item !== 'string' || !item.trim()))))
    throw new Error('INVALID_EXCLUDED_SNAPSHOT_PATHS');
  return [...(paths[0] ?? []), ...(paths[1] ?? [])];
}

export function blockedSnapshotPaths(policy: any): string[] {
  const b = policy?.blockedPaths;
  if (b === undefined) return [];
  if (!Array.isArray(b) || b.some((x: unknown) => typeof x !== 'string')) throw new Error('invalid blockedPaths in trusted policy');
  return b;
}

/** Export only a fixed commit, never its Git metadata. The destination must not exist. */
export function exportSanitizedSnapshot(input: { targetRepo: string; baseSha: string; destDir: string; policy: SnapshotPolicy; allowedSnapshotPaths: string[]; extraSecretMarkers?: string[]; blockedPaths?: string[]; excludeReferencePatches?: boolean; excludedPaths?: string[] }): { snapshotDir: string; manifest: ManifestEntry[]; baseSha: string } {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(input.baseSha)) throw new Error('invalid baseSha');
  const dest = path.resolve(input.destDir);
  const root = trustedStateDir();
  ensureTrustedParent(root, dest);
  const repo = assertGitRoot(input.targetRepo);
  constrainedPaths(input.policy.allow, input.allowedSnapshotPaths);
  const relative = path.relative(repo, dest);
  if (!relative || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative))) throw new Error('snapshot must be outside target repository');
  // Refuse links and unsafe names before extraction, not after a tar reader could follow them.
  const options = { cwd: repo, env: offlineGitEnv(),
    stdio: 'pipe' as const, windowsHide: true, maxBuffer: 64 * 1024 * 1024 };
  try {
    const names = execFileSync('git', ['--no-optional-locks', 'ls-tree', '-r', '-z', '--name-only', input.baseSha], options);
    const paths = new TextDecoder('utf-8', { fatal: true }).decode(names).split('\0').filter(Boolean);
    if (!validateTreePaths(paths).ok) throw new Error('unsafe tree paths');
    const entries = execFileSync('git', ['--no-optional-locks', 'ls-tree', '-r', '-z', '--full-tree', input.baseSha], { ...options, encoding: 'utf8' });
    for (const entry of entries.split('\0').filter(Boolean)) {
      const tab = entry.indexOf('\t');
      const match = /^(\d+) (\w+) [a-f0-9]+$/.exec(entry.slice(0, tab));
      if (tab < 0 || !match || match[1] === '120000' || match[2] !== 'blob' || !validateRelPath(entry.slice(tab + 1)).ok || entry.slice(tab + 1).split('/').some(p => p.toLowerCase() === '.git')) throw new Error('unsafe archive entry');
    }
    // Export ONLY the allowed snapshot paths: files outside them never reach the snapshot (v1.1).
    // Keep the resolved directory marker for matching. Only Git's literal pathspec needs it removed.
    const pathspecs = input.policy.allow
      .filter(pattern => paths.some(p => matchesAllowedPath(p, [pattern])))
      .map(pattern => pattern.replace(/\/$/, ''));
    if (!pathspecs.length) throw new Error('no files under the allowed snapshot paths');
    // Blocked paths (v1.1 policy) are excluded even when nested inside an allowed snapshot path.
    const references = input.excludeReferencePatches ? paths.filter(p => /\.(patch|diff)$/i.test(p)) : [];
    const blocked = [...(input.blockedPaths ?? []), ...(input.excludedPaths ?? []), ...references].map(b => b.replace(/\/$/, '')).filter(Boolean);
    if (blocked.some(b => !validateRelPath(b).ok)) throw new Error('invalid blocked path');
    fs.mkdirSync(dest);
    try {
      const archive = execFileSync('git', ['--no-optional-locks', 'archive', '--format=tar', input.baseSha, '--', ...pathspecs.map(a => `:(literal)${a}`), ...blocked.map(b => `:(exclude,literal)${b}`)], { ...options, maxBuffer: 256 * 1024 * 1024 });
      execFileSync('tar', ['-xf', '-', '-C', dest], { ...options, input: archive, maxBuffer: 1024 * 1024 });
      const result = validateSnapshotTree(dest, input.policy, input.extraSecretMarkers);
      // Skipped files remain physically present and therefore must never reach an agent.
      if (!result.ok || result.skipped.length) throw new Error(`snapshot rejected: ${JSON.stringify({ violations: result.violations.map(v => ({ ...v, reason: v.reason.split(':')[0] })), skipped: result.skipped })}`);
      if (result.manifest.some(file => !matchesAllowedPath(file.path, input.allowedSnapshotPaths)))
        throw new Error('snapshot file outside trusted policy');
      if (result.manifest.some(file => blocked.some(b => file.path.toLowerCase() === b.toLowerCase() || file.path.toLowerCase().startsWith(b.toLowerCase() + '/'))))
        throw new Error('snapshot file under a blocked path');
      return { snapshotDir: dest, manifest: result.manifest, baseSha: input.baseSha };
    } catch (error) {
      fs.rmSync(dest, { recursive: true, force: true });
      throw error;
    }
  } catch (e: any) { throw new Error(redactSecrets(String(e.stderr || e.message)).slice(0, 2000)); }
}
