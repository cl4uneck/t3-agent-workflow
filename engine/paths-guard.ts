// M4: Windows + POSIX hardened path guard and unified-diff patch validator.
// Erasable TypeScript only, node built-ins only.
import * as fs from 'node:fs';
import * as path from 'node:path';

export type PathPolicy = {
  /** Allowed repo-relative prefixes ("src/") or exact files ("README.md"). Empty = deny everything. */
  allow: string[];
  /** Extra deny prefixes/exact paths (case-insensitive). */
  deny?: string[];
  /** Exact normalized paths that lift the *soft* deny (.env*, private keys). Never lifts hard denies. */
  override?: string[];
  maxFiles?: number;
  maxBytes?: number;
  maxLines?: number;
};

export type PathCheck = { ok: true; path: string } | { ok: false; reason: string };

export type PatchFile = { oldPath: string | null; newPath: string | null };
export type PatchResult = {
  ok: boolean;
  errors: string[];
  files: PatchFile[];
  paths: string[];
  stats: { files: number; bytes: number; lines: number };
};

const WIN_RESERVED = /^(con|prn|aux|nul|conin\$|conout\$|clock\$|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])$/i;
const HARD_DENY_BASENAMES = new Set([
  'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml',
  'yarn.lock', 'triage.ts', '.npmrc', '.yarnrc', '.yarnrc.yml', '.gitattributes', '.gitmodules',
  '.gitignore', 'tsconfig.json', 'codeowners', 'requirements.txt', 'cargo.toml', 'cargo.lock', 'go.mod', 'go.sum', 'pyproject.toml', 'poetry.lock', 'gemfile.lock', 'composer.lock',
]);
const HARD_DENY_DIRS = ['.git', '.github', '.husky', 'hooks', '.githooks', '.vscode', 'policy', 'config'];
const BINARY_EXT = new Set([
  'exe', 'dll', 'so', 'dylib', 'bin', 'o', 'a', 'class', 'jar', 'zip', 'gz', 'tgz', 'tar', '7z', 'rar',
  'png', 'jpg', 'jpeg', 'gif', 'bmp', 'ico', 'webp', 'pdf', 'wasm', 'node', 'pyc', 'mp3', 'mp4', 'mov',
  'woff', 'woff2', 'ttf', 'otf', 'sqlite', 'db',
]);
const KEY_EXT = new Set(['pem', 'key', 'p12', 'pfx', 'jks', 'keystore', 'ppk', 'asc', 'gpg']);

/** Validate a repo-relative path (Windows + POSIX rules). Returns normalized forward-slash path. */
export function validateRelPath(input: string): PathCheck {
  if (typeof input !== 'string' || input.length === 0) return { ok: false, reason: 'empty_path' };
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(input)) return { ok: false, reason: 'control_char' };
  if (/[<>"|?*]/.test(input)) return { ok: false, reason: 'invalid_char' };
  if (input.startsWith('/') || input.startsWith('\\')) {
    return { ok: false, reason: /^(\\\\|\/\/)/.test(input) ? 'unc_path' : 'absolute_path' };
  }
  if (/^[A-Za-z]:/.test(input)) return { ok: false, reason: 'drive_path' };
  const norm = input.replace(/\\/g, '/');
  const segs = norm.split('/');
  for (const seg of segs) {
    if (seg === '') return { ok: false, reason: 'empty_segment' };
    if (seg === '.') return { ok: false, reason: 'dot_segment' };
    if (seg === '..') return { ok: false, reason: 'traversal' };
    if (seg.includes(':')) return { ok: false, reason: 'alternate_data_stream' };
    if (/[. ]$/.test(seg)) return { ok: false, reason: 'trailing_dot_or_space' };
    const stem = seg.split('.')[0].replace(/ +$/, '');
    if (WIN_RESERVED.test(stem)) return { ok: false, reason: 'reserved_device_name' };
  }
  return { ok: true, path: segs.join('/') };
}

function extOf(base: string): string {
  const i = base.lastIndexOf('.');
  return i <= 0 ? '' : base.slice(i + 1);
}

/** Paths that must never be exposed to agents / written to (secrets, keys). */
export function isSecretBearingPath(normPath: string): boolean {
  const lower = normPath.toLowerCase();
  const base = lower.split('/').pop() ?? '';
  if (base === '.env' || base.startsWith('.env.') || base === '.envrc') return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)/.test(base)) return true;
  if (KEY_EXT.has(extOf(base))) return true;
  if (base === '.netrc' || base === '_netrc' || base === 'credentials') return true;
  return false;
}

export function isHardDenied(normPath: string): string | null {
  const lower = normPath.toLowerCase();
  const segs = lower.split('/');
  const base = segs[segs.length - 1];
  for (const d of segs.slice(0, -1)) if (HARD_DENY_DIRS.includes(d)) return `hard_deny_dir:${d}`;
  if (HARD_DENY_DIRS.includes(base) && segs.length === 1) return `hard_deny_dir:${base}`;
  if (segs[0] === '.git' || base === '.git') return 'hard_deny_dir:.git';
  if (HARD_DENY_BASENAMES.has(base)) return `hard_deny_file:${base}`;
  if (/^(policy|\.?config)\.[a-z0-9]+$/.test(base) || /\.config\.[a-z0-9]+$/.test(base) || /^\.?(eslintrc|prettierrc)/.test(base)) {
    return 'hard_deny_config';
  }
  if (BINARY_EXT.has(extOf(base))) return 'binary_file';
  return null;
}

/** Full policy check for one path: syntax, hard deny, soft deny, allowlist. */
export function checkPathPolicy(input: string, policy: PathPolicy): PathCheck {
  const v = validateRelPath(input);
  if (!v.ok) return v;
  const p = v.path;
  const lower = p.toLowerCase();
  const hard = isHardDenied(p);
  if (hard) return { ok: false, reason: hard };
  const overridden = (policy.override ?? []).some((o) => o.replace(/\\/g, '/').toLowerCase() === lower);
  if (isSecretBearingPath(p) && !overridden) return { ok: false, reason: 'secret_bearing_path' };
  for (const d of policy.deny ?? []) {
    const dl = d.replace(/\\/g, '/').toLowerCase();
    if (lower === dl || (dl.endsWith('/') ? lower.startsWith(dl) : lower.startsWith(dl + '/'))) {
      return { ok: false, reason: 'policy_deny' };
    }
  }
  if (!matchesAllowedPath(p, policy.allow)) return { ok: false, reason: 'not_in_allowlist' };
  return { ok: true, path: p };
}

/**
 * Shared allowlist matcher (used by BOTH paths-guard policy checks and the snapshot
 * scanner in sanitize.ts). Semantics:
 *  - 'src/'            => directory prefix, matches 'src/...' only
 *  - 'README.md'       => EXACT file match ('README.md' matches ONLY 'README.md', never 'README.md/sub')
 *  - 'src'             => legacy dir allowlist without trailing '/' (no dot): matches 'src' or 'src/...'
 * All comparisons are case-insensitive and NFC-normalized.
 */
export function matchesAllowedPath(relPath: string, allowlist: readonly string[]): boolean {
  const lower = relPath.replace(/\\/g, '/').normalize('NFC').toLowerCase();
  return allowlist.some((a) => {
    const al = a.replace(/\\/g, '/').normalize('NFC').toLowerCase();
    if (al.endsWith('/')) return lower.startsWith(al);
    if (al.includes('.')) return lower === al;
    return lower === al || lower.startsWith(al + '/');
  });
}

/** Compare patterns without dropping a directory's trailing slash. */
export function isPatternAllowedByPolicy(requestedPattern: string, policyPatterns: readonly string[]): boolean {
  const pattern = requestedPattern.replace(/\\/g, '/');
  const rel = pattern.endsWith('/') ? pattern.slice(0, -1) : pattern;
  return validateRelPath(rel).ok && matchesAllowedPath(pattern, policyPatterns);
}

/** Returns list of case collisions among `paths` and against `existingFiles` (different case, same lowercase; NFC-normalized so NFD/NFC variants collide). */
export function findCaseCollisions(paths: string[], existingFiles: string[] = []): string[] {
  const seen = new Map<string, string>();
  const out: string[] = [];
  const key = (s: string) => s.replace(/\\/g, '/').normalize('NFC').toLowerCase();
  for (const e of existingFiles) {
    const n = e.replace(/\\/g, '/');
    const k = key(n);
    if (seen.has(k) && seen.get(k) !== n) out.push(`${seen.get(k)} <-> ${n}`);
    if (!seen.has(k)) seen.set(k, n);
  }
  const local = new Map<string, string>();
  for (const raw of paths) {
    const n = raw.replace(/\\/g, '/');
    const k = key(n);
    const prev = local.get(k) ?? seen.get(k);
    if (prev !== undefined && prev !== n) out.push(`${prev} <-> ${n}`);
    if (!local.has(k)) local.set(k, n);
  }
  return out;
}

export function validateTreePaths(paths: readonly string[]): { ok: boolean; errors: string[] } {
  const errors = findCaseCollisions([...paths]).map(c => `case_collision:${c}`);
  for (const p of paths) {
    const check = validateRelPath(p);
    if (!check.ok) errors.push(`${check.reason}:${p}`);
  }
  return { ok: errors.length === 0, errors };
}

/** Include directory spellings so src/a and SRC/b cannot alias on Windows. */
export function pathComponents(paths: readonly string[]): string[] {
  const names = new Set<string>();
  for (const file of paths) {
    let current = file;
    while (current && !names.has(current)) {
      names.add(current);
      const slash = current.lastIndexOf('/');
      if (slash < 0) break;
      current = current.slice(0, slash);
    }
  }
  return [...names];
}

function stripPatchPath(raw: string): string | null | { error: string } {
  let s = raw.replace(/\t.*$/, '');
  if (s.startsWith('"')) return { error: 'quoted_path_not_supported' };
  if (s === '/dev/null') return null;
  if (!(s.startsWith('a/') || s.startsWith('b/'))) return { error: 'missing_ab_prefix' };
  s = s.slice(2);
  return s;
}

export function validateUnifiedPatch(patchText: string, policy: PathPolicy, existingFiles: string[] = []): PatchResult {
  const errors: string[] = [];
  const files: PatchFile[] = [];
  const bytes = Buffer.byteLength(patchText, 'utf8');
  const maxBytes = policy.maxBytes ?? 200_000;
  const maxLines = policy.maxLines ?? 5_000;
  const maxFiles = policy.maxFiles ?? 50;
  if (bytes > maxBytes) errors.push(`patch_too_large_bytes:${bytes}`);
  if (patchText.includes('\u0000')) errors.push('nul_in_patch');
  const lines = patchText.split(/\r?\n/);
  if (lines.length > maxLines) errors.push(`patch_too_many_lines:${lines.length}`);

  let cur: PatchFile | null = null;
  let oldRem = 0;
  let newRem = 0;
  const pathSet: string[] = [];
  const checkP = (p: string, ctx: string) => {
    const r = checkPathPolicy(p, policy);
    if (!r.ok) errors.push(`${ctx}:${r.reason}:${JSON.stringify(p)}`);
    else if (!pathSet.includes(r.path)) pathSet.push(r.path);
  };
  type FileState = { fromDiffGit: boolean; sawOld: boolean; sawNew: boolean; oldSet: Set<string | null>; newSet: Set<string | null> };
  let st: FileState | null = null;
  const startFile = (fromDiffGit: boolean) => {
    cur = { oldPath: null, newPath: null };
    files.push(cur);
    st = { fromDiffGit, sawOld: false, sawNew: false, oldSet: new Set<string | null>(), newSet: new Set<string | null>() };
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (oldRem > 0 || newRem > 0) {
      const c = line[0];
      if (c === ' ' || line === '') { oldRem--; newRem--; continue; }
      if (c === '-') { oldRem--; continue; }
      if (c === '+') { newRem--; continue; }
      if (c === '\\') continue;
      errors.push(`malformed_hunk_line:${i + 1}`);
      oldRem = newRem = 0;
    }
    if (line.startsWith('\\')) continue;
    if (line.startsWith('GIT binary patch')) { errors.push('binary_patch'); continue; }
    if (/^Binary files .* differ$/.test(line)) { errors.push('binary_patch'); continue; }
    if (line.startsWith('diff --git ')) {
      startFile(true);
      const m = /^diff --git (a\/.+) (b\/.+)$/.exec(line);
      if (!m) { errors.push(`bad_diff_header:${i + 1}`); continue; }
      const a = stripPatchPath(m[1]);
      const b = stripPatchPath(m[2]);
      for (const x of [a, b]) {
        if (x && typeof x === 'object') errors.push(`bad_diff_header:${x.error}`);
        else if (typeof x === 'string') checkP(x, 'diff_header');
      }
      if (cur && st) {
        if (typeof a === 'string') { (cur as PatchFile).oldPath = a; st.oldSet.add(a); }
        else st.oldSet.add(null);
        if (typeof b === 'string') { (cur as PatchFile).newPath = b; st.newSet.add(b); }
        else st.newSet.add(null);
      }
      continue;
    }
    let m: RegExpExecArray | null;
    if ((m = /^(?:old|new|deleted file|new file) mode (\d+)/.exec(line))) {
      const mode = m[1];
      if (mode === '120000') errors.push('symlink_mode_120000');
      else if (mode === '160000') errors.push('submodule_mode_160000');
      else if (!/^100(644|755)$/.test(mode)) errors.push(`unsupported_mode:${mode}`);
      continue;
    }
    if ((m = /^(?:rename|copy) (from|to) (.+)$/.exec(line))) {
      checkP(m[2], `rename_${m[1]}`);
      if (st) { if (m[1] === 'from') st.oldSet.add(m[2]); else st.newSet.add(m[2]); }
      continue;
    }
    if (/^(similarity|dissimilarity) index /.test(line)) continue;
    if (line.startsWith('--- ') || line.startsWith('+++ ')) {
      const isOld = line.startsWith('--- ');
      const r = stripPatchPath(line.slice(4));
      if (r && typeof r === 'object') { errors.push(`bad_file_header:${r.error}`); continue; }
      const p: string | null = typeof r === 'string' ? r : null;
      if (!cur || !st) startFile(false);
      if (st) {
        if (st.fromDiffGit) {
          // Strict correspondence with the diff --git / rename headers.
          // /dev/null is the standard git signal for create/delete and is always acceptable.
          const sets = isOld ? st.oldSet : st.newSet;
          if (sets.size > 0 && p !== null && !sets.has(p)) errors.push(`header_path_mismatch:${isOld ? 'old' : 'new'}:${JSON.stringify(p)}`);
        } else if (isOld ? st.sawOld : st.sawNew) {
          // A plain unified diff without `diff --git` headers: a repeated header is the
          // start of the NEXT file (counts towards maxFiles), unless it is malformed.
          if (st.sawOld && st.sawNew) startFile(false);
          else errors.push(`duplicate_header:${isOld ? 'old' : 'new'}:${i + 1}`);
        }
        if (isOld) st.sawOld = true; else st.sawNew = true;
      }
      if (p !== null) {
        checkP(p, isOld ? 'old_path' : 'new_path');
        if (isOld) (cur as unknown as PatchFile).oldPath = p;
        else (cur as unknown as PatchFile).newPath = p;
      }
      continue;
    }
    if (line.startsWith('@@')) {
      const hm = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(line);
      if (!hm) { errors.push(`malformed_hunk_header:${i + 1}`); continue; }
      oldRem = hm[1] === undefined ? 1 : Number(hm[1]);
      newRem = hm[2] === undefined ? 1 : Number(hm[2]);
      continue;
    }
  }
  if (oldRem > 0 || newRem > 0) errors.push('truncated_hunk');

  if (files.length === 0) errors.push('no_files_in_patch');
  if (pathSet.length > maxFiles) errors.push(`too_many_files:${pathSet.length}`);
  const touched = files.flatMap((f) => [f.oldPath, f.newPath]).filter((x): x is string => typeof x === 'string');
  for (const c of findCaseCollisions([...touched, ...pathSet], existingFiles)) errors.push(`case_collision:${c}`);
  return { ok: errors.length === 0, errors, files, paths: pathSet, stats: { files: pathSet.length, bytes, lines: lines.length } };
}

const IS_WIN = process.platform === 'win32';
function norm(p: string): string {
  const r = path.resolve(p);
  return IS_WIN ? r.toLowerCase() : r;
}
function contained(root: string, target: string): boolean {
  const rel = path.relative(norm(root), norm(target));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Walks every component from rootDir down; rejects symlinks, junctions/reparse points and any
 * realpath escaping the root. Missing trailing components are allowed (to-be-created files).
 * Returns the absolute path inside the real root.
 */
export function assertSafeRealPath(rootDir: string, relPath: string): string {
  const v = validateRelPath(relPath);
  if (!v.ok) throw new Error(`unsafe_path:${v.reason}`);
  const realRoot = fs.realpathSync(rootDir);
  const segs = v.path.split('/');
  let cur = realRoot;
  let i = 0;
  for (; i < segs.length; i++) {
    const seg = segs[i];
    cur = path.join(cur, seg);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cur);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') break;
      throw e;
    }
    if (st.isSymbolicLink()) throw new Error(`unsafe_path:symlink_or_junction:${seg}`);
    const real = fs.realpathSync(cur);
    if (!contained(realRoot, real)) throw new Error(`unsafe_path:escapes_root:${seg}`);
    if (norm(real) !== norm(cur)) throw new Error(`unsafe_path:reparse_point:${seg}`);
  }
  // Every component from the first missing directory on is a to-be-created path:
  // append ALL remaining validated relative segments so the full path is preserved.
  // (cur already contains the first missing segment, so append starts after it.)
  for (let j = i + 1; j < segs.length; j++) cur = path.join(cur, segs[j]);
  if (!contained(realRoot, cur)) throw new Error('unsafe_path:escapes_root');
  return cur;
}
