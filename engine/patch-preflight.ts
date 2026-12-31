import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { computePatchHash } from './patch-binding.ts'
import { checkPathPolicy, findCaseCollisions, pathComponents, validateRelPath, validateUnifiedPatch } from './paths-guard.ts'
import { buildScrubbedEnv, detectPromptInjection, scanForSecrets } from './sanitize.ts'

export type PatchPreflightOptions = {
  targetRepo: string
  baseSha: string
  diff: string
  rationale?: string
  allowedPaths: string[]
  forbiddenPaths?: string[]
  maxFiles?: number
  maxChangedLines?: number
  maxLines?: number
  maxPatchBytes?: number
  expectedTouchedPaths?: string[]
}
export type PatchPreflightResult =
  | { ok: true; patchHash: string; touchedPaths: string[]; filesChanged: number; linesChanged: number }
  | { ok: false; code: string; reason: string }

const fail = (code: string, reason: string) => ({ ok: false as const, code, reason })
const samePaths = (a: string[], b: string[]) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort())
const validPattern = (s: string) => typeof s === 'string' && s.normalize('NFC') === s &&
  !s.includes('\\') && validateRelPath(s.replace(/\/$/, '')).ok
const restricted = new Set(['node_modules', '.circleci', '.gitlab', '.buildkite', '.azure-pipelines',
  '.gitlab-ci.yml', '.gitlab-ci.yaml', 'azure-pipelines.yml', 'azure-pipelines.yaml', 'jenkinsfile',
  'bun.lock', 'bun.lockb', 'composer.json', 'pipfile', 'pipfile.lock', 'uv.lock'])

export function validatePatchAgainstBase(opts: PatchPreflightOptions): PatchPreflightResult {
  try {
    const { targetRepo, baseSha, diff, rationale = '', allowedPaths, forbiddenPaths = [],
      maxFiles = 50, maxLines = opts.maxChangedLines ?? 5000, maxChangedLines = maxLines, maxPatchBytes = 200_000, expectedTouchedPaths } = opts
    if (![maxFiles, maxLines, maxChangedLines, maxPatchBytes].every(n => Number.isSafeInteger(n) && n > 0) ||
        !Array.isArray(allowedPaths) || !allowedPaths.length || !Array.isArray(forbiddenPaths) ||
        ![...allowedPaths, ...forbiddenPaths].every(validPattern))
      return fail('INVALID_POLICY', 'Invalid path or size limits')
    if (typeof diff !== 'string' || !diff.trim() || Buffer.byteLength(diff) > maxPatchBytes ||
        Buffer.from(diff).toString('utf8') !== diff || typeof rationale !== 'string')
      return fail('INVALID_PATCH', 'Empty, invalid or oversized patch')
    for (const text of [diff, rationale]) {
      if (scanForSecrets(text).length) return fail('SECRET_DETECTED', 'Sensitive content detected')
      if (detectPromptInjection(text).length) return fail('PROMPT_INJECTION', 'Suspicious instructions detected')
    }
    if (!path.isAbsolute(targetRepo) || !fs.statSync(targetRepo).isDirectory() ||
        typeof baseSha !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(baseSha))
      return fail('INVALID_BASE', 'Invalid repository or commit')
    const env = { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '',
      GIT_NO_REPLACE_OBJECTS: '1', GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '', GIT_TERMINAL_PROMPT: '0' }
    function git(cwd: string, args: string[], input?: string, objects?: string): string {
      const bytes = execFileSync('git', ['--no-optional-locks', '-c', 'core.fsmonitor=false',
        '-c', 'core.autocrlf=false', ...args], {
        cwd, input, env: objects ? { ...env, GIT_ALTERNATE_OBJECT_DIRECTORIES: objects } : env,
        windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], timeout: 30_000, maxBuffer: 64 * 1024 * 1024,
      })
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
    }
    const repo = fs.realpathSync(targetRepo)
    const root = git(repo, ['rev-parse', '--show-toplevel']).trimEnd()
    const head = () => git(repo, ['rev-parse', '--verify', 'HEAD^{commit}']).trim()
    if (path.relative(repo, fs.realpathSync(root)) || head() !== baseSha)
      return fail('BASE_CHANGED', 'Target HEAD differs from pinned base')
    const objects = fs.realpathSync(git(repo, ['rev-parse', '--path-format=absolute', '--git-path', 'objects']).trimEnd())
    if (objects.includes(path.delimiter)) return fail('INVALID_BASE', 'Ambiguous object directory')
    const temp = fs.realpathSync(os.tmpdir())
    const rel = path.relative(repo, temp)
    if (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep))
      return fail('INVALID_BASE', 'Temporary directory inside target')
    const dir = fs.mkdtempSync(path.join(temp, 'patch-preflight-'))
    try {
      // Only committed objects are shared for reading. Index, configuration and new blobs stay here.
      git(dir, ['init', '--bare', '--template=', '--object-format=' + (baseSha.length === 40 ? 'sha1' : 'sha256'), '.'])
      const isolated = (args: string[], input?: string) => git(dir, args, input, objects)
      const existing: string[] = []
      const special = new Set<string>()
      for (const entry of isolated(['ls-tree', '-r', '-t', '-z', baseSha]).split('\0').filter(Boolean)) {
        const name = entry.slice(entry.indexOf('\t') + 1)
        existing.push(name)
        if (/^(120000|160000) /.test(entry)) special.add(name)
      }
      // maxChangedLines counts additions + deletions, excluding headers and context.
      const policy = { allow: allowedPaths, deny: forbiddenPaths, maxFiles, maxBytes: maxPatchBytes, maxLines }
      const parsed = validateUnifiedPatch(diff, policy, existing)
      const components = pathComponents(parsed.paths)
      if (!parsed.ok || components.some(p => special.has(p) || restricted.has(path.posix.basename(p).toLowerCase()) || p.normalize('NFC') !== p) ||
          findCaseCollisions(components, existing).length)
        return fail('PATCH_REJECTED', 'Unsafe patch, path or file mode')
      isolated(['read-tree', baseSha])
      try {
        isolated(['apply', '--cached', '--check', '--whitespace=nowarn', '-'], diff)
        isolated(['apply', '--cached', '--whitespace=nowarn', '-'], diff)
      } catch { return fail('NOT_APPLICABLE', 'Patch does not apply to pinned base') }

      const staged = (format: string) => isolated(['diff', '--cached', format, '-z', '--no-renames',
        '--no-ext-diff', '--no-textconv', baseSha, '--']).split('\0').slice(0, -1)
      const raw = staged('--raw')
      const touchedPaths: string[] = []
      for (let i = 0; i < raw.length; i += 2) {
        const p = raw[i + 1]
        const checked = checkPathPolicy(p, policy)
        if (!/^:(000000|100644|100755) (000000|100644|100755) [a-f0-9]+ [a-f0-9]+ [AMD]$/.test(raw[i]) ||
            !checked.ok || checked.path !== p)
          return fail('PATCH_REJECTED', 'Unsafe staged path or mode')
        touchedPaths.push(p)
      }
      touchedPaths.sort()
      if (!touchedPaths.length || touchedPaths.length > maxFiles || !samePaths(touchedPaths, parsed.paths) ||
          (expectedTouchedPaths !== undefined && (!Array.isArray(expectedTouchedPaths) || !samePaths(touchedPaths, expectedTouchedPaths))))
        return fail('PATH_MISMATCH', 'Empty, excessive or unexpected staged paths')
      let linesChanged = 0
      const counted: string[] = []
      for (const stat of staged('--numstat')) {
        const m = /^(\d+)\t(\d+)\t(.+)$/.exec(stat)
        if (!m) return fail('PATCH_REJECTED', 'Binary or invalid staged change')
        linesChanged += Number(m[1]) + Number(m[2])
        counted.push(m[3])
      }
      if (!samePaths(counted, touchedPaths) || !Number.isSafeInteger(linesChanged) || linesChanged > maxChangedLines)
        return fail('PATCH_REJECTED', 'Invalid or excessive change statistics')
      if (head() !== baseSha) return fail('BASE_CHANGED', 'Target HEAD changed during preflight')
      return { ok: true, patchHash: computePatchHash(diff), touchedPaths, filesChanged: touchedPaths.length, linesChanged }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
    }
  } catch { return fail('PREFLIGHT_FAILED', 'Unable to verify repository or temporary index') }
}
