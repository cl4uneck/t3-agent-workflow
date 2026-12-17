// cli/install.ts — validates triage.ts, installs versioned loader shims for
// workflows/triage.ts, workflows/fix.ts and workflows/lib/ into --t3-workflows-dir.
// NEVER touches the user's global settings.json; prints manual Labs-verification steps.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { createHash, randomBytes } from 'node:crypto'
import { validateConfig } from '../engine/config.ts'
import type { CliContext } from './main.ts'

type TriageValidation = { ok: true; project: string } | { ok: false; error: string }

async function validateTriage(file: string): Promise<TriageValidation> {
  try {
    const canonical = fs.realpathSync(path.join(import.meta.dirname, '..', 'triage.ts'))
    const resolved = fs.realpathSync(file)
    if (resolved === canonical) {
      const mod = await import(pathToFileURL(canonical).href) as Record<string, unknown>
      const config = (mod.default as Record<string, unknown> | undefined) ?? mod
      const valid = validateConfig(config)
      return { ok: true, project: valid.project }
    }
    const config: unknown = path.extname(resolved).toLowerCase() === '.json' ? JSON.parse(fs.readFileSync(resolved, 'utf8')) : ((await import(pathToFileURL(resolved).href)).default ?? await import(pathToFileURL(resolved).href))
    const valid = validateConfig(config)
    return { ok: true, project: valid.project }
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) }
  }
}

function posix(p: string): string {
  return p.split(path.sep).join('/')
}

function fileUrl(p: string): string {
  return pathToFileURL(path.resolve(p)).href
}

function safeComponents(target: string): void {
  const abs = path.resolve(target), root = path.parse(abs).root
  let cur = root
  for (const part of abs.slice(root.length).split(path.sep).filter(Boolean)) {
    cur = path.join(cur, part)
    try {
      const stat = fs.lstatSync(cur)
      if (stat.isSymbolicLink() || (stat.isFile() && stat.nlink > 1)) throw new Error(`unsafe link in destination: ${cur}`)
    } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
  }
}
function atomicWrite(target: string, contents: string | Buffer): void {
  safeComponents(target)
  const tmp = `${target}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`
  try { fs.writeFileSync(tmp, contents, { flag: 'wx' }); safeComponents(target); fs.renameSync(tmp, target) }
  finally { fs.rmSync(tmp, { force: true }) }
}
export async function install(ctx: CliContext): Promise<number> {
  const root = path.resolve(ctx.value('t3-workflows-dir', { required: true }))
  const workflowsDir = path.join(root, 'workflows')
  const libDir = path.join(workflowsDir, 'lib')
  const settingsPath = ctx.has('settings-path') ? path.resolve(ctx.value('settings-path')) : ''
  const settingsExisted = !!settingsPath && fs.existsSync(settingsPath)
  const settingsHashBefore = settingsExisted ? createHash('sha256').update(fs.readFileSync(settingsPath)).digest('hex') : null
  const checkConfig = ctx.has('check-config') ? path.resolve(ctx.value('check-config')) : path.join(ctx.repoRoot, 'triage.ts')

  const srcTriage = path.join(ctx.repoRoot, 'triage.ts')
  const srcWorkflowTriage = path.join(ctx.repoRoot, 'workflows', 'triage.ts')
  const srcWorkflowFix = path.join(ctx.repoRoot, 'workflows', 'fix.ts')
  const srcLibResearch = path.join(ctx.repoRoot, 'workflows', 'lib', 'research.ts')
  const srcLibSnapshot = path.join(ctx.repoRoot, 'workflows', 'lib', 'snapshot.ts')
  for (const f of [srcTriage, srcWorkflowTriage, srcWorkflowFix, srcLibResearch, srcLibSnapshot]) {
    if (!fs.existsSync(f)) return ctx.error('MISSING_SOURCE', `source file not found: ${f}`)
  }
  try { safeComponents(root); safeComponents(workflowsDir); safeComponents(libDir); for (const rel of ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts', 'VERSION.json']) safeComponents(path.join(workflowsDir, rel)) } catch (e) { return ctx.error('UNSAFE_DESTINATION', e instanceof Error ? e.message : 'unsafe destination') }

  // 1) The checked configuration must validate (loadAndValidateConfig when the file provides it).
  const cfg = await validateTriage(checkConfig)
  if (!cfg.ok) {
    return ctx.error('CONFIG_INVALID', `triage configuration validation failed: ${cfg.error}`, { checkConfig })
  }

  // Validate every managed destination before creating anything.
  const managedFiles = ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts']
  for (const rel of managedFiles) {
    const dest = path.join(workflowsDir, rel)
    if (fs.existsSync(dest) && (!fs.lstatSync(dest).isFile() || !fs.readFileSync(dest, 'utf8').startsWith('// t3-multi-agent-workflow managed shim'))) return ctx.error('UNMANAGED_FILE', `refusing to overwrite unmanaged file: ${dest}`)
  }
  const manifest = path.join(workflowsDir, 'VERSION.json')
  if (fs.existsSync(manifest)) {
    try { if (JSON.parse(fs.readFileSync(manifest, 'utf8')).managed !== 't3-multi-agent-workflow managed shim') throw new Error('unmanaged') }
    catch { return ctx.error('UNMANAGED_FILE', `refusing to overwrite unmanaged file: ${manifest}`) }
  }


  // 2) Version the install with the repository HEAD (falls back to 'unknown' outside git).
  let sourceSha = 'unknown'
  try {
    sourceSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ctx.repoRoot, encoding: 'utf8', windowsHide: true, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }).trim().slice(0, 64)
  } catch {
    /* not a git checkout */
  }

  // Copy a content-addressed snapshot so existing runs keep their original code.
  const sources: string[] = []
  const collect = (dir: string): void => { for (const entry of fs.readdirSync(path.join(ctx.repoRoot, dir), { withFileTypes: true })) { const rel = path.join(dir, entry.name); if (entry.isDirectory()) collect(rel); else if (entry.isFile() && /\.(?:ts|mjs|json)$/.test(entry.name)) sources.push(rel) } }
  for (const dir of ['engine', 'workflows', 'paths']) collect(dir)
  sources.push('triage.ts')
  sources.sort()
  const hashes: Record<string, string> = {}
  for (const rel of sources) hashes[posix(rel)] = createHash('sha256').update(fs.readFileSync(path.join(ctx.repoRoot, rel))).digest('hex')
  const bundleId = createHash('sha256').update(JSON.stringify(hashes)).digest('hex')
  const bundle = path.join(root, 'bundles', bundleId)
  const marker = '// t3-multi-agent-workflow managed shim'
  const contents = new Map<string, string | Buffer>()
  for (const rel of sources) {
    const dest = path.join(bundle, rel)
    safeComponents(dest)
    const content = fs.readFileSync(path.join(ctx.repoRoot, rel))
    if (fs.existsSync(dest)) {
      if (!fs.lstatSync(dest).isFile() || createHash('sha256').update(fs.readFileSync(dest)).digest('hex') !== hashes[posix(rel)]) return ctx.error('UNMANAGED_FILE', `existing bundle content mismatch: ${dest}`)
    } else contents.set(dest, content)
  }
  const shimContents: Record<string, string> = {
    'triage.ts': `${marker}\n// Generated by cli/install.ts (source ${sourceSha}).\nimport ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'triage.ts')))}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'triage.ts')))}\n`,
    'fix.ts': `${marker}\n// Generated by cli/install.ts (source ${sourceSha}).\nimport ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'fix.ts')))}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'fix.ts')))}\n`,
    'lib/research.ts': `${marker}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'lib', 'research.ts')))}\n`,
    'lib/snapshot.ts': `${marker}\nexport * from ${JSON.stringify(fileUrl(path.join(bundle, 'workflows', 'lib', 'snapshot.ts')))}\n`,
  }
  const shimHashes: Record<string, string> = {}
  for (const [rel, content] of Object.entries(shimContents)) { contents.set(path.join(workflowsDir, rel), content); shimHashes[rel] = createHash('sha256').update(content).digest('hex') }
  const versionFile = path.join(workflowsDir, 'VERSION.json')
  contents.set(versionFile, JSON.stringify({ bundleId, hashes, shimHashes, managed: 't3-multi-agent-workflow managed shim', schemaVersion: 1, sourceSha, repoRoot: posix(ctx.repoRoot), installedAt: new Date().toISOString(), workflowsDir: posix(workflowsDir) }, null, 2) + '\n')
  const staged = new Map<string, string>()
  const originals = new Map<string, Buffer | null>()
  const written: string[] = []
  try {
    for (const [dest, content] of contents) {
      safeComponents(dest)
      originals.set(dest, fs.existsSync(dest) ? fs.readFileSync(dest) : null)
      fs.mkdirSync(path.dirname(dest), { recursive: true })
      const tmp = `${dest}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`
      fs.writeFileSync(tmp, content, { flag: 'wx' })
      staged.set(dest, tmp)
    }
    for (const [dest, tmp] of staged) {
      safeComponents(dest)
      fs.renameSync(tmp, dest)
      written.push(dest)
    }
  } catch (e) {
    for (const dest of written.reverse()) {
      const old = originals.get(dest)
      if (old === null) fs.rmSync(dest, { force: true })
      else if (old !== undefined) atomicWrite(dest, old)
    }
    throw e
  } finally { for (const tmp of staged.values()) fs.rmSync(tmp, { force: true }) }

  // 4) settings.json is never written. --settings-path (optional) is read-only: we only
  //    report whether it existed; modifying it would be a bug, so we assert it here.
  const settingsHashAfter = settingsExisted ? createHash('sha256').update(fs.readFileSync(settingsPath)).digest('hex') : null
  const settingsUnchanged = (!!settingsPath && fs.existsSync(settingsPath)) === settingsExisted && settingsHashBefore === settingsHashAfter
  if (!settingsUnchanged) return ctx.error('SETTINGS_CHANGED', 'settings.json changed during installation')

  const filesCreated = ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts', 'VERSION.json'].map((f) => path.join(workflowsDir, f))
  const data: Record<string, unknown> = {
    configValid: cfg.ok,
    project: cfg.ok ? cfg.project : null,
    checkConfig,
    workflowsDir,
    sourceSha,
    filesCreated,
    settingsPath: settingsPath || null,
    settingsExisted,
    settingsUnchanged: true,
  }
  return ctx.report(data, (d) => [
    'Install complete',
    `  configValid:   ${String(d.configValid)}${d.project ? ` (project: ${d.project})` : ''}`,
    `  checkConfig:   ${d.checkConfig}`,
    `  workflowsDir:  ${d.workflowsDir}`,
    `  sourceSha:     ${d.sourceSha}`,
    ...(d.filesCreated as string[]).map((f) => `  created:       ${f}`),
    `  settings.json: untouched (never modified by this tool)`,
    '',
    'Manual verification — T3 Settings → Labs is never auto-enabled:',
    '  1. Open T3 Code → Settings → Labs.',
    '  2. Enable the "Workflows" preview flag.',
    `  3. Point the workflows directory at: ${d.workflowsDir}`,
    '  4. Restart T3 Code; then run from the project dir:  t3 workflow list --base-dir <project-dir>',
  ].join('\n'))
}
