import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { test, type TestContext } from 'node:test'
import { gunzipSync } from 'node:zlib'
import { buildFlowManifest, releaseKeyId, RUNTIME_DIRS, RUNTIME_FILES, signFlowManifest, verifyFlowManifest } from '../engine/flow-manifest.ts'
import { performInstall } from '../cli/install.ts'
import { restrictDir } from '../engine/profile.ts'
import { detectIsolation } from '../isolation/sandbox.ts'
import { probeIsolation } from '../isolation/probe.ts'

const repo = path.resolve(import.meta.dirname, '..')
const hash = (file: string) => createHash('sha256').update(fs.readFileSync(file)).digest('hex')

function temp(t: TestContext) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'audit2-v14-')))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 }))
  return root
}

function cli(root: string, args: string[], env: NodeJS.ProcessEnv = {}) {
  const offline = process.platform === 'linux' ? { PATH: path.dirname(process.execPath) + ':/usr/bin:/bin' } : {}
  const r = spawnSync(process.execPath, [path.join(root, 'cli/main.ts'), ...args, '--json'], {
    encoding: 'utf8', timeout: 90_000, env: { ...process.env, ...offline, T3_FLOW_PROFILE: '', T3_WORKFLOW_STATE_DIR: '',
      T3_EXECUTABLE: '', T3CODE_LAUNCHER_PATH: '', ...env },
  })
  assert.ok(r.stdout, r.stderr || r.error?.message)
  return { exit: r.status, data: JSON.parse(r.stdout) }
}

function runtime(root: string) {
  for (const rel of new Set([...RUNTIME_DIRS, ...RUNTIME_FILES, 'examples', 'tools'])) {
    fs.cpSync(path.join(repo, rel), path.join(root, rel), { recursive: true })
  }
}

// BL-28: every release fixture is signed by an ephemeral Ed25519 key. The temporary COPY of the engine
// is patched to pin that key (the production registry has no override); in-process callers pass the same
// key as `trustedKeys`.
function ephemeralKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  const keyId = releaseKeyId(publicPem)
  return { privatePem, publicPem, keyId, trustedKeys: { [keyId]: publicPem } as Record<string, string> }
}

function pinKey(root: string, trustedKeys: Record<string, string>) {
  const file = path.join(root, 'engine/flow-manifest.ts')
  const re = /\/\/ BEGIN PINNED_RELEASE_KEYS[\s\S]*?\/\/ END PINNED_RELEASE_KEYS/
  const source = fs.readFileSync(file, 'utf8')
  assert.match(source, re)
  const body = `export const PINNED_RELEASE_KEYS: Readonly<Record<string, string>> = Object.freeze(${JSON.stringify(trustedKeys)})`
  fs.writeFileSync(file, source.replace(re, () => `// BEGIN PINNED_RELEASE_KEYS\n${body}\n// END PINNED_RELEASE_KEYS`))
}

function artifact(root: string) {
  runtime(root)
  const key = ephemeralKey()
  pinKey(root, key.trustedKeys)
  const manifest = buildFlowManifest(root, 'd'.repeat(40))
  // Rewrites flow-manifest.json from `manifest` and signs it again.
  const write = () => {
    const bytes = Buffer.from(JSON.stringify(manifest))
    fs.writeFileSync(path.join(root, 'flow-manifest.json'), bytes)
    fs.writeFileSync(path.join(root, 'flow-manifest.sig'), JSON.stringify(signFlowManifest(bytes, key.privatePem), null, 2) + '\n')
  }
  write()
  return { manifest, write, trustedKeys: key.trustedKeys }
}

test('A2-12 every fixture and tool is covered, including non-code input, missing and unlisted files', async t => {
  const root = temp(t), src = path.join(root, 'src'), dest = path.join(root, 'dest')
  const { manifest, write, trustedKeys } = artifact(src)
  const expectManifestSha256 = hash(path.join(src, 'flow-manifest.json'))
  for (const rel of ['cli/isolation.ts', 'tools/build-release.ts',
    'examples/csv-first-row/repo/tests/csv.test.ts', 'examples/csv-first-row/expected-proposal.json',
    'examples/csv-first-row/repo/fixtures/utf8-bom.csv', 'examples/ci/github-actions-verify.yml']) {
    const file = path.join(src, rel), original = fs.readFileSync(file)
    assert.equal(manifest.files[rel], hash(file), rel)
    fs.appendFileSync(file, 'changed')
    assert.equal(verifyFlowManifest(src, { trustedKeys }).ok, false, rel)
    fs.unlinkSync(file)
    await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: dest, expectManifestSha256, trustedKeys }), { code: 'INTEGRITY_FAILED' })
    fs.writeFileSync(file, original)
  }
  assert.equal(fs.existsSync(dest), false)
  const extra = path.join(src, 'examples/csv-first-row/extra.bin')
  fs.writeFileSync(extra, 'not covered')
  assert.equal(verifyFlowManifest(src, { trustedKeys }).ok, false)
  fs.unlinkSync(extra)
  fs.symlinkSync(root, extra, process.platform === 'win32' ? 'junction' : 'dir')
  assert.equal(verifyFlowManifest(src, { trustedKeys }).ok, false)
  fs.unlinkSync(extra)
  for (const required of ['cli/isolation.ts', 'workflows/lib/isolated-research.ts',
    'engine/patch-binding.ts', 'engine/patch-preflight.ts']) {
    const original = fs.readFileSync(path.join(src, required))
    fs.unlinkSync(path.join(src, required))
    delete manifest.files[required]
    write()
    const check = verifyFlowManifest(src, { trustedKeys })
    assert.equal(check.ok, false, required)
    assert.ok(check.mismatches.includes(required + ':required'))
    fs.writeFileSync(path.join(src, required), original)
    manifest.files[required] = hash(path.join(src, required))
  }
})

test('A2-12 verified installed bundle supports tutorial and demo entry points', async t => {
  const root = temp(t), src = path.join(root, 'src'), dest = path.join(root, 'dest')
  const { trustedKeys } = artifact(src)
  const r = await performInstall({ repoRoot: src, t3WorkflowsDir: dest, expectManifestSha256: hash(path.join(src, 'flow-manifest.json')), trustedKeys })
  const installed = path.join(dest, 'bundles', r.bundleId)
  assert.ok(fs.existsSync(path.join(installed, 'flow-manifest.sig')), 'the signature is installed with the bundle')
  const extra = path.join(installed, 'examples/csv-first-row/extra.asset')
  fs.writeFileSync(extra, 'unlisted')
  assert.equal(verifyFlowManifest(installed, { trustedKeys }).ok, false)
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys }), { code: 'INTEGRITY_FAILED' })
  fs.unlinkSync(extra)
  fs.rmSync(src, { recursive: true })
  const check = verifyFlowManifest(installed, { trustedKeys })
  assert.equal(check.mode, 'verified')
  assert.ok(check.ok, check.mismatches.join(', '))
  assert.equal(check.signatureVerified, true)
  const demo = cli(installed, ['demo', '--profile', path.join(root, 'demo')])
  assert.equal(demo.exit, 0, JSON.stringify(demo.data))
  assert.equal(demo.data.comparison.match, true)
})

test('A2-13 legacy install and setup enforce the destination integrity, including a nested release', async t => {
  const root = temp(t), src = path.join(root, 'parent/src'), profile = path.join(root, 'profile')
  const dest = path.join(profile, 'install')
  artifact(src)
  execFileSync('git', ['init', '-q', path.dirname(src)])
  const initial = cli(src, ['setup', '--update', '--profile', profile, '--expect-manifest', hash(path.join(src, 'flow-manifest.json'))])
  assert.equal(initial.exit, 0, JSON.stringify(initial.data))
  const version = path.join(dest, 'workflows/VERSION.json'), before = hash(version)
  const install = ['install', '--t3-workflows-dir', dest, '--active-runs', '0']
  const legacy = cli(repo, install)
  assert.equal(legacy.exit, 1)
  assert.equal(legacy.data.code, 'INTEGRITY_DOWNGRADE')
  await assert.rejects(performInstall({ repoRoot: repo, t3WorkflowsDir: dest, previousIntegrity: 'dev-checkout' }), { code: 'INTEGRITY_DOWNGRADE' })
  assert.equal(hash(version), before)
  assert.equal(cli(repo, ['setup', '--update', '--profile', profile]).data.code, 'INTEGRITY_DOWNGRADE')
  // The manifest is gone but its signature remains: that is tampering, never a development checkout.
  fs.unlinkSync(path.join(src, 'flow-manifest.json'))
  assert.equal(cli(src, ['setup', '--update', '--profile', path.join(root, 'orphan')]).data.code, 'INTEGRITY_FAILED')
  fs.unlinkSync(path.join(src, 'flow-manifest.sig'))
  const nested = cli(src, ['setup', '--update', '--profile', path.join(root, 'nested')])
  assert.equal(nested.exit, 1)
  assert.equal(nested.data.code, 'INTEGRITY_MANIFEST_MISSING')
  assert.equal(cli(src, [...install, '--dev']).exit, 0)
})

function releaseSource(root: string) {
  const src = path.join(root, 'src')
  runtime(src)
  const key = ephemeralKey()
  pinKey(src, key.trustedKeys)
  // The signing key lives next to, never inside, the Git repository.
  const keyFile = path.join(root, 'release-signing.pem')
  fs.writeFileSync(keyFile, key.privatePem, { mode: 0o600 })
  if (process.platform === 'win32') {
    execFileSync('icacls', [keyFile, '/inheritance:r', '/grant:r', `${os.userInfo().username}:F`], { windowsHide: true, stdio: 'ignore' })
  }
  if (process.platform !== 'win32') fs.writeFileSync(path.join(root, 'tar'), '#!/bin/sh\nexit 99\n', { mode: 0o755 })
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid',
    '-c', 'commit.gpgSign=false', '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=' + path.join(root, 'no-hooks'), ...args],
    { cwd: src, encoding: 'utf8' }).trim()
  git('init', '-q')
  function snapshot() {
    git('add', '-f', '-A')
    git('commit', '-qm', 'synthetic release fixture')
  }
  function build(dir: string, epoch?: string) {
    const env = { ...process.env, PATH: root + path.delimiter + process.env.PATH }
    if (epoch === undefined) delete env.SOURCE_DATE_EPOCH
    else env.SOURCE_DATE_EPOCH = epoch
    return spawnSync(process.execPath, ['tools/build-release.ts', '--out', path.join(root, dir), '--signing-key', keyFile], { cwd: src, env, encoding: 'utf8' })
  }
  return { src, git, snapshot, build, trustedKeys: key.trustedKeys }
}

test('release from a full checkout omits tracked internal files from the tarball', t => {
  const { src, snapshot, git, build } = releaseSource(temp(t))
  for (const rel of ['README.md', '.gitignore', 'docs', 'tests', 'AGENTS.md']) {
    const source = path.join(repo, rel)
    if (fs.existsSync(source)) fs.cpSync(source, path.join(src, rel), { recursive: true })
  }
  const internal = ['AGENTS.md', 'docs/INTERNAL_NOTES.md', 'docs/DEPLOYMENT_RECORD.md',
    'docs/PLAN.md', 'docs/RESEARCH.md', 'docs/RELEASE.md', 'docs/NEW_DEPLOYMENT.md', 'docs/PRIVATE_GUIDE.md']
  // Also exercise this test when run from an already filtered release.
  for (const rel of internal) {
    const file = path.join(src, rel)
    if (!fs.existsSync(file)) fs.writeFileSync(file, 'internal fixture')
  }
  const metadata = ['LICENSE', '.gitattributes']
  fs.writeFileSync(path.join(src, 'LICENSE'), 'MIT License notice: cl4' + 'uneck')
  fs.writeFileSync(path.join(src, '.gitattributes'), '*.fixture text=auto\n')
  snapshot()
  git('ls-files', '--error-unmatch', ...internal, ...metadata)
  const result = build('full')
  assert.equal(result.status, 0, result.stderr)
  const { archive, name } = JSON.parse(result.stdout)
  const tar = gunzipSync(fs.readFileSync(archive))
  const entries = new Set<string>()
  const markdown = new Map<string, string>()
  for (let offset = 0; tar[offset];) {
    const field = (start: number, width: number) => tar.toString('ascii', offset + start, offset + start + width).split('\0')[0]
    const entry = path.posix.join(field(345, 155), field(0, 100))
    const size = parseInt(field(124, 12), 8)
    entries.add(entry)
    if (entry.endsWith('.md')) markdown.set(entry, tar.toString('utf8', offset + 512, offset + 512 + size))
    offset += 512 + Math.ceil(size / 512) * 512
  }
  assert.ok(entries.has(name + '/docs/FIRST_RUN.md'))
  assert.ok(entries.has(name + '/flow-manifest.json'))
  assert.ok(entries.has(name + '/flow-manifest.sig'))
  for (const rel of internal) assert.ok(!entries.has(name + '/' + rel), rel)
  for (const rel of metadata) assert.ok(!entries.has(name + '/' + rel), rel)
  for (const [file, content] of markdown) {
    for (const match of [...content.matchAll(/!?\[[^\]]*\]\(<?([^\s)>]+)>?(?:\s+['"][^)]*['"])?\)/g),
      ...content.replace(/^ {0,3}(`{3,}|~{3,})[^\n]*\n[\s\S]*?^ {0,3}\1[ \t]*$/gm, '').matchAll(/^\s*\[[^\]]+\]:\s*<?([^\s>]+)>?/gm)]) {
      const target = match[1].split(/[?#]/, 1)[0]
      if (!target || /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target)) continue
      const resolved = path.posix.resolve('/', path.posix.dirname(file), decodeURIComponent(target)).slice(1)
      assert.ok(entries.has(resolved), `${file}: unresolved Markdown link ${match[1]}`)
    }
  }

  for (const rel of ['engine/LICENSE', 'engine/.gitattributes', 'unapproved.txt']) {
    fs.writeFileSync(path.join(src, rel), 'unapproved fixture')
    snapshot()
    const rejected = build('rejected')
    assert.equal(rejected.status, 1, rel)
    assert.ok(rejected.stderr.includes(`unapproved release entry "${rel}"`), rejected.stderr)
    fs.rmSync(path.join(src, rel))
  }

})

test('A2-27 two deterministic signed Node-only builds have identical bytes and use the commit time or SOURCE_DATE_EPOCH', t => {
  const root = temp(t), { snapshot, git, build, trustedKeys } = releaseSource(root)
  snapshot()
  const first = build('first'), second = build('second')
  assert.equal(first.status, 0, first.stderr)
  assert.equal(second.status, 0, second.stderr)
  const a = JSON.parse(first.stdout), b = JSON.parse(second.stdout)
  assert.equal(a.manifestSha256, b.manifestSha256)
  assert.equal(a.manifestSigSha256, b.manifestSigSha256)
  assert.equal(a.signingKeyId, Object.keys(trustedKeys)[0])
  assert.equal(a.archiveSha256, b.archiveSha256)
  assert.ok(fs.readFileSync(a.archive).equals(fs.readFileSync(b.archive)))
  for (const file of ['flow-manifest.json', 'flow-manifest.sig'])
    assert.ok(fs.readFileSync(path.join(root, 'first', a.name, file)).equals(fs.readFileSync(path.join(root, 'second', a.name, file))), file)
  const unpacked = gunzipSync(fs.readFileSync(a.archive))
  assert.equal(unpacked.toString('ascii', 257, 263), 'ustar\0')
  // Independently walk every ustar header and extract into a fresh directory.
  const extracted = path.join(root, 'unpacked')
  let offset = 0
  while (unpacked[offset] !== 0) {
    const h = Buffer.from(unpacked.subarray(offset, offset + 512))
    const str = (i: number, width: number) => h.toString('ascii', i, i + width).split('\0')[0]
    const file = path.join(extracted, str(345, 155), str(0, 100))
    const size = Number.parseInt(str(124, 12), 8)
    const checksum = Number.parseInt(str(148, 8), 8)
    assert.equal(h.fill(32, 148, 156).reduce((sum, byte) => sum + byte, 0), checksum)
    assert.equal(str(156, 1), '0')
    assert.equal(Number.parseInt(str(100, 8), 8), 0o644)
    assert.ok(file.startsWith(path.join(extracted, a.name) + path.sep))
    fs.mkdirSync(path.dirname(file), { recursive: true })
    offset += 512
    fs.writeFileSync(file, unpacked.subarray(offset, offset + size), { flag: 'wx' })
    offset += Math.ceil(size / 512) * 512
  }
  assert.ok(unpacked.subarray(offset).equals(Buffer.alloc(1024)))
  const check = verifyFlowManifest(path.join(extracted, a.name), { trustedKeys })
  assert.equal(check.mode, 'verified')
  assert.equal(check.ok, true, check.mismatches.join(', '))
  assert.equal(check.signatureVerified, true)
  const created = (dir: string) => JSON.parse(fs.readFileSync(path.join(root, dir, a.name, 'flow-manifest.json'), 'utf8')).createdAt
  assert.equal(created('first'), new Date(1000 * Number(git('show', '-s', '--format=%ct', 'HEAD'))).toISOString())
  const override = build('override', '1234567890')
  assert.equal(override.status, 0, override.stderr)
  assert.equal(created('override'), new Date(1234567890000).toISOString())
  assert.equal(build('invalid', 'NaN').status, 1)
})

test('A2-28 reject tracked private data at any depth and entries outside the release allowlist', t => {
  const root = temp(t), { src, snapshot, build } = releaseSource(root)
  for (const rel of ['data.sqlite', 'keys/key.ts', 'Profile.json', 'secret.token', '.env.local', 'state/item.ts', 'raw.log',
    '.t3-orchestration/file.ts', 't3-home/settings.json', 'Game.cs', 'secret.pem']) {
    const file = path.join(src, 'engine/nested', rel)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, 'synthetic private data')
    snapshot()
    const result = build('rejected')
    assert.equal(result.status, 1, rel)
    assert.match(result.stderr, /Refusing to build/)
    assert.equal(fs.existsSync(path.join(root, 'rejected')), false)
    fs.rmSync(path.join(src, 'engine/nested'), { recursive: true })
  }
})

function isolationFixture(t: TestContext) {
  const root = temp(t), stateDir = path.join(root, 'state')
  const toolDir = path.join(root, 'runtime/tool'), toolFile = path.join(toolDir, 'tool.sh')
  fs.mkdirSync(toolDir, { recursive: true })
  fs.writeFileSync(toolFile, '#!/bin/sh\nexit 3\n', { mode: 0o755 })
  restrictDir(stateDir)
  return { root, stateDir, toolDir, toolFile }
}

test('A2-14 the exact read-only file mount is readable, while state, home and a sibling stay private', async t => {
  const detection = detectIsolation()
  if (!detection.available) return t.skip(detection.reasons.join(', '))
  const { root, stateDir, toolFile, toolDir } = isolationFixture(t)
  const workDir = path.join(root, 'work')
  fs.mkdirSync(workDir)
  const r = await probeIsolation({ workDir, readOnly: [toolDir], stateDir, readOnlyFile: toolFile })
  assert.deepEqual(r.control.readable, Array(6).fill(true))
  assert.deepEqual(fs.readdirSync(stateDir), [])
  assert.deepEqual(fs.readdirSync(path.dirname(toolDir)), ['tool'])
  assert.deepEqual(fs.readdirSync(workDir), [])
  assert.equal(r.proven, true)
  assert.equal(r.isolated?.readOnlyFileVerified, true)
  assert.deepEqual(r.isolated?.readable, Array(6).fill(false))
  fs.mkdirSync(path.join(toolDir, 'data'))
  fs.writeFileSync(path.join(toolDir, 'data', '.env.local'), 'fixture')
  await assert.rejects(probeIsolation({ workDir, readOnly: [toolDir], stateDir, readOnlyFile: toolFile }), /private data/)
  fs.unlinkSync(path.join(toolDir, 'data', '.env.local'))
  const missing = await probeIsolation({ workDir, readOnly: [], stateDir, readOnlyFile: toolFile })
  assert.equal(missing.isolation.available, true)
  assert.equal(missing.proven, false)
  await assert.rejects(probeIsolation({ workDir, readOnly: [toolDir], stateDir: toolDir, readOnlyFile: toolFile }), /unsafe isolation bind/)
})
