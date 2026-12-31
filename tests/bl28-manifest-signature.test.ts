// BL-28: Ed25519 release signing. A release carries flow-manifest.json AND flow-manifest.sig; the
// signature is checked against the pinned key compiled into engine/flow-manifest.ts. A recomputed
// manifest alone (the attack the plain hash manifest cannot stop) must never verify.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, verify as cryptoVerify, createPublicKey } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { test, type TestContext } from 'node:test'
import { gunzipSync } from 'node:zlib'
import {
  buildFlowManifest, PINNED_RELEASE_KEYS, RELEASE_MANIFEST_DOMAIN, releaseKeyId, RUNTIME_DIRS, RUNTIME_FILES,
  signFlowManifest, verifyFlowManifest, verifyFlowManifestSignature, type FlowManifest,
} from '../engine/flow-manifest.ts'
import { performInstall } from '../cli/install.ts'

const repo = path.resolve(import.meta.dirname, '..')
const sha256 = (data: Buffer | string) => createHash('sha256').update(data).digest('hex')

function temp(t: TestContext) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'bl28-sig-')))
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 }))
  return root
}

function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  return { privatePem, publicPem, keyId: releaseKeyId(publicPem) }
}
type Key = ReturnType<typeof newKey>
const trusting = (...keys: Key[]) => Object.fromEntries(keys.map(k => [k.keyId, k.publicPem]))

/** Test-only: points a temporary COPY of the engine at ephemeral keys. The production registry has no override. */
function patchPinnedKeys(root: string, keys: Record<string, string>) {
  const file = path.join(root, 'engine/flow-manifest.ts')
  const re = /\/\/ BEGIN PINNED_RELEASE_KEYS[\s\S]*?\/\/ END PINNED_RELEASE_KEYS/
  const source = fs.readFileSync(file, 'utf8')
  assert.match(source, re)
  const body = `export const PINNED_RELEASE_KEYS: Readonly<Record<string, string>> = Object.freeze(${JSON.stringify(keys)})`
  fs.writeFileSync(file, source.replace(re, () => `// BEGIN PINNED_RELEASE_KEYS\n${body}\n// END PINNED_RELEASE_KEYS`))
}

function copyRuntime(root: string) {
  for (const rel of [...RUNTIME_DIRS, ...RUNTIME_FILES]) fs.cpSync(path.join(repo, rel), path.join(root, rel), { recursive: true })
}

const manifestBytesOf = (manifest: FlowManifest) => Buffer.from(JSON.stringify(manifest, null, 2) + '\n')
function writeSigned(root: string, manifestBytes: Buffer, key: Key, overrides: Record<string, unknown> = {}) {
  fs.writeFileSync(path.join(root, 'flow-manifest.json'), manifestBytes)
  fs.writeFileSync(path.join(root, 'flow-manifest.sig'), JSON.stringify({ ...signFlowManifest(manifestBytes, key.privatePem), ...overrides }, null, 2) + '\n')
}

/** A release-shaped directory: runtime files + flow-manifest.json + flow-manifest.sig signed with `key`. */
function signedArtifact(root: string, key: Key) {
  copyRuntime(root)
  patchPinnedKeys(root, trusting(key))
  const manifest = buildFlowManifest(root, 'd'.repeat(40))
  const manifestBytes = manifestBytesOf(manifest)
  writeSigned(root, manifestBytes, key)
  return { manifest, manifestBytes }
}

/** Simulates an attacker who edits a file and recomputes flow-manifest.json. */
function tamperAndRecompute(root: string, previous: FlowManifest) {
  fs.appendFileSync(path.join(root, 'engine/executor.ts'), '\n// tampered\n')
  const manifest = buildFlowManifest(root, previous.sourceSha, Date.parse(previous.createdAt) / 1000)
  assert.notEqual(manifest.files['engine/executor.ts'], previous.files['engine/executor.ts'])
  return manifestBytesOf(manifest)
}

function cli(root: string, args: string[], env: NodeJS.ProcessEnv = {}) {
  const r = spawnSync(process.execPath, [path.join(root, 'cli/main.ts'), ...args, '--json'], {
    encoding: 'utf8', timeout: 180_000, env: { ...process.env, T3_FLOW_PROFILE: '', T3_WORKFLOW_STATE_DIR: '', T3_EXECUTABLE: '', T3CODE_LAUNCHER_PATH: '', ...env },
  })
  assert.ok(r.stdout, r.stderr || r.error?.message)
  return { exit: r.status, data: JSON.parse(r.stdout) }
}

function extractTarGz(file: string, dest: string) {
  const tar = gunzipSync(fs.readFileSync(file))
  for (let offset = 0; tar[offset] !== 0;) {
    const field = (start: number, width: number) => tar.toString('ascii', offset + start, offset + start + width).split('\0')[0]
    const size = Number.parseInt(field(124, 12), 8)
    const target = path.join(dest, field(345, 155), field(0, 100))
    assert.ok(target.startsWith(dest + path.sep))
    fs.mkdirSync(path.dirname(target), { recursive: true })
    fs.writeFileSync(target, tar.subarray(offset + 512, offset + 512 + size), { flag: 'wx' })
    offset += 512 + Math.ceil(size / 512) * 512
  }
}

test('BL-28 pinned registry is immutable and matches the published key id', () => {
  const entries = Object.entries(PINNED_RELEASE_KEYS)
  assert.ok(entries.length >= 1, 'at least one pinned release key is required')
  for (const [keyId, pem] of entries) {
    assert.match(keyId, /^[a-f0-9]{16}$/)
    assert.equal(createPublicKey(pem).asymmetricKeyType, 'ed25519')
    assert.equal(releaseKeyId(pem), keyId)
  }
  assert.ok(Object.isFrozen(PINNED_RELEASE_KEYS))
  assert.equal(RELEASE_MANIFEST_DOMAIN, 't3-flow-release-manifest-v1\n')
  // No environment variable can add, replace or disable a pinned key.
  const source = fs.readFileSync(path.join(repo, 'engine/flow-manifest.ts'), 'utf8')
  assert.equal(/process\.env/.test(source.replace(/process\.env\.SOURCE_DATE_EPOCH/g, '')), false)
})

test('BL-28 valid signed manifest verifies; signing is deterministic and domain separated', t => {
  const root = temp(t), key = newKey()
  const { manifestBytes } = signedArtifact(root, key)
  const check = verifyFlowManifest(root, { trustedKeys: trusting(key) })
  assert.equal(check.ok, true, check.mismatches.join(', '))
  assert.equal(check.mode, 'verified')
  assert.equal(check.signatureVerified, true)
  assert.equal(check.keyId, key.keyId)
  assert.deepEqual(check.mismatches, [])
  const a = signFlowManifest(manifestBytes, key.privatePem), b = signFlowManifest(manifestBytes, key.privatePem)
  assert.deepEqual(a, b)
  assert.deepEqual(Object.keys(a).sort(), ['algorithm', 'keyId', 'manifestSha256', 'schemaVersion', 'signature'])
  assert.equal(a.manifestSha256, sha256(manifestBytes))
  assert.equal(Buffer.from(a.signature, 'base64').length, 64)
  const sig = Buffer.from(a.signature, 'base64')
  assert.equal(cryptoVerify(null, Buffer.concat([Buffer.from(RELEASE_MANIFEST_DOMAIN), manifestBytes]), createPublicKey(key.publicPem), sig), true)
  assert.equal(cryptoVerify(null, manifestBytes, createPublicKey(key.publicPem), sig), false, 'the bare manifest is not what is signed')
  // Without trustedKeys only the compiled-in production key counts, never the ephemeral one.
  const pinned = verifyFlowManifest(root)
  assert.equal(pinned.ok, false)
  assert.equal(pinned.signatureVerified, false)
  assert.ok(pinned.mismatches.includes('flow-manifest.sig:untrusted-key'))
  assert.throws(() => signFlowManifest(manifestBytes, generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()), /Ed25519/)
})

test('BL-28 corrupted signature bytes and malformed signature documents are rejected', t => {
  const root = temp(t), key = newKey()
  const { manifestBytes } = signedArtifact(root, key)
  const trustedKeys = trusting(key)
  const good = signFlowManifest(manifestBytes, key.privatePem)
  const sigFile = path.join(root, 'flow-manifest.sig')
  const write = (doc: unknown) => fs.writeFileSync(sigFile, typeof doc === 'string' ? doc : JSON.stringify(doc))
  const flipped = Buffer.from(good.signature, 'base64')
  flipped[10] ^= 1
  write({ ...good, signature: flipped.toString('base64') })
  let check = verifyFlowManifest(root, { trustedKeys })
  assert.equal(check.ok, false)
  assert.equal(check.signatureVerified, false)
  assert.deepEqual(check.mismatches, ['flow-manifest.sig:invalid-signature'])
  const schema: Array<[string, unknown]> = [
    ['trailing whitespace', { ...good, signature: good.signature + '\n' }],
    ['non-canonical base64', { ...good, signature: good.signature.replace(/=*$/, '') + '=' }],
    ['short signature', { ...good, signature: Buffer.alloc(63).toString('base64') }],
    ['long signature', { ...good, signature: Buffer.alloc(65).toString('base64') }],
    ['algorithm', { ...good, algorithm: 'rsa' }],
    ['schemaVersion', { ...good, schemaVersion: 2 }],
    ['keyId case', { ...good, keyId: good.keyId.toUpperCase().replace(/[0-9]/g, 'A') }],
    ['manifestSha256', { ...good, manifestSha256: 'abc' }],
    ['extra field', { ...good, extra: true }],
    ['array', [good]],
    ['null', null],
  ]
  for (const [name, doc] of schema) {
    write(doc)
    check = verifyFlowManifest(root, { trustedKeys })
    assert.equal(check.ok, false, name)
    assert.deepEqual(check.mismatches, ['flow-manifest.sig:schema'], name)
    assert.equal(verifyFlowManifestSignature(manifestBytes, doc, trustedKeys).ok, false, name)
  }
  write('not json')
  assert.deepEqual(verifyFlowManifest(root, { trustedKeys }).mismatches, ['flow-manifest.sig:invalid'])
  write(good)
  assert.equal(verifyFlowManifest(root, { trustedKeys }).ok, true)
})

test('BL-28 a tampered file with a recomputed flow-manifest.json is rejected with the old or a forged signature', async t => {
  const root = temp(t), key = newKey(), attacker = newKey(), trustedKeys = trusting(key)
  const src = path.join(root, 'src')
  const { manifest } = signedArtifact(src, key)
  const tampered = tamperAndRecompute(src, manifest)
  const cases: Array<[string, () => void, string]> = [
    ['old signature', () => fs.writeFileSync(path.join(src, 'flow-manifest.json'), tampered), 'flow-manifest.sig:manifest-hash-mismatch'],
    ['attacker key', () => writeSigned(src, tampered, attacker), 'flow-manifest.sig:untrusted-key'],
    ['attacker signature claiming the pinned key id', () => writeSigned(src, tampered, attacker, { keyId: key.keyId }), 'flow-manifest.sig:invalid-signature'],
    ['signature of the old manifest with the new hash', () => writeSigned(src, tampered, key, { signature: signFlowManifest(Buffer.from('x'), key.privatePem).signature }), 'flow-manifest.sig:invalid-signature'],
  ]
  for (const [name, arrange, reason] of cases) {
    arrange()
    const check = verifyFlowManifest(src, { trustedKeys })
    assert.equal(check.ok, false, name)
    assert.equal(check.mode, 'verified', name)
    assert.equal(check.signatureVerified, false, name)
    // Every file hash matches the recomputed manifest: only the signature stands in the way.
    assert.deepEqual(check.mismatches, [reason], name)
    const dest = path.join(root, 'dest-' + cases.findIndex(c => c[0] === name))
    await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys }), { code: 'INTEGRITY_FAILED' }, name)
    assert.equal(fs.existsSync(dest), false, name)
  }
  // The repository's own pinned key rejects everything signed by an unknown key, with no trustedKeys given.
  assert.equal(verifyFlowManifest(src).ok, false)
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: path.join(root, 'pinned') }), { code: 'INTEGRITY_FAILED' })
})

test('BL-28 missing flow-manifest.sig and an orphan flow-manifest.sig both fail closed', async t => {
  const root = temp(t), key = newKey(), trustedKeys = trusting(key), src = path.join(root, 'src')
  signedArtifact(src, key)
  const sigFile = path.join(src, 'flow-manifest.sig'), sig = fs.readFileSync(sigFile)
  fs.unlinkSync(sigFile)
  let check = verifyFlowManifest(src, { trustedKeys })
  assert.equal(check.ok, false)
  assert.equal(check.mode, 'verified')
  assert.deepEqual(check.mismatches, ['flow-manifest.sig:missing'])
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: path.join(root, 'd1'), trustedKeys }), { code: 'INTEGRITY_FAILED' })
  // Orphan signature: not a development checkout.
  fs.writeFileSync(sigFile, sig)
  fs.unlinkSync(path.join(src, 'flow-manifest.json'))
  check = verifyFlowManifest(src, { trustedKeys })
  assert.equal(check.ok, false)
  assert.equal(check.mode, 'verified')
  assert.deepEqual(check.mismatches, ['flow-manifest.json:missing'])
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: path.join(root, 'd2'), trustedKeys, allowDevCheckout: true }), { code: 'INTEGRITY_FAILED' })
  assert.equal(fs.existsSync(path.join(root, 'd1')) || fs.existsSync(path.join(root, 'd2')), false)
})

test('BL-28 untrusted keys are rejected; key rotation keeps both the old and the new key valid', t => {
  const root = temp(t), oldKey = newKey(), newerKey = newKey(), src = path.join(root, 'src')
  const { manifestBytes } = signedArtifact(src, oldKey)
  const verify = (keys: Record<string, string>) => verifyFlowManifest(src, { trustedKeys: keys })
  // Signed by the old key.
  assert.deepEqual(verify(trusting(newerKey)).mismatches, ['flow-manifest.sig:untrusted-key'])
  assert.equal(verify(trusting(newerKey)).signatureVerified, false)
  assert.equal(verify(trusting(oldKey, newerKey)).ok, true)
  assert.equal(verify(trusting(oldKey, newerKey)).keyId, oldKey.keyId)
  // Re-signed by the rotated key.
  writeSigned(src, manifestBytes, newerKey)
  assert.deepEqual(verify(trusting(oldKey)).mismatches, ['flow-manifest.sig:untrusted-key'])
  const both = verify(trusting(oldKey, newerKey))
  assert.equal(both.ok, true, both.mismatches.join(', '))
  assert.equal(both.keyId, newerKey.keyId)
  assert.equal(verify(trusting(newerKey)).keyId, newerKey.keyId)
  // Registry entries are looked up as own properties and must hash to their key id.
  assert.deepEqual(verify(Object.create(trusting(newerKey))).mismatches, ['flow-manifest.sig:untrusted-key'])
  assert.deepEqual(verify({ [newerKey.keyId]: oldKey.publicPem }).mismatches, ['flow-manifest.sig:untrusted-key'])
  assert.deepEqual(verify({}).mismatches, ['flow-manifest.sig:untrusted-key'])
})

test('BL-28 a symlinked or hardlinked flow-manifest.sig is an unsafe entry', async t => {
  const root = temp(t), key = newKey(), trustedKeys = trusting(key), src = path.join(root, 'src')
  signedArtifact(src, key)
  const sigFile = path.join(src, 'flow-manifest.sig'), real = path.join(root, 'real.sig'), original = fs.readFileSync(sigFile)
  fs.unlinkSync(sigFile)
  fs.writeFileSync(real, original)
  fs.linkSync(real, sigFile)
  const hard = verifyFlowManifest(src, { trustedKeys })
  assert.equal(hard.ok, false)
  assert.deepEqual(hard.mismatches, ['flow-manifest.sig:unsafe-entry'])
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: path.join(root, 'dest'), trustedKeys }), { code: 'INTEGRITY_FAILED' })
  fs.unlinkSync(sigFile)
  fs.unlinkSync(real)
  fs.writeFileSync(real, original)
  try { fs.symlinkSync(real, sigFile) } catch (e) {
    if (!['EPERM', 'EACCES', 'UNKNOWN'].includes((e as NodeJS.ErrnoException).code ?? '')) throw e
    return t.diagnostic('symlink creation is not permitted here; hardlink case verified')
  }
  const soft = verifyFlowManifest(src, { trustedKeys })
  assert.equal(soft.ok, false)
  assert.deepEqual(soft.mismatches, ['flow-manifest.sig:unsafe-entry'])
  assert.equal(fs.existsSync(path.join(root, 'dest')), false)
})

test('BL-28 development checkouts (clean Git root or explicit --dev) still need neither manifest nor signature', async t => {
  const root = temp(t), gitRoot = path.join(root, 'git'), plain = path.join(root, 'plain')
  copyRuntime(gitRoot)
  copyRuntime(plain)
  const check = verifyFlowManifest(gitRoot)
  assert.equal(check.ok, true)
  assert.equal(check.mode, 'dev-checkout')
  assert.deepEqual(check.mismatches, [])
  assert.equal(check.signatureVerified, undefined)
  execFileSync('git', ['init', '-q', gitRoot])
  const cleanGit = await performInstall({ repoRoot: gitRoot, t3WorkflowsDir: path.join(root, 'd-git') })
  assert.equal(cleanGit.integrity, 'dev-checkout')
  await assert.rejects(performInstall({ repoRoot: plain, t3WorkflowsDir: path.join(root, 'd-plain') }), { code: 'INTEGRITY_MANIFEST_MISSING' })
  const dev = await performInstall({ repoRoot: plain, t3WorkflowsDir: path.join(root, 'd-plain'), allowDevCheckout: true })
  assert.equal(dev.integrity, 'dev-checkout')
  const version = JSON.parse(fs.readFileSync(path.join(root, 'd-plain/workflows/VERSION.json'), 'utf8'))
  assert.equal(version.manifestSigSha256, undefined)
})

test('BL-28 a signed install records the signature, and reinstall and rollback re-verify it', async t => {
  const root = temp(t), key = newKey(), trustedKeys = trusting(key), src = path.join(root, 'src'), dest = path.join(root, 'dest')
  const { manifestBytes } = signedArtifact(src, key)
  const sigSha = sha256(fs.readFileSync(path.join(src, 'flow-manifest.sig')))
  const first = await performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys })
  assert.equal(first.integrity, 'verified')
  const bundle = path.join(dest, 'bundles', first.bundleId)
  assert.equal(sha256(fs.readFileSync(path.join(bundle, 'flow-manifest.sig'))), sigSha)
  const versionFile = path.join(dest, 'workflows/VERSION.json')
  const version = JSON.parse(fs.readFileSync(versionFile, 'utf8'))
  assert.equal(version.manifestSigSha256, sigSha)
  assert.equal(version.hashes['flow-manifest.sig'], sigSha)
  assert.equal(version.manifestSha256, sha256(manifestBytes))
  assert.equal(version.signingKeyId, key.keyId)
  // Same release again: the existing bundle is re-verified, including its signature.
  assert.equal((await performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys })).bundleId, first.bundleId)
  const sigCopy = path.join(bundle, 'flow-manifest.sig'), good = fs.readFileSync(sigCopy)
  fs.writeFileSync(sigCopy, JSON.stringify({ ...JSON.parse(good.toString()), signature: Buffer.alloc(64).toString('base64') }))
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys }), { code: 'INTEGRITY_FAILED' })
  fs.writeFileSync(sigCopy, good)
  // A second release, then rollback: the previous bundle's signature hash must still match the record.
  fs.appendFileSync(path.join(src, 'workflows/triage.ts'), '\n// second release\n')
  const second = buildFlowManifest(src, 'e'.repeat(40))
  writeSigned(src, manifestBytesOf(second), key)
  const updated = await performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys })
  assert.notEqual(updated.bundleId, first.bundleId)
  assert.equal(JSON.parse(fs.readFileSync(versionFile, 'utf8')).history[0].manifestSigSha256, sigSha)
  fs.writeFileSync(sigCopy, JSON.stringify({ ...JSON.parse(good.toString()), signature: Buffer.alloc(64).toString('base64') }))
  await assert.rejects(performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys, rollback: true }), { code: 'INTEGRITY_FAILED' })
  fs.writeFileSync(sigCopy, good)
  const rolled = await performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys, rollback: true })
  assert.equal(rolled.bundleId, first.bundleId)
  const restored = JSON.parse(fs.readFileSync(versionFile, 'utf8'))
  assert.equal(restored.integrity, 'verified')
  assert.equal(restored.manifestSha256, sha256(manifestBytes))
  assert.equal(restored.manifestSigSha256, sigSha)
  assert.equal(restored.signingKeyId, key.keyId)
  assert.equal(restored.repoRoot, src.split(path.sep).join('/'))
  assert.deepEqual(restored.hashes, version.hashes)
  assert.deepEqual(restored.shimHashes, version.shimHashes)
  assert.equal((await performInstall({ repoRoot: src, t3WorkflowsDir: dest, trustedKeys })).integrity, 'verified')
})

function releaseFixture(t: TestContext, keyOverrides?: { pin?: Key[]; extra?: Record<string, string> }) {
  const root = temp(t), src = path.join(root, 'src'), key = newKey()
  copyRuntime(src)
  patchPinnedKeys(src, trusting(...(keyOverrides?.pin ?? [key])))
  for (const [rel, data] of Object.entries(keyOverrides?.extra ?? {})) {
    fs.mkdirSync(path.dirname(path.join(src, rel)), { recursive: true })
    fs.writeFileSync(path.join(src, rel), data)
  }
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid',
    '-c', 'commit.gpgSign=false', '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=' + path.join(root, 'no-hooks'), ...args],
    { cwd: src, encoding: 'utf8' }).trim()
  git('init', '-q')
  git('add', '-f', '-A')
  git('commit', '-qm', 'synthetic release fixture')
  const writeKey = (name: string, pem: string) => {
    const file = path.join(root, name)
    fs.writeFileSync(file, pem, { mode: 0o600 })
    if (process.platform === 'win32') execFileSync('icacls', [file, '/inheritance:r', '/grant:r', os.userInfo().username + ':F'], { stdio: 'ignore' })
    return file
  }
  const keyFile = writeKey('release-signing.pem', key.privatePem)
  function build(out: string, args: string[] = ['--signing-key', keyFile], env: Record<string, string | undefined> = {}) {
    const e: NodeJS.ProcessEnv = { ...process.env, SOURCE_DATE_EPOCH: '1700000000', FLOW_RELEASE_SIGNING_KEY_FILE: undefined, ...env }
    for (const k of Object.keys(e)) if (e[k] === undefined) delete e[k]
    return spawnSync(process.execPath, ['tools/build-release.ts', '--out', path.join(root, out), ...args], { cwd: src, env: e, encoding: 'utf8' })
  }
  return { root, src, key, keyFile, writeKey, build, git }
}

function assertPrivateReferenceRejected({ root, build }: ReturnType<typeof releaseFixture>, rel: string, example = rel) {
  const rejected = build('blocked')
  assert.equal(rejected.status, 1, rejected.stderr || example)
  assert.match(rejected.stderr, /private project reference in release file/)
  assert.ok(rejected.stderr.includes(rel), rejected.stderr)
  assert.equal(fs.existsSync(path.join(root, 'blocked')), false)
}

test('BL-28 release rejects private references inside selected blobs before staging', t => {
  for (const rel of ['tests/neutral.test.ts', 'docs/FIRST_RUN.md', 'cli/neutral.ts', 'examples/csv-first-row/expected-fix.patch']) {
    const fixture = releaseFixture(t, { extra: { [rel]: 'example ' + 'Team_' + '160' } })
    assertPrivateReferenceRejected(fixture, rel)
  }
})

test('BL-28 release rejects private spellings independently in blob content', t => {
  const rel = 'tests/neutral.test.ts'
  const fixture = releaseFixture(t, { extra: { [rel]: '// neutral\n' } })
  // This test is itself packaged and scanned. Assemble the examples only at runtime.
  const variants = [
    ['Pig', 'Game'].join(' '),
    ...['-', ' ', '_', ''].flatMap(sep => [['pig', 'game'].join(sep), ['180', 'days'].join(sep)]),
    ...['-', '_'].flatMap(sep => [['game', 'integration'].join(sep), ['team', '160'].join(sep)]),
    'pig' + 'work', '.flow' + '180', 'U' + 'nity', 'cl4' + 'uneck',
    'dan' + 'iil', '\u0434\u0430\u043d\u0438\u0438\u043b', 'lev1' + 'pes',
  ]
  for (const variant of variants) {
    fs.writeFileSync(path.join(fixture.src, rel), '// example ' + variant + '\n')
    fixture.git('commit', '-qam', 'change synthetic reference')
    assertPrivateReferenceRejected(fixture, rel, variant)
  }
})

test('BL-28 release rejects a private filename even when the blob is neutral', t => {
  const rel = 'tests/' + ['pig', 'game'].join('-') + '.test.ts'
  assertPrivateReferenceRejected(releaseFixture(t, { extra: { [rel]: '// neutral\n' } }), rel)
})

test('BL-28 release allows ordinary words containing a restricted substring', t => {
  const { build } = releaseFixture(t, { extra: {
    'tests/community.test.ts': '// community opportunity immunity continuity\n',
    'tests/bl28-manifest-signature.test.ts': fs.readFileSync(import.meta.filename, 'utf8'),
  } })
  const accepted = build('allowed')
  assert.equal(accepted.status, 0, accepted.stderr)
})

test('BL-28 build-release refuses a missing, unsafe or mismatched signing key before writing anything', t => {
  const { root, src, key, keyFile, writeKey, build } = releaseFixture(t)
  const missing = build('o-missing', [])
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /Ed25519 release signing key required \(--signing-key <path> or FLOW_RELEASE_SIGNING_KEY_FILE, strictly outside Git\)/)
  const inRepo = path.join(src, 'signing.pem')
  fs.writeFileSync(inRepo, fs.readFileSync(keyFile))
  const inside = build('o-inside', ['--signing-key', inRepo])
  assert.equal(inside.status, 1)
  assert.match(inside.stderr, /outside (?:any |the )?Git repository/)
  const other = newKey()
  const mismatch = build('o-mismatch', ['--signing-key', writeKey('other.pem', other.privatePem)])
  assert.equal(mismatch.status, 1)
  assert.match(mismatch.stderr, /not in the pinned release keys/)
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const wrongType = build('o-rsa', ['--signing-key', writeKey('rsa.pem', rsa)])
  assert.equal(wrongType.status, 1)
  assert.match(wrongType.stderr, /Ed25519 private key/)
  const garbage = build('o-garbage', ['--signing-key', writeKey('garbage.pem', 'not a key')])
  assert.equal(garbage.status, 1)
  assert.match(garbage.stderr, /not a valid private key/)
  assert.equal(build('o-nofile', ['--signing-key', path.join(root, 'nope.pem')]).status, 1)
  const link = path.join(root, 'link.pem')
  fs.linkSync(keyFile, link)
  const hardlinked = build('o-hardlink', ['--signing-key', link])
  assert.equal(hardlinked.status, 1)
  assert.match(hardlinked.stderr, /single link/)
  fs.unlinkSync(link)
  try {
    fs.symlinkSync(keyFile, link)
    const symlinked = build('o-symlink', ['--signing-key', link])
    assert.equal(symlinked.status, 1)
    assert.match(symlinked.stderr, /symbolic links/)
  } catch (e) { if (!['EPERM', 'EACCES', 'UNKNOWN'].includes((e as NodeJS.ErrnoException).code ?? '')) throw e }
  if (process.platform !== 'win32') {
    fs.chmodSync(keyFile, 0o644)
    const open = build('o-mode', ['--signing-key', keyFile])
    assert.equal(open.status, 1)
    assert.match(open.stderr, /owner only/)
  }
  for (const dir of fs.readdirSync(root).filter(n => n.startsWith('o-'))) assert.fail('unexpected output ' + dir)
  assert.equal(key.keyId.length, 16)
})

test('BL-28 Windows signing key rejects an Everyone ACL before writing output', { skip: process.platform !== 'win32' }, t => {
  const { root, keyFile, build } = releaseFixture(t)
  execFileSync('icacls', [keyFile, '/grant', '*S-1-1-0:R'], { stdio: 'ignore' })
  const rejected = build('open-acl')
  assert.equal(rejected.status, 1)
  assert.match(rejected.stderr, /ACL allows non-owner access/)
  assert.equal(fs.existsSync(path.join(root, 'open-acl')), false)
  execFileSync('icacls', [keyFile, '/remove:g', '*S-1-1-0'], { stdio: 'ignore' })
  const accepted = build('closed-acl')
  assert.equal(accepted.status, 0, accepted.stderr)
})

test('BL-28 two signed builds of one commit are byte-for-byte identical and verify against the pinned key', t => {
  const { root, key, keyFile, build } = releaseFixture(t)
  const first = build('first'), second = build('second', [], { FLOW_RELEASE_SIGNING_KEY_FILE: keyFile })
  assert.equal(first.status, 0, first.stderr)
  assert.equal(second.status, 0, second.stderr)
  const a = JSON.parse(first.stdout), b = JSON.parse(second.stdout)
  assert.equal(a.signingKeyId, key.keyId)
  assert.equal(a.manifestSigSha256, b.manifestSigSha256)
  assert.equal(a.manifestSha256, b.manifestSha256)
  assert.equal(a.archiveSha256, b.archiveSha256)
  assert.ok(fs.readFileSync(a.archive).equals(fs.readFileSync(b.archive)))
  for (const file of ['flow-manifest.json', 'flow-manifest.sig'])
    assert.ok(fs.readFileSync(path.join(root, 'first', a.name, file)).equals(fs.readFileSync(path.join(root, 'second', a.name, file))), file)
  // Nothing the builder prints contains key material.
  for (const out of [first.stdout, first.stderr, second.stdout, second.stderr]) assert.doesNotMatch(out, /PRIVATE KEY|MC4CAQAw/)
  assert.equal(fs.readFileSync(path.join(root, 'first', a.name + '.json'), 'utf8').includes('PRIVATE'), false)
  const extracted = path.join(root, 'extracted')
  extractTarGz(a.archive, extracted)
  const dir = path.join(extracted, a.name)
  assert.equal(sha256(fs.readFileSync(path.join(dir, 'flow-manifest.sig'))), a.manifestSigSha256)
  const check = verifyFlowManifest(dir, { trustedKeys: trusting(key) })
  assert.equal(check.ok, true, check.mismatches.join(', '))
  assert.equal(check.signatureVerified, true)
  assert.equal(check.keyId, key.keyId)
  // The patched copy of the engine pins exactly this key.
  assert.equal(verifyFlowManifest(dir).ok, false, 'the repository engine pins the production key, not the ephemeral one')
  // A different key (still not pinned) can never produce a verifying release.
  const sig = JSON.parse(fs.readFileSync(path.join(dir, 'flow-manifest.sig'), 'utf8'))
  assert.equal(sig.algorithm, 'ed25519')
  assert.equal(sig.keyId, key.keyId)
})

test('BL-28 CLI: signed release installs without --expect-manifest; a recomputed manifest is refused', async t => {
  const { root, key, keyFile, build } = releaseFixture(t)
  const built = build('out')
  assert.equal(built.status, 0, built.stderr)
  const info = JSON.parse(built.stdout)
  const art = path.join(root, 'x', info.name)
  extractTarGz(info.archive, path.join(root, 'x'))
  const env = { T3_FLOW_SKIP_AUTO_DEMO: '1' }
  const regular = cli(art, ['setup', '--method', 'tutorial', '--mode', 'solo', '--yes', '--skip-demo', '--profile', path.join(root, 'p-regular')], env)
  assert.equal(regular.exit, 0, JSON.stringify(regular.data))
  const team = cli(art, ['setup', '--method', 'tutorial', '--mode', 'team', '--accept-team-rules', '--yes', '--skip-demo', '--profile', path.join(root, 'p-team')], env)
  assert.equal(team.exit, 0, JSON.stringify(team.data))
  const coordinated = cli(art, ['coordinate', '--op', 'doctor', '--project', 'csv-demo', '--profile', path.join(root, 'p-team')], env)
  assert.equal(coordinated.exit, 0, JSON.stringify(coordinated.data))
  const setup = cli(art, ['setup', '--update', '--profile', path.join(root, 'p-ok')], env)
  assert.equal(setup.exit, 0, JSON.stringify(setup.data))
  const installed = cli(art, ['install', '--t3-workflows-dir', path.join(root, 'd-ok'), '--active-runs', '0'])
  assert.equal(installed.exit, 0, JSON.stringify(installed.data))
  assert.equal(installed.data.integrity, 'verified')
  const version = JSON.parse(fs.readFileSync(path.join(root, 'd-ok/workflows/VERSION.json'), 'utf8'))
  assert.equal(version.manifestSigSha256, info.manifestSigSha256)
  assert.equal(version.signingKeyId, key.keyId)
  const doctor = cli(art, ['doctor', '--profile', path.join(root, 'p-ok')], env)
  const integrity = (doctor.data.checks as Array<{ id: string; status: string; message: string }>).find(c => c.id === 'flow.integrity')
  assert.equal(integrity?.status, 'ok', JSON.stringify(integrity))
  assert.match(integrity!.message, new RegExp(key.keyId))
  const workflowFile = path.join(art, 'workflows/triage.ts')
  const originalWorkflow = fs.readFileSync(workflowFile)
  const originalManifest = fs.readFileSync(path.join(art, 'flow-manifest.json'))
  const originalSig = fs.readFileSync(path.join(art, 'flow-manifest.sig'))
  fs.appendFileSync(workflowFile, '\n// second signed release\n')
  writeSigned(art, manifestBytesOf(buildFlowManifest(art, 'e'.repeat(40))), key)
  const installDir = path.join(root, 'p-ok/install')
  await performInstall({ repoRoot: art, t3WorkflowsDir: installDir, trustedKeys: trusting(key) })
  await performInstall({ repoRoot: art, t3WorkflowsDir: installDir, trustedKeys: trusting(key), rollback: true })
  const rolledDoctor = cli(art, ['doctor', '--profile', path.join(root, 'p-ok')], env)
  assert.equal(rolledDoctor.data.checks.find((c: any) => c.id === 'flow.bundle')?.status, 'ok', JSON.stringify(rolledDoctor.data))
  assert.equal((await performInstall({ repoRoot: art, t3WorkflowsDir: installDir, trustedKeys: trusting(key) })).integrity, 'verified')
  fs.writeFileSync(workflowFile, originalWorkflow)
  fs.writeFileSync(path.join(art, 'flow-manifest.json'), originalManifest)
  fs.writeFileSync(path.join(art, 'flow-manifest.sig'), originalSig)
  const installedVersion = JSON.parse(fs.readFileSync(path.join(root, 'p-ok/install/workflows/VERSION.json'), 'utf8'))
  assert.equal(doctor.data.checks.find((c: any) => c.id === 'flow.bundle')?.status, 'ok')
  const versionPath = path.join(root, 'p-ok/install/workflows/VERSION.json')
  const missingKey = { ...installedVersion }; delete missingKey.signingKeyId
  const missingHashes = { ...installedVersion }; delete missingHashes.shimHashes
  const partialHashes = { ...installedVersion.shimHashes }; delete partialHashes[Object.keys(partialHashes)[0]]
  for (const [name, record] of [
    ['missing signingKeyId', missingKey],
    ['missing shimHashes', missingHashes],
    ['empty shimHashes', { ...installedVersion, shimHashes: {} }],
    ['partial shimHashes', { ...installedVersion, shimHashes: partialHashes }],
  ] as const) {
    fs.writeFileSync(versionPath, JSON.stringify(record))
    const result = cli(art, ['doctor', '--profile', path.join(root, 'p-ok')], env)
    assert.equal(result.exit, 1, name)
    assert.equal(result.data.checks.find((c: any) => c.id === 'flow.bundle')?.status, 'fail', name)
  }
  fs.writeFileSync(versionPath, JSON.stringify(installedVersion))
  const installedFile = path.join(root, 'p-ok/install/bundles', installedVersion.bundleId, 'engine/executor.ts')
  fs.appendFileSync(installedFile, '\n// altered installed bundle\n')
  const damaged = cli(art, ['doctor', '--profile', path.join(root, 'p-ok')], env)
  assert.equal(damaged.exit, 1)
  assert.equal(damaged.data.checks.find((c: any) => c.id === 'flow.bundle')?.status, 'fail')

  const previous = JSON.parse(fs.readFileSync(path.join(art, 'flow-manifest.json'), 'utf8')) as FlowManifest
  const tampered = tamperAndRecompute(art, previous)
  const attacker = newKey()
  const attempts: Array<[string, () => void]> = [
    ['recomputed manifest with the old signature', () => fs.writeFileSync(path.join(art, 'flow-manifest.json'), tampered)],
    ['recomputed manifest signed by an attacker', () => writeSigned(art, tampered, attacker)],
    ['recomputed manifest without a signature', () => { writeSigned(art, tampered, attacker); fs.unlinkSync(path.join(art, 'flow-manifest.sig')) }],
  ]
  attempts.forEach(([name, arrange], i) => {
    arrange()
    const regularBad = cli(art, ['setup', '--method', 'tutorial', '--mode', 'solo', '--yes', '--skip-demo', '--profile', path.join(root, 'p-regular-bad' + i)], env)
    assert.equal(regularBad.exit, 1, name)
    assert.equal(regularBad.data.code, 'INTEGRITY_FAILED', name)
    assert.equal(fs.existsSync(path.join(root, 'p-regular-bad' + i)), false, name)
    const coordBad = cli(art, ['coordinate', '--op', 'doctor', '--project', 'csv-demo', '--profile', path.join(root, 'p-team')], env)
    assert.equal(coordBad.exit, 1, name)
    assert.equal(coordBad.data.code, 'VERIFY_RELEASE', name)
    const s = cli(art, ['setup', '--update', '--profile', path.join(root, 'p-bad' + i)], env)
    assert.equal(s.exit, 1, name)
    assert.equal(s.data.code, 'INTEGRITY_FAILED', name)
    assert.equal(fs.existsSync(path.join(root, 'p-bad' + i, 'install')), false, name)
    const inst = cli(art, ['install', '--t3-workflows-dir', path.join(root, 'd-bad' + i), '--active-runs', '0'])
    assert.equal(inst.exit, 1, name)
    assert.equal(inst.data.code, 'INTEGRITY_FAILED', name)
    assert.equal(fs.existsSync(path.join(root, 'd-bad' + i)), false, name)
    const doc = cli(art, ['doctor', '--profile', path.join(root, 'p-ok')], env)
    const check = (doc.data.checks as Array<{ id: string; status: string }>).find(c => c.id === 'flow.integrity')
    assert.equal(check?.status, 'fail', name)
  })
  assert.ok(keyFile)
})
