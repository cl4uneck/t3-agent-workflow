// Every file in a runtime directory is covered, including data, fixtures and tools.
// Verification never follows links or opens a path supplied solely by the manifest.
// A release additionally carries flow-manifest.sig: an Ed25519 signature over the exact bytes of
// flow-manifest.json that is checked against PINNED_RELEASE_KEYS (compiled in, never overridable
// through the environment or a CLI flag).
import * as fs from 'node:fs'
import * as path from 'node:path'
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto'

export const RUNTIME_DIRS = ['engine', 'workflows', 'paths', 'shared', 'cli', 'telemetry', 'server', 'collab', 'isolation', 'examples', 'tools'] as const
export const RUNTIME_FILES = ['triage.ts', 'flow.json'] as const
export const RELEASE_EXAMPLES = [
  'ci/github-actions-verify.yml', 'setup-answers.json',
  'csv-first-row/README.md', 'csv-first-row/walkthrough.md', 'csv-first-row/expected-fix.patch',
  'csv-first-row/expected-proposal.json', 'csv-first-row/issues/issue-1.json',
  'csv-first-row/repo/src/csv.ts', 'csv-first-row/repo/tests/csv.test.ts',
  'csv-first-row/repo/fixtures/no-header.csv', 'csv-first-row/repo/fixtures/utf8-bom.csv', 'csv-first-row/repo/fixtures/with-header.csv',
].map(file => 'examples/' + file)
const required = [...RUNTIME_FILES, ...RELEASE_EXAMPLES, 'tools/build-release.ts', 'cli/main.ts', 'cli/install.ts',
  'workflows/triage.ts', 'workflows/fix.ts', 'workflows/lib/research.ts', 'workflows/lib/snapshot.ts',
  'workflows/lib/author.ts', 'workflows/lib/auto-fix.ts', 'cli/fix.ts',
  'workflows/lib/isolated-research.ts', 'engine/patch-binding.ts', 'engine/patch-preflight.ts',
  'engine/flow-manifest.ts', 'engine/test-reporter.mjs', 'cli/isolation.ts', 'isolation/sandbox.ts',
  'isolation/process.ts', 'isolation/probe.ts', 'isolation/windows.ts', 'isolation/windows-helper.ts',
  'isolation/agent-tool.ts', 'workflows/lib/agent-runtime.ts']

/** Domain separation: the signature covers this prefix followed by the exact bytes of flow-manifest.json. */
export const RELEASE_MANIFEST_DOMAIN = 't3-flow-release-manifest-v1\n'

// Pinned Ed25519 release keys: keyId (first 16 hex chars of SHA-256(SPKI DER)) -> SPKI PEM.
// A rotation adds the new key here (keeping the old one while its releases stay supported) in a
// reviewed commit. Nothing outside this source file can add, replace or disable an entry.
// BEGIN PINNED_RELEASE_KEYS
export const PINNED_RELEASE_KEYS: Readonly<Record<string, string>> = Object.freeze({
  '0ceca79da6611c36': '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAnUEsXNNrX5xNrHxrbeFvM2OGg3tO88AJa5kvZ+BCm9g=\n-----END PUBLIC KEY-----\n',
})
// END PINNED_RELEASE_KEYS

export type FlowManifest = { schemaVersion: 1; name: string; version: string; sourceSha: string; createdAt: string; files: Record<string, string> }
export type FlowManifestSignature = {
  schemaVersion: 1
  algorithm: 'ed25519'
  keyId: string
  manifestSha256: string
  signature: string
}
export type ManifestCheck = { ok: boolean; mode: 'verified' | 'dev-checkout'; version: string; sourceSha?: string; mismatches: string[]; keyId?: string; signatureVerified?: boolean }
export type TrustedKeys = Readonly<Record<string, string>>

const sha256 = (data: Buffer) => createHash('sha256').update(data).digest('hex')

export function releaseKeyId(publicKeyPem: string): string {
  return createHash('sha256').update(createPublicKey(publicKeyPem).export({ format: 'der', type: 'spki' })).digest('hex').slice(0, 16)
}

function signingPayload(manifestBytes: Buffer): Buffer {
  return Buffer.concat([Buffer.from(RELEASE_MANIFEST_DOMAIN, 'utf8'), manifestBytes])
}

/** Deterministic RFC 8032 Ed25519 signature over the domain-separated manifest bytes. */
export function signFlowManifest(manifestBytes: Buffer, privateKeyPem: string): FlowManifestSignature {
  const key = createPrivateKey(privateKeyPem)
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('release signing key must be Ed25519')
  const signature = cryptoSign(null, signingPayload(manifestBytes), key)
  if (signature.length !== 64) throw new Error('unexpected Ed25519 signature length')
  return {
    schemaVersion: 1,
    algorithm: 'ed25519',
    keyId: releaseKeyId(createPublicKey(key).export({ format: 'pem', type: 'spki' }).toString()),
    manifestSha256: sha256(manifestBytes),
    signature: signature.toString('base64'),
  }
}

function parseSignature(sig: unknown): FlowManifestSignature | null {
  if (!sig || typeof sig !== 'object' || Array.isArray(sig)) return null
  const s = sig as Record<string, unknown>
  if (Object.keys(s).sort().join(',') !== 'algorithm,keyId,manifestSha256,schemaVersion,signature') return null
  if (s.schemaVersion !== 1 || s.algorithm !== 'ed25519') return null
  if (typeof s.keyId !== 'string' || !/^[a-f0-9]{16}$/.test(s.keyId)) return null
  if (typeof s.manifestSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(s.manifestSha256)) return null
  if (typeof s.signature !== 'string') return null
  const raw = Buffer.from(s.signature, 'base64')
  // Canonical base64 only: no whitespace, trailing garbage or alternative encodings.
  if (raw.length !== 64 || raw.toString('base64') !== s.signature) return null
  return s as FlowManifestSignature
}

/** Verifies `sig` over `manifestBytes` against the pinned keys (or an in-process `trustedKeys` for tests). */
export function verifyFlowManifestSignature(manifestBytes: Buffer, sig: unknown, trustedKeys: TrustedKeys = PINNED_RELEASE_KEYS): { ok: boolean; keyId?: string; reason?: string } {
  const parsed = parseSignature(sig)
  if (!parsed) return { ok: false, reason: 'flow-manifest.sig:schema' }
  if (parsed.manifestSha256 !== sha256(manifestBytes)) return { ok: false, keyId: parsed.keyId, reason: 'flow-manifest.sig:manifest-hash-mismatch' }
  if (!Object.hasOwn(trustedKeys, parsed.keyId)) return { ok: false, keyId: parsed.keyId, reason: 'flow-manifest.sig:untrusted-key' }
  try {
    const pem = trustedKeys[parsed.keyId]
    const pub = createPublicKey(pem)
    if (pub.asymmetricKeyType !== 'ed25519' || releaseKeyId(pem) !== parsed.keyId) return { ok: false, keyId: parsed.keyId, reason: 'flow-manifest.sig:untrusted-key' }
    if (!cryptoVerify(null, signingPayload(manifestBytes), pub, Buffer.from(parsed.signature, 'base64')))
      return { ok: false, keyId: parsed.keyId, reason: 'flow-manifest.sig:invalid-signature' }
  } catch { return { ok: false, keyId: parsed.keyId, reason: 'flow-manifest.sig:untrusted-key' } }
  return { ok: true, keyId: parsed.keyId }
}

/** Parses and verifies raw flow-manifest.sig bytes. */
export function verifyFlowManifestSignatureBytes(manifestBytes: Buffer, sigBytes: Buffer, trustedKeys: TrustedKeys = PINNED_RELEASE_KEYS): { ok: boolean; keyId?: string; reason?: string } {
  let sig: unknown
  try { sig = JSON.parse(sigBytes.toString('utf8')) } catch { return { ok: false, reason: 'flow-manifest.sig:invalid' } }
  return verifyFlowManifestSignature(manifestBytes, sig, trustedKeys)
}

export function listRuntimeFiles(root: string): string[] {
  const out: string[] = []
  function visit(rel: string, directory: boolean) {
    const abs = path.join(root, rel)
    const st = fs.lstatSync(abs, { throwIfNoEntry: false })
    if (!st) return
    if (directory && st.isDirectory()) {
      const entries = fs.readdirSync(abs, { withFileTypes: true })
      if (!entries.length) throw new Error(`${rel}:empty-directory`)
      for (const e of entries) visit(rel + '/' + e.name, e.isDirectory())
    } else if (!directory && st.isFile() && st.nlink === 1 && !rel.includes('\\')) out.push(rel)
    else throw new Error(`${rel}:unsafe-entry`)
  }
  for (const d of RUNTIME_DIRS) visit(d, true)
  for (const f of RUNTIME_FILES) visit(f, false)
  return out.sort()
}

export function readFlowVersion(root: string): string {
  try {
    const file = path.join(root, 'flow.json'), st = fs.lstatSync(file)
    if (!st.isFile() || st.nlink !== 1) return 'unknown'
    const v = JSON.parse(fs.readFileSync(file, 'utf8')).version
    return typeof v === 'string' ? v : 'unknown'
  } catch { return 'v1' }
}

// The release builder supplies the commit timestamp. Standalone fixtures without
// Git metadata use the Unix epoch unless the caller specifies SOURCE_DATE_EPOCH.
export function buildFlowManifest(root: string, sourceSha: string, epoch = Number(process.env.SOURCE_DATE_EPOCH ?? 0)): FlowManifest {
  const files: Record<string, string> = {}
  for (const rel of listRuntimeFiles(root)) files[rel] = createHash('sha256').update(fs.readFileSync(path.join(root, rel))).digest('hex')
  return { schemaVersion: 1, name: 't3-multi-agent-workflow', version: readFlowVersion(root), sourceSha, createdAt: new Date(epoch * 1000).toISOString(), files }
}

export function verifyFlowManifest(root: string, opts?: { trustedKeys?: TrustedKeys }): ManifestCheck {
  const file = path.join(root, 'flow-manifest.json'), sigFile = path.join(root, 'flow-manifest.sig')
  const version = readFlowVersion(root)
  const invalid = (reason: string, extra: Partial<ManifestCheck> = {}): ManifestCheck => ({ ok: false, mode: 'verified', version, mismatches: [reason], signatureVerified: false, ...extra })
  let m: FlowManifest, manifestBytes: Buffer, sigBytes: Buffer | null = null
  let sigStat: fs.Stats | undefined
  try {
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    sigStat = fs.lstatSync(sigFile, { throwIfNoEntry: false })
    if (!st && !sigStat) return { ok: true, mode: 'dev-checkout', version, mismatches: [] }
    // A signature without a manifest is never a development checkout: fail closed.
    if (!st) return invalid('flow-manifest.json:missing')
    if (!st.isFile() || st.nlink !== 1) return invalid('flow-manifest.json:unsafe-entry')
    manifestBytes = fs.readFileSync(file)
  } catch { return invalid('flow-manifest.json:invalid') }
  if (!sigStat) return invalid('flow-manifest.sig:missing')
  if (!sigStat.isFile() || sigStat.nlink !== 1) return invalid('flow-manifest.sig:unsafe-entry')
  try { sigBytes = fs.readFileSync(sigFile) } catch { return invalid('flow-manifest.sig:invalid') }
  try { m = JSON.parse(manifestBytes.toString('utf8')) } catch { return invalid('flow-manifest.json:invalid') }

  const mismatches: string[] = []
  const sig = verifyFlowManifestSignatureBytes(manifestBytes, sigBytes, opts?.trustedKeys ?? PINNED_RELEASE_KEYS)
  if (!sig.ok) mismatches.push(sig.reason ?? 'flow-manifest.sig:invalid-signature')
  if (m?.schemaVersion !== 1 || !m.files || typeof m.files !== 'object' || Array.isArray(m.files) ||
      typeof m.sourceSha !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(m.sourceSha)) return invalid('flow-manifest.json:schema', { mismatches: [...mismatches, 'flow-manifest.json:schema'] })
  if (m.version !== version) mismatches.push(`flow.json:version ${version} != manifest ${m.version}`)
  try {
    const present = new Set(listRuntimeFiles(root))
    for (const rel of required) if (!present.has(rel)) mismatches.push(`${rel}:required`)
    for (const dir of RUNTIME_DIRS) if (![...present].some(rel => rel.startsWith(dir + '/'))) mismatches.push(`${dir}:required`)
    for (const [rel, hash] of Object.entries(m.files)) {
      if (!present.delete(rel)) { mismatches.push(`${rel}:missing`); continue }
      if (createHash('sha256').update(fs.readFileSync(path.join(root, rel))).digest('hex') !== hash) mismatches.push(`${rel}:hash`)
    }
    for (const extra of present) mismatches.push(`${extra}:unlisted`)
  } catch (e) { return invalid(e instanceof Error ? e.message : 'runtime:unreadable', { mismatches: [...mismatches, e instanceof Error ? e.message : 'runtime:unreadable'] }) }
  return { ok: mismatches.length === 0, mode: 'verified', version: m.version, sourceSha: m.sourceSha, mismatches, signatureVerified: sig.ok, ...(sig.ok ? { keyId: sig.keyId } : {}) }
}
