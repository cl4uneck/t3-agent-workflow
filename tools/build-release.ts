// node tools/build-release.ts --out <dir> --signing-key <path>   (or FLOW_RELEASE_SIGNING_KEY_FILE)
// Read the pinned Git blobs directly, independent of checkout line endings,
// executable bits, local timestamps and the platform's tar implementation.
import { assertPrivateKeyFileAcl } from '../engine/backup-crypto.ts'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { execFileSync } from 'node:child_process'
import { createHash, createPrivateKey } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { buildFlowManifest, PINNED_RELEASE_KEYS, RELEASE_EXAMPLES, RUNTIME_DIRS, signFlowManifest, verifyFlowManifest } from '../engine/flow-manifest.ts'

const repo = path.resolve(import.meta.dirname, '..')
const git = (args: string[], input?: string) => execFileSync('git', args, { cwd: repo, input, maxBuffer: 256 * 1024 * 1024, windowsHide: true })
const text = (...args: string[]) => git(args).toString('utf8').trim()
const digest = (data: Buffer) => createHash('sha256').update(data).digest('hex')
const privatePart = /^(?:\.env.*|\.t3-orchestration|t3-home|keys|state|profiles?|profile\.json(?:\..*)?|dist|node_modules|.*\.(?:sqlite.*|db|token|log|pem|key|pfx|p12))$/i
// Character classes keep the scanner itself eligible for the same check as every other source.
const privateContent = /pig(?:[-_]|\s+)?game|pig[w]ork|180(?:[-_]|\s+)?days|[.]flow[1]80|\b[u]nity\b|cl[4]uneck|dan[i]il|\u0434\u0430\u043d\u0438\u0438\u043b|lev[1]pes|game[-_]integration|team[-_]160/i
const topFiles = new Set(['.gitignore', 'README.md', 'flow.json', 'triage.ts', ...RELEASE_EXAMPLES])
const publicDocs = new Set([
  'docs/COLLABORATION.md', 'docs/COORDINATOR.md', 'docs/FIRST_RUN.md',
  'docs/OBSERVABILITY.md', 'docs/SETUP_WITH_AGENT.md', 'docs/TEAM.md',
])
function allowed(rel: string): boolean {
  const parts = rel.split('/')
  if (parts.some(part => privatePart.test(part))) return false
  if (topFiles.has(rel) || publicDocs.has(rel)) return true
  if (/^tests\/[A-Za-z0-9_.-]+\.(?:ts|mjs)$/.test(rel)) return true
  if (parts[0] === 'examples' || !RUNTIME_DIRS.some(d => d === parts[0])) return false
  return /^[a-z]+\/(?:lib\/)?[A-Za-z0-9_-]+\.(?:ts|mjs)$/.test(rel)
}

// Reject unapproved paths, links, submodules and case collisions before reading
// or writing any blob, including on a case-insensitive Windows filesystem.
function sourceFiles(sha: string): Map<string, Buffer> {
  const seen = new Set<string>()
  const entries = git(['ls-tree', '-rz', '--full-tree', sha]).toString('utf8').split('\0').filter(Boolean).flatMap(row => {
    const [mode, type, id] = row.slice(0, row.indexOf('\t')).split(' ')
    const rel = row.slice(row.indexOf('\t') + 1)
    if (!['100644', '100755'].includes(mode) || type !== 'blob' || seen.has(rel.toLowerCase()))
      throw new Error(`unapproved release entry ${JSON.stringify(rel)}`)
    seen.add(rel.toLowerCase())
    // Internal notes and private deployment records stay in Git.
    if (rel === 'AGENTS.md' || rel === '.gitattributes' || rel === 'LICENSE' || (/^docs\/[A-Za-z0-9_-]+\.md$/.test(rel) && !publicDocs.has(rel))) return []
    if (!allowed(rel)) throw new Error('unapproved release entry ' + JSON.stringify(rel))
    return [{ id, rel }]
  })
  const data = git(['cat-file', '--batch'], entries.map(e => e.id + '\n').join(''))
  const files = new Map<string, Buffer>()
  let offset = 0
  for (const { id, rel } of entries) {
    const end = data.indexOf(10, offset)
    const [oid, type, size] = data.toString('ascii', offset, end).split(' ')
    const next = end + 1 + Number(size)
    if (oid !== id || type !== 'blob' || !/^\d+$/.test(size) || data[next] !== 10) throw new Error('invalid git blob')
    const blob = data.subarray(end + 1, next)
    if (privateContent.test(rel) || privateContent.test(blob.toString('utf8')))
      throw new Error(`private project reference in release file ${JSON.stringify(rel)}`)
    files.set(rel, blob)
    offset = next + 1
  }
  return files
}

// POSIX ustar. Only regular files are emitted. Names are ASCII by allowlist.
// uid/gid and the checksum field follow the octal, NUL-terminated tar format.
function archive(name: string, files: Map<string, Buffer>, epoch: number) {
  const blocks: Buffer[] = []
  for (const rel of [...files.keys()].sort()) {
    if (rel !== 'flow-manifest.json' && rel !== 'flow-manifest.sig' && !allowed(rel)) throw new Error('unexpected archive entry ' + rel)
    const data = files.get(rel)!
    const header = Buffer.alloc(512)
    const full = name + '/' + rel
    const split = full.length > 100 ? full.lastIndexOf('/', 155) : -1
    if (full.length - split - 1 > 100) throw new Error('path too long for ustar: ' + rel)
    header.write(full.slice(split + 1), 0, 'ascii')
    if (split >= 0) header.write(full.slice(0, split), 345, 'ascii')
    const octal = (value: number, width: number) => value.toString(8).padStart(width - 1, '0') + '\0'
    header.write(octal(0o644, 8) + octal(0, 8) + octal(0, 8) + octal(data.length, 12) + octal(epoch, 12), 100, 'ascii')
    header.fill(32, 148, 156)
    header.write('0', 156)
    header.write('ustar\0' + '00', 257, 'ascii')
    header.write(octal(header.reduce((sum, byte) => sum + byte, 0), 7) + ' ', 148, 'ascii')
    blocks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512))
  }
  blocks.push(Buffer.alloc(1024))
  const compressed = gzipSync(Buffer.concat(blocks), { level: 9 })
  compressed[9] = 255 // gzip OS "unknown" on every builder
  return compressed
}

// The private signing key lives strictly outside the repository. It is read once, validated, and its
// PEM is only ever passed to signFlowManifest: never printed, logged or written anywhere.
function loadSigningKey(): string {
  const keyArg = process.argv.indexOf('--signing-key')
  const given = keyArg > 0 ? process.argv[keyArg + 1] : process.env.FLOW_RELEASE_SIGNING_KEY_FILE
  if (!given) throw new Error('Ed25519 release signing key required (--signing-key <path> or FLOW_RELEASE_SIGNING_KEY_FILE, strictly outside Git)')
  const file = path.resolve(given)
  const root = path.parse(file).root
  let cur = root
  for (const part of file.slice(root.length).split(path.sep).filter(Boolean)) {
    cur = path.join(cur, part)
    const lst = fs.lstatSync(cur, { throwIfNoEntry: false })
    if (!lst) throw new Error('release signing key file not found')
    if (lst.isSymbolicLink()) throw new Error('release signing key path must not contain symbolic links')
  }
  const st = fs.lstatSync(file)
  if (!st.isFile() || st.nlink !== 1) throw new Error('release signing key must be a regular file with a single link')
  const inside = (parent: string) => { const rel = path.relative(parent, file); return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)) }
  if (inside(repo)) throw new Error('release signing key must be stored outside the Git repository')
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, '.git'))) throw new Error('release signing key must be stored outside any Git repository')
    if (path.dirname(dir) === dir) break
  }
  assertPrivateKeyFileAcl(file)
  const pem = fs.readFileSync(file, 'utf8')
  let type: string | undefined
  try { type = createPrivateKey(pem).asymmetricKeyType } catch { throw new Error('release signing key is not a valid private key') }
  if (type !== 'ed25519') throw new Error('release signing key must be an Ed25519 private key')
  return pem
}

function build() {
  const signingKey = loadSigningKey()
  const outArg = process.argv.indexOf('--out')
  const out = path.resolve(outArg > 0 ? process.argv[outArg + 1] : path.join(repo, 'dist'))
  if (fs.realpathSync(text('rev-parse', '--show-toplevel')) !== fs.realpathSync(repo)) throw new Error('run from a Git source checkout')
  if (text('status', '--porcelain', '--untracked-files=no')) throw new Error('tracked files have uncommitted changes. Commit first.')
  const sha = text('rev-parse', 'HEAD')
  const timestamp = process.env.SOURCE_DATE_EPOCH ?? text('show', '-s', '--format=%ct', sha)
  const epoch = Number(timestamp)
  if (!/^\d+$/.test(timestamp) || epoch > 0o77777777777) throw new Error('invalid SOURCE_DATE_EPOCH')
  const files = sourceFiles(sha)
  // The server/*.ts allowlist covers this shared dependency of the CLI and coordinator.
  if (!files.has('server/github-request.ts')) throw new Error('missing GitHub request module')
  // Fail before writing anything when the key is not one the installers trust.
  const keyProbe = signFlowManifest(Buffer.alloc(0), signingKey)
  if (!Object.hasOwn(PINNED_RELEASE_KEYS, keyProbe.keyId)) throw new Error(`signing key ${keyProbe.keyId} is not in the pinned release keys (engine/flow-manifest.ts)`)
  const version = JSON.parse(files.get('flow.json')!.toString()).version
  if (typeof version !== 'string' || !/^[0-9][0-9A-Za-z.+-]{0,63}$/.test(version)) throw new Error('invalid Flow version')
  const name = `t3-multi-agent-workflow-${version}`
  const stage = path.join(out, name)
  if (fs.existsSync(stage)) fs.rmSync(stage, { recursive: true })
  fs.mkdirSync(stage, { recursive: true })
  for (const [rel, data] of files) {
    const file = path.join(stage, rel)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, data, { flag: 'wx' })
  }
  const manifest = buildFlowManifest(stage, sha, epoch)
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n')
  fs.writeFileSync(path.join(stage, 'flow-manifest.json'), manifestBytes, { flag: 'wx' })
  files.set('flow-manifest.json', manifestBytes)
  const sig = signFlowManifest(manifestBytes, signingKey)
  const sigBytes = Buffer.from(JSON.stringify(sig, null, 2) + '\n')
  fs.writeFileSync(path.join(stage, 'flow-manifest.sig'), sigBytes, { flag: 'wx' })
  files.set('flow-manifest.sig', sigBytes)
  // Verifies every file hash AND the signature against the pinned release key.
  const check = verifyFlowManifest(stage)
  if (!check.ok || check.mode !== 'verified' || !check.signatureVerified) {
    fs.rmSync(stage, { recursive: true, force: true })
    throw new Error('manifest self-check failed: ' + check.mismatches.join(', '))
  }
  const tarball = path.join(out, `${name}.tar.gz`)
  const bytes = archive(name, files, epoch)
  fs.writeFileSync(tarball, bytes)
  const info = { name, version, sourceSha: sha, archive: tarball, archiveSha256: digest(bytes), manifestSha256: digest(manifestBytes), manifestSigSha256: digest(sigBytes), signingKeyId: sig.keyId, files: Object.keys(manifest.files).length }
  fs.writeFileSync(path.join(out, `${name}.json`), JSON.stringify(info, null, 2) + '\n')
  console.log(JSON.stringify(info, null, 2))
}

try { build() }
catch (e) { console.error('Refusing to build:', e instanceof Error ? e.message : 'invalid release'); process.exitCode = 1 }
