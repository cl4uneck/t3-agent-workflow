// Trusted, private client settings. No pathname from telemetry.json is ever opened or removed.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import { atomicReplace, restrictDir } from '../engine/profile.ts'
import { TelemetryError } from './event-schema.ts'
import { createTransport } from './transport.ts'

export type TelemetryProjectConfig = {
  credentialId: string; endpoint: string; recipient: string; retentionDays: number | null
  afterSeq: number; consentedAt: string; consentFields: string[]; consentMetrics: string[]; consentHash: string
}
// An incomplete agreement is suspended. Keep only its validated key ID so the owner can renew or disable it.
type Suspended = { credentialId: string | null }
export type TelemetryConfig = { schemaVersion: 2; projects: Record<string, TelemetryProjectConfig | Suspended> }
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/
const invalid = () => new TelemetryError('TELEMETRY_CONFIG_INVALID')
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const strings = (v: unknown) => Array.isArray(v) && v.every(s => typeof s === 'string')
const consentKeys = ['endpoint', 'recipient', 'retentionDays', 'consentedAt', 'consentFields', 'consentMetrics']
const keys = [...consentKeys, 'credentialId', 'consentHash', 'afterSeq']

export function validateDestination(projectId: string, endpoint: string, recipient: string, token: string) {
  const transport = createTransport({ endpoint, token })
  if (!recipient.trim() || /[\x00-\x1f\x7f]/.test(recipient) ||
    [projectId, endpoint, new URL(endpoint).host, recipient].some(label => label.includes(token)))
    throw new TelemetryError('TELEMETRY_LABEL_INVALID')
  return transport
}

function parseConfig(value: unknown): TelemetryConfig {
  if (!isObject(value) || Object.keys(value).length !== 2 || !isObject(value.projects) ||
      (value.schemaVersion !== 1 && value.schemaVersion !== 2)) throw invalid()
  const projects: TelemetryConfig['projects'] = Object.create(null)
  const used = new Set<string>()
  for (const [id, entry] of Object.entries(value.projects)) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id) || !isObject(entry)) throw invalid()
    // v1 had an arbitrary tokenFile and no identity binding. Never inherit either the key or the agreement.
    if (value.schemaVersion === 1) {
      if (typeof entry.tokenFile !== 'string' || Object.keys(entry).some(k => k !== 'tokenFile' && !consentKeys.includes(k))) throw invalid()
      projects[id] = { credentialId: null }
      continue
    }
    const { credentialId, endpoint, recipient, retentionDays, consentedAt, consentFields, consentMetrics, consentHash, afterSeq } = entry
    if (credentialId === null && Object.keys(entry).length === 1) { projects[id] = { credentialId }; continue }
    if (typeof credentialId !== 'string' || !uuid.test(credentialId) || used.has(credentialId) ||
        Object.keys(entry).some(k => !keys.includes(k)) ||
        (endpoint !== undefined && typeof endpoint !== 'string') ||
        (recipient !== undefined && typeof recipient !== 'string') ||
        (retentionDays !== undefined && retentionDays !== null && (typeof retentionDays !== 'number' ||
          !Number.isSafeInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650)) ||
        (afterSeq !== undefined && (typeof afterSeq !== 'number' || !Number.isSafeInteger(afterSeq) || afterSeq < 0)) ||
        (consentedAt !== undefined && typeof consentedAt !== 'string') ||
        (consentFields !== undefined && !strings(consentFields)) ||
        (consentMetrics !== undefined && !strings(consentMetrics)) ||
        (consentHash !== undefined && (typeof consentHash !== 'string' || !/^[a-f0-9]{64}$/.test(consentHash)))) throw invalid()
    used.add(credentialId)
    if (endpoint) createTransport({ endpoint, token: 'endpoint-validation' })
    if (!keys.every(k => Object.hasOwn(entry, k)) || !endpoint || !recipient?.trim() ||
        /[\x00-\x1f\x7f]/.test(recipient) || !consentedAt || !Number.isFinite(Date.parse(consentedAt)) ||
        new Date(consentedAt).toISOString() !== consentedAt) {
      projects[id] = { credentialId }
    } else projects[id] = entry as TelemetryProjectConfig
  }
  return { schemaVersion: 2, projects }
}

function checkFile(st: fs.Stats, privateMode: boolean) {
  if (!st.isFile() || st.nlink !== 1 || (privateMode && process.platform !== 'win32' && (st.mode & 0o077))) throw invalid()
}

// Check the actual descriptor as well as the path, before reading a single byte.
function readChecked(file: string, privateMode: boolean, maxSize = Infinity) {
  assertSafePathNoSymlinks(file)
  const st = fs.lstatSync(file)
  checkFile(st, privateMode)
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0))
  try {
    const opened = fs.fstatSync(fd)
    checkFile(opened, privateMode)
    if (opened.dev !== st.dev || opened.ino !== st.ino || opened.size > maxSize) throw invalid()
    return fs.readFileSync(fd, 'utf8')
  } finally { fs.closeSync(fd) }
}

function privateStateFile(root: string, dir: 'config' | 'keys', name: string) {
  const file = path.join(root, dir, name)
  try {
    assertSafePathNoSymlinks(file, root)
    for (let p = path.dirname(file); ; p = path.dirname(p)) {
      if (fs.existsSync(path.join(p, '.git'))) throw invalid()
      if (p === path.dirname(p)) break
    }
    const st = fs.lstatSync(file, { throwIfNoEntry: false })
    if (st) checkFile(st, true)
    return file
  } catch { throw invalid() }
}

export function readConfig(root: string): TelemetryConfig {
  const file = privateStateFile(root, 'config', 'telemetry.json')
  if (!fs.existsSync(file)) return { schemaVersion: 2, projects: Object.create(null) }
  try { return parseConfig(JSON.parse(readChecked(file, true))) }
  catch { throw invalid() } // Parser errors can include private values.
}

function credentialFile(root: string, id: string) {
  if (!uuid.test(id)) throw invalid()
  return privateStateFile(root, 'keys', id + '.telemetry')
}

export function readToken(file: string, stored = false): string {
  let token: string
  try { token = readChecked(file, stored, 4096).trim() }
  catch { throw new TelemetryError('TELEMETRY_TOKEN_MISSING') }
  if (!/^[A-Za-z0-9._~+/-]{16,512}=*$/.test(token)) throw new TelemetryError('TELEMETRY_TOKEN_INVALID')
  return token
}

export function transportFor(root: string, projectId: string, cfg: TelemetryProjectConfig) {
  return validateDestination(projectId, cfg.endpoint, cfg.recipient, readToken(credentialFile(root, cfg.credentialId), true))
}

// The lock covers read-modify-write, including cleanup. A reader sees one generation, never a
// replacement token paired with the previous endpoint. Do not remove a key on a failed commit.
export function updateConfig(root: string, projectId: string, next?: { entry: TelemetryProjectConfig; token: string }): boolean {
  const lock = privateStateFile(root, 'config', 'telemetry.json.lock')
  try {
    restrictDir(root)
    restrictDir(path.dirname(lock))
    fs.closeSync(fs.openSync(lock, 'wx', 0o600))
  } catch (err) {
    throw new TelemetryError((err as NodeJS.ErrnoException).code === 'EEXIST' ? 'TELEMETRY_CONFIG_BUSY' : 'TELEMETRY_CONFIG_WRITE_FAILED')
  }
  try {
    const cfg = readConfig(root)
    const previous = cfg.projects[projectId]
    if (!previous && !next) return false
    const oldId = previous?.credentialId
    if (oldId) credentialFile(root, oldId)
    const file = privateStateFile(root, 'config', 'telemetry.json')
    const before = JSON.stringify(cfg, null, 2) + '\n'
    if (next) cfg.projects[projectId] = next.entry
    else delete cfg.projects[projectId]
    const after = JSON.stringify(parseConfig(cfg), null, 2) + '\n'
    let created: string | undefined
    let committed = false
    try {
      if (next) {
        const key = credentialFile(root, next.entry.credentialId)
        restrictDir(path.dirname(key))
        const fd = fs.openSync(key, 'wx', 0o600)
        created = key
        try { fs.writeFileSync(fd, next.token + '\n'); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
      }
      privateStateFile(root, 'config', 'telemetry.json.bak')
      atomicReplace(file, after)
      committed = true
      if (oldId) {
        try { fs.rmSync(credentialFile(root, oldId), { force: true }) }
        catch (err) {
          atomicReplace(file, before, false)
          committed = false
          throw err
        }
      }
      return true
    } finally {
      if (!committed && created) fs.rmSync(created, { force: true })
    }
  } catch (err) {
    if (err instanceof TelemetryError) throw err
    throw new TelemetryError('TELEMETRY_CONFIG_WRITE_FAILED')
  } finally {
    try { fs.unlinkSync(lock) }
    catch { throw new TelemetryError('TELEMETRY_CONFIG_BUSY') }
  }
}
