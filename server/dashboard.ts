import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import * as http from 'node:http'
import * as https from 'node:https'
import { parseArgs } from 'node:util'
import { assertPrivateKeyFileAcl } from '../engine/backup-crypto.ts'
import { sha256Hex } from '../engine/canonical.ts'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import { TelemetryError } from '../telemetry/event-schema.ts'
import { fetchTeamDashboardFromReceiver, fetchTeamEventsFromReceiver, readSoloDashboardSnapshot } from './dashboard-data.ts'
import { DASHBOARD_CSP, DASHBOARD_CSS, DASHBOARD_JS, renderDashboardHtml } from './dashboard-ui.ts'

type Projects = Record<string, { receiverToken: string; viewerHashes: string[] }>
export type DashboardServerOptions = {
  host?: string; port?: number; title?: string; tls?: https.ServerOptions; clock?: () => number
} & (
  | { mode: 'solo'; journalFile: string; projectId?: string }
  | { mode: 'team'; receiverUrl: string; projects: Projects; sessionTtlMs?: number; timeoutMs?: number }
)

export class DashboardError extends Error {
  readonly code: string
  constructor(code: string) {
    super(code)
    this.name = 'DashboardError'
    this.code = code
  }
}
function invalid(): never { throw new DashboardError('DASHBOARD_INVALID_CONFIG') }

export function singleProjectDashboardCredentials(projectId: string, receiverToken: string, viewerToken = randomBytes(32).toString('hex')): Projects {
  if (!viewerToken?.trim() || viewerToken === receiverToken) invalid()
  return { [projectId]: { receiverToken, viewerHashes: [sha256Hex(viewerToken)] } }
}

function teamAccess(options: Extract<DashboardServerOptions, { mode: 'team' }>) {
  const { projects, receiverUrl, timeoutMs = 5000, sessionTtlMs = 3600_000 } = options
  let url: URL
  try { url = new URL(receiverUrl) } catch { invalid() }
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1'
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname))))
    throw new DashboardError('DASHBOARD_INSECURE_TRANSPORT')
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647 ||
      !Number.isSafeInteger(sessionTtlMs) || sessionTtlMs < 1 ||
      !projects || typeof projects !== 'object' || Array.isArray(projects) || !Object.keys(projects).length) invalid()
  const tokens = new Map<string, string>()
  const access = new Map<string, string[]>()
  for (const [id, entry] of Object.entries(projects)) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(id) ||
        typeof entry?.receiverToken !== 'string' || !/^[A-Za-z0-9._~+/-]+=*$/.test(entry.receiverToken) ||
        !Array.isArray(entry.viewerHashes) || !entry.viewerHashes.length) invalid()
    tokens.set(id, entry.receiverToken)
    for (const hash of entry.viewerHashes) {
      if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/i.test(hash)) invalid()
      const digest = hash.toLowerCase()
      const ids = access.get(digest) ?? []
      if (!ids.includes(id)) ids.push(id)
      access.set(digest, ids)
    }
  }
  for (const token of tokens.values()) if (access.has(sha256Hex(token))) invalid()
  return { receiverUrl: url.href, timeoutMs, sessionTtlMs, tokens,
    authorize(token: unknown) { return typeof token === 'string' && token.trim() ? access.get(sha256Hex(token)) ?? [] : [] } }
}

async function loginToken(req: http.IncomingMessage) {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length
    if (size > 4096) { req.resume(); throw new DashboardError('BODY_TOO_LARGE') }
    chunks.push(chunk)
  }
  try { return JSON.parse(Buffer.concat(chunks).toString())?.token }
  catch { throw new DashboardError('INVALID_JSON') }
}

function filters(q: URLSearchParams) {
  const number = (key: string) => {
    const value = q.get(key)
    if (value === null) return undefined
    if (!/^(0|[1-9]\d*)$/.test(value)) throw new DashboardError('INVALID_QUERY')
    return Number(value)
  }
  return { runId: q.get('runId') ?? undefined, stage: q.get('stage') ?? undefined, outcome: q.get('outcome') ?? undefined,
    limit: number('limit'), offset: number('offset') }
}

export async function startDashboard(options: DashboardServerOptions) {
  const { mode, port = 0, tls, clock = Date.now } = options
  const host = options.host === 'localhost' ? '127.0.0.1' : options.host ?? '127.0.0.1'
  const local = host === '127.0.0.1' || host === '::1'
  if (!local && mode === 'solo') throw new DashboardError('DASHBOARD_SOLO_NON_LOOPBACK')
  if (!local && !tls) throw new DashboardError('DASHBOARD_INSECURE_TRANSPORT')
  if (!host || !Number.isInteger(port) || port < 0 || port > 65535 ||
      (mode !== 'team' && mode !== 'solo') || (mode === 'solo' && !options.journalFile)) invalid()
  const team = mode === 'team' ? teamAccess(options) : null
  const sessions = new Map<string, { projects: string[]; expires: number }>()
  function prune() {
    const now = clock()
    for (const [id, session] of sessions) if (session.expires <= now) sessions.delete(id)
  }
  const html = renderDashboardHtml({ mode, title: options.title })
  const listener: http.RequestListener = (req, res) => {
    res.setHeader('Content-Security-Policy', DASHBOARD_CSP)
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Cache-Control', 'no-store')
    function send(type: string, body: string) {
      res.setHeader('Content-Type', type + '; charset=utf-8')
      res.end(body)
    }
    function json(value: unknown) { send('application/json', JSON.stringify(value)) }
    function fail(status: number, error: string) {
      res.statusCode = status
      json({ ok: false, error })
    }
    async function handle() {
      // Prevent DNS rebinding against an unauthenticated local journal.
      const authority = req.headers.host
      if (local && !/^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i.test(authority ?? '')) return fail(403, 'ACCESS_DENIED')
      const { pathname, searchParams: q } = new URL(req.url ?? '/', 'http://127.0.0.1')
      const id = /(?:^|;\s*)flow_dashboard_session=([a-f0-9]{64})(?:;|$)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      if (team && req.method === 'POST' && (pathname === '/auth/session' || pathname === '/auth/logout')) {
        const origin = req.headers.origin
        if (origin !== undefined && origin !== (tls ? 'https://' : 'http://') + authority) return fail(403, 'ACCESS_DENIED')
        const cookie = (key: string, age: number) => res.setHeader('Set-Cookie',
          'flow_dashboard_session=' + key + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + age + (tls ? '; Secure' : ''))
        if (pathname === '/auth/logout') {
          sessions.delete(id)
          cookie('', 0)
          return json({ ok: true })
        }
        const projects = team.authorize(await loginToken(req))
        if (!projects.length) return fail(403, 'ACCESS_DENIED')
        sessions.delete(id)
        prune()
        if (sessions.size >= 4096) sessions.delete(sessions.keys().next().value!)
        const key = randomBytes(32).toString('hex')
        sessions.set(key, { projects, expires: clock() + team.sessionTtlMs })
        cookie(key, Math.ceil(team.sessionTtlMs / 1000))
        return json({ ok: true, projects })
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.setHeader('Allow', 'GET, HEAD')
        return fail(405, 'METHOD_NOT_ALLOWED')
      }
      if (pathname === '/') return send('text/html', html)
      if (pathname === '/assets/style.css') return send('text/css', DASHBOARD_CSS)
      if (pathname === '/assets/app.js') return send('application/javascript', DASHBOARD_JS)
      if (pathname === '/api/health') return json({ ok: true, mode, readOnly: true })
      const session = pathname === '/api/session', events = pathname === '/api/events'
      if (!session && !events && pathname !== '/api/overview') return fail(404, 'NOT_FOUND')
      const allowed = events ? ['projectId', 'installationAlias', 'runId', 'stage', 'outcome', 'limit', 'offset'] : ['projectId', 'installationAlias']
      for (const key of q.keys()) if (!allowed.includes(key) || q.getAll(key).length !== 1) return fail(400, 'INVALID_QUERY')
      if (options.mode === 'solo') {
        const selectedProject = q.get('projectId') ?? undefined
        if (options.projectId !== undefined && selectedProject !== undefined && options.projectId !== selectedProject)
          return fail(403, 'FORBIDDEN')
        const { snapshot, eventsPage } = readSoloDashboardSnapshot(options.journalFile, { projectId: options.projectId, selectedProject, ...filters(q) })
        if ((session || events) && !snapshot.integrity.ok) return fail(503, 'JOURNAL_INTEGRITY_FAILED')
        if (session) return json({ mode, authenticated: true, readOnly: true, projects: snapshot.availableProjects, selectedProject: snapshot.projectId || null })
        return json(events ? eventsPage : snapshot)
      }
      if (!team) invalid()
      const saved = sessions.get(id)
      const projects = req.headers.authorization !== undefined
        ? team.authorize(/^Bearer (.+)$/i.exec(req.headers.authorization)?.[1])
        : saved && saved.expires > clock() ? saved.projects : []
      if (session) return json({ mode, authenticated: !!projects.length, readOnly: true, projects, selectedProject: projects[0] ?? null })
      if (!projects.length) return fail(401, 'ACCESS_DENIED')
      const projectId = q.get('projectId') ?? projects[0]
      if (!projects.includes(projectId)) return fail(403, 'FORBIDDEN')
      const remote = { receiverUrl: team.receiverUrl, token: team.tokens.get(projectId)!, projectId,
        installationAlias: q.get('installationAlias') ?? undefined, timeoutMs: team.timeoutMs }
      json(events ? await fetchTeamEventsFromReceiver({ ...remote, ...filters(q) })
        : await fetchTeamDashboardFromReceiver({ ...remote, availableProjects: projects }))
    }
    handle().catch(err => {
      if (err instanceof DashboardError) return fail(err.code === 'BODY_TOO_LARGE' ? 413 : 400, err.code)
      if (err instanceof TelemetryError && err.code === 'TELEMETRY_REQUEST_REJECTED') return fail(400, 'INVALID_QUERY')
      if (team) return fail(502, 'RECEIVER_UNAVAILABLE')
      fail(503, 'JOURNAL_UNAVAILABLE')
    })
  }
  const server = tls ? https.createServer(tls, listener) : http.createServer(listener)
  server.requestTimeout = 30_000
  server.headersTimeout = 10_000
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => { server.off('error', reject); resolve() })
  })
  const timer = team ? setInterval(prune, Math.min(team.sessionTtlMs, 60_000)).unref() : undefined
  const address = server.address() as { port: number }
  return {
    url: (tls ? 'https://' : 'http://') + (host.includes(':') ? '[' + host + ']' : host) + ':' + address.port,
    async close() {
      clearInterval(timer)
      sessions.clear()
      await new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections() })
    },
  }
}

export function readDashboardCredential(file: string): string {
  try {
    assertSafePathNoSymlinks(file)
    const st = fs.lstatSync(file)
    if (!st.isFile() || st.nlink !== 1) invalid()
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0))
    try {
      const opened = fs.fstatSync(fd)
      if (!opened.isFile() || opened.nlink !== 1 || opened.ino !== st.ino || opened.dev !== st.dev || opened.size > 1024 * 1024) invalid()
      assertPrivateKeyFileAcl(file)
      return fs.readFileSync(fd, 'utf8').trim()
    } finally { fs.closeSync(fd) }
  } catch { throw new DashboardError('DASHBOARD_CREDENTIAL_UNSAFE') }
}

export async function waitForDashboardStop() {
  await new Promise<void>(resolve => {
    function stop() {
      process.off('SIGINT', stop)
      process.off('SIGTERM', stop)
      resolve()
    }
    process.once('SIGINT', stop)
    process.once('SIGTERM', stop)
  })
}

function standaloneOptions(): DashboardServerOptions {
  const { values: v } = parseArgs({ options: {
    mode: { type: 'string' }, host: { type: 'string' }, port: { type: 'string' }, journal: { type: 'string' },
    project: { type: 'string' }, receiver: { type: 'string' }, 'receiver-url': { type: 'string' }, config: { type: 'string' },
    'token-file': { type: 'string' }, 'viewer-tokens': { type: 'string' }, 'viewer-token-file': { type: 'string' },
  } })
  const bind = { host: v.host, port: Number(v.port ?? 0) }
  if (v.mode === 'solo' && v.journal) return { ...bind, mode: 'solo', journalFile: v.journal, projectId: v.project }
  if (v.mode !== 'team' && !(v.config && !v.mode)) invalid()
  if (v.config) {
    const { receiverUrl, projects } = JSON.parse(readDashboardCredential(v.config))
    return { ...bind, mode: 'team', receiverUrl, projects }
  }
  const receiverUrl = v.receiver ?? v['receiver-url']
  if (!receiverUrl || !v.project || !v['token-file'] || !!v['viewer-tokens'] === !!v['viewer-token-file']) invalid()
  const token = readDashboardCredential(v['token-file'])
  const projects = singleProjectDashboardCredentials(v.project, token,
    v['viewer-token-file'] ? readDashboardCredential(v['viewer-token-file']) : undefined)
  if (v['viewer-tokens']) {
    const viewers = JSON.parse(readDashboardCredential(v['viewer-tokens']))
    if (!Array.isArray(viewers) || viewers.some(s => typeof s !== 'string' || !s.trim())) invalid()
    projects[v.project].viewerHashes = viewers.map(s => sha256Hex(s))
  }
  return { ...bind, mode: 'team', receiverUrl, projects }
}

if (import.meta.main) {
  try {
    const options = standaloneOptions()
    const server = await startDashboard(options)
    try {
      console.log(JSON.stringify({ url: server.url, mode: options.mode, readOnly: true }))
      await waitForDashboardStop()
    } finally { await server.close() }
  } catch (err) {
    console.error(err instanceof DashboardError ? err.code : 'DASHBOARD_START_FAILED')
    process.exitCode = 1
  }
}
