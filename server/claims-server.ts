import { timingSafeEqual } from 'node:crypto'
import { sha256Hex } from '../engine/canonical.ts'
import { ClaimError, check, identifier, repository } from '../collab/claims.ts'
import type { Operations, Repository } from '../collab/claims.ts'
import { ClaimsStore } from '../collab/claims-store.ts'
import { listen, readJson, send } from '../collab/loopback.ts'

export type ClaimsServerOptions = {
  dbPath: string; host?: string; port?: number; clock?: () => number; leaseMs?: number
  projects: Record<string, { tokenHash: string; repository: Repository }>
}

/** POST /v1/claims/<projectId>/<operation>. Install only SHA-256 digests in trusted config. */
export async function startClaimsServer(options: ClaimsServerOptions) {
  const { host = '127.0.0.1', port = 0, projects } = options
  check(host === '127.0.0.1')
  const scopes = new Map<string, { digest: Buffer; repo: Repository }>()
  const hashes = new Set<string>()
  for (const [id, project] of Object.entries(projects)) {
    identifier(id)
    const { tokenHash } = project
    check(typeof tokenHash === 'string' && /^[0-9a-f]{64}$/.test(tokenHash) && !hashes.has(tokenHash))
    hashes.add(tokenHash)
    scopes.set(id, { digest: Buffer.from(tokenHash, 'hex'), repo: repository(project.repository) })
  }
  check(scopes.size > 0)
  const store = new ClaimsStore(options)
  try {
    const server = await listen(port, async (req, res) => {
      try {
        const route = /^\/v1\/claims\/([A-Za-z0-9_.:-]+)\/([a-z]+)$/.exec(req.url ?? '')
        if (req.method !== 'POST' || !route) throw new ClaimError('NOT_FOUND', 404)
        const [, id, op] = route
        const auth = /^Bearer ([\x21-\x7e]{1,1024})$/.exec(req.headers.authorization ?? '')
        if (!auth || req.headersDistinct.authorization?.length !== 1) throw new ClaimError('UNAUTHORIZED', 401)
        const project = scopes.get(id)
        if (!project || !timingSafeEqual(project.digest, Buffer.from(sha256Hex(auth[1]), 'hex'))) {
          throw new ClaimError('FOREIGN_PROJECT', 403)
        }
        const body = await readJson(req)
        const claim = store.execute(id, project.repo, op as keyof Operations, body)
        send(res, 200, { claim, ...(op === 'current' && claim ? { renewalDue: store.renewalDue(claim) } : {}) })
      } catch (error) {
        req.resume()
        const e = error instanceof ClaimError ? error : new ClaimError('REGISTRY_UNAVAILABLE', 503)
        send(res, e.status, { code: e.code, holder: e.holder })
      }
    })
    return {
      url: server.url,
      async close() {
        try { await server.close() } finally { store.close() }
      },
    }
  } catch (error) { store.close(); throw error }
}

// CLI: node server/claims-server.ts --db <file> --projects <file.json> [--port N] [--lease-ms N]
// projects.json: { "<projectId>": { "tokenHash": "<sha256 hex of the project token>", "repository": { "host": "github.com", "repoId": "<immutable id>" } } }
if (import.meta.main) {
  const { parseArgs } = await import('node:util')
  const { readFileSync } = await import('node:fs')
  try {
    const { values } = parseArgs({ options: {
      db: { type: 'string' }, projects: { type: 'string' }, port: { type: 'string', default: '0' }, 'lease-ms': { type: 'string' },
    } })
    const lease = values['lease-ms']
    if (!values.db || !values.projects || (lease !== undefined && !/^[1-9]\d*$/.test(lease))) throw new Error('usage')
    const server = await startClaimsServer({ dbPath: values.db, projects: JSON.parse(readFileSync(values.projects, 'utf8')),
      port: Number(values.port), leaseMs: lease === undefined ? undefined : Number(lease) })
    console.log(server.url)
    const shutdown = () => { void server.close() }
    process.once('SIGINT', shutdown)
    process.once('SIGTERM', shutdown)
  } catch {
    console.error('Cannot start claims registry. Usage: node server/claims-server.ts --db <file> --projects <projects.json> [--port N] [--lease-ms N]')
    process.exitCode = 1
  }
}
