import { randomUUID } from 'node:crypto'
import { chmodSync, closeSync, lstatSync, mkdirSync, openSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { buildSourceId, canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { ClaimError, check, identifier, parseRequest, repository } from './claims.ts'
import type { Claim, ClaimRequest, Operations, Repository, TransferRequest } from './claims.ts'

type Row = {
  projectId: string; actor: string; claimId: string; fencingToken: number
  leaseExpiresAt: number; state: Claim['state']; details: string; fingerprint: string | null
}
function decode(row: Row): Claim {
  const { projectId, actor, claimId, fencingToken, leaseExpiresAt, state } = row
  return { ...JSON.parse(row.details), projectId, actor, claimId, fencingToken, leaseExpiresAt, state }
}

export class ClaimsStore {
  #db: DatabaseSync
  #clock: () => number
  #leaseMs: number

  constructor({ dbPath, clock = Date.now, leaseMs = 60_000 }: { dbPath: string; clock?: () => number; leaseMs?: number }) {
    check(typeof dbPath === 'string' && dbPath.length > 0 && Number.isSafeInteger(leaseMs) && leaseMs > 0)
    this.#clock = clock
    this.#leaseMs = leaseMs
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 })
      try { closeSync(openSync(dbPath, 'wx', 0o600)) }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error }
      const file = lstatSync(dbPath)
      check(file.isFile() && file.nlink === 1)
      if (process.platform !== 'win32') chmodSync(dbPath, 0o600)
    }
    const db = this.#db = new DatabaseSync(dbPath, { timeout: 5000 })
    try {
      db.exec(`
        CREATE TABLE IF NOT EXISTS claims (
          claimId TEXT PRIMARY KEY, projectId TEXT NOT NULL, actor TEXT NOT NULL,
          host TEXT NOT NULL, repoId TEXT NOT NULL, number INTEGER NOT NULL,
          requestId TEXT, fingerprint TEXT, details TEXT NOT NULL,
          leaseExpiresAt INTEGER NOT NULL, fencingToken INTEGER NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('active','released','canceled','transferred','expired')),
          UNIQUE(projectId, actor, requestId), UNIQUE(host, repoId, number, fencingToken)
        ) STRICT;
        CREATE UNIQUE INDEX IF NOT EXISTS exclusive_claim ON claims(host, repoId, number)
          WHERE state = 'active';
      `)
    } catch (error) { db.close(); throw error }
  }

  close() { this.#db.close() }

  // The registry owns the clock and lease duration. Clients may have a different time base.
  renewalDue(claim: Claim): boolean {
    return claim.leaseExpiresAt - this.#clock() < this.#leaseMs / 2
  }

  execute(projectId: string, scope: Repository, op: keyof Operations, input: unknown): Claim | null {
    identifier(projectId)
    const body = parseRequest(op, input)
    const { issueKey } = body
    const repo = repository(scope)
    if (repo.host !== issueKey.host || repo.repoId !== issueKey.repoId) throw new ClaimError('FOREIGN_PROJECT', 403)
    const db = this.#db
    db.exec('BEGIN IMMEDIATE')
    try {
      // Sample time after obtaining the writer lock. An expired row is never renewed or reused.
      const now = this.#clock()
      const until = now + this.#leaseMs
      check(Number.isSafeInteger(now) && now >= 0 && Number.isSafeInteger(until))
      const key = [issueKey.host, issueKey.repoId, issueKey.number]
      db.prepare(`UPDATE claims SET state='expired' WHERE host=? AND repoId=? AND number=?
        AND state='active' AND leaseExpiresAt<=?`).run(...key, now)
      const last = db.prepare(`SELECT * FROM claims WHERE host=? AND repoId=? AND number=?
        ORDER BY fencingToken DESC LIMIT 1`).get(...key) as Row | undefined
      const active = last?.state === 'active' ? last : null
      if (active && active.projectId !== projectId) throw new ClaimError('FOREIGN_PROJECT', 403)

      const insert = (request: Omit<ClaimRequest, 'requestId'>, requestId: string | null, fingerprint: string | null) => {
        const { actor, installationAlias, issueId, revision, runId, baseSha } = request
        const details = { issueKey, installationAlias, issueId, revision, runId, baseSha,
          sourceId: buildSourceId({ ...issueKey, issueId }) }
        const fencingToken = (last?.fencingToken ?? 0) + 1
        check(Number.isSafeInteger(fencingToken))
        const claimId = randomUUID()
        db.prepare(`INSERT INTO claims (claimId,projectId,actor,host,repoId,number,requestId,fingerprint,
          details,leaseExpiresAt,fencingToken,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,'active')`)
          .run(claimId, projectId, actor, ...key, requestId, fingerprint, JSON.stringify(details), until, fencingToken)
        return { ...details, actor, projectId, claimId, fencingToken, leaseExpiresAt: until, state: 'active' } as Claim
      }

      let result: Claim | null
      if (op === 'current') {
        result = active && decode(active)
      } else if ('requestId' in body) {
        const fingerprint = sha256Hex(canonicalJson({ op, request: body }))
        const replay = db.prepare('SELECT * FROM claims WHERE projectId=? AND actor=? AND requestId=?')
          .get(projectId, body.actor, body.requestId) as Row | undefined
        if (replay) {
          if (replay.fingerprint !== fingerprint) throw new ClaimError('REQUEST_ID_REUSED')
          result = decode(replay) // Includes terminal state on late retries. Never extend a lease by retrying.
        } else {
          if (active) throw new ClaimError('CLAIM_CONFLICT', 409, active.actor)
          if (op === 'recover' && (last?.state !== 'expired' || last.projectId !== projectId)) {
            throw new ClaimError('NOT_RECOVERABLE')
          }
          result = insert(body, body.requestId, fingerprint)
        }
      } else {
        if (!active || !('claimId' in body) || active.claimId !== body.claimId ||
            active.fencingToken !== body.fencingToken || active.actor !== body.actor) {
          throw new ClaimError('STALE_FENCING_TOKEN', 409, active?.actor)
        }
        const current = decode(active)
        if (op === 'renew') {
          db.prepare('UPDATE claims SET leaseExpiresAt=? WHERE claimId=?').run(until, active.claimId)
          result = { ...current, leaseExpiresAt: until }
        } else {
          const state = op === 'release' ? 'released' : op === 'cancel' ? 'canceled' : 'transferred'
          db.prepare('UPDATE claims SET state=? WHERE claimId=?').run(state, active.claimId)
          if (op === 'transfer') {
            const { toActor, toInstallationAlias, runId } = body as TransferRequest
            check(current.actor.toLowerCase() !== toActor.toLowerCase() && current.runId !== runId)
            result = insert({ ...current, actor: toActor, installationAlias: toInstallationAlias, runId }, null, null)
          } else result = { ...current, state }
        }
      }
      db.exec('COMMIT')
      return result?.state === 'active' ? { ...result, leaseMs: this.#leaseMs } : result
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
  }
}
