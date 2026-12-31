// One process behind a TLS terminator. The database never crosses the network.
import { createServer } from 'node:http'
import { readFileSync, statSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { bindPolicy, normalizeEvidenceMode } from './policy-binding.ts'
import { githubRequest } from './github-request.ts'
import { hostedPrMerged, validateHostedPolicy, verifyHostedGate, type HostedPolicy } from '../collab/hosted-gate.ts'
import { importIssues } from '../collab/cutover.ts'
import { dispatch, validateStringList, type DispatchPolicy } from '../collab/dispatch.ts'
import { verifyFlowManifest } from '../engine/flow-manifest.ts'
import { once } from 'node:events'
import type { AddressInfo } from 'node:net'
import { collectEvidenceRound, startEvidenceCollectorLoop, type EvidenceRoundResult } from '../collab/evidence-collector.ts'

export type CoordinatorPolicy = Omit<DispatchPolicy, 'users'> & {
  users: Record<string, { role:string, slots:number, digest:string }>
  rulesHash:string, previousRulesHash?:string, handles?:Record<string,string>
  hosted?:HostedPolicy, migrateHostedPolicy?:boolean
  evidenceActor?:string, evidencePollMs?:number, migrateEvidenceMode?:boolean
}
export type CoordinatorOptions = {
  policy:CoordinatorPolicy, dbPath:string, host?:string, port?:number,
  githubToken?:string, githubTokenFile?:string, request?:typeof fetch
}

const hash = (s: string) => createHash('sha256').update(s).digest('hex')

export async function startCoordinator(options: CoordinatorOptions) {
  const { host = '127.0.0.1', port = 0 } = options
  if (host !== '127.0.0.1' && host !== '::1') throw Error('LOOPBACK_REQUIRED')
  const policy = structuredClone(options.policy)
  const evidenceMode = normalizeEvidenceMode(policy.evidenceMode)
  const { evidencePollMs = 15000 } = policy
  if (Object.hasOwn(policy, 'githubToken') || Object.hasOwn(policy, 'githubTokenFile') || !Number.isSafeInteger(evidencePollMs) ||
      evidencePollMs < 100 || evidencePollMs > 3600000) throw Error('INVALID_POLICY')
  const credentials = new Map<string,string>()
  const hex = /^[0-9a-f]{64}$/
  for (const [actor, user] of Object.entries(policy.users)) {
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(actor) || !hex.test(user.digest) || credentials.has(user.digest) ||
        !['member','admin','human','evidence'].includes(user.role) || !Number.isSafeInteger(user.slots) || user.slots < 0) throw Error('Invalid principal')
    credentials.set(user.digest, actor)
  }
  if (!hex.test(policy.rulesHash) || !/^[\w.-]+\/[\w.-]+$/.test(policy.repo) || !policy.project ||
      !Number.isSafeInteger(policy.ttlMs) || policy.ttlMs < 1000 || !Number.isSafeInteger(policy.maxActive) || policy.maxActive < 1 ||
      !validateStringList(policy.checks) || !policy.checks.length) throw Error('Invalid policy')
  const fixture = policy.repo === 'example/synthetic'
  if (!fixture && !policy.hosted) throw Error('Configure a read-only hosted check policy')
  if (!fixture) validateHostedPolicy(policy.hosted)
  const actors = Object.keys(policy.users).filter(name => policy.users[name].role === 'evidence')
  if (policy.evidenceActor !== undefined && !actors.includes(policy.evidenceActor)) throw Error('INVALID_POLICY')
  const evidenceActor = !fixture && evidenceMode === 'auto'
    ? policy.evidenceActor ?? (actors.length === 1 ? actors[0] : null) : null

  const send = githubRequest(policy.repo, options.githubTokenFile, options.request,
    { apiBase: policy.hosted?.apiBase, githubToken: options.githubToken })
  const db = new DatabaseSync(options.dbPath)
  async function execute(actor:string, request:any, expectedTask?:unknown):Promise<any> {
    if (!fixture && (request.op === 'review' || request.op === 'transfer')) {
      const result = dispatch(db, policy, actor, request, undefined, 'check-merge')
      const task = result.checkMerge
      if (!task) return result
      if (!await hostedPrMerged(policy.repo, policy.hosted!, task, send))
        return dispatch(db, policy, actor, request, undefined, { verifiedTask:task })
      // Reuse the trusted collector's full gate and audit trail. Manual mode
      // leaves the approval intact for an explicit evidence principal request.
      if (evidenceActor && task.approvedBy && task.owner && task.evidence) {
        await execute(evidenceActor, { op:'evidence', id:task.id, sha:task.sha, pr:task.pr,
          checks:task.evidence.checks, merged:true }, task)
      }
      throw Error('ALREADY_MERGED')
    }
    if (!fixture && ['evidence', 'approve', 'finish'].includes(request.op)) {
      const evidence = request.op === 'evidence'
      const approving = request.op === 'approve'
      if (policy.users[actor].role !== (evidence ? 'evidence' : approving ? 'human' : 'member')) throw Error('FORBIDDEN')
      const listed = dispatch(db, policy, actor, {op: 'list'})
      if (!listed.active) throw Error('PAUSED')
      const task = listed.tasks.find((t:any) => t.id === request.id)
      if (expectedTask && JSON.stringify(task) !== JSON.stringify(expectedTask)) throw Error('RECHECK_REQUIRED')
      if (!task?.sha || !task.pr || !['review', 'human'].includes(task.status) || task.handoffRequired) throw Error('PROOF_MISMATCH')
      if (!task.owner) throw Error('RECONCILE_OWNER')
      if (evidence) {
        if (task.owner === actor || task.reviewer === actor) throw Error('FORBIDDEN')
        if (task.sha !== request.sha || task.pr !== request.pr || typeof request.merged !== 'boolean' ||
            !validateStringList(request.checks) || !request.checks.length || (request.merged && !task.approvedBy)) throw Error('PROOF_MISMATCH')
      } else if (approving) {
        if (task.sha !== request.sha || !task.evidence || task.evidence.merged) throw Error('PROOF_MISMATCH')
      } else if (task.owner !== actor || task.fence !== request.fence || !task.evidence?.merged || !task.approvedBy) {
        throw Error('PROOF_MISMATCH')
      }
      if (!task.reviewer || policy.users[task.reviewer]?.role !== 'member' ||
          !Object.values(policy.handles ?? {}).includes(task.reviewer)) throw Error('HOSTED_REVIEW_REQUIRED')
      await verifyHostedGate(policy.repo, policy.hosted!, task, evidence ? request.merged : !approving, send, {
        reviewerLogin: task.reviewer, checks: evidence ? request.checks : task.evidence?.checks,
      }, { evidenceActor: evidence ? actor : undefined,
        requiredChecks:[...policy.checks, ...(task.extraChecks ?? [])] })
      // A transfer or proof change during the hosted read invalidates the snapshot.
      return dispatch(db, policy, actor, request, undefined, { verifiedTask:task })
    }
    return dispatch(db, policy, actor, request)
  }

  let closing = false
  const pending = new Set<Promise<unknown>>()
  const server = createServer({ requestTimeout: 15000 }, async (req, res) => {
    const reply = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control':'no-store' })
      res.end(JSON.stringify(body))
    }
    const auth = req.headers.authorization ?? ''
    const actor = credentials.get(hash(auth.slice(7)))
    if (req.url !== '/v1/coordinate' || req.method !== 'POST' || !auth.startsWith('Bearer ') || auth.length < 39 || !actor)
      return reply(403, { error: 'FORBIDDEN' })
    try {
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of req) {
        if ((size += chunk.length) > 16 * 1024 * 1024) return reply(413, { error: 'REQUEST_TOO_LARGE' })
        chunks.push(chunk)
      }
      const { project, rulesHash, evidenceMode:expectedMode, request } = JSON.parse(Buffer.concat(chunks).toString())
      if (project !== policy.project || rulesHash !== policy.rulesHash) return reply(409, { error: 'TEAM_RULES_CHANGED' })
      if (expectedMode !== undefined && (!['auto','manual'].includes(expectedMode) || expectedMode !== evidenceMode))
        return reply(409, { error: 'EVIDENCE_MODE_MISMATCH' })
      if (request.op === 'migrate' && Object.hasOwn(request, 'issues')) {
        if (policy.users[actor].role !== 'admin' || Object.keys(request).length !== 2) throw Error('INVALID_IMPORT')
        request.tasks = importIssues(request.issues, policy.repo, policy.handles)
        delete request.issues
      }
      if (closing) throw Error('COORDINATOR_CLOSED')
      const operation = execute(actor, request)
      pending.add(operation)
      try {
        const result = await operation
        reply(200, { ...result, actor, ttlMs: policy.ttlMs, evidenceMode,
          ...(request.op === 'list' ? {actorRole:policy.users[actor].role} : {}) })
      } finally { pending.delete(operation) }
    } catch (e) {
      const message = e instanceof Error ? e.message : ''
      reply(409, { error: /^[A-Z][A-Z_0-9]+$/.test(message) ? message : 'INVALID_REQUEST' })
    }
  })
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL')
    bindPolicy(db, policy)
    server.listen(port, host)
    await once(server, 'listening')
  } catch (error) {
    db.close()
    throw error
  }
  const address = server.address() as AddressInfo
  const loop = evidenceActor ? startEvidenceCollectorLoop({
    intervalMs:evidencePollMs,
    runRound:() => {
      const listed = dispatch(db, policy, evidenceActor, {op:'list'})
      return collectEvidenceRound({
        active:Boolean(listed.active), evidenceMode, evidenceActor, repo:policy.repo, hosted:policy.hosted!,
        requiredChecks:policy.checks, request:send, listTasks:() => listed.tasks,
        submitEvidence:payload => execute(evidenceActor, {op:'evidence', ...payload}),
      })
    },
  }) : null
  if (loop) void loop.triggerNow().catch(() => {})
  function triggerEvidenceCollection():Promise<EvidenceRoundResult> {
    if (loop) return loop.triggerNow()
    return Promise.resolve({mode:evidenceMode, skipped:true, actor:'', checked:0, submitted:0, idempotent:0, items:[],
      reason:evidenceMode === 'manual' ? 'EVIDENCE_MODE_MANUAL' : 'EVIDENCE_COLLECTOR_DISABLED'})
  }
  async function shutdown() {
    closing = true
    await loop?.close()
    await new Promise<void>(resolve => {
      server.close(() => resolve())
      server.closeAllConnections?.()
    })
    await Promise.allSettled(pending)
    db.close()
  }
  let closed:Promise<void> | undefined
  return { url:'http://' + (host === '::1' ? '[::1]' : host) + ':' + address.port, address,
    evidenceMode, evidenceActor, triggerEvidenceCollection, close:() => closed ??= shutdown() }
}

if (import.meta.main) {
  const root = import.meta.dirname + '/..'
  const manifest = verifyFlowManifest(root)
  if (!manifest.ok || manifest.mode !== 'verified') throw Error('Verified release required')
  const [file, database, port = '0'] = process.argv.slice(2)
  if (!file || !database || (process.platform !== 'win32' && statSync(file).mode & 0o077)) throw Error('Use private config (0600) and database paths')
  process.umask(0o077)
  const policy = JSON.parse(readFileSync(file, 'utf8'))
  const coordinator = await startCoordinator({policy, dbPath:database, port:Number(port),
    githubTokenFile:process.env.FLOW_GITHUB_TOKEN_FILE, githubToken:process.env.FLOW_COORDINATOR_GITHUB_TOKEN})
  console.log(JSON.stringify(coordinator.address))
  for (const signal of ['SIGTERM','SIGINT']) process.once(signal, coordinator.close)
}
