import { discoverHostedEvidence, serviceBase, type HostedPolicy } from './hosted-gate.ts'

type Payload = { id:string, sha:string, pr:number, checks:string[], merged:boolean }
type Receipt = { idempotent?:boolean, [k:string]:unknown }
type Mode = 'auto' | 'manual'

export type EvidenceCollectorTask = {
  id:string, number:number, status:string, owner?:string|null, reviewer?:string|null,
  sha?:string|null, pr?:number|null, branch?:string, handoffRequired?:boolean, expiresAt?:number,
  approvedBy?:string|null, extraChecks?:string[],
  evidence?: (Omit<Payload,'id'> & { actor:string }) | null
}
export type EvidenceRoundItem = {
  taskId:string, status:'submitted'|'idempotent'|'skipped'|'error', merged?:boolean,
  reason?:string, checks?:string[]
}
export type EvidenceRoundResult = {
  mode:Mode, skipped:boolean, reason?:string, actor:string, checked:number,
  submitted:number, idempotent:number, items:EvidenceRoundItem[]
}

export async function collectEvidenceRound(opts: {
  active?:boolean, evidenceMode:Mode, evidenceActor:string, repo:string, hosted:HostedPolicy, requiredChecks:readonly string[],
  listTasks:() => Promise<EvidenceCollectorTask[]> | EvidenceCollectorTask[],
  submitEvidence:(payload:Payload) => Promise<Receipt> | Receipt,
  request?:typeof fetch, githubToken?:string
}): Promise<EvidenceRoundResult> {
  const {evidenceMode:mode, evidenceActor:actor} = opts
  const result:EvidenceRoundResult = {mode, actor, skipped:false, checked:0, submitted:0, idempotent:0, items:[]}
  if (opts.active === false) return {...result, skipped:true, reason:'PAUSED'}
  if (mode === 'manual') return {...result, skipped:true, reason:'EVIDENCE_MODE_MANUAL'}
  if (mode !== 'auto' || !actor?.trim()) throw Error('INVALID_EVIDENCE_CONFIG')
  let tasks:EvidenceCollectorTask[]
  try { tasks = await opts.listTasks() } catch { throw Error('EVIDENCE_LIST_FAILED') }
  for (const task of tasks) {
    if (!task || typeof task.id !== 'string') continue
    const {id:taskId, sha, pr, reviewer} = task
    // Submission ends the coding lease. The coordinator rechecks the PR and ownership on submission of evidence.
    if (!['review','human'].includes(task.status) || task.handoffRequired || !task.owner || !sha || !pr || !reviewer) continue
    result.checked++
    try {
      if ([task.owner,reviewer].some(user => user?.toLowerCase() === actor.toLowerCase())) {
        result.items.push({taskId, status:'skipped', reason:'EVIDENCE_ROLE_SEPARATION'})
        continue
      }
      const {ready, merged, checks, reason} = await discoverHostedEvidence(opts.repo, opts.hosted,
        {...task, sha, pr, reviewer}, opts.request,
        {requiredChecks:opts.requiredChecks, githubToken:opts.githubToken, evidenceActor:actor})
      if (!ready) {
        result.items.push({taskId, status:'skipped', merged, reason})
        continue
      }
      const receipt = await opts.submitEvidence({id:taskId, sha, pr, checks, merged})
      const status = receipt.idempotent === true ? 'idempotent' : 'submitted'
      result[status]++
      result.items.push({taskId, status, merged, checks})
    } catch (err) {
      if (err instanceof Error && err.message === 'EVIDENCE_MODE_MISMATCH') throw err
      // Transport and callback errors may contain credentials.
      result.items.push({taskId, status:'error', reason:'EVIDENCE_COLLECTION_FAILED'})
    }
  }
  return result
}

export function createHttpEvidenceClient(opts: {
  coordinatorUrl:string, token:string, project:string, rulesHash:string, request?:typeof fetch, timeoutMs?:number
}) {
  const url = serviceBase(opts.coordinatorUrl) + '/v1/coordinate'
  const {token, project, rulesHash, request:send = fetch, timeoutMs = 30_000} = opts
  if (!token?.trim()) throw Error('INVALID_EVIDENCE_CONFIG')
  async function coordinate(request: {op:'list'} | ({op:'evidence'} & Payload)) {
    try {
      const response = await send(url, {
        method:'POST', redirect:'error', signal:AbortSignal.timeout(timeoutMs),
        headers:{Authorization:'Bearer ' + token, 'Content-Type':'application/json'},
        body:JSON.stringify({project, rulesHash, request}),
      })
      if (!response.ok) throw Error()
      const data = await response.json()
      if (!data || typeof data !== 'object' || Array.isArray(data) || data.error) throw Error()
      return data
    } catch { throw Error('COORDINATOR_REQUEST_FAILED') }
  }
  return {
    async listTasks():Promise<{tasks:EvidenceCollectorTask[], evidenceMode:Mode, active:boolean}> {
      const {tasks, evidenceMode, active} = await coordinate({op:'list'})
      if (!Array.isArray(tasks) || !['auto','manual'].includes(evidenceMode)) throw Error('INVALID_COORDINATOR_RESPONSE')
      return {tasks, evidenceMode, active:Boolean(active)}
    },
    submitEvidence({id, sha, pr, checks, merged}:Payload):Promise<Receipt> {
      return coordinate({op:'evidence', id, sha, pr, checks, merged})
    },
  }
}

export function startEvidenceCollectorLoop(opts: {
  intervalMs?:number, runRound:() => Promise<EvidenceRoundResult>,
  onRound?:(result:EvidenceRoundResult) => void, onError?:(error:Error) => void
}) {
  let closed = false
  let pending:Promise<EvidenceRoundResult> | undefined
  function triggerNow():Promise<EvidenceRoundResult> {
    if (closed) return Promise.reject(Error('EVIDENCE_COLLECTOR_CLOSED'))
    return pending ??= Promise.resolve().then(opts.runRound).then(result => {
      opts.onRound?.(result)
      return result
    }).catch(cause => {
      const error = Error(cause instanceof Error && cause.message === 'EVIDENCE_MODE_MISMATCH'
        ? 'EVIDENCE_MODE_MISMATCH' : 'EVIDENCE_ROUND_FAILED')
      opts.onError?.(error)
      throw error
    }).finally(() => { pending = undefined })
  }
  const timer = setInterval(() => { void triggerNow().catch(() => {}) }, opts.intervalMs ?? 60_000)
  timer.unref()
  return {
    triggerNow,
    async close() {
      closed = true
      clearInterval(timer)
      await pending?.catch(() => {})
    },
  }
}
