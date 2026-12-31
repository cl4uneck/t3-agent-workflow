import { parentPort, workerData } from 'node:worker_threads'
import { createClaimsClient } from './claims-client.ts'
import { ClaimError, type Claim } from './claims.ts'
import { leaseViews, nowMono, type BackgroundHttp } from './lease-keeper.ts'

const data: BackgroundHttp & { leaseMs?: number; intervalMs: number; controlBuf: SharedArrayBuffer } = workerData
const { ctrl, deadline } = leaseViews(data.controlBuf)
let leaseMs = data.leaseMs

function remaining() {
  const end = Number(Atomics.load(deadline, 0))
  if (!end) return undefined
  const ms = end - nowMono()
  if (ms <= 0) throw new ClaimError('CLAIM_MISMATCH')
  return ms
}
const port = parentPort!
const client = createClaimsClient({ url: data.endpoint, projectId: data.projectId, token: data.token })
const { issueKey, actor, claimId, fencingToken } = data
let timer: NodeJS.Timeout
let busy = false
let ready = false

function verify(claim: Claim | null): asserts claim is Claim {
  if (!claim || claim.state !== 'active' || claim.claimId !== claimId || claim.fencingToken !== fencingToken ||
      claim.actor !== actor || claim.installationAlias !== data.installationAlias || claim.runId !== data.runId ||
      claim.issueKey.host !== issueKey.host || claim.issueKey.repoId !== issueKey.repoId ||
      claim.issueKey.number !== issueKey.number || !Number.isSafeInteger(claim.leaseExpiresAt))
    throw new ClaimError('CLAIM_MISMATCH')
}

function stop() {
  clearTimeout(timer)
  if (!busy) port.close()
}

async function tick() {
  if (Atomics.load(ctrl, 0)) return stop()
  const start = nowMono()
  busy = true
  try {
    // Older registries expose only a server-side half-life check.
    if (data.checkDue) {
      const current = await client.confirmed(data.checkDue).current(issueKey, remaining())
      verify(current)
      if (!current.renewalDue || Atomics.load(ctrl, 0)) return
    }
    const claim = await client.renew({ issueKey, actor, claimId, fencingToken }, remaining())
    verify(claim)
    remaining() // A late response cannot revive an expired lease.
    leaseMs = claim.leaseMs ?? leaseMs
    if (leaseMs !== undefined) {
      const end = Math.floor(start + leaseMs)
      if (end <= nowMono()) throw new ClaimError('CLAIM_MISMATCH')
      Atomics.store(deadline, 0, BigInt(end))
    }
    Atomics.add(ctrl, 2, 1)
    port.postMessage({ type: 'renewed', claim })
  } catch (error) {
    Atomics.store(ctrl, 1, 1)
    if (error instanceof Error && error.name === 'TimeoutError' && leaseMs !== undefined &&
        Number(Atomics.load(deadline, 0)) - start <= 10_000) error = new ClaimError('CLAIM_MISMATCH')
    const code = error instanceof ClaimError && ['STALE_FENCING_TOKEN', 'CLAIM_MISMATCH', 'INVALID_RESPONSE', 'UNAUTHORIZED'].includes(error.code)
      ? error.code : 'CLAIMS_UNAVAILABLE'
    port.postMessage({ type: 'lost', code, message: 'Claim renewal failed' })
  } finally {
    busy = false
    if (!ready && !Atomics.load(ctrl, 0) && !Atomics.load(ctrl, 1)) {
      ready = true
      port.postMessage({ type: 'ready' })
    }
    if (Atomics.load(ctrl, 0) || Atomics.load(ctrl, 1)) stop()
    else timer = setTimeout(tick, Math.max(1, data.intervalMs - (nowMono() - start)))
  }
}

port.on('message', message => {
  if (message.type === 'stop') {
    Atomics.store(ctrl, 0, 1)
    stop()
  }
})
void tick()
