import { check, ClaimError, identifier } from './claims.ts'
import type { Claim, ClaimProof, ClaimRequest, IssueKey, Operations, TransferRequest } from './claims.ts'

export function createClaimsClient({ url, token, projectId }: { url: string; token: string; projectId: string }) {
  identifier(projectId)
  const base = new URL(url)
  check(base.protocol === 'http:' && base.hostname === '127.0.0.1' && url === base.origin)
  const endpoint = base.origin + '/v1/claims/' + projectId + '/'
  async function query<T extends keyof Operations>(op: T, input: Operations[T], timeoutMs?: number) {
    const response = await fetch(endpoint + op, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(Math.min(10_000, Math.max(100, Math.floor(timeoutMs ?? 10_000)))),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body: JSON.stringify(input),
    })
    const data = await response.json()
    if (!response.ok) throw new ClaimError(data.code, response.status, data.holder)
    if (!(op === 'current' && data.claim === null) && data.claim?.projectId !== projectId) {
      throw new ClaimError('INVALID_RESPONSE', 502)
    }
    return { claim: data.claim as T extends 'current' ? Claim | null : Claim, renewalDue: data.renewalDue === true }
  }
  async function request<T extends keyof Operations>(op: T, input: Operations[T], timeoutMs?: number) {
    return (await query(op, input, timeoutMs)).claim
  }
  const current = (issueKey: IssueKey) => request('current', { issueKey })
  return {
    current,
    claim: (input: ClaimRequest) => request('claim', input),
    recover: (input: ClaimRequest) => request('recover', input),
    renew: (input: ClaimProof, timeoutMs?: number) => request('renew', input, timeoutMs),
    release: (input: ClaimProof) => request('release', input),
    cancel: (input: ClaimProof) => request('cancel', input),
    transfer: (input: TransferRequest) => request('transfer', input),
    confirmed(receipt: Claim) {
      check(receipt.projectId === projectId)
      return {
        receipt: structuredClone(receipt),
        async current(issueKey: IssueKey, timeoutMs?: number) {
          const { claim, renewalDue } = await query('current', { issueKey }, timeoutMs)
          return claim && { ...claim, renewalDue }
        },
      }
    },
  }
}
