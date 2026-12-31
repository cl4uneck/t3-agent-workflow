import * as http from 'node:http'
import * as https from 'node:https'
import { TelemetryError, validateEvent, type TelemetryEvent } from './event-schema.ts'

export type Ack = { eventId: string; hash: string; status: 'stored' | 'duplicate' | 'conflict' }
export type ReceiverStats = {
  count: number; conflicts: number; probes: number; runs: number; totalDurationMs: number
  failures: number; knownCostUsd: number; unknownCostEvents: number
}
export type Transport = {
  post(events: TelemetryEvent[]): Promise<Ack[]>
  getEvent(projectId: string, eventId: string): Promise<TelemetryEvent | null>
  stats(projectId: string, installationAlias?: string): Promise<ReceiverStats>
}
export type TransportOptions = { endpoint: string; token?: string; timeoutMs?: number }
const STAT_FIELDS = ['count', 'conflicts', 'probes', 'runs', 'totalDurationMs', 'failures', 'knownCostUsd', 'unknownCostEvents'] as const

export function createTransport({ endpoint, token, timeoutMs = 5000 }: TransportOptions): Transport {
  const insecure = () => new TelemetryError('TELEMETRY_INSECURE_TRANSPORT')
  let url: URL
  try { url = new URL(endpoint) } catch { throw insecure() }
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1'
  const local = url.hostname === '127.0.0.1' || url.hostname === '[::1]'
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (local && url.protocol === 'http:')) || (!local && !token) ||
      (token !== undefined && !/^[A-Za-z0-9._~+/-]+=*$/.test(token))) throw insecure()
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2_147_483_647) throw new TelemetryError('TELEMETRY_TIMEOUT_INVALID')
  const client = url.protocol === 'https:' ? https : http
  const base = url.href.replace(/\/$/, '') + '/v1/'

  function request(route: string, payload?: string): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const headers: http.OutgoingHttpHeaders = {}
      if (token) headers.authorization = 'Bearer ' + token
      if (payload) {
        headers['content-type'] = 'application/json'
        headers['content-length'] = Buffer.byteLength(payload)
      }
      const fail = () => reject(new TelemetryError('TELEMETRY_NETWORK_ERROR'))
      try {
        const options: https.RequestOptions = { method: payload ? 'POST' : 'GET', headers, agent: false, rejectUnauthorized: true }
        const req = client.request(base + route, options, res => {
          const chunks: Buffer[] = []
          let size = 0
          res.on('error', fail)
          res.on('data', (buf: Buffer) => {
            size += buf.length
            if (size > 256 * 1024) { fail(); res.destroy(); return }
            chunks.push(buf)
          })
          res.on('end', () => {
            if (res.statusCode !== 200) return reject(new TelemetryError('TELEMETRY_HTTP_ERROR', res.statusCode))
            try { resolve(JSON.parse(Buffer.concat(chunks).toString())) }
            catch { reject(new TelemetryError('TELEMETRY_INVALID_RESPONSE')) }
          })
        })
        const timer = setTimeout(() => { reject(new TelemetryError('TELEMETRY_TIMEOUT')); req.destroy() }, timeoutMs)
        req.on('close', () => clearTimeout(timer))
        req.on('error', fail)
        req.end(payload)
      } catch { fail() }
    })
  }

  return {
    async post(events) {
      const result = await request('events', JSON.stringify({ events: events.map(validateEvent) })) as { acks?: Ack[] }
      if (!Array.isArray(result?.acks) || result.acks.length > events.length || !result.acks.every(a =>
        a && Object.keys(a).length === 3 && typeof a.eventId === 'string' && /^evt-[a-f0-9]{32}$/.test(a.eventId) &&
        typeof a.hash === 'string' && /^[a-f0-9]{64}$/.test(a.hash) && ['stored', 'duplicate', 'conflict'].includes(a.status)))
        throw new TelemetryError('TELEMETRY_INVALID_RESPONSE')
      return result.acks
    },
    async getEvent(projectId, eventId) {
      try {
        const event = validateEvent(await request('events/' + encodeURIComponent(eventId) + '?projectId=' + encodeURIComponent(projectId)))
        if (event.eventId !== eventId || event.projectId !== projectId) throw new TelemetryError('TELEMETRY_INVALID_RESPONSE')
        return event
      } catch (err) {
        if (err instanceof TelemetryError && err.status === 404) return null
        throw err
      }
    },
    async stats(projectId, installationAlias) {
      const query = new URLSearchParams({ projectId })
      if (installationAlias !== undefined) query.set('installationAlias', installationAlias)
      const result = await request('stats?' + query) as ReceiverStats
      if (!result || Object.keys(result).length !== STAT_FIELDS.length ||
          !STAT_FIELDS.every(k => result[k] >= 0 && (k === 'knownCostUsd' ? Number.isFinite(result[k]) : Number.isSafeInteger(result[k]))))
        throw new TelemetryError('TELEMETRY_INVALID_RESPONSE')
      return result
    },
  }
}
