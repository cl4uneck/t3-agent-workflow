import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http'
import { check, ClaimError } from './claims.ts'

export async function listen(port: number, handler: RequestListener) {
  check(Number.isInteger(port) && port >= 0 && port <= 65535)
  const server = createServer({ requestTimeout: 10_000, headersTimeout: 10_000 }, handler)
  server.listen(port, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('Loopback server unavailable')
  return {
    url: 'http://127.0.0.1:' + addr.port,
    async close() {
      server.close()
      server.closeAllConnections()
      await once(server, 'close')
    },
  }
}

export function send(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' })
  res.end(JSON.stringify(value))
}

export async function readJson(req: IncomingMessage, limit = 8192): Promise<unknown> {
  if (Number(req.headers['content-length']) > limit) throw new ClaimError('BODY_TOO_LARGE', 413)
  if (req.headersDistinct['content-type']?.length !== 1 ||
      !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '') ||
      req.headers['content-encoding']) throw new ClaimError('UNSUPPORTED_MEDIA_TYPE', 415)
  let size = 0
  const chunks: Buffer[] = []
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length
    if (size > limit) throw new ClaimError('BODY_TOO_LARGE', 413)
    chunks.push(chunk)
  }
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))) }
  catch { throw new ClaimError('INVALID_JSON', 400) }
}
