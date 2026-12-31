import { listen, send } from './loopback.ts'
import type { GitHubSourceSpec } from '../engine/ingestion.ts'
import type { GitHubItem } from './github-api.ts'

export async function startGitHubDouble({ source, issues }: { source: GitHubSourceSpec; issues: GitHubItem[] }) {
  const rows = new Map(structuredClone(issues).map(item => [item.number, item]))
  const writes: { method: string; path: string }[] = []
  const prefix = '/repos/' + source.repoPath
  function setAssignees(number: number, logins: string[]) {
    const item = rows.get(number)
    if (!item) throw new Error('Unknown fixture issue')
    item.assignees = logins.map(login => ({ login }))
  }
  const server = await listen(0, async (req, res) => {
    const method = req.method ?? ''
    if (!['GET', 'HEAD'].includes(method)) {
      writes.push({ method, path: req.url ?? '' })
      req.resume()
      return send(res, 200, { simulated: true })
    }
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname === prefix) return send(res, 200, { id: source.repoId })
    if (url.pathname === prefix + '/issues') {
      const size = Number(url.searchParams.get('per_page') ?? 100)
      const page = Number(url.searchParams.get('page') ?? 1)
      const end = page * size
      if (end < rows.size) {
        url.searchParams.set('page', String(page + 1))
        res.setHeader('link', '<http://127.0.0.1:' + req.socket.localPort + url.pathname + url.search + '>; rel="next"')
      }
      return send(res, 200, [...rows.values()].slice(end - size, end))
    }
    const number = Number(url.pathname.slice((prefix + '/issues/').length))
    if (url.pathname === prefix + '/issues/' + number && rows.has(number)) return send(res, 200, rows.get(number))
    send(res, 404, { message: 'Unknown fixture' })
  })
  return { ...server, writes, setAssignees }
}
