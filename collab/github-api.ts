import { buildSourceId } from '../engine/canonical.ts'
import { GitHubReadOnlyIngestor, hashSnapshot, isGitHubIssueId, isPullRequest, snapshotFromGitHubItem } from '../engine/ingestion.ts'
import type { GitHubIssueItem, GitHubSourceSpec, IngestorState, IssueSnapshot, PageSink } from '../engine/ingestion.ts'
import { issueKeyOf, repository } from './claims.ts'
import type { IssueKey } from './claims.ts'

export type GitHubItem = GitHubIssueItem & { number: number; assignees: { login: string }[] }
export type GitHubIssue = {
  issueKey: IssueKey; issueId: string; sourceId: string; revision: string
  state: string; assignees: string[]; snapshot: IssueSnapshot
}
export type WriteAction = 'assign' | 'comment' | 'push' | 'createPR' | 'merge' | 'deploy'
export type WritePermission = GitHubSourceSpec & { action: WriteAction }
export type GitHubOptions = { source: GitHubSourceSpec; baseUrl: string; token?: string; perPage?: number }

export function createGitHubApi({ source, baseUrl, token, perPage }: GitHubOptions) {
  const repo = repository(source)
  const repoPath = source.repoPath
  const base = new URL(baseUrl)
  if (!/^[a-zA-Z0-9_-]+\/[a-zA-Z0-9_.-]+$/.test(repoPath) || /^\.{1,2}$/.test(repoPath.split('/')[1]) ||
      base.username || base.password || base.search || base.hash ||
      !(base.protocol === 'https:' || (base.protocol === 'http:' && base.hostname === '127.0.0.1'))) {
    throw new Error('INVALID_GITHUB_CONFIG')
  }
  const root = base.href.replace(/\/$/, '')
  const target = root + '/repos/' + repoPath
  const headers = { accept: 'application/vnd.github+json', ...(token ? { authorization: 'Bearer ' + token } : {}) }

  function normalize(item: GitHubItem): GitHubIssue {
    if (!item || isPullRequest(item) || !isGitHubIssueId(item.id) || typeof item.title !== 'string' ||
        !Array.isArray(item.assignees) || item.assignees.some(a => typeof a?.login !== 'string' || !a.login.trim())) {
      throw new Error('INVALID_GITHUB_ISSUE')
    }
    const issueKey = issueKeyOf({ ...repo, number: item.number })
    const issueId = String(item.id)
    const snapshot = snapshotFromGitHubItem(item)
    if (!['open', 'closed'].includes(snapshot.state)) throw new Error('INVALID_GITHUB_STATE')
    return {
      issueKey, issueId, sourceId: buildSourceId({ ...repo, issueId }), revision: hashSnapshot(snapshot),
      assignees: item.assignees.map(a => a.login), state: snapshot.state, snapshot,
    }
  }

  async function call(path: string, method = 'GET', body?: unknown) {
    const response = await fetch(target + path, {
      method, headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(10_000),
    })
    if (!response.ok) throw new Error('GITHUB_HTTP_' + response.status)
    return response.status === 204 ? null : response.json()
  }
  async function verifyRepository() {
    const actual = await call('')
    if ((typeof actual?.id !== 'string' && !isGitHubIssueId(actual?.id)) ||
        String(actual.id).toLowerCase() !== repo.repoId) throw new Error('GITHUB_REPOSITORY_MISMATCH')
  }

  async function getIssue(key: IssueKey): Promise<GitHubIssue> {
    const normalized = issueKeyOf(key)
    if (normalized.host !== repo.host || normalized.repoId !== repo.repoId) throw new Error('GITHUB_REPOSITORY_MISMATCH')
    await verifyRepository()
    const issue = normalize(await call('/issues/' + normalized.number))
    if (issue.issueKey.number !== normalized.number) throw new Error('GITHUB_ISSUE_MISMATCH')
    return issue
  }

  // Supplying the existing queue sink preserves its durable cursor, revision history and ETags.
  async function listIssues(sync?: { state: IngestorState; sink: PageSink }): Promise<GitHubIssue[]> {
    await verifyRepository()
    const issues: GitHubIssue[] = []
    const ingestor = new GitHubReadOnlyIngestor({
      source: { ...repo, repoPath }, baseUrl: root, token, perPage,
      async fetchFn(url, init) {
        const response = await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) })
        const body = response.status === 200 ? await response.json() : null
        if (Array.isArray(body)) issues.push(...body.filter(item => item && !isPullRequest(item)).map(normalize))
        return { status: response.status, headers: Object.fromEntries(response.headers), body }
      },
    })
    await ingestor.sync(sync?.state ?? { cursor: ingestor.initialCursor(), etags: {} },
      sync?.sink ?? { getExisting: () => undefined, async persistPage() {}, async persistState() {} })
    return issues
  }

  // No general-purpose write URL, redirect following, retries, or ambient write permission.
  async function write(action: WriteAction, permission: WritePermission | undefined,
    path: string, body: unknown, method = 'POST', sha?: string) {
    if (!permission || typeof permission !== 'object' || Array.isArray(permission) ||
        !['action', 'host', 'repoId', 'repoPath'].every(k => Object.hasOwn(permission, k)) ||
        permission.action !== action || permission.host !== repo.host ||
        permission.repoId !== repo.repoId || permission.repoPath !== repoPath) {
      throw Object.assign(new Error('EXTERNAL_WRITE_NOT_PERMITTED'), { code: 'EXTERNAL_WRITE_NOT_PERMITTED' })
    }
    if (['push', 'merge', 'deploy'].includes(action) &&
        (typeof sha !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sha))) {
      throw new Error('INVALID_GITHUB_SHA')
    }
    if (path.includes('..') || !/^\/(?:issues\/[1-9]\d*\/(?:assignees|comments)|pulls(?:\/[1-9]\d*\/merge)?|deployments|git\/refs\/heads(?:\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)+)$/.test(path)) {
      throw new Error('INVALID_GITHUB_TARGET')
    }
    await verifyRepository()
    return call(path, method, body)
  }

  return {
    getIssue, listIssues,
    assign: (number: number, login: string, p?: WritePermission) =>
      write('assign', p, '/issues/' + number + '/assignees', { assignees: [login] }),
    comment: (number: number, body: string, p?: WritePermission) =>
      write('comment', p, '/issues/' + number + '/comments', { body }),
    push: (branch: string, sha: string, p?: WritePermission) =>
      write('push', p, '/git/refs/heads/' + branch, { sha, force: false }, 'PATCH', sha),
    createPR: (pr: { title: string; head: string; base: string }, p?: WritePermission) => write('createPR', p, '/pulls', pr),
    merge: (number: number, sha: string, p?: WritePermission) =>
      write('merge', p, '/pulls/' + number + '/merge', { sha }, 'PUT', sha),
    deploy: (sha: string, environment: string, p?: WritePermission) =>
      write('deploy', p, '/deployments', { ref: sha, environment, auto_merge: false }, 'POST', sha),
  }
}
