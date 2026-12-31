import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs'
import { serviceBase } from '../collab/hosted-gate.ts'
import { assertPrivateKeyFileAcl } from '../engine/backup-crypto.ts'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'

function readToken(file: string) {
  try {
    assertSafePathNoSymlinks(file)
    const before = lstatSync(file)
    if (!before.isFile() || before.nlink !== 1 || before.size === 0 || before.size > 4096) throw Error()
    assertPrivateKeyFileAcl(file)
    const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
    try {
      const stat = fstatSync(fd)
      if (!stat.isFile() || stat.dev !== before.dev || stat.ino !== before.ino || stat.nlink !== 1 ||
          stat.size === 0 || stat.size > 4096 ||
          (process.platform !== 'win32' && stat.mode & 0o077)) throw Error()
      return readFileSync(fd, 'utf8').trim()
    } finally { closeSync(fd) }
  } catch { throw Error('Private GitHub token file required (0600)') }
}

// Load once before opening the database. Never copy the token into policy or dispatch state.
export function githubRequest(repo: string, tokenFile?: string, request = fetch,
  options: { apiBase?: string, githubToken?: string } = {}): typeof fetch {
  if (tokenFile !== undefined && (typeof tokenFile !== 'string' || !tokenFile.trim()))
    throw Error('Private GitHub token file required (0600)')
  if (tokenFile === undefined && !options.githubToken) return request
  const token = tokenFile ? readToken(tokenFile) : options.githubToken!.trim()
  if (!token || /[^\x21-\x7e]/.test(token)) throw Error('Invalid GitHub token file')
  if (!/^[\w-]+\/[\w-][\w.-]*$/.test(repo)) throw Error('INVALID_HOSTED_REQUEST')
  const prefix = serviceBase(options.apiBase ?? 'https://api.github.com') + '/repos/' + repo + '/'

  return async (input, init) => {
    if (typeof input !== 'string' || (init?.method ?? 'GET') !== 'GET' || !input.startsWith(prefix))
      throw Error('INVALID_HOSTED_REQUEST')
    // Inspect the raw path before URL normalization, including encoded branch separators.
    let path: string
    try { path = decodeURIComponent(input.split(/[?#]/, 1)[0]) }
    catch { throw Error('INVALID_HOSTED_REQUEST') }
    if (/[%\\\x00-\x1f\x7f]/.test(path) || path.split('/').some(p => p === '..' || p === '.') ||
        !new URL(input).href.startsWith(prefix)) throw Error('INVALID_HOSTED_REQUEST')
    try {
      const headers = new Headers(init?.headers)
      headers.set('user-agent', 't3-flow-coordinator')
      headers.set('authorization', 'Bearer ' + token)
      return await request(input, { ...init, method: 'GET', headers, redirect: 'error' })
    } catch { throw Error('HOSTED_GATE_UNAVAILABLE') }
  }
}
