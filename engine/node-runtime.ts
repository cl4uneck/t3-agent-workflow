// engine/node-runtime.ts — locate a real Node.js for child processes started inside the T3 server.
// T3 Code 0.1.16 runs workflows in an embedded runtime: Electron on Windows desktop and a Node
// single-executable application (SEA) on Linux. In both cases process.execPath is the T3 binary,
// which would run the T3 CLI instead of `node --test`. The operator may pin an absolute Node via
// the trusted server environment variable T3_WORKFLOW_NODE; otherwise PATH is searched.
import * as fs from 'node:fs'
import * as path from 'node:path'

export function isEmbeddedRuntime(): boolean {
  if ((process.versions as Record<string, string | undefined>).electron) return true
  try {
    const sea = (process as unknown as { getBuiltinModule?: (id: string) => { isSea?: () => boolean } | undefined }).getBuiltinModule?.('node:sea')
    return sea?.isSea?.() === true
  } catch { return false }
}

export function resolveRealNode(env: NodeJS.ProcessEnv = process.env): string {
  if (!isEmbeddedRuntime()) return process.execPath
  const pinned = env.T3_WORKFLOW_NODE
  if (pinned) {
    if (!path.isAbsolute(pinned) || !fs.existsSync(pinned)) throw new Error('T3_WORKFLOW_NODE must be an absolute path to node')
    return pinned
  }
  const names = process.platform === 'win32' ? ['node.exe'] : ['node']
  for (const dir of String(env.PATH ?? '').split(path.delimiter).filter(Boolean)) {
    for (const n of names) { const c = path.join(dir, n); if (fs.existsSync(c)) return c }
  }
  throw new Error('node executable not found on PATH')
}
