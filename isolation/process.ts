import { spawn } from 'node:child_process'

export type ChildResult = {
  token?: { isAppContainer: 1; capabilities: 0 }
  code: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  timedOut: boolean
  truncated: boolean
}

// Internal process supervision for bubblewrap and the explicit host-only fixture test.
export function supervise(cmd: string, args: string[], cwd: string, env: Record<string, string>,
  timeoutMs: number, maxOutputBytes: number): Promise<ChildResult> {
  if (![timeoutMs, maxOutputBytes].every(n => Number.isSafeInteger(n) && n > 0 && n <= 0x7fffffff))
    throw new Error('invalid process limits')
  return new Promise((resolve, reject) => {
    // Keep the Windows helper alive for cleanup when libuv's parent job closes.
    const child = spawn(cmd, args, { cwd, env, windowsHide: true, detached: true, stdio: ['ignore', 'pipe', 'pipe'] })
    let remaining = maxOutputBytes
    let timedOut = false, truncated = false
    const stdout: Buffer[] = [], stderr: Buffer[] = []
    const terminate = () => {
      if (!child.pid) return
      if (process.platform === 'win32') { child.kill('SIGKILL'); return }
      // Killing bwrap also tears down the PID namespace, including new sessions.
      try { process.kill(-child.pid, 'SIGKILL') } catch { child.kill('SIGKILL') }
    }
    const timer = setTimeout(() => { timedOut = true; terminate() }, timeoutMs)
    const collect = (target: Buffer[]) => (chunk: Buffer) => {
      if (timedOut || truncated) return
      target.push(chunk.subarray(0, remaining))
      remaining -= chunk.length
      if (remaining < 0) { truncated = true; terminate() }
    }
    child.stdout.on('data', collect(stdout))
    child.stderr.on('data', collect(stderr))
    child.once('error', err => { clearTimeout(timer); reject(err) })
    child.once('close', (code, signal) => {
      clearTimeout(timer)
      resolve({ code, signal, stdout: Buffer.concat(stdout).toString(), stderr: Buffer.concat(stderr).toString(), timedOut, truncated })
    })
  })
}
