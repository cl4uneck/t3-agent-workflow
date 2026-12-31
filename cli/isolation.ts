import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import { detectIsolation, type Isolation } from '../isolation/sandbox.ts'
import { probeIsolation } from '../isolation/probe.ts'
import { CliCommandError, CliUsageError } from './errors.ts'
import type { CliContext } from './main.ts'

function trustedState(ctx: CliContext): string {
  const state = path.resolve(ctx.stateDir())
  try {
    assertSafePathNoSymlinks(path.join(state, 'isolation'))
    for (let dir = state; ; dir = path.dirname(dir)) {
      if (fs.existsSync(path.join(dir, '.git'))) throw new Error('state inside Git')
      if (dir === path.dirname(dir)) break
    }
  } catch {
    throw new CliCommandError('UNSAFE_DESTINATION', 'Choose a link-free state directory outside Git.')
  }
  return state
}

export async function isolation(ctx: CliContext, detect: () => Isolation = detectIsolation): Promise<number> {
  const sub = ctx.args.positionals[0] ?? 'status'
  if (!['status', 'probe'].includes(sub) || ctx.args.positionals.length > 1)
    throw new CliUsageError('isolation [status | probe]')
  const stateDir = sub === 'probe' ? trustedState(ctx) : undefined
  const detected = detect()
  const reasons = [...detected.reasons]
  if (sub === 'status') {
    ctx.report({ ok: detected.available, available: detected.available, backend: detected.backend, platform: process.platform, reasons, agentSandboxBackendReady: detected.available, agentAdapterConfigured: false }, () =>
      `OS isolation sandbox backend for a configured agent-tool adapter: ${detected.available ? `available (${detected.backend})` : `unavailable: ${reasons.join('; ')}`}\nunconfigured agent mode remains fail-closed (ISOLATION_UNAVAILABLE)`)
    return detected.available ? 0 : 1
  }
  let proven = false
  if (detected.available && stateDir) {
    try {
      fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 })
      const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-isolation-probe-'))
      try { proven = (await probeIsolation({ workDir, readOnly: [], stateDir })).proven }
      finally { fs.rmSync(workDir, { recursive: true, force: true }) }
      if (!proven) reasons.push('Isolation checks did not pass')
    } catch { reasons.push('Isolation probe could not complete') }
  }
  ctx.report({ ok: proven, proven, backend: detected.backend, platform: process.platform, reasons, agentSandboxProbeProven: proven, agentAdapterConfigured: false,
    ...(proven ? { markersUnreadable: true, networkUnreachable: true, mainCopyIntact: true } : {}) }, () =>
    `OS isolation probe: ${proven ? 'passed' : `failed: ${reasons.join('; ')}`}\nlive agent mode requires a verified createSandboxedAgentAdapter worker entrypoint and SHA-256 pin`)
  return proven ? 0 : 1
}
