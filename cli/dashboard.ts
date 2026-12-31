import { isSensitiveKey, redactSecrets } from '../engine/sanitize.ts'
import { join } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { contract } from './telemetry.ts'
import { assertPrivateKeyFileAcl } from '../engine/backup-crypto.ts'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import { readConfig, readToken, validateDestination } from '../telemetry/config.ts'
import { TelemetryError } from '../telemetry/event-schema.ts'
import { fetchTeamDashboardFromReceiver, readSoloDashboardSnapshot } from '../server/dashboard-data.ts'
import { DashboardError, readDashboardCredential, singleProjectDashboardCredentials, startDashboard,
  waitForDashboardStop, type DashboardServerOptions } from '../server/dashboard.ts'
import { CliCommandError, CliUsageError } from './errors.ts'
import { openFlow } from './flow-context.ts'
import type { CliContext as FlowCliContext } from './main.ts'

export const DASHBOARD_HELP = 'dashboard [--mode solo|team] [--profile PATH] [--project ID] [--journal PATH] [--receiver-url URL --token-file PATH] [--viewer-token-file PATH] [--host HOST] [--port N] [--snapshot] [--json]'

function resolveOptions(ctx: FlowCliContext): DashboardServerOptions {
  const arg = (key: string) => ctx.has(key) ? ctx.value(key, { required: true }) : undefined
  const mode = arg('mode'), journal = arg('journal'), receiver = arg('receiver-url') ?? arg('receiver'), tokenFile = arg('token-file')
  const viewerFile = arg('viewer-token-file')
  function credentials(id: string, token: string) {
    if (!viewerFile && !ctx.flag('snapshot')) throw new CliUsageError('Team dashboard requires a distinct --viewer-token-file PATH')
    return singleProjectDashboardCredentials(id, token, viewerFile ? readDashboardCredential(viewerFile) : undefined)
  }
  const bind = { host: arg('host'), port: Number(arg('port') ?? 0) }
  let projectId = arg('project')
  if (ctx.args.positionals.length || (mode && mode !== 'solo' && mode !== 'team')) throw new CliUsageError(DASHBOARD_HELP)
  if (journal) {
    if (mode === 'team' || receiver || tokenFile) throw new CliUsageError(DASHBOARD_HELP)
    return { ...bind, mode: 'solo', journalFile: journal, projectId }
  }
  if (receiver || tokenFile) {
    if (mode !== 'team' || !receiver || !tokenFile || !projectId) throw new CliUsageError(DASHBOARD_HELP)
    const token = readDashboardCredential(tokenFile)
    return { ...bind, mode, receiverUrl: receiver, projects: credentials(projectId, token) }
  }
  const flow = openFlow(ctx)
  const { profile, paths } = flow
  const ids = Object.keys(profile.projects)
  if (!projectId && ids.length === 1) projectId = ids[0]
  if (projectId && !Object.hasOwn(profile.projects, projectId)) throw new CliCommandError('PROJECT_UNKNOWN', 'Unknown dashboard project')
  if (!projectId && mode !== 'solo' && ids.some(id => profile.projects[id].mode === 'team'))
    throw new CliUsageError('Select a dashboard project with --project ID')
  if (mode === 'solo' || (!mode && (!projectId || profile.projects[projectId].mode === 'solo')))
    return { ...bind, mode: 'solo', journalFile: join(paths.journalDir, 'runs.sqlite'), projectId: arg('project') }
  if (!projectId || profile.projects[projectId].mode !== 'team') throw new CliUsageError('Select a Team project with --project ID')
  const cfg = readConfig(paths.stateDir).projects[projectId]
  if (!cfg) throw new CliCommandError('DASHBOARD_RECEIVER_MISSING', 'No configured receiver for this project')
  const notAgreed = () => new CliCommandError('TELEMETRY_NOT_AGREED', 'Review the current data contract and renew consent with telemetry enable')
  if (!('endpoint' in cfg)) throw notAgreed()
  // Bind the exact config snapshot to the current contract before opening its credential.
  // Mirrors telemetry's agreement() without creating a journal, outbox or transport.
  const project = profile.projects[projectId]
  const { credentialId, endpoint, recipient, consentedAt, afterSeq } = cfg
  const destination = { credentialId, endpoint, recipient, consentedAt, afterSeq }
  let current: ReturnType<typeof contract>
  try { current = contract(flow, projectId, ctx.repoRoot) } catch { throw notAgreed() }
  const consentHash = sha256Hex(canonicalJson({
    installationId: profile.installationId, targetRepo: project.targetRepo, repository: project.repository ?? null,
    rulesHash: project.team!.rulesHash, current, destination,
  }))
  if (!current.teamRequiresDelivery || !isDeepStrictEqual(cfg, { ...destination, consentHash,
    consentFields: current.fields, consentMetrics: current.metrics, retentionDays: current.retentionDays ?? null }))
    throw notAgreed()
  const file = join(paths.stateDir, 'keys', cfg.credentialId + '.telemetry')
  try {
    assertSafePathNoSymlinks(file)
    assertPrivateKeyFileAcl(file)
  } catch { throw new DashboardError('DASHBOARD_CREDENTIAL_UNSAFE') }
  const token = readToken(file, true)
  validateDestination(projectId, cfg.endpoint, cfg.recipient, token)
  return { ...bind, mode: 'team', receiverUrl: cfg.endpoint, projects: credentials(projectId, token) }
}

// Only the two numeric token counters in the projected snapshot bypass key redaction.
function sanitizeDashboardJson(value: unknown): unknown {
  if (typeof value === 'string') return redactSecrets(value)
  if (Array.isArray(value)) return value.map(sanitizeDashboardJson)
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).map(([key, item]) => {
    if (key === 'tokensIn' || key === 'tokensOut') {
      const valid = item === 'unknown' || (typeof item === 'number' && Number.isFinite(item) && item >= 0)
      return [key, valid ? item : '[REDACTED]']
    }
    return [redactSecrets(key), isSensitiveKey(key) ? '[REDACTED]' : sanitizeDashboardJson(item)]
  }))
}

export async function dashboard(ctx: FlowCliContext): Promise<number> {
  try {
    const options = resolveOptions(ctx)
    const { mode } = options
    if (ctx.flag('snapshot')) {
      let snapshot
      if (mode === 'solo') snapshot = readSoloDashboardSnapshot(options.journalFile, { projectId: options.projectId }).snapshot
      else {
        const [projectId, credentials] = Object.entries(options.projects)[0]
        snapshot = await fetchTeamDashboardFromReceiver({ receiverUrl: options.receiverUrl, projectId, token: credentials.receiverToken })
      }
      if (ctx.json) {
        const data = sanitizeDashboardJson({ ok: true, command: ctx.command, mode, readOnly: true, snapshot })
        process.stdout.write(JSON.stringify(data) + '\n')
        return 0
      }
      return ctx.report({ mode, readOnly: true, snapshot }, data => JSON.stringify(data, null, 2))
    }
    const server = await startDashboard(options)
    try {
      const localhostOnly = mode === 'solo'
      ctx.report({ mode, readOnly: true, url: server.url, localhostOnly },
        () => 'Dashboard (' + mode + ', read-only' + (localhostOnly ? ', localhost-only' : '') + ') ' + server.url)
      await waitForDashboardStop()
      return 0
    } finally { await server.close() }
  } catch (err) {
    if (err instanceof DashboardError || err instanceof TelemetryError) throw new CliCommandError(err.code, err.code)
    throw err
  }
}
