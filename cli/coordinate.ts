// Team only. This client never interprets ticket text as an executable or a command.
import { closeSync, constants, fstatSync, openSync, readFileSync, lstatSync, realpathSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { isPinnedTutorial } from '../engine/profile.ts'
import { CliCommandError } from './errors.ts'
import { extractUntrustedUsage, recordTrustedUsage, UsageAdapterError } from '../engine/usage-adapter.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { newLocalRunId } from './runner.ts'
import { createHash } from 'node:crypto'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { openFlow, effectiveFor } from './flow-context.ts'
import { TeamRulesError, verifyTeamRulesAt, workingTreeRulesHash } from '../engine/team-rules.ts'
import { verifyFlowManifest } from '../engine/flow-manifest.ts'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import type { CliContext } from './main.ts'
import { assertPrivateKeyFileAcl } from '../engine/backup-crypto.ts'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import { serviceBase, validateHostedPolicy } from '../collab/hosted-gate.ts'
import { githubRequest } from '../server/github-request.ts'
import { validateStringList } from '../collab/dispatch.ts'
import { collectEvidenceRound, startEvidenceCollectorLoop } from '../collab/evidence-collector.ts'

function readPrivate(file: string, strict = false) {
  const st = lstatSync(file)
  if (!st.isFile() || (process.platform !== 'win32' && (st.mode & 0o077))) throw Error('PRIVATE_FILE_REQUIRED')
  if (!strict) return readFileSync(file, 'utf8').trim()
  try {
    if (st.nlink !== 1) throw Error()
    assertSafePathNoSymlinks(file)
    assertPrivateKeyFileAcl(file)
    const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
    try {
      const opened = fstatSync(fd)
      if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== st.dev || opened.ino !== st.ino ||
          (process.platform !== 'win32' && opened.mode & 0o077)) throw Error()
      return readFileSync(fd, 'utf8').trim()
    } finally { closeSync(fd) }
  } catch { throw Error('PRIVATE_FILE_REQUIRED') }
}

async function collect(ctx:CliContext, project:string, op:string, expectedEvidenceMode:'auto'|'manual', call:(request:unknown) => Promise<any>) {
  const hosted = JSON.parse(readPrivate(ctx.value('hosted-policy-file', {required:true}), true))
  validateHostedPolicy(hosted)
  const repo = ctx.value('repo', {required:true})
  const requiredChecks = ctx.value('checks', {required:true}).split(',').map(s => s.trim())
  const intervalMs = Number(ctx.value('interval-ms', {def:'15000'}))
  if (!/^[\w-]+\/[\w-][\w.-]*$/.test(repo) || !validateStringList(requiredChecks) ||
      !Number.isSafeInteger(intervalMs) || intervalMs < 100 || intervalMs > 3600000)
    throw Error('INVALID_EVIDENCE_CONFIG')
  const tokenFile = ctx.has('github-token-file') ? ctx.value('github-token-file', {required:true}) : undefined
  if (tokenFile && !ctx.flag('allow-custom-api-base')) {
    const apiBase = serviceBase(hosted.apiBase ?? 'https://api.github.com')
    if (apiBase !== 'https://api.github.com' && !['127.0.0.1', '[::1]', 'localhost'].includes(new URL(apiBase).hostname))
      throw Error('CUSTOM_API_BASE_REQUIRES_OPT_IN')
  }
  const request = githubRequest(repo, tokenFile, fetch, {apiBase:hosted.apiBase})
  async function runRound() {
    const {actor, actorRole, tasks, evidenceMode, active} = await call({op:'list'})
    if (actorRole !== 'evidence') throw Error('FORBIDDEN')
    if (!Array.isArray(tasks) || !['auto','manual'].includes(evidenceMode) || typeof actor !== 'string')
      throw Error('INVALID_COORDINATOR_RESPONSE')
    if (evidenceMode !== expectedEvidenceMode) throw Error('EVIDENCE_MODE_MISMATCH')
    return collectEvidenceRound({active:Boolean(active), evidenceMode, evidenceActor:actor, repo, hosted, requiredChecks, request,
      listTasks:() => tasks, submitEvidence:payload => call({op:'evidence', ...payload})})
  }
  if (op === 'evidence-collect') return {project, op, ...await runRound()}
  const stopped = Promise.withResolvers<void>()
  const loop = startEvidenceCollectorLoop({intervalMs, runRound,
    onRound:result => ctx.report({project, op, ...result}),
    onError:error => error.message === 'EVIDENCE_MODE_MISMATCH' ? stopped.reject(error) :
      ctx.error('EVIDENCE_ROUND_FAILED', 'Evidence collection failed. Retrying on the next interval.')})
  // The shared loop unrefs its timer so embedded collectors never keep a host alive.
  const keepAlive = setInterval(() => {}, 2 ** 30)
  const stop = () => stopped.resolve()
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
  try {
    void loop.triggerNow().catch(() => {})
    await stopped.promise
  } finally {
    await loop.close()
    clearInterval(keepAlive)
    process.off('SIGINT', stop)
    process.off('SIGTERM', stop)
  }
  return {project, op, stopped:true}
}
function git(dir: string, ...args: string[]) {
  return execFileSync('git', ['--no-replace-objects', ...args], { cwd: dir, encoding: 'utf8',
    stdio: ['ignore','pipe','pipe'], timeout: 15000, env: buildScrubbedEnv(process.env) }).trim()
}

export async function coordinate(ctx: CliContext) {
  if (ctx.has('github-token-file') && !ctx.value('github-token-file').trim())
    return ctx.error('INVALID_EVIDENCE_CONFIG', 'Provide a non-empty path for --github-token-file')
  const flow = openFlow(ctx)
  const project = ctx.value('project', { required: true })
  const op = ctx.value('op', { required: true })
  const local = flow.profile.projects[project]
  const manifest = verifyFlowManifest(ctx.repoRoot)
  if (!manifest.ok || manifest.mode !== 'verified' || manifest.version !== flow.profile.flow.version ||
      manifest.sourceSha !== flow.profile.flow.sourceSha) return ctx.error('VERIFY_RELEASE', 'Install the verified Flow bundle and update your profile')
  if (local?.mode !== 'team' || !local.team)
    return ctx.error('TEAM_REQUIRED', 'Set up Team and review the pinned policy')
  const result = effectiveFor(flow, project, ctx.repoRoot)
  if (!result.ok)
    return ctx.error('TEAM_REQUIRED', 'Set up Team and review the pinned policy')
  const expectedEvidenceMode = result.effective.evidenceMode
  const rulesHash = local.team.rulesHash
  const repo = local.targetRepo
  try {
    verifyTeamRulesAt(repo, local.baseSha, rulesHash)
    verifyTeamRulesAt(repo, git(repo, 'rev-parse', 'HEAD'), rulesHash)
  } catch (error) {
    if (error instanceof TeamRulesError) return ctx.error(error.code, error.message, { fix: error.fix })
    throw error
  }
  if (workingTreeRulesHash(repo) !== rulesHash) return ctx.error('TEAM_RULES_CHANGED', 'Review the changed rules before continuing')
  if (op === 'doctor') return ctx.report({ project, rulesHash, version: manifest.version, sourceSha: manifest.sourceSha })
  if (!['migrate','migrate-schema','resolve','activate','pause','list','next','resume','renew','release','transfer','defer-handoff',
        'checkpoint','start','run','submit','finish','review','evidence','approve','evidence-collect','evidence-watch'].includes(op))
    return ctx.error('INVALID_REQUEST', 'Unknown coordinator operation')
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  const runId = newLocalRunId()
  const started = Date.now()
  let stage = 'coordinate-' + op
  let sent = false
  let checks = 0
  try {
    journal.createRun({ runId, projectId: project, projectMode:'team', execMode:'deterministic', via:'local',
      sourceId:null, baseSha:local.baseSha, flowVersion:manifest.version, rulesHash })
    // A killed client must reconcile via list. Never resume an uncertain RPC as triage.
    journal.setRun(runId, { status:'blocked', currentStage:stage })
    journal.append({ runId, stage:'preflight', outcome:'started', metrics: {
      repositoryHash:sha256Hex(canonicalJson({targetRepo:repo, repository:local.repository ?? null})) } })
    const execute = async () => {
      const collecting = op === 'evidence-collect' || op === 'evidence-watch'
      const config = JSON.parse(readPrivate(join(flow.root, 'coordinator.json'), collecting))
      const url = new URL(config.endpoint)
      if (url.username || url.password || url.search || url.hash || url.pathname !== '/' ||
          !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === '127.0.0.1')))
        throw Error('HTTPS_REQUIRED')
      const token = readPrivate(config.tokenFile, collecting)
      if (collecting && !token) throw Error('PRIVATE_FILE_REQUIRED')
      const call = async (request: any) => {
        let response
        try {
          response = await fetch(new URL('/v1/coordinate', url), {
            method: 'POST', redirect: 'error', signal: AbortSignal.timeout(45000),
            headers: { 'content-type':'application/json', authorization: 'Bearer ' + token },
            body: JSON.stringify({ project, rulesHash, evidenceMode:expectedEvidenceMode, request }),
          })
        } catch { throw Error('COORDINATOR_UNREACHABLE') }
        const result = await response.json()
        if (!response.ok) throw Error(result.error || 'COORDINATOR_ERROR')
        return result
      }
      if (collecting) return collect(ctx, project, op, expectedEvidenceMode, call)
      const input = ctx.has('input') ? JSON.parse(readFileSync(ctx.value('input'), 'utf8')) : {}
      if (!input || Array.isArray(input) || typeof input !== 'object' || 'op' in input) throw Error('EXPECTED_OBJECT_WITHOUT_OP')
      // A trusted agent adapter may supply structured counters only. Never
      // forward these to dispatch or derive metrics from prompts or logs.
      if (Object.hasOwn(input, 'usage')) {
        const u = input.usage
        delete input.usage
        if (!['checkpoint','submit','review','evidence'].includes(op)) throw Error('INVALID_USAGE')
        let parsed
        try { parsed = extractUntrustedUsage(u) } catch (error) {
          if (error instanceof UsageAdapterError) throw Error('INVALID_USAGE')
          throw error
        }
        const { outcome, durationMs, usage } = parsed
        recordTrustedUsage(journal, null, { runId, stage: 'agent-result', outcome, durationMs, usage })
      }
      if (op === 'review' && ['changes','approve'].includes(input.verdict)) stage += '-' + input.verdict
      if (op === 'evidence' && Array.isArray(input.checks)) checks = input.checks.length
      if (op === 'start' || op === 'submit' || op === 'run') {
        const dir = realpathSync(ctx.value('worktree', { required: true }))
        const common = (cwd: string) => realpathSync(git(cwd, 'rev-parse', '--path-format=absolute', '--git-common-dir'))
        const branch = git(dir, 'branch', '--show-current')
        const sha = git(dir, 'rev-parse', 'HEAD')
        if (!lstatSync(join(dir, '.git')).isFile() || realpathSync(repo) === dir || common(dir) !== common(repo) ||
            !/^task\/[1-9][0-9]*-[\w.-]+$/.test(branch) || git(dir, 'status', '--porcelain')) throw Error('CLEAN_TASK_WORKTREE_REQUIRED')
        git(dir, 'merge-base', '--is-ancestor', local.baseSha, sha)
        verifyTeamRulesAt(dir, sha, rulesHash)
        const receipt = { id: input.id, fence: input.fence }
        const renew = async () => {
          const {task} = await call({ op: 'renew', ...receipt })
          if (!branch.startsWith('task/' + task.number + '-') || (task.branch && task.branch !== branch)) throw Error('BRANCH_MISMATCH')
          return task
        }
        const task = await renew()
        if (op === 'start') {
          // Returning PRs may predate the accepted Team base. A synchronized
          // worktree must contain both that base (checked above) and the exact
          // submitted commit. A rebase or sibling checkout loses that proof.
          if (task.sha && task.sha !== sha) {
            if (!['working', 'rework'].includes(task.status) || !/^[0-9a-f]{40}$/.test(task.sha)) throw Error('STALE_SHA')
            try { git(dir, 'merge-base', '--is-ancestor', task.sha, sha) }
            catch { throw Error('STALE_SHA') }
          }
          input.baseSha = sha
          input.branch = branch
        } else if (op === 'submit') {
          if (input.sha !== sha || !task.baseSha) throw Error('STALE_SHA')
          git(dir, 'merge-base', '--is-ancestor', task.baseSha, sha)
        } else {
          if (!task.branch || !['working','rework'].includes(task.status)) throw Error('START_REQUIRED')
          // Only a pre-approved synthetic fixture can execute automatically. Real projects
          // stop at start and supply independent evidence after a human-operated gate.
          if (!isPinnedTutorial(local, flow.root) || !ctx.flag('synthetic') || task.baseSha !== sha) throw Error('SYNTHETIC_ONLY')
          const dirName = mkdtempSync(join(flow.root, 'fixture-'))
          try {
            const key = createHash('sha256').update(JSON.stringify([project, task.issueId])).digest('hex')
            const uuid = [key.slice(0,8),key.slice(8,12),'5'+key.slice(13,16),'a'+key.slice(17,20),key.slice(20,32)].join('-')
            const card = join(dirName, 'fixture.json')
            writeFileSync(card, JSON.stringify({ uuid, title: 'Synthetic task ' + task.id, body: 'Check the pinned fixture.' }))
            const stdout = execFileSync(process.execPath, [join(ctx.repoRoot, 'cli/main.ts'), 'start', '--profile', flow.root,
              '--issue', card, '--project', project, '--score', 'impact=3,urgency=3,confidence=3,effort=0', '--json'],
              { cwd: dir, env: buildScrubbedEnv(process.env), encoding: 'utf8', timeout: 60000, stdio: ['ignore','pipe','pipe'] })
            const result = JSON.parse(stdout)
            if (!result.ok || !result.run?.runId) throw Error('FIXTURE_FAILED')
            await renew()
            await call({ ...receipt, op: 'checkpoint', checkpoint: 'Synthetic triage run ' + result.run.runId })
            return { project, op, sha, runId: result.run.runId, status: result.run.status }
          } finally { rmSync(dirName, { recursive: true, force: true }) }
        }
      }
      return { project, op, ...await call({ ...input, op }) }
    }
    const result = await execute()
    sent = true
    journal.append({ runId, stage, outcome:'ok', durationMs: Date.now()-started, metrics:{checks, warnings: stage === 'coordinate-review-changes' ? 1 : 0} })
    journal.setRun(runId, {status:'completed', currentStage:stage})
    return ctx.report(result)
  } catch (error) {
    if (sent) return ctx.error('JOURNAL_UNAVAILABLE', 'Operation completed. Reconcile with list before retrying.')
    journal.append({ runId, stage, outcome:'failed', durationMs: Date.now()-started, code:'STEP_FAILED' })
    journal.setRun(runId, {status:'failed', currentStage:stage})
    const code = error instanceof Error && /^[A-Z][A-Z0-9_]+$/.test(error.message) ? error.message : 'COORDINATOR_ERROR'
    return ctx.error(code, 'Stopped. Check the shared service, policy and current assignment with list before resuming.')
  } finally { journal.close() }
}

export function coordinateUsage(input: unknown) {
  try {
    const { outcome, durationMs, metrics } = extractUntrustedUsage(input)
    return { outcome, durationMs, metrics }
  } catch (error) {
    if (error instanceof UsageAdapterError) throw new CliCommandError('INVALID_USAGE', 'Usage counters are invalid or untrusted')
    throw error
  }
}
