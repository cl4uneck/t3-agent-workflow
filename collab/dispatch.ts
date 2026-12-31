// Private coordinator. All writers (including transfers, evidence and the pause
// switch) serialize on the same SQLite transaction. Authentication is upstream.
import type { DatabaseSync } from 'node:sqlite'
import { canonicalJson } from '../engine/canonical.ts'
import type { EvidenceMode } from '../shared/team-schema.ts'

export type DispatchPolicy = {
  evidenceMode?: EvidenceMode
  project: string, repo: string, users: Record<string, { role: string, slots: number }>,
  ttlMs: number, maxActive: number, checks: string[]
}
export const TASK_SCHEMA_VERSION = 2
type Task = {
  taskSchemaVersion: 2,
  id: string, number: number, issueId: string, depends: string[], zones: string[], extraChecks: string[],
  priority: number, status: string, owner: string | null, fence: number, expiresAt: number,
  handoffRequired: boolean, humanOnly?: boolean, recipient?: string, checkpoint?: string, sha?: string, pr?: number, branch?: string,
  baseSha?: string, authors: string[], submitted: string[], history: unknown[],
  reviewer?: string, approvedBy?: string, evidence?: { actor: string, sha: string, pr: number, checks: string[], merged: boolean }
}
const fields: Record<string, string[]> = {
  'migrate-schema': ['legacyFlagChecks', 'taskChecks'], migrate: ['tasks'], resolve: ['id', 'proof'], activate: ['legacyStopped'], pause: [], list: [], next: ['id'], resume: ['id', 'fence'],
  renew: ['id', 'fence'], release: ['id', 'fence'], transfer: ['id', 'fence', 'to'],
  'defer-handoff': ['id', 'fence', 'to', 'proof'],
  checkpoint: ['id', 'fence', 'checkpoint'], start: ['id', 'fence', 'baseSha', 'branch'],
  submit: ['id', 'fence', 'sha', 'pr'], finish: ['id', 'fence'],
  review: ['id', 'sha', 'verdict'], evidence: ['id', 'sha', 'pr', 'checks', 'merged'], approve: ['id', 'sha'],
}
function check(value: unknown, code = 'INVALID_REQUEST'): asserts value {
  if (!value) throw new Error(code)
}
const positive = (n: number) => Number.isSafeInteger(n) && n > 0
const text = (v: unknown, size = 200) => typeof v === 'string' && v.trim().length > 0 && v.length <= size && !v.includes('\0')
const sha = (s: unknown) => typeof s === 'string' && /^[a-f0-9]{40}$/.test(s) && s !== '0'.repeat(40)
export const validateStringList = (a: unknown): boolean => Array.isArray(a) && a.every(x => text(x) && (x as string) === (x as string).trim()) && new Set(a).size === a.length
const strings = validateStringList
export function validateBranchName(branch: unknown): branch is string {
  return typeof branch === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_./-]*$/.test(branch) &&
    !branch.includes('..') && !branch.startsWith('refs/') && !branch.endsWith('.') &&
    branch.split('/').every(s => s && !s.startsWith('.') && !s.endsWith('.lock'))
}
export const validateZones = (z: unknown): boolean => strings(z) && (z as string[]).every(x => x.trim().replaceAll('\\', '/').split('/').every(p => p && p !== '.' && p !== '..'))
const workStage = (s: string) => ['working', 'rework'].includes(s)
const reviewStage = (s: string) => ['review', 'human'].includes(s)
const activeStage = (s: string) => workStage(s) || reviewStage(s)
const normalizeZone = (z: string) => z.trim().toLowerCase().replaceAll('\\', '/').replace(/\/+$/, '')
// A wildcard reserves its entire fixed parent. Unknown or root globs
// conservatively conflict with every named zone.
function reservation(z: string) {
  const path = normalizeZone(z)
  const i = path.split('/').findIndex(p => /[*?{\[]/.test(p))
  return i < 0 ? path : path.split('/').slice(0, i).join('/') || '*'
}
function overlap(a: Task, b: Task) {
  return a.zones.map(reservation).some(x => b.zones.map(reservation).some(y =>
    x === y || x === '*' || y === '*' || x.startsWith(y + '/') || y.startsWith(x + '/')))
}

function validateHandoff(t: Task) {
  check(text(t.owner), 'RECONCILE_OWNER')
  check(t.status !== 'review' || (sha(t.sha) && t.pr != null && positive(t.pr)), 'RECONCILE_REVIEW')
}

function fromLegacy(t: any): Task {
  const allowed = new Set(['id', 'number', 'issueId', 'depends', 'zones', 'extraChecks', 'priority', 'status', 'owner', 'humanOnly', 'humanKind', 'blocks', 'requestedFor', 'recipient', 'checkpoint', 'sha', 'pr', 'history', 'sourceStatus', 'revision', 'files', 'taskSchemaVersion'])
  if (t && ((t.taskSchemaVersion !== undefined && t.taskSchemaVersion !== TASK_SCHEMA_VERSION) || Object.keys(t).some(key => !allowed.has(key)))) throw Error('LEGACY_TASK_SCHEMA_REQUIRED')
  check(t && text(t.id) && positive(t.number) && text(t.issueId) && strings(t.depends) && validateZones(t.zones) &&
    strings(t.extraChecks === undefined ? [] : t.extraChecks) && Number.isFinite(t.priority) &&
    (['ready', 'blocked', 'done'].includes(t.status) || activeStage(t.status)) &&
    (t.owner == null || text(t.owner)) && (t.sha == null || sha(t.sha)) && (t.pr == null || positive(t.pr)) &&
    (t.checkpoint == null || text(t.checkpoint, 8192)) && (t.history == null || Array.isArray(t.history)), 'INVALID_TASK')
  check(!t.humanOnly || ['blocked','done'].includes(t.status), 'HUMAN_ONLY')
  const task: Task = {
    ...t, taskSchemaVersion: TASK_SCHEMA_VERSION, extraChecks: t.extraChecks === undefined ? [] : t.extraChecks, status: t.status === 'human' ? 'blocked' : t.status,
    owner: ['working', 'review', 'rework', 'done'].includes(t.status) ? t.owner ?? null : null,
    fence: 0, expiresAt: 0, handoffRequired: ['working', 'review', 'rework'].includes(t.status),
    history: t.history ?? [], authors: t.owner ? [t.owner] : [], submitted: t.sha ? [t.sha] : [],
  }
  // Legacy metadata is preserved in the immutable import. It cannot confer live
  // worktree authorization, trusted CI evidence, a review or human approval.
  delete task.branch
  delete task.baseSha
  delete task.evidence
  delete task.reviewer
  delete task.approvedBy
  return task
}

function validateGraph(tasks: Map<string, Task>) {
  const pending = new Set<string>(), seen = new Set<string>()
  function visit(id: string) {
    if (seen.has(id)) return
    const task = tasks.get(id)
    check(task, 'UNKNOWN_DEPENDENCY')
    check(!pending.has(id), 'DEPENDENCY_CYCLE')
    pending.add(id)
    task.depends.forEach(visit)
    pending.delete(id)
    seen.add(id)
  }
  for (const id of tasks.keys()) visit(id)
}

export function dispatch(db: DatabaseSync, policy: DispatchPolicy, actor: string, q: any, now?: number,
  hosted?: 'check-merge' | { verifiedTask: unknown }): any {
  const { project, repo, ttlMs, maxActive, users, checks } = policy
  const role = (id: string) => Object.hasOwn(users, id) ? users[id]?.role : undefined
  const as = (expected: string) => check(role(actor) === expected, 'FORBIDDEN')
  check(text(project) && text(repo) && positive(ttlMs) && positive(maxActive) && strings(checks) && checks.length, 'INVALID_POLICY')
  check(text(actor) && ['member', 'admin', 'evidence', 'human'].includes(role(actor) ?? ''), 'FORBIDDEN')
  check(q && typeof q.op === 'string' && Object.hasOwn(fields, q.op) &&
    Object.keys(q).every(k => k === 'op' || fields[q.op].includes(k)))
  const op: string = q.op
  db.exec('BEGIN IMMEDIATE')
  try {
    const at = now ?? Date.now()
    check(Number.isSafeInteger(at) && at >= 0 && positive(at + ttlMs), 'INVALID_CLOCK')
    db.exec(`
      CREATE TABLE IF NOT EXISTS dispatch_projects(
        project TEXT PRIMARY KEY, repo TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      CREATE TABLE IF NOT EXISTS dispatch_tasks(
        project TEXT NOT NULL, id TEXT NOT NULL, number INTEGER NOT NULL, issueId TEXT NOT NULL,
        original TEXT NOT NULL, current TEXT NOT NULL,
        PRIMARY KEY(project,id), UNIQUE(project,number), UNIQUE(project,issueId)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS dispatch_events(
        seq INTEGER PRIMARY KEY, project TEXT NOT NULL, at INTEGER NOT NULL,
        actor TEXT NOT NULL, op TEXT NOT NULL, taskId TEXT, detail TEXT NOT NULL
      ) STRICT;
    `)
    db.prepare('INSERT OR IGNORE INTO dispatch_projects(project,repo) VALUES(?,?)').run(project, repo)
    const binding = db.prepare('SELECT * FROM dispatch_projects WHERE project=?').get(project)
    check(binding?.repo === repo, 'PROJECT_MISMATCH')
    const active = binding.active === 1
    const tasks = new Map<string, Task>(), originals = new Map<string, string>()
    for (const row of db.prepare('SELECT id,original,current FROM dispatch_tasks WHERE project=? ORDER BY number').all(project)) {
      tasks.set(String(row.id), JSON.parse(String(row.current)))
      originals.set(String(row.id), String(row.original))
    }
    const all = () => [...tasks.values()]
    function event(task?: Task, detail: unknown = {}) {
      db.prepare('INSERT INTO dispatch_events(project,at,actor,op,taskId,detail) VALUES(?,?,?,?,?,?)')
        .run(project, at, actor, op, task?.id ?? null, canonicalJson(detail))
    }
    // Submitting a PR frees the coding slot and zone even for legacy reviews with a future expiry.
    // Resolve conflicts on the PR branch in rework after resume checks capacity and zones again.
    const live = (t: Task) => !!t.owner && t.expiresAt > at && workStage(t.status) && !t.handoffRequired
    const ready = (t: Task) => t.depends.every(id => tasks.get(id)?.status === 'done')
    const eligible = (to: string) => text(to) && role(to) === 'member' && positive(users[to].slots)
    function available(t: Task, to: string) {
      if (reviewStage(t.status)) return 'INVALID_STAGE'
      const others = all().filter(x => x !== t && live(x))
      if (!eligible(to)) return 'INVALID_MEMBER'
      // Older rework records can predate the explicit recipient reservation.
      const recipient = t.recipient ?? (t.status === 'rework' ? t.owner : null)
      if (recipient && recipient !== to) return 'NOT_RECIPIENT'
      if (t.status === 'done' || t.status === 'blocked' || !ready(t)) return 'BLOCKED'
      if (others.length >= maxActive || others.filter(x => x.owner === to).length >= users[to].slots) return 'CAPACITY'
      if (others.some(x => overlap(t, x))) return 'ZONE_BUSY'
      return null
    }
    function assign(t: Task, to: string) {
      const error = available(t, to)
      if (error) throw new Error(error)
      if (t.status === 'ready') t.status = 'working'
      t.owner = to
      t.fence++
      t.expiresAt = at + ttlMs
      t.handoffRequired = false
      delete t.branch
      delete t.baseSha
      if (!t.authors.includes(to)) t.authors.push(to)
    }
    // Defer only an authorized revocation. The coordinator reads the PR outside
    // this transaction and must return with the same task snapshot.
    function needsMergeCheck(t: Task) {
      check(!t.evidence?.merged, 'PROOF_MISMATCH')
      return hosted === 'check-merge' && t.reviewer && t.pr && t.sha
    }
    function transfer(t: Task, to: string) {
      check(eligible(to), 'INVALID_MEMBER')
      if (t.reviewer === to && needsMergeCheck(t)) return { checkMerge: t }
      if (t.handoffRequired || t.status === 'rework' || t.owner === null) t.recipient = to
      else delete t.recipient
      if (workStage(t.status)) {
        assign(t, to)
        return persist(t)
      }
      check(reviewStage(t.status), 'INVALID_STAGE')
      t.owner = to
      t.fence++
      t.expiresAt = 0
      t.handoffRequired = false
      if (!t.authors.includes(to)) t.authors.push(to)
      if (t.reviewer === to) {
        delete t.reviewer
        delete t.approvedBy
        t.status = 'review'
      }
      return persist(t)
    }
    function persist(t: Task) {
      const detail = { ...q, fence: t.fence, owner: t.owner, status: t.status, expiresAt: t.expiresAt }
      event(t, detail)
      if (op !== 'renew') t.history.push({ ...detail, at, actor })
      db.prepare('UPDATE dispatch_tasks SET current=? WHERE project=? AND id=?').run(canonicalJson(t), project, t.id)
      return { task: t }
    }
    function execute() {
      if (op === 'list') return { ok: true, active, evidenceMode: policy.evidenceMode ?? 'auto', tasks: all() }
      if (!['list', 'pause', 'migrate-schema'].includes(op))
        check(!all().some(t => t.taskSchemaVersion !== TASK_SCHEMA_VERSION || !Array.isArray(t.extraChecks)), 'LEGACY_TASK_SCHEMA_REQUIRED')
      if (op === 'migrate-schema') {
        as('admin')
        check(!active, 'PAUSE_REQUIRED')
        const mapping = (value: unknown) => {
          check(value === undefined || (value !== null && typeof value === 'object' && !Array.isArray(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)), 'INVALID_REQUEST')
          const result = (value ?? {}) as Record<string, unknown>
          check(Object.entries(result).every(([key, checks]) => text(key) && strings(checks)), 'INVALID_REQUEST')
          return result as Record<string, string[]>
        }
        const flags = mapping(q.legacyFlagChecks), perTask = mapping(q.taskChecks)
        const known = new Set(['taskSchemaVersion','id','number','issueId','depends','zones','extraChecks','priority','status','owner','fence','expiresAt','handoffRequired','humanOnly','recipient','checkpoint','sha','pr','branch','baseSha','authors','submitted','history','reviewer','approvedBy','evidence'])
        let migrated = 0
        for (const t of all()) {
          if (t.taskSchemaVersion === TASK_SCHEMA_VERSION && Array.isArray(t.extraChecks)) continue
          const record = t as unknown as Record<string, unknown>
          const legacyFlags = Object.keys(record).filter(k => !known.has(k) && typeof record[k] === 'boolean')
          check(legacyFlags.every(k => record[k] !== true || Object.hasOwn(flags, k)), 'LEGACY_CHECK_MAPPING_REQUIRED')
          check(t.extraChecks === undefined || strings(t.extraChecks), 'INVALID_TASK')
          t.extraChecks = [...new Set([...(t.extraChecks ?? []), ...legacyFlags.flatMap(k => record[k] === true && Object.hasOwn(flags, k) ? flags[k] : []), ...(Object.hasOwn(perTask, t.id) ? perTask[t.id] : [])])]
          for (const key of legacyFlags) delete record[key]
          t.taskSchemaVersion = TASK_SCHEMA_VERSION
          db.prepare('UPDATE dispatch_tasks SET current=? WHERE project=? AND id=?').run(canonicalJson(t), project, t.id)
          migrated++
        }
        event(undefined, { migrated })
        return { active, migrated, tasks: all() }
      }
      if (op === 'migrate') {
        as('admin')
        check(Array.isArray(q.tasks) && q.tasks.length)
        const ids = new Set<string>()
        let imported = 0
        for (const input of q.tasks) {
          if (typeof input?.id === 'string' && tasks.has(input.id)) {
            check(!ids.has(input.id), 'IMPORT_CONFLICT')
            ids.add(input.id)
            check(originals.get(input.id) === canonicalJson(input), 'IMPORT_CONFLICT')
            continue
          }
          const t = fromLegacy(input)
          check(t.recipient == null || (text(t.recipient) && role(t.recipient) === 'member'), 'INVALID_RECIPIENT')
          check(!ids.has(t.id), 'IMPORT_CONFLICT')
          ids.add(t.id)
          const original = canonicalJson(input)
          if (tasks.has(t.id)) {
            check(originals.get(t.id) === original, 'IMPORT_CONFLICT')
            continue
          }
          check(!active || !t.handoffRequired, 'PAUSE_REQUIRED')
          if (t.handoffRequired) validateHandoff(t)
          check(!all().some(x => x.number === t.number || x.issueId === t.issueId || (t.pr && x.pr === t.pr)), 'IMPORT_CONFLICT')
          db.prepare('INSERT INTO dispatch_tasks VALUES(?,?,?,?,?,?)').run(project, t.id, t.number, t.issueId, original, canonicalJson(t))
          tasks.set(t.id, t)
          event(t, { status: t.status, handoffRequired: t.handoffRequired })
          imported++
        }
        validateGraph(tasks)
        return { active, imported, tasks: all() }
      }
      if (op === 'activate' || op === 'pause') {
        as('admin')
        const enable = op === 'activate'
        if (enable) {
          check(q.legacyStopped === true, 'LEGACY_NOT_STOPPED')
          check(!all().some(t => t.handoffRequired), 'HANDOFF_REQUIRED')
        }
        db.prepare('UPDATE dispatch_projects SET active=? WHERE project=?').run(Number(enable), project)
        event(undefined, q)
        return { active: enable }
      }
      const t = tasks.get(q.id)
      if (typeof hosted === 'object') check(t && canonicalJson(t) === canonicalJson(hosted.verifiedTask), 'RECHECK_REQUIRED')
      if (op === 'resolve') {
        as(t?.humanOnly ? 'human' : 'admin')
        check(t?.status === 'blocked' && text(q.proof, 8192), 'RESOLUTION_REQUIRED')
        t.status = t.humanOnly ? 'done' : 'ready'
        return persist(t)
      }
      if (op === 'defer-handoff' || (op === 'transfer' && t?.handoffRequired)) {
        as('admin')
        check(!active, 'PAUSE_REQUIRED')
        check(t, 'NOT_FOUND')
        check(t.handoffRequired && t.expiresAt === 0, 'HANDOFF_NOT_PENDING')
        check(q.fence === 0 && t.fence === 0, 'STALE_FENCE')
        validateHandoff(t)
        if (op === 'defer-handoff') {
          check(text(q.proof, 8192), 'PROOF_REQUIRED')
          check(q.to === t.owner && role(q.to) === 'member', 'INVALID_MEMBER')
          check(!t.recipient || t.recipient === q.to, 'NOT_RECIPIENT')
          // Confirmation resolves the cutover hold, but only next/resume
          // may allocate capacity and issue the first live fence.
          t.recipient = q.to
          t.handoffRequired = false
        } else return transfer(t, q.to)
        return persist(t)
      }
      // A 1.6.0 release could leave a submitted PR without an owner.
      if (op === 'transfer' && !active && t && !t.handoffRequired && reviewStage(t.status) && t.owner === null) {
        as('admin')
        check(q.fence === t.fence, 'STALE_FENCE')
        return transfer(t, q.to)
      }
      check(active, 'PAUSED')
      if (op === 'next' || op === 'resume') {
        as('member')
        if (op === 'next' && q.id === undefined) {
          const selected = all().filter(x => !x.handoffRequired && !live(x) &&
            (x.status === 'ready' || x.status === 'working' || (x.status === 'rework' && x.owner === null)) && !available(x, actor))
            .sort((a, b) => b.priority - a.priority || a.number - b.number)[0]
          check(selected, 'NO_TASK')
          assign(selected, actor)
          return persist(selected)
        }
        check(t, 'NOT_FOUND')
        check(!t.handoffRequired, 'HANDOFF_REQUIRED')
        if (op === 'resume') {
          check(workStage(t.status), 'INVALID_STAGE')
          if (q.fence !== undefined) check(q.fence === t.fence, 'STALE_FENCE')
          check(t.owner === actor, 'NOT_OWNER')
          if (live(t)) return { task: t }
        }
        check(!live(t), 'ALREADY_CLAIMED')
        assign(t, actor)
        return persist(t)
      }
      check(t, 'NOT_FOUND')
      check(!t.handoffRequired, 'HANDOFF_REQUIRED')
      const proof = ['review', 'evidence', 'approve'].includes(op)
      const ci = () => t.evidence && t.evidence.sha === t.sha && t.evidence.pr === t.pr &&
        role(t.evidence.actor) === 'evidence' && [...checks, ...(t.extraChecks ?? [])].every(c => t.evidence!.checks.includes(c))
      const reviewed = () => t.reviewer && role(t.reviewer) === 'member' && !t.authors.includes(t.reviewer)
      if (proof) {
        check(reviewStage(t.status) && t.pr && sha(t.sha), 'INVALID_STAGE')
        check(text(t.owner), 'RECONCILE_OWNER')
        check(q.sha === t.sha, 'STALE_SHA')
      } else {
        as('member')
        if (op === 'finish') check(reviewStage(t.status), 'INVALID_STAGE')
        else if (op !== 'transfer' || !reviewStage(t.status)) check(live(t), 'LEASE_EXPIRED')
        check(t.owner === actor, 'NOT_OWNER')
        check(t.fence === q.fence, 'STALE_FENCE')
      }
      switch (op) {
        case 'renew':
          t.expiresAt = at + ttlMs
          break
        case 'release':
          t.expiresAt = 0
          t.owner = null
          if (t.recipient === actor) delete t.recipient
          delete t.baseSha
          delete t.branch
          break
        case 'transfer':
          check(q.to !== actor, 'INVALID_MEMBER')
          return transfer(t, q.to)
        case 'checkpoint':
          check(text(q.checkpoint, 8192))
          t.checkpoint = q.checkpoint
          break
        case 'start':
          check(workStage(t.status) && !t.branch, 'INVALID_STAGE')
          check(sha(q.baseSha) && text(q.branch) && validateBranchName(q.branch) &&
            !['main', 'master', 'head'].includes(q.branch.toLowerCase()))
          t.baseSha = q.baseSha
          t.branch = q.branch
          break
        case 'submit':
          check(workStage(t.status) && t.baseSha && t.branch, 'START_REQUIRED')
          check(sha(q.sha) && q.sha !== t.baseSha && !t.submitted.includes(q.sha), 'NEW_SHA_REQUIRED')
          check(positive(q.pr) && (!t.pr || q.pr === t.pr) && !all().some(x => x !== t && x.pr === q.pr), 'PR_MISMATCH')
          t.sha = q.sha
          t.pr = q.pr
          t.submitted.push(q.sha)
          t.expiresAt = 0
          t.status = 'review'
          delete t.reviewer
          delete t.approvedBy
          delete t.evidence
          break
        case 'review':
          as('member')
          check(!t.authors.includes(actor), 'SELF_REVIEW')
          check(['changes', 'approve'].includes(q.verdict))
          if (needsMergeCheck(t)) return { checkMerge: t }
          delete t.approvedBy
          if (q.verdict === 'changes') {
            t.status = 'rework'
            t.recipient = t.owner!
            delete t.reviewer
            delete t.evidence
            delete t.branch
            delete t.baseSha
          } else t.reviewer = actor
          break
        case 'evidence': {
          as('evidence')
          check(q.pr === t.pr, 'PR_MISMATCH')
          check(strings(q.checks) && q.checks.length && typeof q.merged === 'boolean')
          const previous = t.evidence
          check(!previous?.merged || q.merged, 'PROOF_MISMATCH')
          if (q.merged) check(reviewed() && t.approvedBy && ci(), 'PROOFS_REQUIRED')
          if (previous && previous.merged === q.merged && strings(previous.checks) && ci()) {
            const incoming = [...q.checks].sort()
            if (incoming.length === previous.checks.length && [...previous.checks].sort().every((c, i) => c === incoming[i]))
              return { ok: true, idempotent: true, task: t }
          }
          t.evidence = { actor, sha: q.sha, pr: q.pr, checks: [...q.checks], merged: q.merged }
          check(ci(), 'CHECKS_REQUIRED')
          break
        }
        case 'approve':
          as('human')
          check(ready(t), 'BLOCKED')
          check(reviewed() && ci() && !t.authors.includes(actor), 'PROOFS_REQUIRED')
          t.approvedBy = actor
          break
        case 'finish':
          check(ready(t), 'BLOCKED')
          check(reviewed() && ci() && t.evidence?.merged && t.approvedBy && role(t.approvedBy) === 'human', 'PROOFS_REQUIRED')
          t.status = 'done'
          delete t.recipient
          t.expiresAt = 0
          break
        default: throw new Error('INVALID_REQUEST')
      }
      if (proof) {
        t.expiresAt = 0
        if (t.status !== 'rework') t.status = reviewed() && ci() && !t.approvedBy ? 'human' : 'review'
      }
      return persist(t)
    }
    const result = execute()
    db.exec('COMMIT')
    return result
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}
