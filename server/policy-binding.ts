import { validateStringList } from '../collab/dispatch.ts'
import { validateHostedPolicy } from '../collab/hosted-gate.ts'
import type { DatabaseSync } from 'node:sqlite'
import { isDeepStrictEqual } from 'node:util'

export type EvidenceMode = 'auto' | 'manual'

export function normalizeEvidenceMode(mode: unknown): EvidenceMode {
  if (mode === undefined) return 'auto'
  if (mode === 'auto' || mode === 'manual') return mode
  throw Error('INVALID_POLICY')
}

type Binding = {
  evidenceMode?: EvidenceMode, migrateEvidenceMode?: boolean,
  project: string, repo: string, rulesHash: string, checks: string[],
  previousRulesHash?: string, migrateHostedPolicy?: boolean,
  hosted?: { requireBranchProtection?: boolean, allowDisjointBase?: boolean, [key: string]: unknown }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function normalizeHosted(hosted: Binding['hosted']) {
  if (!hosted) return hosted
  const { allowDisjointBase, ...rest } = hosted
  return allowDisjointBase === true ? { ...rest, allowDisjointBase: true } : rest
}

// Read-only health checks may have created the dispatch tables on a fresh DB.
// Any prior activation, task or event means this is no longer initial setup.
function pristine(db: DatabaseSync) {
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('dispatch_projects','dispatch_tasks','dispatch_events')").all()
  return tables.length === 0 || (tables.length === 3 &&
    !db.prepare('SELECT 1 FROM dispatch_projects WHERE active <> 0 LIMIT 1').get() &&
    !db.prepare('SELECT 1 FROM dispatch_tasks LIMIT 1').get() &&
    !db.prepare('SELECT 1 FROM dispatch_events LIMIT 1').get())
}

// Changing what evidence means is safe only while nobody can write.
function requireDrained(db: DatabaseSync, project: string, repo: string, change: string) {
  const tables = db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type='table' AND name IN ('dispatch_projects','dispatch_tasks','dispatch_events')").get()
  if (tables?.n !== 3 ||
      !db.prepare('SELECT 1 FROM dispatch_projects WHERE project=? AND repo=? AND active=0').get(project, repo) ||
      db.prepare("SELECT 1 FROM dispatch_tasks WHERE project=? AND COALESCE(json_extract(current,'$.expiresAt'),-1) NOT BETWEEN 0 AND ? LIMIT 1").get(project, Date.now()))
    throw Error('Pause dispatch and drain every lease before changing ' + change + '.')
}

export function strictBase(scope: unknown) {
  if (!Array.isArray(scope) || scope.length < 5 || !isPlainObject(scope[4])) return null
  const { allowDisjointBase: _, ...hosted } = scope[4]
  return [...scope.slice(0, 4), hosted, ...scope.slice(5)]
}

export function bindPolicy(db: DatabaseSync, policy: Binding) {
  const {project, repo, rulesHash, checks, hosted} = policy
  if (!validateStringList(checks) || !checks.length) throw Error('INVALID_POLICY')
  if (hosted?.allowDisjointBase !== undefined && typeof hosted.allowDisjointBase !== 'boolean')
    throw Error('Invalid base drift policy')
  if (hosted !== undefined) validateHostedPolicy(hosted)
  const evidenceMode = normalizeEvidenceMode(policy.evidenceMode)
  const normalizedHosted = normalizeHosted(hosted)
  const scope = JSON.stringify([project, repo, rulesHash, checks, normalizedHosted, evidenceMode])
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec('CREATE TABLE IF NOT EXISTS binding (id INTEGER PRIMARY KEY, scope TEXT NOT NULL)')
    db.prepare('INSERT OR IGNORE INTO binding VALUES(1,?)').run(scope)
    const stored = String(db.prepare('SELECT scope FROM binding WHERE id=1').get()?.scope)
    if (stored !== scope) {
      const previous = JSON.parse(stored)
      if (!Array.isArray(previous) || (previous.length !== 5 && previous.length !== 6))
        throw Error('Database belongs to another policy. Verify the previous binding.')
      // Older bindings implicitly use auto. Canonicalize them within this transaction.
      if (previous.length === 5) previous.push('auto')
      const previousEvidenceMode = previous[5]
      const prior = previous[4]
      if ((previousEvidenceMode !== 'auto' && previousEvidenceMode !== 'manual') ||
          (isPlainObject(prior) && prior.allowDisjointBase !== undefined && typeof prior.allowDisjointBase !== 'boolean'))
        throw Error('Database belongs to another policy. Verify the previous binding.')
      const normalizedPrior = isPlainObject(prior) ? normalizeHosted(prior) : prior
      const canonicalPrevious = [...previous.slice(0, 4), normalizedPrior, previousEvidenceMode]
      const current = JSON.parse(scope)
      const priorDrift = isPlainObject(prior) && prior.allowDisjointBase === true
      const nextDrift = hosted?.allowDisjointBase === true
      const modeChanged = previousEvidenceMode !== evidenceMode
      if (modeChanged && policy.migrateEvidenceMode !== true)
        throw Error('Cannot change evidenceMode without migrateEvidenceMode: true. Pause dispatch, drain leases, and restart once with migrateEvidenceMode: true.')
      const legacyHosted = isPlainObject(prior) && !Object.hasOwn(prior, 'pathGates')
      if (hosted !== undefined && legacyHosted && policy.migrateHostedPolicy !== true)
        throw Error('Legacy hosted policy lacks explicit pathGates. Pause dispatch, drain leases, and restart once with migrateHostedPolicy: true and explicit pathGates.')
      const migrateHosted = hosted !== undefined && policy.migrateHostedPolicy === true
      if (isDeepStrictEqual(canonicalPrevious, current)) {
        // Persist implicit defaults without creating dispatch tables or audit events.
      } else if (normalizedHosted && isPlainObject(prior) && !legacyHosted && priorDrift !== nextDrift &&
          isDeepStrictEqual(strictBase(canonicalPrevious), strictBase(current))) {
        requireDrained(db, project, repo, 'the base drift policy')
        db.prepare("INSERT INTO dispatch_events(project,at,actor,op,detail) VALUES(?,?,'system','hosted-policy-update',?)")
          .run(project, Date.now(), JSON.stringify({allowDisjointBase:nextDrift}))
      } else if (migrateHosted || modeChanged) {
        const hashMatches = rulesHash === previous?.[2] || (policy.previousRulesHash !== undefined &&
          /^[0-9a-f]{64}$/.test(policy.previousRulesHash) && /^[0-9a-f]{64}$/.test(rulesHash) && previous?.[2] === policy.previousRulesHash)
        const hostedMatches = migrateHosted
          ? legacyHosted && Array.isArray(current[4]?.pathGates) && isDeepStrictEqual({...normalizedPrior, pathGates:current[4].pathGates}, current[4])
          : isDeepStrictEqual(normalizedPrior, current[4])
        if (!hostedMatches || project !== previous[0] || repo !== previous[1] || !isDeepStrictEqual(checks, previous[3]) || !hashMatches)
          throw Error('Database belongs to another policy. Verify the previous binding.')
        if (pristine(db)) {
          // Keep the paused schema in sync with dispatch before recording the first audit event.
          db.exec(`
            CREATE TABLE IF NOT EXISTS dispatch_projects(
              project TEXT PRIMARY KEY, repo TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 0
            ) STRICT;
            CREATE TABLE IF NOT EXISTS dispatch_tasks(
              project TEXT NOT NULL, id TEXT NOT NULL, number INTEGER NOT NULL, issueId TEXT NOT NULL,
              original TEXT NOT NULL, current TEXT NOT NULL,
              PRIMARY KEY(project,id), UNIQUE(project,number), UNIQUE(project,issueId)
            ) STRICT;
          `)
          db.prepare('INSERT OR IGNORE INTO dispatch_projects(project,repo,active) VALUES(?,?,0)').run(project, repo)
        } else {
          const tables = new Set(db.prepare("SELECT name FROM sqlite_schema WHERE type='table'").all().map(row => row.name))
          if (!tables.has('dispatch_projects') || !tables.has('dispatch_tasks') ||
              !db.prepare('SELECT 1 FROM dispatch_projects WHERE project=? AND repo=? AND active=0').get(project, repo) ||
              db.prepare("SELECT 1 FROM dispatch_tasks WHERE project=? AND COALESCE(json_extract(current,'$.expiresAt'),-1) NOT BETWEEN 0 AND ? LIMIT 1").get(project, Date.now()))
            throw Error(modeChanged ? 'Pause dispatch and drain every lease before changing evidenceMode.' : 'Pause dispatch and drain every lease before migrating hosted policy.')
        }
        db.exec('CREATE TABLE IF NOT EXISTS dispatch_events(seq INTEGER PRIMARY KEY, project TEXT NOT NULL, at INTEGER NOT NULL, actor TEXT NOT NULL, op TEXT NOT NULL, taskId TEXT, detail TEXT NOT NULL) STRICT')
        const audit = db.prepare("INSERT INTO dispatch_events(project,at,actor,op,detail) VALUES(?,?,'system',?,?)")
        if (migrateHosted && Array.isArray(hosted.pathGates))
          audit.run(project, Date.now(), 'policy-migrate', JSON.stringify({pathGatesCount:hosted.pathGates.length, previousRulesHash:previous[2], rulesHash}))
        if (modeChanged)
          audit.run(project, Date.now(), 'evidence-mode-change', JSON.stringify({previousEvidenceMode, evidenceMode, previousRulesHash:previous[2], rulesHash}))
      } else if (policy.previousRulesHash !== undefined) {
        // Exact operator-supplied predecessor. A restart cannot change routing,
        // trust in hosted checks or the branch protection policy at the same time.
        if (!/^[0-9a-f]{64}$/.test(policy.previousRulesHash) || !/^[0-9a-f]{64}$/.test(rulesHash) ||
            !isDeepStrictEqual(canonicalPrevious, [project, repo, policy.previousRulesHash, checks, current[4], evidenceMode]))
          throw Error('Database belongs to another policy. Verify the previous binding.')
        requireDrained(db, project, repo, 'Team rules')
        db.prepare("INSERT INTO dispatch_events(project,at,actor,op,detail) VALUES(?,?,'system','rules-update',?)")
          .run(project, Date.now(), JSON.stringify({ previousRulesHash: policy.previousRulesHash, rulesHash }))
      } else {
        // The matched client/server patch updates the Team version pin and
        // therefore its hash. Preserve every other part of the prior binding.
        if (hosted?.requireBranchProtection !== false ||
            !isPlainObject(prior) || !/^[0-9a-f]{64}$/.test(rulesHash) ||
            (prior.requireBranchProtection !== undefined && prior.requireBranchProtection !== true) ||
            !isDeepStrictEqual([previous[0], previous[1], rulesHash, previous[3], {...normalizedPrior, requireBranchProtection:false}, previousEvidenceMode], current) ||
            !pristine(db)) throw Error('Database belongs to another policy. Stop writers and reconcile before changing policy.')
      }
      db.prepare('UPDATE binding SET scope=? WHERE id=1').run(scope)
    }
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}
