import { normalizeRepoPath } from './canonical.ts'
import type { ConfigValidationError, ValidatedConfig } from './types.ts'

export class ConfigValidationException extends Error {
  errors: ConfigValidationError[]
  constructor(errors: ConfigValidationError[]) { super('Invalid configuration'); this.name = 'ConfigValidationException'; this.errors = errors }
}
export function validateConfig(input: unknown): ValidatedConfig {
  try { input = structuredClone(input) } catch { throw new ConfigValidationException([{ path: '', message: 'Invalid configuration value' }]) }
  const errors: ConfigValidationError[] = []
  const fail = (path: string, message: string) => errors.push({ path, message })
  function obj(value: any, path: string, keys: string[]): any {
    if (!value || typeof value !== 'object' || Array.isArray(value) || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) { fail(path, 'Expected object'); return {} }
    for (const k of Object.keys(value)) if (!keys.includes(k)) fail(path ? `${path}.${k}` : k, 'Unknown field')
    for (const k of keys) if (!Object.hasOwn(value, k)) fail(path ? `${path}.${k}` : k, 'Required field')
    return value
  }
  function string(v: any, p: string) { if (typeof v !== 'string' || !v.trim()) fail(p, 'Expected non-empty string') }
  function number(v: any, p: string, min: number, max: number, integer = false) { if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max || (integer && !Number.isSafeInteger(v))) fail(p, `Expected ${integer ? 'integer ' : ''}number in range ${min}..${max}`) }
  function array(v: any, p: string, nonempty = true): any[] { if (!Array.isArray(v) || (nonempty && !v.length)) { fail(p, 'Expected non-empty array'); return [] } return v }
  const c = obj(input, '', ['schemaVersion','project','repositories','dedup','scoring','research','budget','providers','allowedActions','allowedPaths','blockedPaths','requiredTests','approvalTtlMs','isolationMode'])
  if (c.schemaVersion !== 1) fail('schemaVersion', 'Unknown version')
  string(c.project, 'project')
  array(c.repositories,'repositories').forEach((r,i) => { const p = `repositories.${i}`; r = obj(r,p,['host','repoId','baseBranch']); for (const k of ['host','repoId','baseBranch']) string(r[k],`${p}.${k}`); if (r.host !== 'github.com') fail(`${p}.host`,'Unsupported host') })
  if (Array.isArray(c.repositories) && c.repositories.length !== 1) fail('repositories', 'Pilot requires exactly one repository')
  const d = obj(c.dedup,'dedup',['threshold']); number(d.threshold,'dedup.threshold',0,1)
  const sc = obj(c.scoring,'scoring',['weights','min','max']); number(sc.min,'scoring.min',0,1); number(sc.max,'scoring.max',0,1); if (sc.min >= sc.max) fail('scoring.max','Must exceed min')
  const weights = obj(sc.weights,'scoring.weights',['impact','effort','confidence']); for (const k of ['impact','effort','confidence']) number(weights[k],`scoring.weights.${k}`,0,1)
  if (Object.values(weights).every(v => typeof v === 'number' && Number.isFinite(v)) && Math.abs(Object.values(weights).reduce((a: number,v: any) => a+v,0)-1)>1e-9) fail('scoring.weights','Weights must sum to 1')
  const roles = ['research_reproduction','research_impact','author','reviewer']
  const research = obj(c.research,'research',['lanes']); const laneRoles: string[] = []
  array(research.lanes,'research.lanes').forEach((l,i) => { const p = `research.lanes.${i}`; l = obj(l,p,['role','timeoutMs']); if (!roles.slice(0,2).includes(l.role)) fail(`${p}.role`,'Unknown research role'); laneRoles.push(l.role); number(l.timeoutMs,`${p}.timeoutMs`,1,86400000,true) })
  for (const role of roles.slice(0,2)) if (laneRoles.filter(r => r === role).length !== 1) fail('research.lanes',`Expected exactly one ${role} lane`)
  const b = obj(c.budget,'budget',['maxCalls','maxDurationMs','maxConcurrency']); for (const k of ['maxCalls','maxDurationMs','maxConcurrency']) number(b[k],`budget.${k}`,1, k === 'maxDurationMs' ? 86400000 : 10000,true)
  const providerRoles: string[] = []
  array(c.providers,'providers').forEach((v,i) => { const p = `providers.${i}`; v = obj(v,p,['role','provider','model','paid','providerHardLimitEnforced']); if (!roles.includes(v.role)) fail(`${p}.role`,'Unknown role'); providerRoles.push(v.role); string(v.provider,`${p}.provider`); string(v.model,`${p}.model`); for (const k of ['paid','providerHardLimitEnforced']) if (typeof v[k] !== 'boolean') fail(`${p}.${k}`,'Expected boolean'); if (v.paid === true && v.providerHardLimitEnforced !== true) fail(`${p}.providerHardLimitEnforced`,'Paid route requires hard limit') })
  for (const role of roles) if (providerRoles.filter(r => r === role).length !== 1) fail('providers',`Expected exactly one ${role} route`)
  for (const k of ['allowedActions','allowedPaths','blockedPaths','requiredTests']) array(c[k],k,k !== 'blockedPaths').forEach((v,i) => { const p = `${k}.${i}`; string(v,p); if ((k === 'allowedPaths' || k === 'blockedPaths') && typeof v === 'string') try { normalizeRepoPath(v) } catch { fail(p,'Invalid repository path') } })
  if (Array.isArray(c.allowedActions)) c.allowedActions.forEach((a: unknown, i: number) => { if (!['propose','research_note','apply_local_patch'].includes(a as string)) fail(`allowedActions.${i}`, 'Unknown action') })
  if (Array.isArray(c.allowedPaths) && Array.isArray(c.blockedPaths)) for (const a of c.allowedPaths) for (const b of c.blockedPaths) { try { const x = normalizeRepoPath(a), y = normalizeRepoPath(b); if (x === y || x.startsWith(y + '/') || y.startsWith(x + '/')) fail('allowedPaths', 'Overlaps blocked path') } catch {} }
  number(c.approvalTtlMs,'approvalTtlMs',1,86400000,true)
  if (!['synthetic','os','container'].includes(c.isolationMode)) fail('isolationMode','Unknown isolation mode')
  if (errors.length) throw new ConfigValidationException(errors)
  const freeze = (v: any): any => { if (v && typeof v === 'object' && !Object.isFrozen(v)) { for (const child of Object.values(v)) freeze(child); Object.freeze(v) } return v }
  return freeze({ ...c, validated: true }) as ValidatedConfig
}
