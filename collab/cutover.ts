import { validateStringList, validateZones } from './dispatch.ts'
import { isGitHubIssueId, hashSnapshot, snapshotFromGitHubItem } from '../engine/ingestion.ts'

// Read an operator's immutable export. Never evaluate a command or forward the body.
export function importIssues(issues: any[], repo: string, handles: Record<string,string> = {}) {
  if (!Array.isArray(issues) || !issues.length) throw Error('EMPTY_EXPORT')
  return issues.map(issue => {
    if (!issue || !isGitHubIssueId(issue.id) || !Number.isSafeInteger(issue.number) || issue.number <= 0 ||
        issue.pull_request || issue.sourceId || !issue.title?.trim() || typeof issue.body !== 'string' ||
        issue.html_url !== 'https://github.com/' + repo + '/issues/' + issue.number ||
        !Number.isFinite(Date.parse(issue.updated_at)) || !['open','closed'].includes(issue.state) ||
        !Array.isArray(issue.labels)) throw Error('INVALID_ISSUE')
    const matches = [...issue.body.matchAll(/<!--\s*(?:swarm|flow):(task|human)\s+(\{[\s\S]*?\})\s*-->/g)]
    if (matches.length !== 1) throw Error('TASK_MARKER_REQUIRED')
    const meta = JSON.parse(matches[0][2])
    const id = meta.id ?? meta.task_id
    if (typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id) ||
        (meta.id && meta.task_id && meta.id !== meta.task_id) || !issue.title.startsWith('[' + id + ']'))
      throw Error('INVALID_TASK_META')
    const labels = issue.labels.map((l:any) => typeof l === 'string' ? l : l.name)
    const state = issue.flowState ?? {}
    const closed = issue.state === 'closed'
    const completed = closed && issue.state_reason === 'completed'
    if (matches[0][1] === 'human') {
      if (Object.keys(meta).some(key => !['id', 'task_id', 'kind', 'blocks', 'for'].includes(key))) throw Error('LEGACY_TASK_SCHEMA_REQUIRED')
      if (typeof meta.kind !== 'string' || !Array.isArray(meta.blocks) || !meta.blocks.every((k:any) => typeof k === 'string'))
        throw Error('INVALID_HUMAN_META')
      return { id, issueId:String(issue.id), number:issue.number, depends:[], zones:[], priority:0, extraChecks:[],
        humanOnly:true, humanKind:meta.kind, blocks:meta.blocks, requestedFor:meta.for ?? null,
        status:completed ? 'done' : 'blocked', sourceStatus:issue.state_reason ?? issue.state,
        history:state.history ?? [], checkpoint:state.checkpoint ?? null, revision:hashSnapshot(snapshotFromGitHubItem(issue)) }
    }
    if (Object.keys(meta).some(key => !['id', 'task_id', 'depends_on', 'files', 'exclusive_zones', 'required_checks', 'for'].includes(key))) throw Error('LEGACY_TASK_SCHEMA_REQUIRED')
    if (labels.includes('type:human') || !Array.isArray(meta.depends_on) || !Array.isArray(meta.files) ||
        !meta.files.every((p:any) => typeof p === 'string') ||
        (meta.exclusive_zones !== undefined && !validateZones(meta.exclusive_zones)) ||
        (meta.required_checks !== undefined && !validateStringList(meta.required_checks))) throw Error('INVALID_TASK_META')
    const states = labels.filter((s:string) => s.startsWith('status:'))
    const statusMap: Record<string,string> = {
      'status:ready':'ready', 'status:claimed':'working', 'status:in-review':'review',
      'status:blocked':'blocked', 'status:needs-fix':'rework', 'status:changes-requested':'rework',
      'status:returned':'rework', 'status:done':'done',
    }
    const status = closed ? (completed ? 'done' : 'blocked') : labels.includes('needs-human') ? 'human'
      : state.status ?? (states.length === 1 ? statusMap[states[0]] : null)
    if (!status || (status === 'done' && issue.state !== 'closed') || states.length > 1) throw Error('RECONCILE_STATUS')
    const owners = (issue.assignees ?? []).map((a:any) => a.login)
    const owner = state.owner ?? owners[0] ?? null
    if (owners.length > 1 || (owners.length && owner !== owners[0]) ||
        (status === 'working' && !owner) || (['ready','blocked','human'].includes(status) && owner)) throw Error('RECONCILE_OWNER')
    const recipient = meta.for ?? labels.find((s:string) => s.startsWith('for:'))?.slice(4)
    if (recipient && !Object.hasOwn(handles, recipient)) throw Error('RECONCILE_RECIPIENT')
    const priority = labels.find((s:string) => /^prio:[1-9]$/.test(s))
    const zones = meta.exclusive_zones ?? meta.files.filter((p:string) => /[*?]|^ext:/i.test(p))
    if (!validateZones(zones)) throw Error('INVALID_TASK_META')
    return {
      id, number: issue.number, issueId: String(issue.id), depends: meta.depends_on, zones,
      extraChecks: meta.required_checks ?? [],
      recipient: recipient ? handles[recipient] : null, priority: priority ? 10 - Number(priority.slice(5)) : 0, status, owner,
      pr: state.pr ?? null, sha: state.sha ?? null, checkpoint: state.checkpoint ?? null,
      history: state.history ?? [], sourceStatus: issue.state_reason ?? states[0] ?? issue.state,
      revision: hashSnapshot(snapshotFromGitHubItem(issue)), files: meta.files,
    }
  })
}
