import { canonicalJson, normalizeRepoPath, sha256Hex } from '../engine/canonical.ts'
export type LocalFixCandidate = {
  schemaVersion: string; projectId: string; sourceId: string; sourceRevision: string; baseSha: string; revisionId: string
  goal: string; scope: string[]; exclusions: string[]; action: 'apply_local_patch'; allowedPaths: string[]; requiredTests: string[]
  riskLevel: 'low' | 'medium' | 'high'; limits: { maxFiles: number; maxLines: number; maxCalls: number; timeoutSec: number }
  rollbackPlan: string; expiresAt: string; evidenceSummary: { reproduction: string; impact: string }
}
export function validateLocalFixCandidate(p: LocalFixCandidate): string[] {
  const errors: string[] = []
  for (const key of ['schemaVersion','projectId','sourceId','sourceRevision','baseSha','revisionId','goal','rollbackPlan','expiresAt'] as const)
    if (!p[key]?.trim()) errors.push(`${key} is required`)
  if (!p.scope.length) errors.push('scope must be explicit')
  if (!p.exclusions.length || p.exclusions.some(x => !x.trim())) errors.push('exclusions must be explicit')
  if (p.action !== 'apply_local_patch') errors.push('unsupported action')
  if (!p.allowedPaths.length) errors.push('allowedPaths must be non-empty')
  for (const value of p.allowedPaths) { try { const path = normalizeRepoPath(value); if (['.git','.github/workflows','package.json','triage.ts'].some(x => path === x || path.startsWith(x + '/') || x.startsWith(path + '/'))) errors.push('forbidden allowed path') } catch { errors.push('invalid allowed path') } }
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(p.baseSha)) errors.push('invalid baseSha')
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(p.expiresAt) || !Number.isFinite(Date.parse(p.expiresAt))) errors.push('invalid expiresAt')
  if (!['low','medium','high'].includes(p.riskLevel)) errors.push('invalid riskLevel')
  if (!p.requiredTests.length || p.requiredTests.some(x => typeof x !== 'string' || !x.trim())) errors.push('requiredTests must be non-empty')
  for (const key of ['maxFiles','maxLines','maxCalls','timeoutSec'] as const) if (!Number.isSafeInteger(p.limits?.[key]) || p.limits[key] <= 0) errors.push(`limits.${key} must be positive`)
  if (!p.evidenceSummary.reproduction.trim() || !p.evidenceSummary.impact.trim()) errors.push('reproduction and impact evidence are required')
  return errors
}
export function renderLocalFixCandidate(p: LocalFixCandidate): string {
  const errors = validateLocalFixCandidate(p); if (errors.length) throw new Error(errors.join('; '))
  return `# Локальное предложение исправления\n\n- Редакция: ${p.revisionId} · схема ${p.schemaVersion}\n- Проект/источник: ${p.projectId} / ${p.sourceId} (${p.sourceRevision})\n- Дайджест: ${sha256Hex(canonicalJson(p))}\n- База: ${p.baseSha}\n- Цель: ${p.goal}\n- Действие: ${p.action} · риск: ${p.riskLevel}\n- Срок: ${p.expiresAt}\n\n## Область\n${p.scope.map(x => `- ${x}`).join('\n')}\n\n## Исключения\n${p.exclusions.map(x => `- ${x}`).join('\n')}\n\n## Разрешённые пути\n${p.allowedPaths.map(x => `- ${x}`).join('\n')}\n\n## Обязательные тесты\n${p.requiredTests.map(x => `- ${x}`).join('\n')}\n\n## Лимиты\nФайлы: ${p.limits.maxFiles}; строки: ${p.limits.maxLines}; вызовы: ${p.limits.maxCalls}; секунд: ${p.limits.timeoutSec}.\n\n## Доказательства\nВоспроизведение: ${p.evidenceSummary.reproduction}\n\nВлияние: ${p.evidenceSummary.impact}\n\n## Откат\n${p.rollbackPlan}\n`
}
