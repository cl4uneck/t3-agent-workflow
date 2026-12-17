// M2.2 · Граф зависимостей: самоссылки, отсутствующие родители и циклы (DFS с точным
// путём цикла) блокируют запуск. Явное условие готовности на каждую зависимость.
// Для stacked_code локальная готовность предшественника НЕ разблокирует — требуется
// подтверждённое попадание mergedInBaseSha в текущую базу. Ноль преждевременных стартов.
export type ReadinessCondition = 'completed_note' | 'merged_in_base'

export interface DependencyEdge {
  dependencyId: string
  condition: ReadinessCondition
  /** для merged_in_base / stacked_code: SHA, который должен присутствовать в базе */
  mergedInBaseSha?: string
}

export type TaskKindTag = 'research_note' | 'local_fix' | 'stacked_code'

export interface DependencyTask {
  id: string
  kind?: TaskKindTag
  dependsOn?: DependencyEdge[]
}

export interface ReadinessState {
  /** локально готовые/завершённые задачи */
  completed: ReadonlySet<string>
  /** SHA, подтверждённые в текущей базе */
  baseShas: ReadonlySet<string>
}

export type BlockReasonKind =
  | 'self_reference'
  | 'missing_parent'
  | 'cycle'
  | 'not_completed'
  | 'not_merged_in_base'
  | 'missing_merged_sha'

export interface BlockingReason {
  dependencyId: string
  condition?: ReadinessCondition
  reason: BlockReasonKind
  detail?: string
}

export interface GraphError {
  kind: 'self_reference' | 'missing_parent' | 'cycle'
  taskId: string
  dependencyId?: string
  /** путь цикла, например ['A', 'B', 'A'] */
  cyclePath?: string[]
}

export interface DependencyResult {
  runnable: string[]
  blocked: Record<string, BlockingReason[]>
  errors: GraphError[]
}

const emptyEdges = (t: DependencyTask): DependencyEdge[] => t.dependsOn ?? []

/** Проверка графа: самоссылки, отсутствующие родители, циклы с точным путём. */
export function validateGraph(tasks: readonly DependencyTask[]): GraphError[] {
  const errors: GraphError[] = []
  const ids = new Set(tasks.map(t => t.id))
  const selfReported = new Set<string>()
  const missingReported = new Set<string>()

  for (const t of tasks) {
    for (const e of emptyEdges(t)) {
      if (e.dependencyId === t.id) {
        if (!selfReported.has(t.id)) {
          errors.push({ kind: 'self_reference', taskId: t.id, dependencyId: e.dependencyId })
          selfReported.add(t.id)
        }
      } else if (!ids.has(e.dependencyId)) {
        if (!missingReported.has(t.id)) {
          errors.push({ kind: 'missing_parent', taskId: t.id, dependencyId: e.dependencyId })
          missingReported.add(t.id)
        }
      }
    }
  }

  for (const cycle of detectCycles(tasks)) {
    errors.push({ kind: 'cycle', taskId: cycle[0], cyclePath: cycle })
  }
  return errors
}

/** Tarjan SCCs; each cyclic component is returned as a closed path. */
export function detectCycles(tasks: readonly DependencyTask[]): string[][] {
  const ids = new Set(tasks.map(t => t.id))
  const adj = new Map<string, string[]>()
  for (const t of tasks) {
    adj.set(
      t.id,
      emptyEdges(t)
        .filter(e => ids.has(e.dependencyId))
        .map(e => e.dependencyId),
    )
  }
  let index = 0
  const indices = new Map<string, number>()
  const low = new Map<string, number>()
  const stack: string[] = []
  const onStack = new Set<string>()
  const cycles: string[][] = []
  const visit = (node: string): void => {
    indices.set(node, index); low.set(node, index); index++
    stack.push(node)
    onStack.add(node)
    for (const dep of adj.get(node) ?? []) {
      if (!indices.has(dep)) { visit(dep); low.set(node, Math.min(low.get(node)!, low.get(dep)!)) }
      else if (onStack.has(dep)) low.set(node, Math.min(low.get(node)!, indices.get(dep)!))
    }
    if (low.get(node) !== indices.get(node)) return
    const component: string[] = []
    let member: string
    do { member = stack.pop()!; onStack.delete(member); component.push(member) } while (member !== node)
    const selfLoop = (adj.get(node) ?? []).includes(node)
    if (component.length > 1 || selfLoop) cycles.push([...component, component[0]])
  }
  for (const t of tasks) if (!indices.has(t.id)) { onStack.add(t.id); visit(t.id) }
  return cycles
}

/**
 * Разрешение зависимостей. Для stacked_code проверяется ТОЛЬКО попадание
 * mergedInBaseSha в базу; локальная готовность предшественника не разблокирует.
 */
export function resolveDependencies(tasks: readonly DependencyTask[], readiness: ReadinessState): DependencyResult {
  const errors = validateGraph(tasks)
  const ids = new Set(tasks.map(t => t.id))
  const inCycle = new Set<string>()
  for (const err of errors) {
    if (err.kind === 'cycle') for (const id of err.cyclePath ?? []) inCycle.add(id)
  }
  let changed = true
  while (changed) {
    changed = false
    for (const task of tasks) {
      if (!inCycle.has(task.id) && emptyEdges(task).some(edge => inCycle.has(edge.dependencyId))) {
        inCycle.add(task.id); changed = true
      }
    }
  }

  const runnable: string[] = []
  const blocked: Record<string, BlockingReason[]> = {}

  for (const t of tasks) {
    if (inCycle.has(t.id)) {
      const cyclePath = errors.find(e => e.kind === 'cycle' && (e.cyclePath ?? []).includes(t.id))?.cyclePath
      blocked[t.id] = [{
        dependencyId: t.id,
        condition: undefined,
        reason: emptyEdges(t).some(edge => edge.dependencyId === t.id)
          ? 'self_reference'
          : errors.some(e => e.kind === 'cycle' && (e.cyclePath ?? []).includes(t.id)) ? 'cycle' : 'not_completed',
        detail: cyclePath !== undefined ? cyclePath.join(' -> ') : undefined,
      }]
      continue
    }
    const reasons: BlockingReason[] = []
    for (const e of emptyEdges(t)) {
      if (e.dependencyId === t.id) {
        reasons.push({ dependencyId: e.dependencyId, condition: e.condition, reason: 'self_reference' })
        continue
      }
      if (t.kind === 'stacked_code') {
        // Локальная готовность предшественника НЕ разблокирует стековую работу.
        // Отсутствие mergedInBaseSha — более сильный блокер, чем неизвестный родитель.
        if (!e.mergedInBaseSha) {
          reasons.push({
            dependencyId: e.dependencyId,
            condition: e.condition,
            reason: 'missing_merged_sha',
            detail: 'stacked_code требует mergedInBaseSha на ребре зависимости',
          })
        } else if (!ids.has(e.dependencyId)) {
          reasons.push({ dependencyId: e.dependencyId, condition: e.condition, reason: 'missing_parent' })
        } else if (!readiness.baseShas.has(e.mergedInBaseSha)) {
          reasons.push({
            dependencyId: e.dependencyId,
            condition: e.condition,
            reason: 'not_merged_in_base',
            detail: `предшественник готов локально, но ${e.mergedInBaseSha} не в текущей базе`,
          })
        }
        continue
      }
      if (!ids.has(e.dependencyId)) {
        reasons.push({ dependencyId: e.dependencyId, condition: e.condition, reason: 'missing_parent' })
        continue
      }
      if (e.condition === 'completed_note') {
        if (!readiness.completed.has(e.dependencyId)) {
          reasons.push({ dependencyId: e.dependencyId, condition: e.condition, reason: 'not_completed' })
        }
      } else {
        if (!e.mergedInBaseSha || !readiness.baseShas.has(e.mergedInBaseSha)) {
          reasons.push({
            dependencyId: e.dependencyId,
            condition: e.condition,
            reason: !e.mergedInBaseSha ? 'missing_merged_sha' : 'not_merged_in_base',
          })
        }
      }
    }
    if (reasons.length > 0) blocked[t.id] = reasons
    else runnable.push(t.id)
  }
  return { runnable, blocked, errors }
}
