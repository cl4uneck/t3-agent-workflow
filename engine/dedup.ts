// M2.2 · Дедупликация: точный повтор по sourceId автоматически сливается,
// разные sourceId сравниваются косинусом токенов (порог 0,75 по умолчанию) и
// даже при 100% совпадении только предлагают связь. Тексты разных закрытых
// проектов не сравниваются. Собственные типы, без внешних зависимостей.
export const DEFAULT_DEDUP_THRESHOLD = 0.75

export const DEFAULT_STOPWORDS: ReadonlySet<string> = new Set([
  // English
  'the','and','for','with','from','that','this','these','those','its','are','was','were','will','would',
  'not','you','your','can','could','has','have','had','but','all','any','per','via','use','using','used',
  'after','before','when','what','which','who','whom','into','over','under','about','also','than','then',
  'there','here','only','just','make','made','fix','issue','problem','bug','please','need','needs','want',
  // Russian
  'как','для','что','это','при','в','и','не','на','по','с','от','до','из','за','или','но','то','у','о',
  'об','же','бы','если','чтобы','также','еще','ещё','который','которая','которые','которое','можно',
  'нужно','будет','быть','есть','все','всё','всех','уже','только','пожалуйста','нужен','нужна','нужны',
])

/** Юникод-токены: латиница + кириллица + цифры, в нижнем регистре. */
export function normalizeTokens(text: string): string[] {
  return (text.toLocaleLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).filter(t => t.length > 1)
}

/** Токены с отбрасыванием стоп-слов (длина <= 1 отбрасывается в normalizeTokens). */
export function tokens(text: string, stopwords?: ReadonlySet<string>): string[] {
  const sw = stopwords ?? DEFAULT_STOPWORDS
  return normalizeTokens(text).filter(t => !sw.has(t))
}

export function cosineOfTerms(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0 || b.length === 0) return 0
  const fa = new Map<string, number>()
  for (const t of a) fa.set(t, (fa.get(t) ?? 0) + 1)
  const fb = new Map<string, number>()
  for (const t of b) fb.set(t, (fb.get(t) ?? 0) + 1)
  // Идентичные частотные векторы — ровно 1 без шума плавающей точки.
  if (fa.size === fb.size) {
    let identical = true
    for (const [t, c] of fa) {
      if (fb.get(t) !== c) {
        identical = false
        break
      }
    }
    if (identical) return 1
  }
  let dot = 0
  for (const [t, c] of fa) {
    const d = fb.get(t)
    if (d !== undefined) dot += c * d
  }
  let na = 0
  for (const c of fa.values()) na += c * c
  let nb = 0
  for (const c of fb.values()) nb += c * c
  const denom = Math.sqrt(na) * Math.sqrt(nb)
  if (denom === 0) return 0
  // Косинус по определению в [0, 1]; отсекаем выбросы округления.
  const similarity = dot / denom
  if (similarity >= 1) return 1
  return similarity <= 0 ? 0 : similarity
}

/** Косинусное сходство нормализованных `title + "\n" + body`. */
export function cosineOfText(titleA: string, bodyA: string, titleB: string, bodyB: string, stopwords?: ReadonlySet<string>): number {
  return cosineOfTerms(tokens(`${titleA}\n${bodyA}`, stopwords), tokens(`${titleB}\n${bodyB}`, stopwords))
}

export interface CardInput {
  sourceId: string
  projectId: string
  title: string
  body: string
}

export interface DedupOptions {
  threshold?: number
  stopwords?: ReadonlySet<string>
  /** закрытые проекты: тексты разных закрытых проектов не сравниваются */
  privateProjects?: ReadonlySet<string>
}

export type DedupRelation = 'exact_duplicate' | 'suggested_duplicate' | 'distinct' | 'isolated'

export interface DedupResult {
  relation: DedupRelation
  similarity: number
  autoMerged: boolean
}

/**
 * Точный повтор по одному sourceId → автоматическое слияние.
 * Разные sourceId → косинус; даже 1.0 только предлагает связь (autoMerged: false).
 * Разные закрытые проекты → изоляция, тексты не сравниваются.
 */
export function checkDuplicate(existing: CardInput, incoming: CardInput, options: DedupOptions = {}): DedupResult {
  const priv = options.privateProjects
  if (existing.projectId !== incoming.projectId && priv !== undefined && priv.size > 0 &&
      (priv.has(existing.projectId) || priv.has(incoming.projectId))) {
    return { relation: 'isolated', similarity: 0, autoMerged: false }
  }
  if (existing.sourceId === incoming.sourceId) {
    return { relation: 'exact_duplicate', similarity: 1, autoMerged: true }
  }
  const threshold = options.threshold ?? DEFAULT_DEDUP_THRESHOLD
  const similarity = cosineOfText(existing.title, existing.body, incoming.title, incoming.body, options.stopwords)
  if (similarity >= threshold) {
    return { relation: 'suggested_duplicate', similarity, autoMerged: false }
  }
  return { relation: 'distinct', similarity, autoMerged: false }
}

// --- Калибровка порога ---------------------------------------------------------

export interface LabeledPair {
  left: CardInput
  right: CardInput
  /** true = реальный дубль по разметке владельца */
  label: boolean
}

export interface CalibrationMetrics {
  threshold: number
  truePositives: number
  falsePositives: number
  trueNegatives: number
  falseNegatives: number
  precision: number
  recall: number
  f1: number
}

export function evaluateDedupThreshold(
  pairs: readonly LabeledPair[],
  threshold: number,
  options: DedupOptions = {},
): CalibrationMetrics {
  let tp = 0
  let fp = 0
  let tn = 0
  let fn = 0
  for (const p of pairs) {
    const r = checkDuplicate(p.left, p.right, { ...options, threshold })
    const predictedPositive = r.relation === 'suggested_duplicate' || r.relation === 'exact_duplicate'
    if (p.label) {
      if (predictedPositive) tp++
      else fn++
    } else {
      if (predictedPositive) fp++
      else tn++
    }
  }
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp)
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn)
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall)
  return { threshold, truePositives: tp, falsePositives: fp, trueNegatives: tn, falseNegatives: fn, precision, recall, f1 }
}

export interface CalibrationOptions extends DedupOptions {
  minThreshold?: number
  maxThreshold?: number
  step?: number
}

export interface CalibrationResult {
  bestThreshold: number
  train: CalibrationMetrics
  test: CalibrationMetrics
  sweep: Array<{ threshold: number; f1: number }>
}

/**
 * Калибровка на 20 обучающих парах, проверка на 10 тестовых.
 * При равенстве F1 выбирается порог, ближайший к 0,75 (гипотеза плана).
 */
export function calibrateThreshold(
  trainPairs: readonly LabeledPair[],
  testPairs: readonly LabeledPair[],
  options: CalibrationOptions = {},
): CalibrationResult {
  const min = options.minThreshold ?? 0
  const max = options.maxThreshold ?? 1
  const step = options.step ?? 0.05
  if (!Number.isFinite(step) || step <= 0 || step > 1) throw new Error(`step must be finite and in (0,1], got ${step}`)
  const sweep: Array<{ threshold: number; f1: number }> = []
  let bestThreshold = min
  let bestF1 = -1
  for (let i = 0, t = min; t <= max + 1e-9; i++, t = min + i * step) {
    const m = evaluateDedupThreshold(trainPairs, t, options)
    sweep.push({ threshold: t, f1: m.f1 })
    const closerToDefault = Math.abs(t - DEFAULT_DEDUP_THRESHOLD) < Math.abs(bestThreshold - DEFAULT_DEDUP_THRESHOLD)
    if (m.f1 > bestF1 || (m.f1 === bestF1 && closerToDefault)) {
      bestF1 = m.f1
      bestThreshold = t
    }
  }
  return {
    bestThreshold,
    train: evaluateDedupThreshold(trainPairs, bestThreshold, options),
    test: evaluateDedupThreshold(testPairs, bestThreshold, options),
    sweep,
  }
}
