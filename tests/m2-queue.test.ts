// M2 · Проверка надёжности очереди по разделу 5 PLAN.md:
// входы, качество (дедупликация, оценка), граф и конфликт, сеть и модели (бюджет).
import test from 'node:test'
import assert from 'node:assert/strict'
import {
  githubSourceId,
  manualSourceId,
  isPullRequest,
  snapshotFromGitHubItem,
  hashSnapshot,
  ingestSnapshot,
  ingestManualCard,
  parseNextLink,
  GitHubReadOnlyIngestor,
  IngestionError,
} from '../engine/ingestion.ts'
import type {
  GitHubIssueItem,
  HttpHeaders,
  PageSink,
  PageMeta,
  IngestorState,
  IssueRecord,
  FetchFn,
  ManualCardInput,
} from '../engine/ingestion.ts'
import { checkDuplicate, cosineOfText, evaluateDedupThreshold, calibrateThreshold, DEFAULT_DEDUP_THRESHOLD } from '../engine/dedup.ts'
import type { CardInput, LabeledPair } from '../engine/dedup.ts'
import { scorePriority, compareScores, compareTopKRanking, PriorityValidationError } from '../engine/scoring.ts'
import type { PriorityInput, ScoredCard } from '../engine/scoring.ts'
import { validateGraph, resolveDependencies } from '../engine/dependencies.ts'
import type { DependencyTask, ReadinessState } from '../engine/dependencies.ts'
import { routeIssue, listDeferredForReview, RoutingPolicyError } from '../engine/routing.ts'
import type { RoutingConfig, RouteInput } from '../engine/routing.ts'
import { BudgetLedger } from '../engine/budget.ts'
import type { ModelProfile, ReserveResult } from '../engine/budget.ts'

// --- Утилиты -----------------------------------------------------------------

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function shuffle<T>(arr: T[], rng: () => number): void {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1))
    const tmp = arr[i]
    arr[i] = arr[j]
    arr[j] = tmp
  }
}

const SRC = { host: 'api.github.com', repoPath: 'acme/app', repoId: 'repo-42' }

const readinessState = (completed: readonly string[], baseShas: readonly string[]): ReadinessState => ({
  completed: new Set(completed),
  baseShas: new Set(baseShas),
})

/** Память-приёмник: дурабельная запись страниц в Map. */
class MemorySink implements PageSink {
  readonly store = new Map<string, IssueRecord>()

  getExisting(sourceId: string): IssueRecord | undefined {
    return this.store.get(sourceId)
  }

  async persistPage(meta: PageMeta): Promise<void> {
    for (const rec of meta.records) this.store.set(rec.sourceId, rec)
  }

  async persistState(_state: IngestorState): Promise<void> {}
}

/** Приёмник с модельным сбоем "посреди страницы" (падает ОДИН раз на заданной странице). */
class CrashSink implements PageSink {
  readonly store = new Map<string, IssueRecord>()
  saved: IngestorState | null = null
  private failOncePage: number | null

  constructor(failOncePage: number | null = null) {
    this.failOncePage = failOncePage
  }

  getExisting(sourceId: string): IssueRecord | undefined {
    return this.store.get(sourceId)
  }

  async persistPage(meta: PageMeta): Promise<void> {
    if (this.failOncePage !== null && meta.page === this.failOncePage) {
      this.failOncePage = null
      throw new Error('simulated crash mid-page: page not durably persisted')
    }
    for (const rec of meta.records) this.store.set(rec.sourceId, rec)
  }

  async persistState(state: IngestorState): Promise<void> {
    this.saved = structuredClone(state)
  }
}

function reserveOk(r: ReserveResult): { reservationId: string } {
  assert.equal(r.ok, true)
  return r as { reservationId: string }
}

// --- Входы: идентичность, ревизии, повторы ------------------------------------

test('Входы: 100 issues + 1000 перемешанных дублей + PR → ровно 100 идентичностей, актуальные версии', () => {
  const t0 = Date.UTC(2026, 11, 1)
  const iso = (ms: number) => new Date(ms).toISOString()
  const mk = (id: number, title: string, body: string, state: string, updatedAtMs: number, pr = false): GitHubIssueItem => ({
    id,
    number: id,
    title,
    body,
    state,
    labels: pr ? [] : ['bug'],
    user: { login: 'owner' },
    html_url: `https://github.com/acme/app/issues/${id}`,
    updated_at: iso(updatedAtMs),
    pull_request: pr ? {} : undefined,
  })

  type Entry = { id: number; expectedRevision: number; states: GitHubIssueItem[] }
  const entries: Entry[] = []
  for (let i = 1; i <= 96; i++) {
    entries.push({ id: i, expectedRevision: 1, states: [mk(i, `Issue ${i} title`, `Body for issue ${i}`, 'open', t0 + i)] })
  }
  entries.push({ // 97: редактирование
    id: 97,
    expectedRevision: 2,
    states: [mk(97, 'Fix import', 'old body', 'open', t0 + 950), mk(97, 'Fix import', 'edited body', 'open', t0 + 960)],
  })
  entries.push({ // 98: закрытие
    id: 98,
    expectedRevision: 2,
    states: [mk(98, 'Close me', 'body', 'open', t0 + 970), mk(98, 'Close me', 'body', 'closed', t0 + 975)],
  })
  entries.push({ // 99: повторное открытие
    id: 99,
    expectedRevision: 3,
    states: [
      mk(99, 'Reopen cycle', 'body', 'open', t0 + 980),
      mk(99, 'Reopen cycle', 'body', 'closed', t0 + 985),
      mk(99, 'Reopen cycle', 'body', 'open', t0 + 990),
    ],
  })
  entries.push({ // 100: A → B → A возврат к прежнему тексту
    id: 100,
    expectedRevision: 3,
    states: [
      mk(100, 'Import CSV loses first row', 'bodyA', 'open', t0 + 995),
      mk(100, 'Import CSV drops rows', 'bodyB', 'open', t0 + 997),
      mk(100, 'Import CSV loses first row', 'bodyA', 'open', t0 + 1000),
    ],
  })
  assert.equal(entries.length, 100)

  const latestBy = new Map<number, GitHubIssueItem>()
  for (const e of entries) latestBy.set(e.id, e.states[e.states.length - 1])

  const reconcile = (deliveries: GitHubIssueItem[]): { store: Map<string, IssueRecord>; prCount: number } => {
    const store = new Map<string, IssueRecord>()
    let prCount = 0
    const NOW = '2026-12-15T00:00:00.000Z'
    for (const item of deliveries) {
      if (isPullRequest(item)) {
        prCount++
        continue
      }
      const sourceId = githubSourceId(SRC.host, SRC.repoId, String(item.id))
      const existing = store.get(sourceId)
      const outcome = ingestSnapshot(existing, snapshotFromGitHubItem(item), {
        sourceId,
        kind: 'github',
        host: SRC.host,
        repoId: SRC.repoId,
        issueId: String(item.id),
        now: NOW,
      })
      store.set(sourceId, outcome.record)
    }
    return { store, prCount }
  }

  const buildDeliveries = (seed: number): GitHubIssueItem[] => {
    const rng = mulberry32(seed)
    const initial: GitHubIssueItem[] = entries.map(e => e.states[0])
    const extra: GitHubIssueItem[] = []
    for (const e of entries) for (let v = 1; v < e.states.length; v++) extra.push(e.states[v])
    // гарантированные запоздалые дубли первых версий специальных issues (97–100)
    const forcedStale = [mk(97, 'Fix import', 'old body', 'open', t0 + 950), mk(98, 'Close me', 'body', 'open', t0 + 970), mk(99, 'Reopen cycle', 'body', 'open', t0 + 980), mk(100, 'Import CSV loses first row', 'bodyA', 'open', t0 + 995)]
    const dupPool: GitHubIssueItem[] = []
    for (const e of entries) for (const s of e.states) dupPool.push(s)
    const randDups: GitHubIssueItem[] = []
    for (let i = 0; i < 992; i++) randDups.push(dupPool[Math.floor(rng() * dupPool.length)])
    const prs: GitHubIssueItem[] = []
    for (let i = 0; i < 37; i++) prs.push(mk(20000 + i, `PR ${i}`, 'pr body', 'open', t0 + i, true))
    const mixed = [...forcedStale, ...randDups, ...prs]
    shuffle(mixed, rng)
    return [...initial, ...extra, ...mixed]
  }

  const assertStore = (result: { store: Map<string, IssueRecord>; prCount: number }): void => {
    assert.equal(result.prCount, 37) // PR среди issues считаются отдельно
    assert.equal(result.store.size, 100) // ровно 100 идентичностей
    for (const e of entries) {
      const sourceId = githubSourceId(SRC.host, SRC.repoId, String(e.id))
      const rec = result.store.get(sourceId)
      assert.ok(rec !== undefined, `issue ${e.id} присутствует`)
      const latest = latestBy.get(e.id) as GitHubIssueItem
      assert.equal(rec.snapshotHash, hashSnapshot(snapshotFromGitHubItem(latest)), `issue ${e.id} хеш снимка`)
      assert.deepEqual(rec.snapshot, snapshotFromGitHubItem(latest), `issue ${e.id} актуальный снимок`)
      assert.equal(rec.revision, e.expectedRevision, `issue ${e.id} монотонная ревизия`)
      assert.equal(rec.kind, 'github')
    }
    // запоздалые события не перезаписывают новое состояние
    const flagged = new Set([...result.store.values()].filter(r => r.needsRefetch).map(r => r.issueId))
    assert.deepEqual(flagged, new Set(['97', '98', '99', '100']))
    for (const id of flagged) {
      const rec = result.store.get(githubSourceId(SRC.host, SRC.repoId, id)) as IssueRecord
      const latest = latestBy.get(Number(id)) as GitHubIssueItem
      assert.equal(rec.snapshotHash, hashSnapshot(snapshotFromGitHubItem(latest)), `issue ${id} не регрессировал`)
    }
    // нет ни одной PR-идентичности
    for (let i = 0; i < 37; i++) {
      assert.equal(result.store.has(githubSourceId(SRC.host, SRC.repoId, String(20000 + i))), false)
    }
  }

  for (const seed of [1, 2, 3]) {
    const deliveries = buildDeliveries(seed)
    assert.equal(deliveries.length, 100 + 6 + 4 + 992 + 37)
    assertStore(reconcile(deliveries))
  }

  // повтор импорта не меняет итог
  const d1 = buildDeliveries(1)
  const a = reconcile(d1)
  const b = reconcile(d1)
  assert.deepEqual([...a.store.entries()], [...b.store.entries()])
})

test('Ручные карточки: стабильный sourceId и защита от повтора и запоздания', () => {
  const uuid = '11111111-2222-3333-4444-555555555555'
  assert.equal(manualSourceId(uuid), `manual:${uuid}`)
  assert.equal(manualSourceId(uuid), manualSourceId(uuid))
  const snap: ManualCardInput = { title: 'Manual task', body: 'Contents', state: 'open', labels: ['ops'], author: 'owner', url: 'local://card/1', updatedAt: '2026-12-10T00:00:00.000Z' }
  const first = ingestManualCard(undefined, snap, { uuid, now: '2026-12-10T08:00:00.000Z' })
  assert.equal(first.record.sourceId, `manual:${uuid}`)
  assert.equal(first.record.revision, 1)
  const replay = ingestManualCard(first.record, snap, { uuid, now: '2026-12-10T09:00:00.000Z' })
  assert.equal(replay.record.revision, 1) // идентичный снимок — без новой ревизии
  const later = ingestManualCard(first.record, { ...snap, updatedAt: '2026-12-10T10:00:00Z' }, { uuid, now: '2026-12-10T11:00:00Z' })
  assert.deepEqual([later.record.revision, later.changed, later.record.needsRefetch], [1, false, false])
  const v2 = ingestManualCard(replay.record, { ...snap, title: 'Manual task v2', updatedAt: '2026-12-11T00:00:00.000Z' }, { uuid, now: '2026-12-11T08:00:00.000Z' })
  assert.equal(v2.record.revision, 2)
  const stale = ingestManualCard(v2.record, { ...snap, title: 'stale', updatedAt: '2026-12-09T00:00:00.000Z' }, { uuid, now: '2026-12-11T09:00:00.000Z' })
  assert.equal(stale.staleEvent, true)
  assert.equal(stale.record.revision, 2) // запоздалое событие не перезаписывает
  assert.equal(stale.record.needsRefetch, true)
  assert.equal(stale.record.snapshot.title, 'Manual task v2')
})

// --- Входы: курсор и сеть ------------------------------------------------------

test('Пагинация: сбой на странице не двигает курсор, повтор без пропусков', async () => {
  const t0 = Date.UTC(2026, 11, 1)
  const iso = (ms: number) => new Date(ms).toISOString()
  const mk = (id: number): GitHubIssueItem => ({
    id,
    number: id,
    title: `I ${id}`,
    body: `b ${id}`,
    state: 'open',
    labels: [],
    user: { login: 'owner' },
    html_url: `https://github.com/acme/app/issues/${id}`,
    updated_at: iso(t0 + id),
  })
  const pages = [[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], [11, 12, 13, 14, 15, 16, 17, 18, 19, 20], [21, 22, 23, 24, 25]].map(page => page.map(mk))
  const requests: string[] = []
  // Фейковый GitHub: страница берётся из параметра page, а rel="next" указывает ровно
  // следующую страницу (параметр подменяется, а не дублируется, как у настоящего API).
  const fetchFn: FetchFn = async (url, _init) => {
    requests.push(url)
    const current = new URL(url)
    const p = Number(current.searchParams.get('page') ?? '1')
    const idx = p - 1
    const last = idx >= pages.length - 1
    let link = ''
    if (!last) {
      const next = new URL(current.toString())
      next.searchParams.set('page', String(p + 1))
      link = `<${next.toString()}>; rel="next"`
    }
    return {
      status: 200,
      headers: { link, etag: `"etag-${p}"` },
      body: pages[idx] ?? [],
    }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async () => {} })
  const state: IngestorState = { cursor: ingestor.initialCursor(), etags: {} }
  const sink = new CrashSink(2) // падение при сохранении страницы 2
  const error = await ingestor.sync(state, sink).then(() => null, (e: unknown) => e) as unknown as IngestionError
  assert.ok(error instanceof IngestionError)
  assert.equal(error.kind, 'persistence')
  assert.match(error.message, /persist/i)
  // курсор НЕ продвинулся мимо неуспешной страницы
  assert.equal(state.cursor.page, 2)
  assert.match(state.cursor.nextUrl ?? '', /page=2/)
  assert.equal(sink.store.size, 10) // дурабельно сохранена только страница 1

  // повтор после сбоя: ноль пропусков
  const summary = await ingestor.sync(state, sink)
  assert.equal(summary.completed, true)
  assert.equal(summary.pagesFetched, 2) // дочитываются только страницы 2 и 3
  assert.equal(sink.store.size, 25)
  for (let id = 1; id <= 25; id++) {
    assert.ok(sink.store.has(githubSourceId(SRC.host, SRC.repoId, String(id))), `элемент ${id} не потерян`)
  }
  for (const rec of sink.store.values()) assert.equal(rec.revision, 1)
  assert.equal(state.cursor.completed, true)
  // страница 2 запрошена повторно после сбоя, но элементы не задвоились
  const page2Fetches = requests.filter(u => u.includes('page=2')).length
  assert.equal(page2Fetches, 2)
  assert.equal(new Set([...sink.store.values()].map(r => r.sourceId)).size, 25)
})

test('Сеть: 304 Not Modified через ETag', async () => {
  const url = `https://api.github.com/repos/${SRC.repoPath}/issues?state=all&per_page=100`
  let calls = 0
  const seenHeaders: HttpHeaders[] = []
  const fetchFn: FetchFn = async (u, init) => {
    assert.equal(u, url)
    calls++
    seenHeaders.push(init.headers)
    return { status: 304, headers: {}, body: null }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async () => {} })
  const state: IngestorState = { cursor: ingestor.initialCursor(), etags: { [url]: '"v1"' } }
  const summary = await ingestor.sync(state, new MemorySink())
  assert.equal(summary.notModifiedPages, 1)
  assert.equal(summary.importedRecords, 0)
  assert.equal(summary.completed, true)
  assert.equal(state.cursor.completed, true)
  assert.equal(seenHeaders[0]['if-none-match'], '"v1"')
  const before = calls
  await ingestor.sync(state, new MemorySink())
  assert.equal(calls, before) // завершённый курсор не делает новых запросов
})

test('Сеть: 429 с Retry-After — задержка соблюдается, чтение проходит', async () => {
  const sleeps: number[] = []
  let calls = 0
  const fetchFn: FetchFn = async () => {
    calls++
    if (calls < 3) return { status: 429, headers: { 'retry-after': '2' }, body: null }
    return {
      status: 200,
      headers: { etag: '"e1"', link: '' },
      body: [{ id: 1, title: 't', body: 'b', state: 'open', labels: [], user: { login: 'o' }, html_url: 'u', updated_at: '2026-12-01T00:00:00.000Z' }],
    }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async ms => { sleeps.push(ms) }, maxAttempts: 3 })
  const state: IngestorState = { cursor: ingestor.initialCursor(), etags: {} }
  const summary = await ingestor.sync(state, new MemorySink())
  assert.equal(summary.importedRecords, 1)
  assert.equal(calls, 3)
  assert.deepEqual(sleeps, [2000, 2000]) // Retry-After по 2 секунды
  assert.equal(state.cursor.completed, true)
  const page1Url = `https://api.github.com/repos/${SRC.repoPath}/issues?state=all&per_page=100`
  assert.equal(state.etags[page1Url], '"e1"')
})

test('Сеть: 403 rate-limit — повтор с Retry-After, затем успех', async () => {
  const sleeps: number[] = []
  let calls = 0
  const fetchFn: FetchFn = async () => {
    calls++
    if (calls < 3) return { status: 403, headers: { 'x-ratelimit-remaining': '0', 'retry-after': '5' }, body: null }
    return { status: 200, headers: { etag: '"e"', link: '' }, body: [] }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async ms => { sleeps.push(ms) }, maxAttempts: 3 })
  const summary = await ingestor.sync({ cursor: ingestor.initialCursor(), etags: {} }, new MemorySink())
  assert.equal(summary.completed, true)
  assert.equal(calls, 3)
  assert.deepEqual(sleeps, [5000, 5000])
})

test('Сеть: обрыв — чистая ошибка после максимума попыток, курсор цел', async () => {
  let calls = 0
  const sleeps: number[] = []
  const fetchFn: FetchFn = async () => { calls++; throw new Error('ECONNRESET') }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async ms => { sleeps.push(ms) }, maxAttempts: 3, backoffBaseMs: 100 })
  const state: IngestorState = { cursor: ingestor.initialCursor(), etags: {} }
  const error = await ingestor.sync(state, new MemorySink()).then(() => null, (e: unknown) => e) as unknown as IngestionError
  assert.ok(error instanceof IngestionError)
  assert.equal(error.kind, 'network')
  assert.equal(calls, 3) // максимум попыток
  assert.deepEqual(sleeps, [100, 200]) // экспоненциальная задержка
  assert.deepEqual(state.cursor, ingestor.initialCursor()) // курсор не повреждён
})

test('Сеть: ошибка авторизации падает сразу, без повторов', async () => {
  let calls = 0
  const fetchFn: FetchFn = async (_url, init) => {
    calls++
    assert.equal(init.headers.authorization, 'Bearer sekret')
    return { status: 401, headers: {}, body: null }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, token: 'sekret', fetchFn, sleepFn: async () => {}, maxAttempts: 3 })
  const error = await ingestor.sync({ cursor: ingestor.initialCursor(), etags: {} }, new MemorySink()).then(() => null, (e: unknown) => e) as unknown as IngestionError
  assert.ok(error instanceof IngestionError)
  assert.equal(error.kind, 'auth')
  assert.equal(calls, 1)
})

test('Сеть: устойчивый 403 rate-limit исчерпывает попытки и падает чисто', async () => {
  let calls = 0
  const fetchFn: FetchFn = async () => { calls++; return { status: 403, headers: { 'x-ratelimit-remaining': '0', 'retry-after': '30' }, body: null } }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async () => {}, maxAttempts: 3 })
  const error = await ingestor.sync({ cursor: ingestor.initialCursor(), etags: {} }, new MemorySink()).then(() => null, (e: unknown) => e) as unknown as IngestionError
  assert.ok(error instanceof IngestionError)
  assert.equal(error.kind, 'rate_limit')
  assert.equal(calls, 3)
})

test('Пагинация: Link rel="next" разбирается', () => {
  const link = '<https://api.github.com/repositories/42/issues?page=2>; rel="next", <https://api.github.com/repositories/42/issues?page=35>; rel="last"'
  assert.equal(parseNextLink(link), 'https://api.github.com/repositories/42/issues?page=2')
  assert.equal(parseNextLink('<https://x>; rel="prev"'), null)
  assert.equal(parseNextLink(undefined), null)
  assert.equal(parseNextLink(''), null)
})

test('Пагинация: повторяющийся rel="next" не зацикливает sync', async () => {
  const page1 = `https://api.github.com/repos/${SRC.repoPath}/issues?state=all&per_page=100`
  let calls = 0
  const fetchFn: FetchFn = async () => {
    calls++
    // сервер указывает на уже прочитанную страницу — петля без продвижения курсора
    return { status: 200, headers: { link: `<${page1}>; rel="next"`, etag: '"e1"' }, body: [] }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async () => {} })
  const state: IngestorState = { cursor: ingestor.initialCursor(), etags: {} }
  const error = await ingestor.sync(state, new MemorySink()).then(() => null, (e: unknown) => e) as unknown as IngestionError
  assert.ok(error instanceof IngestionError)
  assert.equal(error.kind, 'http')
  assert.match(error.message, /pagination/i)
  assert.equal(calls, 1) // второй запрос не выполняется — петля обнаружена до сети
  assert.equal(state.cursor.page, 2) // курсор стоит на уже сохранённой странице 1
  assert.equal(state.cursor.nextUrl, page1)
  assert.equal(state.cursor.completed, false)
})

test('Пагинация: бесконечный rel="next" ограничен maxPages', async () => {
  let calls = 0
  const fetchFn: FetchFn = async url => {
    calls++
    const next = new URL(url)
    next.searchParams.set('page', String(Number(next.searchParams.get('page') ?? '1') + 1))
    return { status: 200, headers: { link: `<${next.toString()}>; rel="next"` }, body: [] }
  }
  const ingestor = new GitHubReadOnlyIngestor({ source: SRC, fetchFn, sleepFn: async () => {}, maxPages: 5 })
  const error = await ingestor.sync({ cursor: ingestor.initialCursor(), etags: {} }, new MemorySink())
    .then(() => null, (e: unknown) => e) as unknown as IngestionError
  assert.ok(error instanceof IngestionError)
  assert.equal(error.kind, 'http')
  assert.match(error.message, /maxPages/)
  assert.equal(calls, 5) // ровно maxPages запросов, дальше — громкая ошибка
})


// --- Дедупликация ---------------------------------------------------------------

test('Дедупликация: точный sourceId сливается, косинус даже 1.0 только предлагает', () => {
  const a: CardInput = { sourceId: 'github:h:r:1', projectId: 'p', title: 'Import CSV loses first row', body: 'First line disappears when importing csv' }
  const b: CardInput = { sourceId: 'github:h:r:2', projectId: 'p', title: 'Import CSV loses first row', body: 'First line disappears when importing csv' }
  const exact = checkDuplicate(a, a)
  assert.equal(exact.relation, 'exact_duplicate')
  assert.equal(exact.autoMerged, true)
  assert.equal(exact.similarity, 1)

  const full = checkDuplicate(a, b)
  assert.equal(full.similarity, 1) // 100% совпадение текста
  assert.equal(full.relation, 'suggested_duplicate') // НЕ автослияние
  assert.equal(full.autoMerged, false)

  const unrelated: CardInput = { sourceId: 'github:h:r:9', projectId: 'p', title: 'Database backup cron fails', body: 'Nightly job exits with permission denied during import' }
  const low = checkDuplicate(a, unrelated)
  assert.equal(low.relation, 'distinct')
  assert.ok(low.similarity > 0) // одно случайно общее слово
  assert.ok(low.similarity < DEFAULT_DEDUP_THRESHOLD)

  // порог настраивается: снижение порога подхватывает слабое совпадение
  assert.equal(checkDuplicate(a, b, { threshold: 0.99 }).relation, 'suggested_duplicate')
  assert.equal(checkDuplicate(a, unrelated, { threshold: 0.01 }).relation, 'suggested_duplicate')
  // карточки без общих токенов остаются разными при любом положительном пороге
  const disjoint: CardInput = { sourceId: 'github:h:r:10', projectId: 'p', title: 'Colors of the sidebar', body: 'Theme palette looks off' }
  assert.equal(checkDuplicate(a, disjoint, { threshold: 0.01 }).relation, 'distinct')
  assert.equal(checkDuplicate(a, disjoint, { threshold: 0.01 }).similarity, 0)
  // юникод-токены кириллицы
  const ruA: CardInput = { sourceId: 's:1', projectId: 'p', title: 'Импорт CSV теряет первую строку', body: 'Первая строка пропадает при импорте' }
  const ruB: CardInput = { sourceId: 's:2', projectId: 'p', title: 'Импорт CSV теряет первую строку', body: 'Первая строка пропадает при импорте' }
  assert.equal(cosineOfText(ruA.title, ruA.body, ruB.title, ruB.body), 1)
})

test('Дедупликация: тексты разных закрытых проектов не сравниваются', () => {
  const a: CardInput = { sourceId: 'manual:111', projectId: 'project-alpha', title: 'Same secret wording', body: 'identical body' }
  const b: CardInput = { sourceId: 'manual:222', projectId: 'project-beta', title: 'Same secret wording', body: 'identical body' }
  const isolated = checkDuplicate(a, b, { privateProjects: new Set(['project-alpha', 'project-beta']) })
  assert.equal(isolated.relation, 'isolated')
  assert.equal(isolated.similarity, 0)
  assert.equal(isolated.autoMerged, false)
  // проекты без пометки «закрытый» сравниваются обычным образом
  const open = checkDuplicate(a, b)
  assert.equal(open.relation, 'suggested_duplicate')
  assert.equal(open.similarity, 1)
})

test('Дедупликация: калибровка 30 пар (20 обучение / 10 проверка)', () => {
  const dup = (i: number): LabeledPair => ({
    left: { sourceId: `dupa-${i}`, projectId: 'pk', title: 'Login button not working in Safari', body: `Reproduced in version 3.${i}.0 on macOS` },
    right: { sourceId: `dupb-${i}`, projectId: 'pk', title: 'Login button not working in Safari', body: `Reproduced in version 3.${i}.0 on macOS` },
    label: true,
  })
  const nonDup = (i: number): LabeledPair => ({
    left: { sourceId: `na-${i}`, projectId: 'pk', title: `Feature request widget ${i}`, body: 'Add dark mode toggle' },
    right: { sourceId: `nb-${i}`, projectId: 'pk', title: `Crash on upload ${i}`, body: 'PDF import fails with out of memory' },
    label: false,
  })
  const train: LabeledPair[] = [...Array.from({ length: 10 }, (_, i) => dup(i)), ...Array.from({ length: 10 }, (_, i) => nonDup(i))]
  const testPairs: LabeledPair[] = [...Array.from({ length: 5 }, (_, i) => dup(30 + i)), ...Array.from({ length: 5 }, (_, i) => nonDup(30 + i))]
  assert.equal(train.length, 20)
  assert.equal(testPairs.length, 10)

  const result = calibrateThreshold(train, testPairs)
  assert.equal(result.bestThreshold, DEFAULT_DEDUP_THRESHOLD) // при равенстве F1 ближе к 0,75
  assert.equal(result.train.f1, 1)
  assert.equal(result.train.falsePositives, 0)
  assert.equal(result.train.falseNegatives, 0)
  assert.equal(result.test.precision, 1)
  assert.equal(result.test.recall, 1)
  assert.equal(result.test.f1, 1)
  assert.equal(result.test.falsePositives, 0)
  assert.equal(result.test.falseNegatives, 0)

  const m = evaluateDedupThreshold(train, DEFAULT_DEDUP_THRESHOLD)
  assert.equal(m.truePositives, 10)
  assert.equal(m.trueNegatives, 10)
  assert.equal(m.precision, 1)
  assert.equal(m.recall, 1)
})

// --- Оценка ----------------------------------------------------------------------

test('Оценка: точная формула и needs_data вместо подстановки нуля', () => {
  const full: PriorityInput = {
    sourceId: 'github:h:r:1',
    createdAt: '2026-12-01T00:00:00.000Z',
    impact: { value: 3, evidence: 'data loss on import' },
    urgency: { value: 2, evidence: 'blocks weekly release' },
    confidence: { value: 2, evidence: 'reproduced twice' },
    effort: { value: 1, evidence: 'single UTF-8 fix in reader' },
  }
  const out = scorePriority(full)
  assert.equal(out.status, 'scored')
  if (out.status === 'scored') {
    assert.equal(out.score, 14) // 3*3 + 2*2 + 2 - 1
    assert.equal(out.formula, '3*impact + 2*urgency + confidence - effort')
    assert.deepEqual(out.breakdown, { impact: 3, urgency: 2, confidence: 2, effort: 1 })
  }
  const missing = scorePriority({ sourceId: 's', createdAt: '2026-12-01T00:00:00.000Z', impact: { value: 2, evidence: 'e' }, urgency: { value: 1, evidence: 'e' }, confidence: { value: 1, evidence: 'e' } })
  assert.equal(missing.status, 'needs_data')
  if (missing.status === 'needs_data') {
    assert.deepEqual(missing.missing, ['effort'])
    assert.equal(missing.score, null) // 0 не подставляется
  }
  const twoMissing = scorePriority({ sourceId: 's', createdAt: '2026-12-01T00:00:00.000Z', impact: { value: 1, evidence: 'e' } })
  assert.equal(twoMissing.status, 'needs_data')
  if (twoMissing.status === 'needs_data') assert.deepEqual(twoMissing.missing, ['urgency', 'confidence', 'effort'])
})

test('Оценка: вне диапазона, нецелое и пустое основание отклоняются', () => {
  const base: PriorityInput = {
    sourceId: 's',
    createdAt: '2026-12-01T00:00:00.000Z',
    impact: { value: 3, evidence: 'e' },
    urgency: { value: 2, evidence: 'e' },
    confidence: { value: 2, evidence: 'e' },
    effort: { value: 1, evidence: 'e' },
  }
  const cases: Array<[Partial<PriorityInput>, string]> = [
    [{ impact: { value: 4, evidence: 'e' } }, 'impact: value 4 out of range'],
    [{ effort: { value: -1, evidence: 'e' } }, 'effort: value -1 out of range'],
    [{ urgency: { value: 1.5, evidence: 'e' } }, 'urgency: value 1.5 is not an integer'],
    [{ confidence: { value: 2, evidence: '   ' } }, 'evidence is required'],
    [{ impact: { value: 3, evidence: '' } }, 'impact: evidence is required'],
  ]
  for (const [patch, needle] of cases) {
    assert.throws(() => scorePriority({ ...base, ...patch }), (e: unknown) => e instanceof PriorityValidationError && String(e.message).includes(needle))
  }
})

test('Оценка: равенство — выше балл, затем старше createdAt, затем меньше ID', () => {
  const cards: ScoredCard[] = [
    { sourceId: 'b', createdAt: '2026-12-02T00:00:00.000Z', score: 10 },
    { sourceId: 'a', createdAt: '2026-12-02T00:00:00.000Z', score: 10 },
    { sourceId: 'c', createdAt: '2026-12-01T00:00:00.000Z', score: 10 },
    { sourceId: 'd', createdAt: '2026-12-01T00:00:00.000Z', score: 12 },
    { sourceId: 'e', createdAt: '2026-12-05T00:00:00.000Z', score: 12 },
  ]
  const sorted = [...cards].sort(compareScores).map(c => c.sourceId)
  assert.deepEqual(sorted, ['d', 'e', 'c', 'a', 'b'])
})

test('Оценка: первая пятёрка из 20 карточек против выбора владельца', () => {
  const cards: ScoredCard[] = []
  for (let i = 0; i < 20; i++) {
    cards.push({
      sourceId: `card-${String(i).padStart(2, '0')}`,
      createdAt: `2026-12-${String((i % 28) + 1).padStart(2, '0')}T00:00:00.000Z`,
      score: 20 - (i % 7),
    })
  }
  const predicted = [...cards].sort(compareScores).map(c => c.sourceId)
  assert.equal(predicted.length, 20)
  const same = compareTopKRanking(predicted, predicted.slice(0, 5))
  assert.equal(same.k, 5)
  assert.equal(same.intersection.length, 5)
  assert.equal(same.precision, 1)
  assert.equal(same.ownerRecall, 1)
  assert.equal(same.f1, 1)
  assert.deepEqual(same.missedOwnerIds, [])

  const owner = ['card-XX', predicted[4], predicted[1], predicted[0], 'card-YY']
  const diff = compareTopKRanking(predicted, owner)
  assert.equal(diff.intersection.length, 3)
  assert.equal(diff.precision, 3 / 5)
  assert.equal(diff.ownerRecall, 3 / 5)
  assert.equal(diff.missedOwnerIds.length, 2)
  assert.equal(diff.extraPredictedIds.length, 2)
})

// --- Зависимости ------------------------------------------------------------------

test('Зависимости: самоссылка, отсутствующий родитель и цикл блокируют', () => {
  const self: DependencyTask[] = [{ id: 'A', dependsOn: [{ dependencyId: 'A', condition: 'completed_note' }] }]
  const r1 = resolveDependencies(self, readinessState([], []))
  assert.deepEqual(r1.runnable, [])
  assert.equal(r1.errors.some(e => e.kind === 'self_reference' && e.taskId === 'A'), true)
  assert.equal(r1.blocked['A'][0].reason, 'self_reference')

  const missing: DependencyTask[] = [{ id: 'B', dependsOn: [{ dependencyId: 'GHOST', condition: 'completed_note' }] }]
  const r2 = resolveDependencies(missing, readinessState([], []))
  assert.equal(r2.errors.some(e => e.kind === 'missing_parent' && e.dependencyId === 'GHOST'), true)
  assert.equal(r2.blocked['B'][0].reason, 'missing_parent')

  const cycle: DependencyTask[] = [
    { id: 'X', dependsOn: [{ dependencyId: 'Y', condition: 'completed_note' }] },
    { id: 'Y', dependsOn: [{ dependencyId: 'X', condition: 'completed_note' }] },
  ]
  const r3 = resolveDependencies(cycle, readinessState([], []))
  const cycleErr = r3.errors.find(e => e.kind === 'cycle')
  assert.ok(cycleErr !== undefined)
  const path = cycleErr.cyclePath ?? []
  assert.equal(path[0], path[path.length - 1]) // точный путь цикла
  assert.deepEqual(new Set(path), new Set(['X', 'Y']))
  assert.deepEqual(r3.runnable, [])
  assert.equal(r3.blocked['X'][0].reason, 'cycle')
  assert.equal(r3.blocked['Y'][0].reason, 'cycle')
})

test('Зависимости: все задачи валидны, преемники ждут готовности предшественников', () => {
  const tasks: DependencyTask[] = [
    { id: 'A', dependsOn: [] },
    { id: 'B', dependsOn: [{ dependencyId: 'A', condition: 'completed_note' }] },
    { id: 'C', dependsOn: [{ dependencyId: 'B', condition: 'completed_note' }] },
  ]
  const none = resolveDependencies(tasks, readinessState([], []))
  assert.deepEqual(none.runnable, ['A']) // ноль преждевременных стартов
  assert.equal(none.blocked['B'][0].reason, 'not_completed')
  assert.equal(none.blocked['C'][0].reason, 'not_completed')
  assert.deepEqual(none.errors, [])

  const partial = resolveDependencies(tasks, readinessState(['A'], []))
  assert.deepEqual(partial.runnable, ['A', 'B'])
  assert.equal(partial.blocked['C'][0].reason, 'not_completed')

  const all = resolveDependencies(tasks, readinessState(['A', 'B'], []))
  assert.deepEqual(all.runnable, ['A', 'B', 'C'])
})

test('Зависимости: stacked_code требует попадания в базу, локальная готовность не разблокирует', () => {
  const tasks: DependencyTask[] = [
    { id: 'A', kind: 'research_note', dependsOn: [] },
    { id: 'S', kind: 'stacked_code', dependsOn: [{ dependencyId: 'A', condition: 'completed_note', mergedInBaseSha: 'sha-A' }] },
  ]
  const localReady = resolveDependencies(tasks, readinessState(['A'], []))
  assert.deepEqual(localReady.runnable, ['A'])
  assert.equal(localReady.blocked['S'][0].reason, 'not_merged_in_base') // готов A — но не в базе

  const merged = resolveDependencies(tasks, readinessState(['A'], ['sha-A']))
  assert.deepEqual(merged.runnable, ['A', 'S'])

  const noSha = resolveDependencies(
    [{ id: 'S2', kind: 'stacked_code', dependsOn: [{ dependencyId: 'A', condition: 'completed_note' }] }],
    readinessState(['A'], ['sha-A']),
  )
  assert.equal(noSha.blocked['S2'][0].reason, 'missing_merged_sha')

  // merged_in_base и для обычных задач
  const baseTasks: DependencyTask[] = [
    { id: 'P', dependsOn: [] },
    { id: 'Q', dependsOn: [{ dependencyId: 'P', condition: 'merged_in_base', mergedInBaseSha: 'sha-P' }] },
  ]
  const unmerged = resolveDependencies(baseTasks, readinessState(['P'], []))
  assert.equal(unmerged.blocked['Q'][0].reason, 'not_merged_in_base')
  const ok = resolveDependencies(baseTasks, readinessState(['P'], ['sha-P']))
  assert.deepEqual(ok.runnable, ['P', 'Q'])
})

test('Граф: validateGraph находит цикл с точным путём', () => {
  const tasks: DependencyTask[] = [
    { id: 'A', dependsOn: [{ dependencyId: 'B', condition: 'completed_note' }] },
    { id: 'B', dependsOn: [{ dependencyId: 'C', condition: 'completed_note' }] },
    { id: 'C', dependsOn: [{ dependencyId: 'A', condition: 'completed_note' }] },
  ]
  const errors = validateGraph(tasks)
  const cycle = errors.find(e => e.kind === 'cycle')
  assert.ok(cycle !== undefined)
  const path = cycle.cyclePath ?? []
  assert.deepEqual(new Set(path), new Set(['A', 'B', 'C']))
  assert.equal(path.length, 4) // A B C A
})

// --- Маршрутизация ----------------------------------------------------------------

test('Маршрутизация: детерминированный выбор с явными причинами и громкой ошибкой политики', () => {
  const config: RoutingConfig = { fixScoreMin: 12, researchScoreMin: 8, maxRisk: 2, allowFixWithoutOwner: false, weeklyReview: { enabled: true, minAgeDays: 7 } }
  const base: RouteInput = { sourceId: 's1', state: 'open', score: 15, needsData: false, risk: 1, hasWritePermission: true, blockedByDependencies: false }
  assert.equal(routeIssue(base, config).route, 'local_fix_proposal')
  assert.equal(routeIssue({ ...base, score: 9 }, config).route, 'research_note')
  const deferred = routeIssue({ ...base, score: 4 }, config)
  assert.equal(deferred.route, 'defer')
  assert.ok(deferred.reasons.some(r => r.startsWith('score_') && r.includes('below')))
  assert.equal(routeIssue({ ...base, score: null, needsData: true }, config).route, 'needs_data')
  const risky = routeIssue({ ...base, risk: 3 }, config)
  assert.equal(risky.route, 'block')
  assert.ok(risky.reasons.some(r => r.startsWith('risk_')))
  const noWrite = routeIssue({ ...base, hasWritePermission: false }, config)
  assert.equal(noWrite.route, 'block')
  assert.ok(noWrite.reasons.some(r => r.includes('owner_permission')))
  assert.equal(routeIssue({ ...base, blockedByDependencies: true }, config).route, 'block')
  assert.equal(routeIssue({ ...base, state: 'closed' }, config).route, 'block')
  // нарушение политики падает громко, а не молча
  assert.throws(() => routeIssue(base, { ...config, researchScoreMin: 99 }), RoutingPolicyError)
})

test('Маршрутизация: еженедельный обзор отложенных карточек', () => {
  const config: RoutingConfig = { fixScoreMin: 12, researchScoreMin: 8, maxRisk: 2, allowFixWithoutOwner: false, weeklyReview: { enabled: true, minAgeDays: 7 } }
  const weekAgo = new Date(Date.UTC(2026, 11, 1)).toISOString()
  const fresh = new Date(Date.UTC(2026, 11, 10)).toISOString()
  const today = new Date(Date.UTC(2026, 11, 15)).toISOString()
  const ids = listDeferredForReview([
    { sourceId: 'c-old', route: 'defer', deferredAt: weekAgo },
    { sourceId: 'b-fresh', route: 'defer', deferredAt: fresh },
    { sourceId: 'a-not-defer', route: 'research_note', deferredAt: weekAgo },
  ], config, today)
  assert.deepEqual(ids, ['c-old'])
  const disabled = listDeferredForReview([{ sourceId: 'x', route: 'defer', deferredAt: weekAgo }], { ...config, weeklyReview: { enabled: false } }, today)
  assert.deepEqual(disabled, [])
})

// --- Бюджет -------------------------------------------------------------------------

test('Бюджет: резерв, расчёт, повторы, исправления и неизвестный расход не выдумывается', () => {
  let nowMs = 1_000_000
  let n = 0
  const ledger = new BudgetLedger(
    { maxCalls: 4, maxRetries: 1, maxCorrections: 2, maxElapsedMs: 500, maxCostUsd: 1.0 },
    { now: () => nowMs, uuid: () => `res-${++n}` },
  )
  const free: ModelProfile = { id: 'm-free', paid: false }

  const r1 = reserveOk(ledger.reserve('run-1', 'p1', free, 'call'))
  const e1 = ledger.settle(r1.reservationId, { elapsedMs: 120 })
  assert.equal(e1?.modelId, 'm-free')
  assert.equal(e1?.costUsd, 'unknown') // цена не сообщалась — unknown, а не выдуманная сумма

  const retry = reserveOk(ledger.reserve('run-1', 'p1', free, 'retry'))
  ledger.settle(retry.reservationId, { elapsedMs: 10 })
  const correction = reserveOk(ledger.reserve('run-1', 'p1', free, 'correction'))
  ledger.settle(correction.reservationId, { elapsedMs: 5 })
  const secondRetry = ledger.reserve('run-1', 'p1', free, 'retry') // maxRetries: 1 — заблокирован
  assert.equal(secondRetry.ok, false)
  if (!secondRetry.ok) assert.equal(secondRetry.reason, 'quota_exhausted')

  const totals = ledger.totals('p1')
  assert.equal(totals.calls, 1)
  assert.equal(totals.retries, 1)
  assert.equal(totals.corrections, 1)
  assert.equal(totals.elapsedMs, 135)
  assert.equal(totals.costUsd, 'unknown')

  // известный расход в другом проекте не «чинит» неизвестный итог
  const known: ModelProfile = { id: 'm-known', paid: false, costPerCallUsd: 0.25 }
  const rk = reserveOk(ledger.reserve('run-2', 'p2', known, 'call'))
  ledger.settle(rk.reservationId, { elapsedMs: 1, costUsd: 0.25 })
  assert.equal(ledger.totals('p2').costUsd, 0.25)
  assert.equal(ledger.totals().costUsd, 'unknown')

  // перерасход времени блокирует следующий вызов
  const timeBlock = ledger.reserve('run-3', 'p1', free, 'call', { estimatedMs: 400 })
  assert.equal(timeBlock.ok, false)
  if (!timeBlock.ok) assert.equal(timeBlock.reason, 'budget_exhausted')
})

test('Бюджет: квота, лимит стоимости, платный маршрут и недоступная модель', () => {
  let n = 0
  const ledger = new BudgetLedger(
    { maxCalls: 2, maxRetries: 1, maxCorrections: 2, maxElapsedMs: 500, maxCostUsd: 1.0 },
    { uuid: () => `res-${++n}` },
  )
  const free: ModelProfile = { id: 'm', paid: false }
  assert.equal(reserveOk(ledger.reserve('run', 'q', free, 'call')).reservationId.length > 0, true)
  assert.equal(reserveOk(ledger.reserve('run', 'q', free, 'call')).reservationId.length > 0, true)
  const blockedCall = ledger.reserve('run', 'q', free, 'call')
  assert.equal(blockedCall.ok, false)
  if (!blockedCall.ok) assert.equal(blockedCall.reason, 'quota_exhausted')

  assert.equal(ledger.reserve('run', 'q', free, 'retry').ok, false)
  const rq1 = reserveOk(ledger.reserve('run', 'other', free, 'retry'))
  ledger.settle(rq1.reservationId, {})
  const rq2 = ledger.reserve('run', 'other', free, 'retry')
  assert.equal(rq2.ok, false)
  if (!rq2.ok) assert.equal(rq2.reason, 'quota_exhausted') // maxRetries: 1

  // лимит стоимости
  const costLedger = new BudgetLedger({ maxCalls: 10, maxCostUsd: 1.0 }, { uuid: () => `c-${++n}` })
  const paidOk: ModelProfile = { id: 'm-paid', paid: true, providerHardLimitEnforced: true, costPerCallUsd: 0.4 }
  const c1 = reserveOk(costLedger.reserve('run', 'p', paidOk, 'call'))
  costLedger.settle(c1.reservationId, { costUsd: 0.4 })
  const c2 = reserveOk(costLedger.reserve('run', 'p', paidOk, 'call'))
  costLedger.settle(c2.reservationId, { costUsd: 0.4 })
  const c3 = costLedger.reserve('run', 'p', paidOk, 'call')
  assert.equal(c3.ok, false)
  if (!c3.ok) assert.equal(c3.reason, 'budget_exhausted') // 0.4+0.4+0.4 > 1.0

  // платный маршрут без жёсткого внешнего лимита заблокирован
  const noLimit: ModelProfile = { id: 'm-paid-nolimit', paid: true, costPerCallUsd: 0.1 }
  const paidBlocked = costLedger.reserve('run', 'p', noLimit, 'call')
  assert.equal(paidBlocked.ok, false)
  if (!paidBlocked.ok) assert.equal(paidBlocked.reason, 'paid_route_blocked_no_provider_hard_limit')
  const hardOk: ModelProfile = { id: 'm-paid-limit', paid: true, providerHardLimitEnforced: true, costPerCallUsd: 0.01 }
  assert.equal(reserveOk(costLedger.reserve('run', 'p', hardOk, 'call')).reservationId.length > 0, true)

  // недоступная модель спрашивает владельца, а не меняет провайдера
  const down: ModelProfile = { id: 'm-down', paid: false, available: false }
  const ask = costLedger.reserve('run', 'p', down, 'call')
  assert.equal(ask.ok, false)
  if (!ask.ok) {
    assert.equal(ask.action, 'ask_owner')
    assert.equal(ask.reason, 'model_unavailable')
  }
  const tight = new BudgetLedger({ maxCalls: 0 }, { uuid: () => 'u' })
  for (const kind of ['call', 'retry', 'correction'] as const) assert.equal(tight.reserve('run', 'p', free, kind).ok, false)
  const ask2 = tight.reserve('run', 'p', down, 'call')
  assert.equal(ask2.ok, false)
  if (!ask2.ok) assert.equal(ask2.action, 'ask_owner') // даже при исчерпанной квоте
})

test('Регрессии M2 review #10-#17', async () => {
  // #10 Foreign URLs are rejected before fetch; approved requests disable redirects.
  let fetches = 0
  const guarded = new GitHubReadOnlyIngestor({ source: SRC, token: 'secret', fetchFn: async (_url, init) => { fetches++; assert.equal(init.redirect, 'manual'); return { status: 200, headers: {}, body: [] } } })
  for (const nextUrl of ['https://evil.example/repos/acme/app/issues?page=2', 'https://api.github.com/repos/else/where/issues?page=2']) {
    await assert.rejects(guarded.sync({ cursor: { ...guarded.initialCursor(), nextUrl }, etags: {} }, new MemorySink()), IngestionError)
  }
  assert.equal(fetches, 0)

  // #11 Saved next links survive 304 and failed persistence is atomic.
  const page1 = guarded.initialPageUrl(), page2 = `${page1}&page=2`
  const state: IngestorState = { cursor: { ...guarded.initialCursor() }, etags: { [page1]: 'e1' }, nextUrls: { [page1]: page2 } }
  let requests = 0
  const notModified = new GitHubReadOnlyIngestor({ source: SRC, fetchFn: async () => { requests++; return { status: 304, headers: {}, body: null } } })
  await notModified.sync(state, new MemorySink())
  assert.equal(requests, 2)
  const atomic: IngestorState = { cursor: { ...guarded.initialCursor() }, etags: {} }
  await assert.rejects(notModified.sync(atomic, { ...new MemorySink(), persistState: async () => { throw Error('disk') } }))
  assert.deepEqual(atomic.cursor, guarded.initialCursor())
  const snap = snapshotFromGitHubItem({ id: 1, title: 'x', body: '', state: 'open' })
  const old = { sourceId: 's', kind: 'github' as const, snapshot: snap, snapshotHash: hashSnapshot(snap), observedAt: '', revision: 1, needsRefetch: true }
  assert.equal(guarded.applyAuthoritativeRefetch(old, snap, { sourceId: 's', kind: 'github', now: '' }).record.needsRefetch, false)

  // #12 Pending money/time count; estimates stay separate and unknown actuals close the paid ceiling.
  let id = 0
  const paid: ModelProfile = { id: 'paid', paid: true, providerHardLimitEnforced: true, costPerCallUsd: 0.8 }
  const budget = new BudgetLedger({ maxCalls: 10, maxCostUsd: 1 }, { uuid: () => `r${++id}` })
  const reservation = reserveOk(budget.reserve('r', 'p', paid))
  assert.equal(budget.reserve('r', 'p', paid).ok, false)
  assert.equal(budget.settle(reservation.reservationId, {})?.costUsd, 'unknown')
  assert.equal(budget.reserve('r', 'p', paid).ok, false)
  const time = new BudgetLedger({ maxCalls: 10, maxElapsedMs: 100 }, { uuid: () => `t${++id}` })
  const free: ModelProfile = { id: 'free', paid: false }
  reserveOk(time.reserve('r', 'p', free, 'call', { estimatedMs: 80 }))
  assert.equal(time.reserve('r', 'p', free, 'call', { estimatedMs: 80 }).ok, false)

  // #13 Tarjan catches overlapping cycles and keeps downstream work blocked.
  const graph: DependencyTask[] = [
    { id: 'A', dependsOn: [{ dependencyId: 'B', condition: 'completed_note' }, { dependencyId: 'C', condition: 'completed_note' }] },
    { id: 'B', dependsOn: [{ dependencyId: 'A', condition: 'completed_note' }] },
    { id: 'C', dependsOn: [{ dependencyId: 'B', condition: 'completed_note' }] },
    { id: 'D', dependsOn: [{ dependencyId: 'C', condition: 'completed_note' }] },
  ]
  const resolved = resolveDependencies(graph, readinessState(['B', 'C'], []))
  assert.deepEqual(resolved.runnable, [])
  for (const taskId of ['A', 'B', 'C', 'D']) assert.ok(resolved.blocked[taskId])

  // #14 private project isolation precedes exact source identity.
  const card: CardInput = { sourceId: 'same', projectId: 'secret-a', title: 'same', body: 'same' }
  assert.equal(checkDuplicate(card, { ...card, projectId: 'secret-b' }, { privateProjects: new Set(['secret-a', 'secret-b']) }).relation, 'isolated')

  // #16 valid small steps terminate; zero is rejected.
  const pairs: LabeledPair[] = [{ left: card, right: { ...card, sourceId: 'other' }, label: true }]
  assert.throws(() => calibrateThreshold(pairs, pairs, { step: 0 }))
  assert.ok(calibrateThreshold(pairs, pairs, { step: 0.001 }).sweep.length > 900)

  // #17 invalid dates and NaN risk fail loudly.
  assert.throws(() => compareScores({ sourceId: 'x', createdAt: 'invalid', score: 1 }, { sourceId: 'y', createdAt: '2026-01-01', score: 1 }), PriorityValidationError)
  const routeConfig: RoutingConfig = { fixScoreMin: 12, researchScoreMin: 8, maxRisk: 2, allowFixWithoutOwner: true, weeklyReview: { enabled: true } }
  const routeInput: RouteInput = { sourceId: 'x', state: 'open', score: 10, needsData: false, risk: NaN, hasWritePermission: true, blockedByDependencies: false }
  assert.throws(() => routeIssue(routeInput, routeConfig), RoutingPolicyError)
  assert.throws(() => routeIssue({ ...routeInput, risk: 1 }, { ...routeConfig, maxRisk: NaN }), RoutingPolicyError)
})

test('budget rejects invalid estimates and retains reservation time', () => {
  let now = 10
  const ledger = new BudgetLedger({ maxCalls: 5 }, { now: () => now })
  for (const cost of [NaN, Infinity, -1]) assert.equal(ledger.reserve('r', 'p', { id: 'm', paid: false }, 'call', { estimatedCostUsd: cost }).ok, false)
  const reservation = ledger.reserve('r', 'p', { id: 'm', paid: false })
  assert.ok(reservation.ok)
  now = 20
  assert.equal(ledger.settle(reservation.reservationId)?.reservedAtMs, 10)
})

test('equal or malformed timestamps require refetch for changed snapshots', () => {
  const snapshot = { title: 'a', body: '', state: 'open', labels: [], author: '', url: '', updatedAt: '2026-01-01T00:00:00Z' }
  const opts = { sourceId: 'i', kind: 'github' as const, now: snapshot.updatedAt }
  const existing = ingestSnapshot(undefined, snapshot, opts).record
  assert.equal(ingestSnapshot(existing, { ...snapshot, title: 'b' }, opts).record.needsRefetch, true)
  assert.equal(ingestSnapshot(existing, { ...snapshot, title: 'b', updatedAt: 'bad' }, opts).record.needsRefetch, true)
})

test('ingestion validates payload and pagination and orders duplicates within a page', async () => {
  const source = { host: 'github.com', repoPath: 'owner/repo', repoId: '123' }
  const initial = () => ({ cursor: { page: 1, nextUrl: null, completed: false, fetchedPages: 0 }, etags: {} })
  const malformed = new GitHubReadOnlyIngestor({ source, fetchFn: async () => ({ status: 200, headers: {}, body: { message: 'bad' } }) })
  await assert.rejects(malformed.sync(initial(), new MemorySink()), IngestionError)
  const sink = new MemorySink()
  const seen: string[] = []
  const ingestor = new GitHubReadOnlyIngestor({ source, fetchFn: async url => {
    seen.push(url)
    return url.includes('/repositories/') ? { status: 200, headers: {}, body: [] } : { status: 200, headers: { link: '<https://api.github.com/repositories/123/issues?page=2>; rel="next"' }, body: [
      { id: 1, title: 'new', body: null, state: 'open', updated_at: '2026-01-02T00:00:00Z' },
      { id: 1, title: 'old', body: null, state: 'open', updated_at: '2026-01-01T00:00:00Z' },
    ] }
  } })
  await ingestor.sync(initial(), sink)
  const record = [...sink.store.values()][0]
  assert.equal(record.snapshot.title, 'new'); assert.equal(record.revision, 1); assert.equal(record.needsRefetch, true); assert.equal(seen.length, 2)
  const state = initial()
  const unsafe = new GitHubReadOnlyIngestor({ source, fetchFn: async () => ({ status: 200, headers: { link: '<https://evil.example/issues>; rel="next"' }, body: [] }) })
  await assert.rejects(unsafe.sync(state, new MemorySink()), IngestionError)
  assert.equal(state.cursor.page, 1)
})
