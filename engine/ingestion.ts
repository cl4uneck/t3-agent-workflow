// M2.1 · Входы: ручная карточка и GitHub Issues (чтение).
// Стабильный sourceId из immutable-полей, нормализованные снимки, монотонные ревизии,
// защита от запоздалых событий, условные запросы, пагинация с дурабельной фиксацией
// курсора только после сохранения страницы. Собственные типы: модуль самодостаточен.
import { createHash } from 'node:crypto'

// --- Снимок и запись ---------------------------------------------------------

export interface IssueSnapshot {
  title: string
  body: string
  state: string
  labels: string[]
  author: string
  url: string
  updatedAt: string
}

export type IssueKind = 'github' | 'manual'

export interface IssueRecord {
  sourceId: string
  kind: IssueKind
  /** только для github */
  host?: string
  /** immutable ID репозитория */
  repoId?: string
  /** immutable ID issue */
  issueId?: string
  snapshot: IssueSnapshot
  snapshotHash: string
  observedAt: string
  /** монотонный номер ревизии, A → B → A даёт 1, 2, 3 */
  revision: number
  /** запоздалое событие: нужно перечитать источник, новое состояние НЕ перезаписываем */
  needsRefetch: boolean
}

/** Необработанный элемент GitHub Issues REST (может быть PR). */
export interface GitHubIssueItem {
  id: number | string
  number?: number | string
  title: string
  body: string | null
  state: string | null
  labels?: Array<string | { name?: string }>
  user?: { login?: string } | null
  html_url?: string
  updated_at?: string | null
  /** наличие поля означает, что элемент — pull request, а не issue */
  pull_request?: unknown
}

export interface IngestOptions {
  sourceId: string
  kind: IssueKind
  host?: string
  repoId?: string
  issueId?: string
  /** ISO-строка момента наблюдения */
  now: string
  authoritativeRefetch?: boolean
}

export interface IngestOutcome {
  record: IssueRecord
  changed: boolean
  staleEvent: boolean
  revisionBumped: boolean
}

// --- Идентичность ------------------------------------------------------------

export function isGitHubIssueId(id: unknown): id is string | number {
  return typeof id === 'string' ? /^[1-9]\d*$/.test(id) :
    typeof id === 'number' && Number.isSafeInteger(id) && id > 0
}

export function isGitHubLocation(host: string, repoId: string): boolean {
  return /^[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(host) && repoId.length > 0 && !repoId.includes(':')
}

/** Стабильный sourceId для GitHub issue: никогда не зависит от заголовка. */
export function githubSourceId(host: string, repoId: string, issueId: string): string {
  if (!isGitHubLocation(host, repoId)) throw new Error('invalid github host or repository id')
  if (!isGitHubIssueId(issueId)) throw new Error('invalid github issue id')
  return `github:${host}:${repoId}:${issueId}`
}

/** Стабильный sourceId для ручной карточки. */
export function manualSourceId(uuid: string): string {
  return `manual:${uuid}`
}

/** GitHub Issues REST возвращает PR как элементы с полем pull_request. */
export function isPullRequest(item: GitHubIssueItem): boolean {
  return item.pull_request != null
}

// --- Нормализация и хеш ------------------------------------------------------

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    const keys = Object.keys(obj).sort()
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
  }
  if (value === undefined) return 'null'
  return JSON.stringify(value)
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input).digest('hex')
}

export function hashSnapshot(snapshot: IssueSnapshot): string {
  const { title, body, labels, state, url } = snapshot
  return sha256Hex(canonicalJson({ title, body, labels, state, url }))
}

/** Нормализованный снимок: метки отсортированы и уникальны, состояние в нижнем регистре. */
export function snapshotFromGitHubItem(item: GitHubIssueItem): IssueSnapshot {
  const labels = (item.labels ?? [])
    .map(l => (typeof l === 'string' ? l : l?.name ?? ''))
    .filter((name, i, arr) => name !== '' && arr.indexOf(name) === i)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  return {
    title: (item.title ?? '').trim(),
    body: (item.body ?? '').trim(),
    state: (item.state ?? '').trim().toLowerCase(),
    labels,
    author: item.user?.login ?? '',
    url: item.html_url ?? '',
    updatedAt: item.updated_at ?? '',
  }
}

// --- Применение снимка --------------------------------------------------------

/**
 * Повторный импорт сравнивает снимок с последней версией.
 * - идентичный хеш → ревизия не увеличивается;
 * - запоздавшее событие (updatedAt старше) → needsRefetch, без перезаписи;
 * - иначе → монотонная ревизия +1 (A → B → A даёт 1, 2, 3).
 */
export function ingestSnapshot(
  existing: IssueRecord | undefined,
  snapshot: IssueSnapshot,
  opts: IngestOptions,
): IngestOutcome {
  const snapshotHash = hashSnapshot(snapshot)
  if (existing === undefined) {
    return {
      record: {
        sourceId: opts.sourceId,
        kind: opts.kind,
        host: opts.host,
        repoId: opts.repoId,
        issueId: opts.issueId,
        snapshot,
        snapshotHash,
        observedAt: opts.now,
        revision: 1,
        needsRefetch: false,
      },
      changed: true,
      staleEvent: false,
      revisionBumped: true,
    }
  }
  if (hashSnapshot(existing.snapshot) === snapshotHash) {
    // Keep the newest observation as the watermark for later out-of-order changes.
    const previous = Date.parse(existing.snapshot.updatedAt)
    const incoming = Date.parse(snapshot.updatedAt)
    if (Number.isFinite(incoming) && (!Number.isFinite(previous) || incoming > previous))
      existing = { ...existing, snapshot, snapshotHash, observedAt: opts.now }
    if (opts.authoritativeRefetch && existing.needsRefetch) {
      return { record: { ...existing, needsRefetch: false }, changed: false, staleEvent: false, revisionBumped: false }
    }
    return { record: existing, changed: false, staleEvent: false, revisionBumped: false }
  }
  const existingTime = Date.parse(existing.snapshot.updatedAt)
  const incomingTime = Date.parse(snapshot.updatedAt)
  if (!opts.authoritativeRefetch && (!Number.isFinite(existingTime) || !Number.isFinite(incomingTime) || incomingTime <= existingTime)) {
    return { record: { ...existing, needsRefetch: true }, changed: false, staleEvent: true, revisionBumped: false }
  }
  return {
    record: {
      ...existing,
      snapshot,
      snapshotHash,
      observedAt: opts.now,
      revision: existing.revision + 1,
      needsRefetch: false,
    },
    changed: true,
    staleEvent: false,
    revisionBumped: true,
  }
}

export interface ManualCardInput {
  title: string
  body: string
  state: string
  labels?: string[]
  author: string
  url: string
  updatedAt: string
}

/** Ручная карточка с постоянным UUID; sourceId стабилен между повторными импортами. */
export function ingestManualCard(
  existing: IssueRecord | undefined,
  input: ManualCardInput,
  opts: { uuid: string; now: string },
): IngestOutcome {
  const snapshot: IssueSnapshot = {
    title: (input.title ?? '').trim(),
    body: (input.body ?? '').trim(),
    state: (input.state ?? '').trim().toLowerCase(),
    labels: [...(input.labels ?? [])].sort(),
    author: input.author ?? '',
    url: input.url ?? '',
    updatedAt: input.updatedAt ?? '',
  }
  return ingestSnapshot(existing, snapshot, {
    sourceId: manualSourceId(opts.uuid),
    kind: 'manual',
    now: opts.now,
  })
}

// --- HTTP и сеть --------------------------------------------------------------

export interface HttpHeaders {
  [name: string]: string
}

export interface HttpResponse {
  status: number
  /** ключи в нижнем регистре */
  headers: HttpHeaders
  body: unknown
}

export type FetchFn = (url: string, init: { headers: HttpHeaders; redirect: 'manual' }) => Promise<HttpResponse>
export type SleepFn = (ms: number) => Promise<void>

export type IngestionErrorKind = 'config' | 'network' | 'auth' | 'rate_limit' | 'not_found' | 'http' | 'persistence'

export class IngestionError extends Error {
  readonly kind: IngestionErrorKind
  readonly status: number | null
  readonly url: string
  readonly causeError: unknown

  constructor(kind: IngestionErrorKind, message: string, url: string, status: number | null = null, cause?: unknown) {
    super(message)
    this.name = 'IngestionError'
    this.kind = kind
    this.status = status
    this.url = url
    this.causeError = cause
  }
}

export function parseNextLink(linkHeader: string | undefined | null): string | null {
  if (!linkHeader) return null
  for (const part of linkHeader.split(',')) {
    const m = part.match(/<([^>]+)>\s*;\s*rel="([^"]+)"/)
    if (m !== null && m[2] === 'next') return m[1]
  }
  return null
}

export function parseRetryAfterMs(header: string | undefined): number | null {
  if (header === undefined || header === '') return null
  const seconds = Number.parseInt(header.trim(), 10)
  if (!Number.isFinite(seconds) || Number.isNaN(seconds)) return null
  return seconds * 1000
}

// --- Инкрементальный ingestor с курсором ---------------------------------------

export interface IngestionCursor {
  /** 1-based номер следующей страницы */
  page: number
  /** URL следующей страницы (Link rel="next") или null для последней */
  nextUrl: string | null
  completed: boolean
  fetchedPages: number
}

export interface IngestorState {
  cursor: IngestionCursor
  etags: Record<string, string>
  /** next URL recorded for each page URL, retained across 304 responses */
  nextUrls?: Record<string, string | null>
}

export interface PageMeta {
  url: string
  page: number
  records: IssueRecord[]
}

/**
 * Дурабельное хранилище-приёмник. Курсор продвигается ТОЛЬКО после успешного
 * persistPage: остановка между страницами не теряет и не пропускает элементы.
 */
export interface PageSink {
  getExisting(sourceId: string): IssueRecord | undefined
  persistPage(meta: PageMeta): Promise<void>
  persistState(state: IngestorState): Promise<void>
}

export interface SyncSummary {
  pagesFetched: number
  importedRecords: number
  pullRequestsSkipped: number
  notModifiedPages: number
  completed: boolean
}

export interface GitHubSourceSpec {
  host: string
  /** owner/name — используется в пути REST */
  repoPath: string
  /** immutable ID репозитория — используется в sourceId */
  repoId: string
}

export interface IngestorOptions {
  source: GitHubSourceSpec
  token?: string
  baseUrl?: string
  perPage?: number
  /** максимум ПОПЫТОК безопасного GET (по умолчанию 3, соответствует плану) */
  maxAttempts?: number
  /** предохранитель: максимум страниц за один sync (по умолчанию 1000) */
  maxPages?: number
  backoffBaseMs?: number
  fetchFn: FetchFn
  sleepFn?: SleepFn
  now?: () => number
}

type FetchOutcome = { kind: 'ok'; response: HttpResponse } | { kind: 'not_modified' }

export class GitHubReadOnlyIngestor {
  private readonly source: GitHubSourceSpec
  private readonly token: string | undefined
  private readonly baseUrl: string
  private readonly expectedOrigin: string
  private readonly expectedPath: string
  private readonly perPage: number
  private readonly maxAttempts: number
  private readonly maxPages: number
  private readonly backoffBaseMs: number
  private readonly fetchFn: FetchFn
  private readonly sleepFn: SleepFn
  private readonly now: () => number

  constructor(opts: IngestorOptions) {
    if (!opts.source || opts.source.host === '' || opts.source.repoPath === '' || opts.source.repoId === '') {
      throw new IngestionError('config', 'source.host, source.repoPath и source.repoId обязательны', '')
    }
    if (typeof opts.fetchFn !== 'function') throw new IngestionError('config', 'fetchFn обязателен', '')
    this.source = opts.source
    this.token = opts.token
    this.baseUrl = opts.baseUrl ?? 'https://api.github.com'
    let base: URL
    try { base = new URL(this.baseUrl) } catch { throw new IngestionError('config', 'invalid baseUrl', this.baseUrl) }
    if (!['https:', 'http:'].includes(base.protocol) || (opts.baseUrl === undefined && base.protocol !== 'https:')) throw new IngestionError('config', 'baseUrl must use HTTPS unless explicitly configured', this.baseUrl)
    this.expectedOrigin = base.origin
    this.expectedPath = `${base.pathname.replace(/\/$/, '')}/repos/${opts.source.repoPath}/issues`
    this.perPage = opts.perPage ?? 100
    const attempts = opts.maxAttempts ?? 3
    if (!Number.isInteger(attempts) || attempts < 1) {
      throw new IngestionError('config', `maxAttempts должен быть целым >= 1, получено ${attempts}`, '')
    }
    this.maxAttempts = attempts
    const pages = opts.maxPages ?? 1000
    if (!Number.isInteger(pages) || pages < 1) {
      throw new IngestionError('config', `maxPages должен быть целым >= 1, получено ${pages}`, '')
    }
    this.maxPages = pages
    this.backoffBaseMs = opts.backoffBaseMs ?? 250
    this.fetchFn = opts.fetchFn
    this.sleepFn = opts.sleepFn ?? ((ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)))
    this.now = opts.now ?? (() => Date.now())
  }

  initialPageUrl(): string {
    return `${this.baseUrl}/repos/${this.source.repoPath}/issues?state=all&per_page=${this.perPage}`
  }

  initialCursor(): IngestionCursor {
    return { page: 1, nextUrl: this.initialPageUrl(), completed: false, fetchedPages: 0 }
  }

  async sync(state: IngestorState, sink: PageSink): Promise<SyncSummary> {
    const summary: SyncSummary = {
      pagesFetched: 0,
      importedRecords: 0,
      pullRequestsSkipped: 0,
      notModifiedPages: 0,
      completed: false,
    }
    if (state.cursor.completed) {
      summary.completed = true
      return summary
    }
    let cursor: IngestionCursor = { ...state.cursor }
    let url: string = cursor.nextUrl ?? this.initialPageUrl()
    let page: number = cursor.page
    // Предохранитель: сервер не должен повторять URL или отдавать бесконечный rel="next".
    // При обнаружении петли падаем чисто — курсор остаётся на последней сохранённой странице.
    const visited = new Set<string>()

    for (;;) {
      if (visited.has(url)) {
        throw new IngestionError('http', `pagination loop detected: ${url} запрошен повторно за один sync`, url)
      }
      if (visited.size >= this.maxPages) {
        throw new IngestionError(
          'http',
          `pagination exceeded maxPages=${this.maxPages}: сервер бесконечно возвращает rel="next"`,
          url,
        )
      }
      visited.add(url)
      this.validateRequestUrl(url)
      const outcome = await this.fetchPage(url, state.etags[url])
      if (outcome.kind === 'not_modified') {
        const nextUrl = state.nextUrls?.[url] ?? null
        if (nextUrl !== null) this.validateRequestUrl(nextUrl)
        const staged: IngestorState = { ...state, cursor: { page: page + 1, nextUrl, completed: nextUrl === null, fetchedPages: cursor.fetchedPages + 1 } }
        try { await sink.persistState(staged) } catch (err) { throw new IngestionError('persistence', `state persist failed for ${url}`, url, null, err) }
        state.cursor = staged.cursor
        cursor = staged.cursor
        summary.pagesFetched++
        summary.notModifiedPages++
        if (nextUrl === null) { summary.completed = true; return summary }
        url = nextUrl; page++
        continue
      }
      const response = outcome.response
      if (!Array.isArray(response.body) || !response.body.every((x: any) => x && typeof x === 'object' && isGitHubIssueId(x.id) && typeof x.title === 'string' && (x.body == null || typeof x.body === 'string') && (x.state == null || typeof x.state === 'string') && (x.updated_at == null || typeof x.updated_at === 'string') && (x.html_url == null || typeof x.html_url === 'string') && (x.labels === undefined || Array.isArray(x.labels) && x.labels.every((l: any) => typeof l === 'string' || l && typeof l === 'object' && (l.name === undefined || typeof l.name === 'string'))) && (x.user == null || typeof x.user === 'object' && (x.user.login === undefined || typeof x.user.login === 'string')))) throw new IngestionError('http', 'malformed issues payload', url, 200)
      const body = response.body as GitHubIssueItem[]
      const pageLatest = new Map<string, IssueRecord>()
      const records: IssueRecord[] = []
      const nowIso = new Date(this.now()).toISOString()
      for (const item of body) {
        if (isPullRequest(item)) {
          // PR среди issues не импортируем, считаем отдельно
          summary.pullRequestsSkipped++
          continue
        }
        const issueId = String(item.id)
        const sourceId = githubSourceId(this.source.host, this.source.repoId, issueId)
        const existing = pageLatest.get(sourceId) ?? await sink.getExisting(sourceId)
        const outcomeIngest = ingestSnapshot(existing, snapshotFromGitHubItem(item), {
          sourceId,
          kind: 'github',
          host: this.source.host,
          repoId: this.source.repoId,
          issueId,
          now: nowIso,
        })
        pageLatest.set(sourceId, outcomeIngest.record)
        records.push(outcomeIngest.record)
        summary.importedRecords++
      }
      // ДУРАБЕЛЬНОЕ сохранение страницы ПЕРЕД продвижением курсора:
      // сбой здесь оставляет курсор на текущей странице, повтор не теряет элементов.
      try {
        await sink.persistPage({ url, page, records })
      } catch (err) {
        throw new IngestionError(
          'persistence',
          `page persist failed for ${url}: ${err instanceof Error ? err.message : String(err)}`,
          url,
          null,
          err,
        )
      }
      const etag = response.headers['etag']
      const nextUrl = parseNextLink(response.headers['link'])
      if (nextUrl !== null) this.validateRequestUrl(nextUrl)
      cursor = { page: page + 1, nextUrl, completed: nextUrl === null, fetchedPages: cursor.fetchedPages + 1 }
      const staged: IngestorState = { ...state, cursor, etags: etag !== undefined ? { ...state.etags, [url]: etag } : state.etags, nextUrls: { ...state.nextUrls, [url]: nextUrl } }
      try { await sink.persistState(staged) } catch (err) { throw new IngestionError('persistence', `state persist failed for ${url}`, url, null, err) }
      state.cursor = cursor
      state.etags = staged.etags
      state.nextUrls = staged.nextUrls
      summary.pagesFetched++
      if (nextUrl === null) {
        summary.completed = true
        return summary
      }
      url = nextUrl
      page = page + 1
    }
  }

  /**
   * Безопасный GET: условный запрос If-None-Match/ETag, максимум `maxAttempts` попыток
   * с экспоненциальной задержкой и учётом Retry-After для 429 / 403 rate-limit.
   * Сетевой обрыв, ошибка авторизации или ресурса падают чисто без потери курсора.
   */
  private async fetchPage(url: string, etag: string | undefined): Promise<FetchOutcome> {
    let attempt = 0
    for (;;) {
      attempt++
      const headers: HttpHeaders = {
        accept: 'application/vnd.github+json',
        'user-agent': 't3-orchestration-m2',
      }
      if (this.token !== undefined) headers.authorization = `Bearer ${this.token}`
      if (etag !== undefined) headers['if-none-match'] = etag

      let response: HttpResponse
      try {
        this.validateRequestUrl(url)
        response = await this.fetchFn(url, { headers, redirect: 'manual' })
      } catch (err) {
        if (attempt < this.maxAttempts) {
          await this.sleepFn(this.backoffMs(attempt, null))
          continue
        }
        throw new IngestionError(
          'network',
          `network failure after ${attempt} attempts: ${err instanceof Error ? err.message : String(err)}`,
          url,
        )
      }

      const status = response.status
      if (status >= 300 && status < 400 && status !== 304) throw new IngestionError('http', `redirect rejected (${status})`, url, status)
      if (status === 304) return { kind: 'not_modified' }
      if (status === 200) return { kind: 'ok', response }
      if (status === 401) {
        throw new IngestionError('auth', 'unauthorized: проверьте токен и права чтения', url, status)
      }
      if (status === 404) {
        throw new IngestionError('not_found', `resource not found: ${url}`, url, status)
      }
      if (status === 403 || status === 429) {
        const rateLimited =
          response.headers['x-ratelimit-remaining'] === '0' || parseRetryAfterMs(response.headers['retry-after']) !== null
        if (!rateLimited && status === 403) {
          throw new IngestionError('auth', 'forbidden: доступ к ресурсу запрещён', url, status)
        }
        if (attempt < this.maxAttempts) {
          await this.sleepFn(this.backoffMs(attempt, parseRetryAfterMs(response.headers['retry-after'])))
          continue
        }
        throw new IngestionError('rate_limit', `rate limited after ${attempt} attempts`, url, status)
      }
      if (status >= 500) {
        if (attempt < this.maxAttempts) {
          await this.sleepFn(this.backoffMs(attempt, null))
          continue
        }
        throw new IngestionError('http', `server error ${status} after ${attempt} attempts`, url, status)
      }
      throw new IngestionError('http', `unexpected status ${status} for ${url}`, url, status)
    }
  }

  private validateRequestUrl(raw: string): void {
    let parsed: URL
    try { parsed = new URL(raw, this.baseUrl) } catch { throw new IngestionError('http', `invalid pagination URL: ${raw}`, raw) }
    if (parsed.origin !== this.expectedOrigin || parsed.username || parsed.password || !(parsed.pathname === this.expectedPath || parsed.pathname === `${new URL(this.baseUrl).pathname.replace(/\/$/, '')}/repositories/${this.source.repoId}/issues`)) {
      throw new IngestionError('http', `pagination URL outside configured repository issues path: ${raw}`, raw)
    }
  }

  applyAuthoritativeRefetch(existing: IssueRecord | undefined, snapshot: IssueSnapshot, opts: IngestOptions): IngestOutcome {
    return ingestSnapshot(existing, snapshot, { ...opts, authoritativeRefetch: true })
  }

  private backoffMs(attempt: number, retryAfterMs: number | null): number {
    if (retryAfterMs !== null) return retryAfterMs
    return this.backoffBaseMs * Math.pow(2, attempt - 1)
  }
}
