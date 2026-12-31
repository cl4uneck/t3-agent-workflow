# Первый запуск в Windows

Работай только с доверенными синтетическими данными. Никаких настоящих секретов, рабочих репозиториев или push в удалённый сервер. Полный цикл пока допускается только для закреплённой политикой синтетической фикстуры; изоляция ОС для произвольного кода не предоставлена. Кандидат `READY` остаётся локальным.

## 0. Быстрый путь v1.1

Перед установкой из архива сверь его контрольную сумму с опубликованной для этого выпуска. В Git-копии проверь версию в `flow.json`. Разделы 1–7 ниже описывают ручной путь v1 через T3 Workflows и остаются в силе.

```powershell
node cli/main.ts demo                       # учебный CSV во временном профиле; отдельно от рабочего профиля
node cli/main.ts demo --mode team           # то же с правилами команды
node cli/main.ts setup --method tutorial --mode solo --yes  # учебный проект с сохранением профиля
node cli/main.ts doctor                     # готовность окружения: причина, исправление, команда повтора
node cli/main.ts start --project csv-demo --tutorial
node cli/main.ts status                     # готовность, запуски, ожидаемое действие владельца
```

| Задача | Команда |
| --- | --- |
| Установка или обновление Flow | `node cli/main.ts setup --update`. Существующее состояние v1 становится Solo: ключи, журнал и политика сохраняются. При активных запусках новые определения ждут в `PENDING_UPDATE.json`, повтор команды после завершения применит их |
| Откат установки | `node cli/main.ts install --profile <profile> --t3-workflows-dir <profile>/install --rollback` |
| Откат настройки | `node cli/main.ts configure --profile <profile> --rollback --yes` восстанавливает настройки из `profile.json.bak` и сохраняет установленную версию Flow |
| Выбор режима | Solo по умолчанию. Team — `setup --mode team ... --accept-team-rules`, см. [TEAM.md](TEAM.md). В Solo — только явно: `configure --project <id> --mode solo --yes` |
| Настройка с ИИ-агентом | [SETUP_WITH_AGENT.md](SETUP_WITH_AGENT.md) и `setup --answers <file> --yes` |
| Отдельный профиль | `--profile <dir>` или переменная `T3_FLOW_PROFILE`; по умолчанию `%USERPROFILE%\.t3-orchestration` |
| Продолжение после сбоя | `node cli/main.ts start --resume <runId>`; выполненные шаги не повторяются |
| Решение по предложению | `node cli/main.ts start --decide <runId> --choice research_note_only` (или `proceed_local_approval`, `defer`, `reject`). Решение не даёт права записи: подпись остаётся за `approve` |
| Сервер T3 для профиля | `node cli/main.ts status --server-env` печатает переменные `T3_WORKFLOW_STATE_DIR`, `T3_WORKFLOW_POLICY_FILE`, `T3CODE_WORKFLOWS` для PowerShell и sh |

Коды выхода: `0` — успех, `1` — проваленная проверка или ошибка, `2` — неверные аргументы, `3` — отмена владельцем. Каждая ошибка содержит код, причину, исправление и команду повтора. `demo` и `start` никогда не подписывают запись за владельца.

Для сохранённого учебного профиля Team выбери отдельный каталог и явно прими правила синтетического проекта. Перед обновлением из архива добавь к команде `setup` параметр `--expect-manifest` с хешем из примечаний к выпуску.

```powershell
$profileDir = Join-Path $HOME "flow-team-demo"
node cli/main.ts setup --method tutorial --mode team --accept-team-rules --yes --profile $profileDir
node cli/main.ts doctor --profile $profileDir
node cli/main.ts setup --update --profile $profileDir
node cli/main.ts start --project csv-demo --tutorial --profile $profileDir
node cli/main.ts status --profile $profileDir
```

При установке и обновлении мастер автоматически запускает изолированную проверку `demo` во временном профиле. Сверь `MATCH`, ID запуска и результат проверки журнала. Флаг `--skip-demo` пропускает только этот шаг. Повтори его вручную через `node cli/main.ts demo --mode team` или `node cli/main.ts demo` для Solo.

Если T3 недоступен, запусти сервер для выбранного профиля по инструкции `status --server-env`. Только если ты проверил, что открытых запусков T3 нет, добавь `--no-active-t3-runs`. Этот флаг не отменяет известные активные запуски. Когда правила Team требуют обновления, отложить которое нельзя, мастер откатывает изменения. При `DEFERRED_T3_OFFLINE` восстанови связь с сервером, при `DEFERRED_ACTIVE_RUNS` заверши активную работу. Повтори исходную команду `setup` или `setup --update` с тем же `--profile`.

Чтобы сохранить изменение до окончания запусков, добавь к `configure` флаги `--defer --yes`. При блокировке мастер запишет запрос в `PENDING_CONFIGURE.json`. Просмотри его и примени после завершения работы в том же профиле.

```powershell
node cli/main.ts configure --defer --yes --project csv-demo --max-calls 3 --profile $profileDir
node cli/main.ts configure --apply-pending --profile $profileDir
node cli/main.ts configure --apply-pending --yes --profile $profileDir
```

### Локальная правка CSV с подписью владельца

Для закреплённого учебного проекта выбери один режим. `--auto-fix` строит diff по очищенной копии CSV без файлов патчей. `--patch <file>` проверяет твой готовый diff в UTF-8. Обе команды ниже включают решение `proceed_local_approval`.

```powershell
node cli/main.ts start --tutorial --auto-fix
# Или для уже исследованного запуска
node cli/main.ts fix --run-id <runId> --patch <file>
```

### Проверка OS isolation для agent mode

Проверь готовность системной изоляции и доступные границы:

```powershell
node cli/main.ts isolation status
node cli/main.ts isolation probe
```

Эти команды проверяют готовность OS sandbox. Режим `agent` при этом остаётся fail-closed с `ISOLATION_UNAVAILABLE`, пока проверка `probeIsolation()` не докажет изоляцию и локально не будет настроен адаптер с закреплённой SHA-256 точкой входа worker. Адаптер живых инструментов (`isolation/agent-tool.ts`, подключённый через `workflows/lib/agent-runtime.ts`) передаёт агенту только очищенные снимки для чтения, без эталонных патчей и секретов, и ограниченную временную рабочую область. Она отделена от ключей владельца, `stateDir`, хранилища T3 и основного репозитория; сеть отключена (`network: false`).

Для каждой ревизии `auto-fix` обязательны ручное одобрение владельца Ed25519 через `cli/approve.ts`, запуск изолированных тестов и независимая проверка ревьюером из отдельного семейства моделей. Внешние поставщики моделей требуют явной локальной настройки оператором.

Сверь полный diff, обоснование, `baseSha`, `patchHash`, `digest`, тесты, лимиты и номер попытки. Только если согласен, выполни напечатанную команду `node cli/main.ts approve ...`. Она ещё раз проверит патч и запишет локальную подпись Ed25519. Подставь выданные `approvalId` и `nonce` в команду `fix --apply` из того же вывода подготовки. В Team поддерживай аренду до конца проверки.

После тестов и независимой проверки кандидат останется в отдельном каталоге в состоянии `READY`. При воспроизводимом сбое тестов или замечаниях проверяющего автоматический режим допускает одну доработку. Её нужно проверить и подписать заново с `--supersede-same-revision`. Чтобы отключить доработку, задай `"autoFix": {"maxReworkRounds": 0}` в проекте локального профиля. Для `research_note_only`, `defer` или `reject` запускай исследование без параметров правки.

## 1. Программы и необязательная быстрая проверка

В PowerShell перейди в этот checkout и проверь доступные программы:

```powershell
Set-Location -LiteralPath '<path-to-repo>'
Get-Command node, git, t3 | Select-Object Name, Source
node --version
git --version
t3 --version
```

Нужны Node.js 24+, Git и T3 Code с CLI. Проверенная связка — Node.js 24.21.0, Git 2.55.0.windows.5 и T3 Code 0.1.16. npm-пакеты и сборка не нужны. Если команда отсутствует, установи соответствующее приложение для Windows, добавь его каталог в PATH и открой новое окно PowerShell. Для T3 открой настольное приложение и проверь доступность `t3.cmd`. На машине пилота его каталог — `<path-to-t3-bin>`. Для автоматической проверки можно указать `$env:T3CODE_LAUNCHER_PATH = '<path-to-t3-bin>\t3.cmd'`. Для ручного сценария нужен `t3.cmd` в PATH.

```powershell
Remove-Item Env:SKIP_LIVE_T3 -ErrorAction SilentlyContinue
node --test --test-concurrency=1 --test-name-pattern='live isolated T3 0.1.16 E2E: triage -> forged refs blocked -> owner Ed25519 approval -> READY' tests/m3-workflows.test.ts
$LASTEXITCODE
```

Ожидай один успешный тест с `READY` в названии и код `0`. Остальные тесты не выбраны фильтром. Тест может работать до 15 минут. Он поднимает изолированный T3 на loopback, создаёт временный Git-репозиторий и локальный bare origin, проверяет triage, отклонение поддельных разрешений и настоящий подписанный допуск до `READY`. Данные исследования, patch и независимый аудит здесь детерминированы фикстурой, а не получены от моделей. Тест очищает свои временные каталоги и сервер; при аварийном прерывании проверь оставшиеся процессы и каталоги `%TEMP%\m3-e2e-*` перед ручной уборкой. Не удаляй чужие каталоги.

Отдельная команда `node --test tests/examples.test.ts` проверяет только CSV до и после патча во временном репозитории; она не проверяет live T3, подпись владельца и `READY`. Подробности фикстуры: [CSV-пример](../examples/csv-first-row/README.md).

## 2. Окно сервера и постоянная синтетическая среда

Следующие команды создают новую отдельную среду вне checkout. Выбери ещё не существующий локальный путь без junction и UNC. Не используй существующее состояние: ключи, журнал и witness принадлежат конкретной среде. Для новой PowerShell-сессии повторно задай переменные путей и те же переменные окружения до запуска сервера.

```powershell
Set-Location -LiteralPath '<path-to-repo>'
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Root = Join-Path $env:USERPROFILE 't3-synthetic-first-run'
if (Test-Path -LiteralPath $Root) { throw 'Каталог уже существует; выбери новый Root' }
New-Item -ItemType Directory -Path $Root | Out-Null
$State = Join-Path $Root 'state'
$T3Base = Join-Path $Root 't3-home'
$Target = Join-Path $Root 'target'
$InstallRoot = Join-Path $Root 'install'
New-Item -ItemType Directory -Path $State, $T3Base, $Target | Out-Null
$Owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $State /inheritance:r /grant:r "${Owner}:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw 'Не удалось ограничить доступ к состоянию' }
Copy-Item -Path '.\examples\csv-first-row\repo\*' -Destination $Target -Recurse
git -C $Target init -b main
if ($LASTEXITCODE -ne 0) { throw 'Ошибка git init' }
git -C $Target -c core.autocrlf=false add -A
if ($LASTEXITCODE -ne 0) { throw 'Ошибка git add' }
git -C $Target -c user.name='Synthetic Owner' -c user.email='owner@example.invalid' -c core.autocrlf=false commit -m 'synthetic base'
if ($LASTEXITCODE -ne 0) { throw 'Ошибка git commit' }
$BaseSha = (git -C $Target rev-parse HEAD).Trim()
$Target = (Get-Item -LiteralPath $Target).FullName
```

Убедись, что каждая команда Git завершилась успешно. Это отдельный локальный репозиторий без remote. Далее policy повторяет параметры фикстуры M3, но закрепляет именно его абсолютный путь и полученный commit. Менять policy во время активного запуска нельзя.

```powershell
$Tests = @(
  'headered input skips only its header and retains data rows',
  'headerless input keeps its first row',
  'UTF-8 BOM is removed without changing the first row',
  'UTF-8 BOM is stripped from parsed header and headerless first cell'
)
$Policy = @{
  projects = @{ 'csv-demo' = @{
    targetRepo = $Target; pinnedSyntheticFixtureSha = $BaseSha
    allowSyntheticFixtureTests = $true; allowDeterministicMode = $true
    allowedSnapshotPaths = @('src/', 'tests/', 'fixtures/'); suiteId = 'csv'
  } }
  authorPolicy = @{ authorId = 'e2e-fixture-author'; authorModelFamily = 'e2e-fixture-model' }
  testSuites = @{ csv = @{
    command = 'node'; args = @('--test', '--test-reporter=tap', 'tests/csv.test.ts')
    entrypoint = 'tests/csv.test.ts'; timeoutMs = 60000; maxOutputBytes = 1000000; requiredTests = $Tests
  } }
}
New-Item -ItemType Directory -Path (Join-Path $State 'config') | Out-Null
$PolicyFile = Join-Path $State 'config\policy.json'
[System.IO.File]::WriteAllText($PolicyFile, ($Policy | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))
$env:T3_WORKFLOW_STATE_DIR = $State
$env:T3_WORKFLOW_POLICY_FILE = $PolicyFile
$Install = node cli/main.ts install --t3-workflows-dir $InstallRoot --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$Install.ok -or !$Install.configValid -or !$Install.settingsUnchanged) { throw 'Установка не завершена' }
$Install | Select-Object workflowsDir, sourceSha, settingsUnchanged
$env:T3CODE_WORKFLOWS = $Install.workflowsDir
$env:T3CODE_HOME = $T3Base
$Settings = Join-Path $T3Base 'userdata\settings.json'
```

Ожидай `settingsUnchanged: True`, SHA текущей версии и каталог `install\workflows`. Установщик не включает Labs. Следующий отдельный блок вручную включает Workflows **только в новом учебном профиле** по сценарию M3. Не заменяй файл настроек действующего профиля.

```powershell
if (Test-Path -LiteralPath $Settings) { throw 'Настройки существуют, проверь профиль' }
New-Item -ItemType Directory -Path (Join-Path $T3Base 'userdata') -ErrorAction Stop | Out-Null
[System.IO.File]::WriteAllText($Settings, '{"workflowsEnabled":true}', [System.Text.UTF8Encoding]::new($false))
```

Проверь права доступа к состоянию и наследование для `keys` после первого одобрения. Запусти отдельный сервер на свободном порту.

```powershell
t3 serve --base-dir $T3Base --port 43127 --host 127.0.0.1 --no-browser
```

Оставь окно сервера открытым. Сервер должен получить переменные **до** запуска; установка только в клиентском окне его окружение не изменит. Если определения не загрузились, проверь вывод сервера и настройку Workflows.

## 3. Окно владельца и очередь

Открой **второе** окно PowerShell. В нём выполни все оставшиеся команды по порядку. При ошибке остановись и прочитай сообщение. Не повторяй команду записи для проверки результата.

```powershell
Set-Location -LiteralPath '<path-to-repo>'
$Root = Join-Path $env:USERPROFILE 't3-synthetic-first-run'
$State = Join-Path $Root 'state'
$Target = Join-Path $Root 'target'
$T3Base = Join-Path $Root 't3-home'
$BaseSha = (git -C $Target rev-parse HEAD).Trim()
$env:T3CODE_HOME = $T3Base
$env:T3_EXECUTABLE = (Get-Command t3.cmd -ErrorAction Stop).Source
$env:T3_WORKFLOW_STATE_DIR = $State
$env:T3_WORKFLOW_POLICY_FILE = Join-Path $State 'config\policy.json'
$env:T3CODE_WORKFLOWS = Join-Path $Root 'install\workflows'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
t3 workflow list --base-dir $T3Base --json
```

Ищи `t3_multi_agent_triage` и `t3_multi_agent_fix`. Если названий нет, проверь окно сервера, флаг Workflows изолированного профиля и каталог с загрузчиками. Передача JSON ниже идёт через [клиент проекта](../engine/t3-cli.ts), который вызывает T3 напрямую и сохраняет кавычки и переносы строк. Вставляй каждый блок целиком, включая строки `@'` и `'@`.

Отдельно можно импортировать одну синтетическую GitHub-карточку в учебную очередь. Этот шаг не обязателен для ручной карточки из раздела 4.

```powershell
node cli/main.ts ingest --input examples/csv-first-row/issues/issue-1.json --project csv-inbox --state-dir $State --json
node cli/main.ts status --state-dir $State --json
```

У первого ответа проверь `ok: true`, `totals.inQueue: 1` и `queuePath`. Повтор того же ввода сохраняет одну карточку. Второй ответ описывает журнал исполнителя. В новой среде ожидаются `auditChainOk: true`, `writesFrozen: false` и ноль квитанций. Импорт не запускает workflow.

## 4. Исследование и решение владельца

Пример повторяет сценарий M3. Карточка, оценки и границы заданы явно. Срок предложения отсчитывается от запуска. Для повторного просмотра используй сохранённый ID. Ключи запуска в этом примере предназначены для одной задачи в новом профиле.

```powershell
$TriStart = @'
import fs from 'node:fs';
import { runT3Async } from './engine/t3-cli.ts';
const policy = JSON.parse(fs.readFileSync(process.env.T3_WORKFLOW_POLICY_FILE, 'utf8'));
const projectId = 'csv-demo', project = policy.projects[projectId];
const uuid = 'b3d26029-a3ff-4391-a614-80bc35cc2111';
const issue = JSON.parse(fs.readFileSync('examples/csv-first-row/issues/issue-1.json', 'utf8'));
const input = {
  mode: 'deterministic', executionPolicy: 'synthetic_trusted_fixture', projectId,
  targetRepo: project.targetRepo, baseSha: project.pinnedSyntheticFixtureSha,
  stateDir: process.env.T3_WORKFLOW_STATE_DIR,
  issue: { kind: 'manual', uuid, card: {
    title: issue.title, body: issue.body, labels: issue.labels, state: 'open',
    author: 'owner', url: 'https://example.invalid/issues/1', updatedAt: '2026-12-15T00:00:00Z'
  } },
  dimensions: {
    impact: { value: 3, evidence: 'owner: breaks CSV imports' },
    urgency: { value: 3, evidence: 'owner: silent data loss' },
    confidence: { value: 3, evidence: 'owner: fixture reproduced' },
    effort: { value: 0, evidence: 'owner: small change' }
  },
  proposalSpec: {
    schemaVersion: '1', projectId, sourceId: 'manual:' + uuid, sourceRevision: '1',
    revisionId: 'rev-csv-' + uuid, goal: 'Preserve the first row and strip the UTF-8 BOM',
    scope: ['src/csv.ts'], exclusions: ['Other encodings'], action: 'apply_local_patch',
    allowedPaths: ['src/csv.ts'], requiredTests: policy.testSuites.csv.requiredTests,
    riskLevel: 'low', limits: { maxFiles: 1, maxLines: 100, maxCalls: 2, timeoutSec: 60 },
    rollbackPlan: 'Discard the isolated candidate workspace',
    expiresAt: new Date(Date.now() + 86400000).toISOString()
  }
};
const r = await runT3Async(['workflow','start','t3_multi_agent_triage','--input',
  JSON.stringify(input),'--key','first-csv-triage','--json']);
process.stdout.write(r.stdout);
'@ | node --input-type=module - | ConvertFrom-Json
$TriRun = $TriStart.run.runId
if ($LASTEXITCODE -ne 0 -or !$TriRun) { throw 'Нет ID запуска triage' }
$TriRun
Set-Content -LiteralPath (Join-Path $State 'triage-run.txt') -Value $TriRun -Encoding UTF8
t3 workflow questions --base-dir $T3Base --json
```

Дождись вопроса `owner-proposal` для своего `$TriRun`. Для обновления повторяй только последнюю команду. Изучи `request.data` с предложением, SHA, digest и спорными вопросами. Продолжай только если согласен с целью, единственным файлом `src/csv.ts`, тестами, лимитами и сроком. Также доступны `research_note_only`, `defer` и `reject`. После любого из этих трёх ответов остановись.

```powershell
$env:CSV_TRI_RUN = $TriRun
@'
import { runT3Async } from './engine/t3-cli.ts';
const id = process.env.CSV_TRI_RUN;
const q = JSON.parse((await runT3Async(['workflow','questions','--json'])).stdout)
  .find(x => x.runId === id && x.name === 'owner-proposal');
if (!q?.request?.data?.proposal) throw Error('No pending proposal');
const choice = 'proceed_local_approval';
await runT3Async(['workflow','signal',JSON.stringify({choice}),'--run',id,'--wait','owner-proposal']);
'@ | node --input-type=module -
if ($LASTEXITCODE -ne 0) { throw 'Проверь вопрос и состояние запуска' }
t3 workflow show $TriRun --base-dir $T3Base --json
```

Повторяй только `show` до статуса `completed`. В `run.result` проверь `route: local_fix_proposal`, `decision: proceed_local_approval`, `writes: 0`, совпадение digest с вопросом и записку `noteMarkdown`. Этот выбор ещё не разрешает запись.

## 5. Локальный кандидат и подпись

Сначала прочитай готовый патч. Следующий блок извлекает предложение без повторного форматирования дат PowerShell, сверяет digest, сохраняет предложение и запускает отдельный fix. Патч подготовлен заранее и передаётся явно.

```powershell
Get-Content -Raw -Encoding UTF8 -LiteralPath 'examples/csv-first-row/expected-fix.patch'
$FixStart = @'
import fs from 'node:fs';
import path from 'node:path';
import { runT3Async } from './engine/t3-cli.ts';
import { computeProposalDigest } from './engine/canonical.ts';
const stateDir = process.env.T3_WORKFLOW_STATE_DIR;
const policy = JSON.parse(fs.readFileSync(process.env.T3_WORKFLOW_POLICY_FILE, 'utf8'));
const project = policy.projects['csv-demo'];
const {run} = JSON.parse((await runT3Async(['workflow','show',process.env.CSV_TRI_RUN,'--json'])).stdout);
const t = run.result;
if (run.status !== 'completed' || t?.route !== 'local_fix_proposal' || t.writes !== 0 ||
    t.decision !== 'proceed_local_approval' || t.baseSha !== project.pinnedSyntheticFixtureSha ||
    computeProposalDigest(t.proposal) !== t.digest) throw Error('Check triage result');
fs.writeFileSync(path.join(stateDir, 'proposal.json'), JSON.stringify(t.proposal, null, 2), {flag:'wx'});
const input = {
  mode: 'deterministic', stateDir, targetRepo: project.targetRepo, baseSha: t.baseSha,
  proposal: t.proposal, digest: t.digest, ...policy.authorPolicy,
  patch: fs.readFileSync('examples/csv-first-row/expected-fix.patch', 'utf8'),
  testSuite: { suiteId: 'csv', ...policy.testSuites.csv }
};
const r = await runT3Async(['workflow','start','t3_multi_agent_fix','--input',
  JSON.stringify(input),'--key','first-csv-fix','--json']);
process.stdout.write(r.stdout);
'@ | node --input-type=module - | ConvertFrom-Json
$FixRun = $FixStart.run.runId
if ($LASTEXITCODE -ne 0 -or !$FixRun) { throw 'Проверь запуск fix и сохранённое предложение' }
$Proposal = Join-Path $State 'proposal.json'
Get-Content -Raw -Encoding UTF8 -LiteralPath $Proposal
$FixRun
Set-Content -LiteralPath (Join-Path $State 'fix-run.txt') -Value $FixRun -Encoding UTF8
t3 workflow show $FixRun --base-dir $T3Base --json
```

Повторяй только `show` до ожидания `local-approval-ref` после шага `prepare`. Это ожидание сигнала, а не вопрос triage. Если ID, SHA, digest, пути, тесты, срок или патч не совпадают с ожидаемыми, остановись. **Выполнение следующей команды подписывает разрешение владельца.** Используй ID fix, не triage.

```powershell
$Approval = node cli/main.ts approve --proposal $Proposal --run-id $FixRun --action apply_local_patch --state-dir $State --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$Approval.ok -or !$Approval.approvalId -or !$Approval.nonce -or $Approval.runId -ne $FixRun) { throw 'Нет действительного допуска' }
$Approval | Select-Object runId, digest, action, expiresAt
```

Проверь digest по результату triage. Если передумал, выполни `node cli/main.ts revoke --approval-id $Approval.approvalId --reason 'отозвано владельцем' --state-dir $State` и остановись. Отзыв не отменяет уже совершённое действие. Для продолжения передай только ссылку на одобрение. Закрытый ключ остаётся в каталоге владельца.

```powershell
@'
import { runT3Async } from './engine/t3-cli.ts';
const [id,approvalId,nonce] = process.argv.slice(2);
if (!id || !approvalId || !nonce) throw Error('Missing approval reference');
await runT3Async(['workflow','signal',JSON.stringify({approvalId,nonce}),
  '--run',id,'--wait','local-approval-ref']);
'@ | node --input-type=module - $FixRun $Approval.approvalId $Approval.nonce
if ($LASTEXITCODE -ne 0) { throw 'Сверь состояние fix до любых дальнейших действий' }
t3 workflow show $FixRun --base-dir $T3Base --json
```

## 6. Проверка результата и остановка

Повторяй только команду просмотра до завершения. Статус `completed` сам по себе не доказывает готовность. Проверь `ok: true`, `phase: READY`, `candidateWrites: 1`, `targetWrites: 0`, digest и SHA базы. В `testReport` должны быть все четыре обязательных теста, `complete: true`, ноль ошибок и пропусков. Ожидай `review.verdict: clean`, пустой список замечаний и `review.reviewerId: independent-static-auditor`.

```powershell
$Done = t3 workflow show $FixRun --base-dir $T3Base --json | ConvertFrom-Json
$Result = $Done.run.result
$Result | ConvertTo-Json -Depth 30
if (!$Result.ok -or $Result.phase -ne 'READY' -or $Result.digest -ne $Approval.digest -or $Result.receipt.baseSha -ne $BaseSha) { throw 'Проверь результат и квитанцию' }
$Receipt = $Result.receipt
git -C $Receipt.workspacePath diff $Receipt.baseSha $Receipt.candidateSha
git -C $Target status --short
git -C $Target rev-parse HEAD
node cli/main.ts status --state-dir $State --json
```

В diff ожидается только исправление `src/csv.ts`. Проверь `candidateSha`, `patchHash` и `diffHash` в квитанции. В исходном проекте вывод `status --short` пуст, HEAD равен `$BaseSha`. В свежем журнале одна квитанция. Кандидат остаётся локальным в `workspacePath`.

При `UNKNOWN`, `CONFLICT` или `WRITES_FROZEN` останови дальнейшие записи и сохрани состояние. [Порядок восстановления](../README.md) требует сверки доказательств до повтора. После завершения активных запусков останови сервер через Ctrl+C в первом окне. Сохрани `$Root`, журнал, ключи и witness. Для просмотра старого запуска после перезапуска используй тот же профиль, политику и ID. Не создавай среду повторно поверх существующей.

## 7. Как вернуться к результату позже

Если сервер остановлен, в первом окне восстанови окружение без переустановки.

```powershell
$Root = Join-Path $env:USERPROFILE 't3-synthetic-first-run'
$env:T3CODE_HOME = Join-Path $Root 't3-home'
$env:T3CODE_WORKFLOWS = Join-Path $Root 'install\workflows'
$env:T3_WORKFLOW_STATE_DIR = Join-Path $Root 'state'
$env:T3_WORKFLOW_POLICY_FILE = Join-Path $env:T3_WORKFLOW_STATE_DIR 'config\policy.json'
t3 serve --base-dir $env:T3CODE_HOME --port 43127 --host 127.0.0.1 --no-browser
```

Во втором окне повтори первый блок раздела 3 и прочитай результаты по сохранённым ID.

```powershell
$TriRun = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $State 'triage-run.txt')
$FixRun = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $State 'fix-run.txt')
t3 workflow show $TriRun --base-dir $T3Base --json
t3 workflow show $FixRun --base-dir $T3Base --json
```
