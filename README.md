# T3 Multi-Agent Workflow

[Flow Team 1.7.0 installation and upgrades](docs/COORDINATOR.md) · [Automatic delivery and diagnostics](docs/OBSERVABILITY.md)

Flow 1.7.0 supports one shared Team coordinator and consent-based telemetry. Solo works offline. A read-only receiver dashboard can be deployed separately.

Проект собирает снимки GitHub Issues или ручные карточки, помогает исследовать их через T3 Workflows и подготавливает локального кандидата. Одобрение записи принимает отдельный локальный CLI владельца. Кандидат `READY` остаётся локальным до отдельного решения владельца.

## С чего начать

Нужны Node.js 24+ и Git. T3 Code 0.1.16 нужен только для запуска через Workflows (`--via t3`).

```sh
node cli/main.ts demo      # учебный CSV во временном профиле: предложение, журнал, ID запуска
node cli/main.ts setup     # настройка: самостоятельно, через своего ИИ-агента или учебный пример; Solo или Team
node cli/main.ts doctor    # что не готово и как исправить
```

Режим **Solo** — по умолчанию и для обновлённых установок v1: без сервера, учётной записи и телеметрии. **Team** включается явно для проекта по общим правилам `.orchestration/team.json` ([TEAM.md](docs/TEAM.md)). Все команды — в [быстром пути первого запуска](docs/FIRST_RUN.md#0-быстрый-путь-v11) и `node cli/main.ts --help`.

Другие возможности:

- Доставка событий и отметка «последнее подтверждено» в Team, только после согласия на состав данных: [OBSERVABILITY.md](docs/OBSERVABILITY.md).
- Встроенная read-only панель для данных Team через свой receiver и для локального Solo-журнала: [руководство по наблюдаемости](docs/OBSERVABILITY.md#read-only-dashboard).
- Назначение задачи одному исполнителю, проверка в GitHub только на чтение, проверка CI по SHA: [COLLABORATION.md](docs/COLLABORATION.md).
- OS isolation: `node cli/main.ts isolation status` and `node cli/main.ts isolation probe` (Linux `bwrap`, Windows `AppContainer`). The Ed25519 release signature is verified using `flow-manifest.sig`.

**Доверенный пилот.** Один владелец, синтетические данные и разрешённая копия репозитория с закреплённым SHA. Ручной путь v1 описан в [пошаговом примере CSV в PowerShell](docs/FIRST_RUN.md).

```text
Недоверенный Issue
       │ снимок и очистка; без .git
       ▼
T3 Workflows: параллельное исследование ── ask/диалог с владельцем
       │ доверенное серверное состояние задаётся env (не payload)
       ▼
Доверенный локальный CLI владельца ── Ed25519-подпись
       │
       ▼
SQLite TrustedExecutor: BEGIN IMMEDIATE + Witness против отката
       │ Detached Apply → тестовый runner с очищенным окружением
       ▼
Независимая проверка кандидата
       │ только при совпадении свидетельств
       ▼
Локальный кандидат READY
```

## Что делает приложение

| Этап | Действие и результат |
| --- | --- |
| Вход | `ingest` принимает файл JSON или ручную карточку с постоянным UUID. Ядро поддерживает чтение GitHub Issues, пагинацию, курсор и повторную сверку. PR исключаются. Очередь хранит ревизии, различает повторные и запоздалые события. |
| Отбор | Точные повторы объединяются по идентификатору. Для похожих задач предлагается связь. Оценка опирается на влияние, срочность, уверенность и трудоёмкость. Проверяются зависимости и циклы. `calibrate` сравнивает результаты с разметкой владельца. |
| Исследование | `t3_multi_agent_triage` готовит снимок без Git-метаданных, параллельно проверяет воспроизведение и влияние, собирает источники, гипотезы, альтернативы и разногласия. После проверки возвращает записку или предложение с SHA базы, границами, тестами, сроком и digest. |
| Решение | На вопрос `owner-proposal` можно оставить только записку, отложить или отклонить задачу, а при наличии предложения перейти к локальному согласованию. Этот ответ не разрешает запись. |
| Применение | Для `t3_multi_agent_fix` владелец передаёт проверенные предложение, digest и готовый патч. `approve` подписывает допуск для конкретного запуска, `revoke` отзывает его. Исполнитель контролирует пути, лимиты, актуальность базы и право записи, сохраняет намерение и квитанцию. |
| Приёмка | Изменения применяются в отдельном рабочем каталоге. Тесты из доверенной политики и независимая проверка относятся к одному кандидату. Успех даёт `READY`, SHA, хеши патча и diff, путь к кандидату, отчёт тестов и заключение. |
| Эксплуатация | `status` показывает разрешения, отзывы, намерения, блокировки, счётчики и целостность журнала. `reconcile` поддерживает резервное копирование, проверку восстановления и сверку после подтверждённой остановки писателя. |

В режиме `deterministic` пример использует локальные проверки и готовый патч CSV. Flow 1.7.0 включает нейтральный self-hosted адаптер живых инструментов агента с изоляцией ОС: `isolation/agent-tool.ts`, подключённый через `workflows/lib/agent-runtime.ts`. В Windows он работает через AppContainer и Job Object без прав администратора и ограничивает память, процессы, время, вывод и временную область; в Linux использует `bwrap` и `prlimit`. Режим `agent` остаётся fail-closed с `ISOLATION_UNAVAILABLE`, пока `probeIsolation()` не подтвердит изоляцию ОС и `createSandboxedAgentAdapter(...)` не получит настроенную точку входа worker, закреплённую SHA-256. Ненастроенные вызовы T3 `agent.try()` также fail-closed. На Windows проверен синтетический CSV end-to-end цикл `triage` → `auto-fix` → ручное одобрение Ed25519 → изолированные тесты → независимая проверка между семействами моделей → локальная приёмка `READY`; эталонные патчи исключены из входных данных. Подключение внешних поставщиков моделей оператор настраивает отдельно, со своими учётными записями и лимитами; повторная проверка на нативном Linux `bwrap` зависит от платформы. Импорт очереди не запускает работу и не генерирует патч. Передача данных между CLI, triage и fix остаётся за владельцем.

Для Team-развёртываний координатора опция `hosted.allowDisjointBase` включается только по явному выбору оператора; см. [настройку координатора](docs/COORDINATOR.md).

## Структура

```text
triage.ts                 проверяемая конфигурация пилота
flow.json                 версия Flow и проверенные версии Node/T3
shared/                   схема правил команды (.orchestration/team.json)
engine/                   доменная логика, исполнитель, журнал и проверки
workflows/                определения T3 (triage.ts, fix.ts) и вспомогательный код
paths/                    заметка исследования и локальный кандидат
cli/                      доверенные команды владельца
telemetry/ server/        схема событий, очередь доставки; тестовые приёмник и реестр назначений
collab/                   назначения, GitHub только на чтение, проверка CI
isolation/                OS sandbox checks
tools/                    сборка выпуска
examples/csv-first-row/   безопасный синтетический пример
tests/                    контрактные, модульные и интеграционные тесты
docs/                     первый запуск, настройка и эксплуатация
```

## Требования

- Node.js 24+ (нативное удаление типов TypeScript и `node:sqlite`).
- Git.
- Проверенная версия T3 Code для Workflows и живых проверок — 0.1.16. Для локального CLI запущенный сервер не нужен.
- Дополнительные npm-пакеты не требуются.

## Доверенное серверное состояние

Workflows `t3_multi_agent_triage` и `t3_multi_agent_fix` не доверяют тому, что передано в payload. Сервер T3 задаёт в своём окружении два обязательных абсолютных пути, и только они определяют границы доверия:

- **`T3_WORKFLOW_STATE_DIR`** — единственный доверенный корень: журнал исполнителя `executor.sqlite`, ключ владельца `keys/`, рабочий каталог `work/`, снимки и кандидаты. Любой payload со `stateDir`, не совпадающим с этим корнем, отклоняется (`trustedStateDir`) до выполнения шага, поэтому подменить каталог состояния извне нельзя.
- **`T3_WORKFLOW_POLICY_FILE`** — абсолютный путь к JSON-политике внутри `<T3_WORKFLOW_STATE_DIR>/config`. Только из неё читаются тестовые наборы (`testSuites`), флаг запуска синтетических тестов (`allowSyntheticFixtureTests`), авторская политика, модель независимого ревьюера и конфигурация `agentProject`. Payload не может выбрать тестовый набор, задать команду или подменить модель ревьюера: `testSuitesFromPayload` ищет `suiteId` именно в серверной политике и требует подписанный `requiredTests` из предложения.

Ключ владельца для проверки подписи в `fix` читается только из `<stateDir>/keys/owner_ed25519.pub.pem`, а не из payload. Итог: внешний вызов не может подменить каталог состояния, тестовые наборы, ключ владельца или модель независимого ревью.

## Быстрый старт

Начни с [руководства для Windows](docs/FIRST_RUN.md). Оно разделяет временную проверку и ручной запуск с собственным состоянием. Для работы приложения не нужно повторять полный регресс.

### Проверки для разработчика

Из корня репозитория выполните полный набор v1 из 10 файлов (без `SKIP_LIVE_T3=1`):

```sh
node --test --test-concurrency=1 tests/contract.test.mjs tests/m1-core.test.ts tests/m2-queue.test.ts tests/m3-workflows.test.ts tests/m4-executor.test.ts tests/m4-security.test.ts tests/m5-gates.test.ts tests/m6-recovery.test.ts tests/cli.test.ts tests/examples.test.ts
```

Полный последовательный прогон v1 и всех дополнений v1.1–v1.4 в PowerShell из Git-копии с Node.js 24 и T3 Code 0.1.16. Для изоляции на уровне ОС используются bubblewrap (`bwrap`) в Linux и встроенный AppContainer в Windows.

```powershell
Remove-Item Env:SKIP_LIVE_T3 -ErrorAction SilentlyContinue
$files = Get-ChildItem tests -File | Where-Object Name -Match '\.test\.(ts|mjs)$' | Sort-Object Name
node --test --test-concurrency=1 $files.FullName
$LASTEXITCODE
```


CSV-пример можно запустить отдельно:

```sh
node --test tests/examples.test.ts
```

Он создаёт одноразовый временный Git-репозиторий: проверяет ожидаемый отказ тестов до патча и успех после. Сеть, токены и push не используются. См. [описание примера](examples/csv-first-row/README.md) и [прохождение](examples/csv-first-row/walkthrough.md).

### Установка определений T3

```sh
node cli/main.ts install --t3-workflows-dir "$HOME/t3-synthetic-first-run/install" --json
```

Команда валидирует корневой `triage.ts` и сохраняет версионированную копию исходников. В `install/workflows` появляются загрузчики `triage.ts`, `fix.ts`, `lib/research.ts`, `lib/snapshot.ts` и манифест `VERSION.json` с SHA и хешами файлов. Для `T3CODE_WORKFLOWS` используй значение `workflowsDir` из ответа установщика. Глобальный `settings.json` не меняется. При необходимости включи Workflows вручную в Settings → Labs отдельного профиля.

### Локальные команды владельца

CLI по умолчанию хранит ключи и состояние вне Git checkout в `%USERPROFILE%/.t3-orchestration/state` (Windows) или `$HOME/.t3-orchestration/state`. Для демонстрации задай отдельный `STATE` вне репозитория. `ingest` принимает объект или массив JSON и возвращает путь к очереди и итоги импорта. `status` отдельно проверяет журнал исполнителя. Примеры ниже используют синтаксис sh. Для передачи JSON в Windows через `t3.cmd` используй [инструкцию PowerShell](docs/FIRST_RUN.md).

```sh
node cli/main.ts ingest --input examples/csv-first-row/issues/issue-1.json --project csv-demo --state-dir "$STATE"
node cli/main.ts status --state-dir "$STATE"
```

Для ожидающего `t3_multi_agent_fix` укажите путь к проверенному предложению в `PROPOSAL`, ID этого запуска в `FIX_RUN_ID` и значение серверного `T3_WORKFLOW_STATE_DIR` в `STATE`. CLI создаёт Ed25519-ключ владельца в каталоге состояния.

```sh
node cli/main.ts approve --proposal "$PROPOSAL" --run-id "$FIX_RUN_ID" --action apply_local_patch --state-dir "$STATE" --json
```

Когда запуск ожидает `local-approval-ref`, подставьте `approvalId` и `nonce` из успешного ответа в JSON ниже. В `T3_BASE_DIR` укажите каталог, с которым запущен этот экземпляр T3.

```sh
t3 workflow signal '{"approvalId":"<approvalId>","nonce":"<nonce>"}' --run "$FIX_RUN_ID" --wait local-approval-ref --base-dir "$T3_BASE_DIR"
```

T3 проверяет подписанное разрешение по ID запуска, digest предложения, nonce и действию. Без `--nonce` CLI генерирует nonce. Без `--run-id` используется ручной режим `manual`, который не подходит для другого ожидающего запуска. Для сырого digest вместо предложения требуется `--unsafe-raw-digest`.

Только для отзыва разрешения укажите его ID в `APPROVAL_ID` и выполните отдельную команду.

```sh
node cli/main.ts revoke --approval-id "$APPROVAL_ID" --reason "отозвано владельцем" --state-dir "$STATE"
```

Остальные проверяемые операции:

```sh
node cli/main.ts reconcile --backup <backup.sqlite> --state-dir "$STATE"
node cli/main.ts reconcile --intent-id <id> --writer-stopped --workspace-revoked --fence-hash <hash> --fenced-by <name> --stopped-at <time> --state-dir "$STATE"
node cli/main.ts reconcile --restore-check <backup.sqlite> --restore-dir <dir> --witness-seq <n> --witness-hash <hash> --witness-state-hash <hash>
node cli/main.ts calibrate --pairs <labeled-pairs.json> --cards <labeled-cards.json>
```

Для `--restore-check` допустимы `--witness-file` либо все три значения `--witness-seq`, `--witness-hash` и `--witness-state-hash`. Флаги ограждения для незавершённого intent соответствуют `node cli/main.ts --help`. `calibrate` требует размеченные данные: не менее 30 пар (20 для настройки и 10 контрольных) и 20 карточек владельца. Восстановление резервной копии запускайте в новый каталог с независимым witness. См. `node cli/main.ts --help`.

## Восстановление и эксплуатация

- `UNKNOWN` означает, что результат действия не подтверждён: остановите дальнейшие записи, сохраните артефакты и сверяйте фактическое состояние workspace и журнал. Не повторяйте действие вслепую.
- `CONFLICT` требует ручной проверки конкурирующих событий/свидетельств и нового согласования; не переводите его вручную в готовность.
- При `writes_frozen`/`WRITES_FROZEN` остановите писателей и сохраните каталог состояния средствами ОС для расследования: скопируйте `executor.sqlite`, `executor.sqlite-wal`, `executor.sqlite-shm` и `witness.json`, сохраняя `writes_frozen`. Затем восстановите последний доверенный backup, созданный до инцидента и хранящийся вне `stateDir` или в `<stateDir>/backups/`, в новый пустой каталог: `node cli/main.ts reconcile --restore-check <prev-backup.sqlite> --restore-dir <fresh-dir> --witness-file <witness.json> --json`. Вместо файла witness можно передать `--witness-seq`, `--witness-hash` и `--witness-state-hash`. Перед возобновлением убедитесь, что `witnessComplete: true` и `writesFrozen: false`; не сбрасывайте `writes_frozen` вручную. Несовпадение witness или откат оставляет запись замороженной.
- Для незавершённого intent сверка требует доказательств остановки writer и отзыва доступа workspace, а также hash доказательства, исполнителя и времени. Без полного fencing разрешение не снимается.
- Делай резервную копию через `reconcile --backup` при остановленных писателях. Исполнитель использует SQLite `VACUUM INTO`. Сохраняй соответствующий `witness.json` отдельно от базы и сверяй при восстановлении. При расхождении проверь состояние и не используй неподтверждённую пару.
- Меняйте workflow по правилу `v1 → v2`: создайте новую версионированную копию, не перезаписывайте определение, нужное активным запускам. Сверьте версии схемы и определения до возобновления старых запусков.
- В Windows храните состояние вне checkout и ограничьте ACL каталога `keys/` и состояния владельцем. CLI создаёт ключи с ограниченными правами и применяет ACL на Windows; проверьте фактические наследуемые ACL и резервные копии. Пути с пробелами/кириллицей допустимы; junction, UNC и выход за разрешённые пути требуют отказа.

## Границы пилота и гарантии

Нет автоматических push, PR, merge, deploy или включения Labs. Issue считается недоверенным вводом; T3 получает очищенный снимок без `.git`. Решение о записи и Ed25519-подпись принадлежат локальному владельцу CLI. Исполнитель сериализует транзакции через `BEGIN IMMEDIATE`, ведёт SQLite-журнал и witness для обнаружения отката; применение отделено от исследовательского workflow. Результат тестов и независимого ревью должен относиться к тому же кандидату.

Секреты и приватные ключи не помещайте в Git, issue, предложения или логи. Не коммитьте каталоги состояния, базы и ключи. Без подтверждённой изоляции ОС запуск тестов из снимка заблокирован.

Ключи владельца находятся в `keys/owner_ed25519.pem` и `keys/owner_ed25519.pub.pem`. Команды просмотра не загружают закрытый ключ. Для повторной доставки ручной карточки используй прежний `--manual-uuid`. При обновлении очереди сохраняй файл блокировки `<queuePath>.lock.db` рядом с JSON и обновляй всех писателей одновременно. При `QUEUE_RELEASE` с `queueCommitted: true` проверь очередь перед повтором.
