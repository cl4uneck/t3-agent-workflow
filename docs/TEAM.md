# Режим Team: общие правила проекта

Режим **Solo** — по умолчанию. Он работает без сервера, учётной записи и отправки телеметрии. **Team** включается только явно для выбранного проекта и только после того, как владелец установки принял и закрепил правила команды. Автоматического перехода Team → Solo нет: при любом нарушении запуск останавливается с объяснением.

## Что хранится где

| Где | Что | Кто доверяет |
| --- | --- | --- |
| Репозиторий проекта, `.orchestration/team.json` | Общие правила: `projectId`, допустимая версия Flow, обязательные роли, разрешённые модели и семейства, границы путей и действий, обязательные тесты, правила ревью, журнал, лимиты | Только после явного `--accept-team-rules`. Правила читаются из коммита (`git show <sha>:.orchestration/team.json`), а не из рабочей копии |
| `<profile>/state/config/team/<projectId>/<hash>.json` | Закреплённая копия принятых правил (только чтение) | Доверенный профиль. Хеш проверяется при каждой загрузке |
| `<profile>/profile.json` | Личные настройки: репозиторий, SHA, модели, ключи, лимиты, каталог состояния | Только локально, вне Git |
| `<profile>/state/config/policy.json` | Серверная политика T3 (`T3_WORKFLOW_POLICY_FILE`), вычисленная из действующей политики | Доверенный профиль |

Изменение `.orchestration/team.json` в ветке не расширяет полномочий. Если правила по SHA проекта отличаются от закреплённых, `doctor` и `start` возвращают `TEAM_RULES_CHANGED`. Новые правила принимаются отдельно командой `projects accept-rules`, которая показывает разницу.

For a shared dispatcher use the [matched Team coordinator](COORDINATOR.md). A policy requesting automatic delivery requires a separate [participant agreement](OBSERVABILITY.md). The example below keeps delivery local.

## Формат `team.json`

```json
{
  "schemaVersion": 1,
  "kind": "t3-flow-team",
  "projectId": "csv-demo",
  "flowVersion": "^1.1.0",
  "roles": { "required": ["research_reproduction", "research_impact", "author", "reviewer"] },
  "models": {
    "reviewer": { "allowed": ["codex/gpt-6-luna"], "families": ["openai"] }
  },
  "paths": { "allowed": ["src/"], "blocked": ["secrets/"] },
  "actions": { "allowed": ["propose", "research_note", "apply_local_patch"] },
  "tests": { "required": ["csv"] },
  "review": { "independent": true, "distinctModelFamily": true, "minReviewers": 1 },
  "journal": { "local": "required", "delivery": "none", "retentionDays": 30 },
  "limits": { "maxCalls": 4, "maxDurationMs": 300000, "maxConcurrency": 4, "approvalTtlSec": 3600 }
}
```

Неизвестные поля отклоняются (`TEAM_RULES_INVALID`). Роль `reviewer` обязательна, `review.independent: false` недопустим, `journal.local` всегда `required`. `flowVersion` принимает `^`, `~`, `=` или точную версию. Предварительная версия (`1.1.0-dev`) подходит только при явном указании.

`journal.delivery` — `none` или `team-receiver`. Отправка событий доступна с v1.2 и требует согласования состава данных и получателя (BL-18). Ключи, учётные записи, пути и тексты задач в `team.json` не записываются.

## Как считается действующая политика

| Параметр | Правило | Конфликт |
| --- | --- | --- |
| Разрешённые пути, действия, модели | Пересечение командных и личных | `PATHS_EMPTY`, `ACTIONS_EMPTY`, `MODEL_NOT_ALLOWED`, `MODEL_FAMILY_NOT_ALLOWED` |
| Запрещённые пути, обязательные тесты | Объединение | `TEST_SUITE_UNDEFINED`, если тест не определён локально |
| Ревью | Строже из двух, ослабление — ошибка | `REVIEW_DISABLED`, `REVIEW_WEAKENED`, `REVIEWER_NOT_INDEPENDENT` |
| Лимиты | Минимум из двух | — |
| Роли | Каждой обязательной роли назначена модель (в режиме `agent`) | `ROLE_UNASSIGNED`, `MODEL_UNAVAILABLE` |
| Версия Flow, проект | Совпадение | `FLOW_VERSION_MISMATCH`, `TEAM_PROJECT_MISMATCH` |

`configure --project <id>` и `doctor --project <id>` показывают действующую политику с происхождением каждого значения (`team`, `local`, `team∩local`, `team∪local`, `max(team,local)`, `min(team,local)`) без секретов. Тестовые наборы с командами остаются в личном профиле: репозиторий не может задать команду, которую выполнит исполнитель.

## Включение Team

```sh
# 1. Владелец правил коммитит .orchestration/team.json в репозиторий проекта.
# 2. Каждый участник на своей машине, со своим профилем и ключами:
node cli/main.ts setup --mode team --project csv-demo --repo <путь к копии> --sha <коммит> --tests csv --accept-team-rules
node cli/main.ts doctor --project csv-demo
# 3. Новые правила после изменения в репозитории:
node cli/main.ts projects accept-rules --project csv-demo --sha <новый коммит> --yes
```

Переключение в Solo выполняется только явно: `configure --project <id> --mode solo --yes`. Локальная пометка или переключение в Solo не отменяет командных проверок CI (v1.3).

## Восстановление закреплённых правил

При `TEAM_PIN_MISSING` проверь, что команда показывает ожидаемые SHA и хеш правил. Первую команду можно повторить без сохранения. После подтверждения Flow восстановит копию из закреплённого коммита, даже если хеш остался прежним.

```sh
node cli/main.ts projects accept-rules --project csv-demo
node cli/main.ts projects accept-rules --project csv-demo --yes
node cli/main.ts doctor --project csv-demo
node cli/main.ts setup --update
```

При неудачной самопроверке обновление возвращает ненулевой код и восстанавливает прежние настройки, резервные копии и активную версию. Если файл правил повреждён, сохрани его для диагностики и восстанови проверенную копию из резервной копии профиля.

## Одобрение патча

При выборе через `--state-dir` Flow сверяет реальный каталог состояния и идентификатор установки с профилем. Без соответствующего профиля управляемый проект подписать нельзя. Для перенесённого состояния укажи `--profile <путь>`.

Журнал сохраняет хеш действующей политики проекта вместе с одобрением. Перед применением патча Flow повторно проверяет SHA, пути, действия, обязательные тесты и срок подписанного разрешения. Перед запуском тестов, экспортом снимка кандидата и выдачей `READY` Flow снова сверяет разрешение и хеш политики. Уже начавшийся шаг при изменении политики не прерывается. После изменения политики или для старого одобрения управляемого проекта без хеша потребуется новое одобрение. Переход на новую ревизию проекта сам по себе новых прав не даёт.
