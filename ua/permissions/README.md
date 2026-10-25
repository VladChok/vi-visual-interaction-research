# ua/permissions — UA-2b PermissionStore (SQLite Durable Object)

Отдельная LEGO-деталь Universal Admin: постоянное хранилище политики прав UA-1 (`ua.policy/1`) по UA-2b DESIGN R1. Один SQLite Durable Object `UaPermissionStore`, один объект с именем `policy`, и Permission Worker с двумя именованными entrypoints.

UA-2b-I1 — только локальная реализация. Ни один развёрнутый Worker её не подключает: Gateway, Admin Worker, AccessUser, UA-1 и рантайм UA-2a не менялись, production-подписи нет, Wrangler-конфигов вне `tests/fixtures/ua-permissions/` нет.

```
Gateway ──service binding──▶ PermissionReader.snapshot() ─┐
                                                          ├─▶ UaPermissionStore ("policy", SQLite)
Admin   ──service binding──▶ PermissionWriter.replace()…  ┘    только Permission Worker держит DO binding
```

## Файлы

| Файл | Что внутри |
|---|---|
| `core.mjs` | Чистая логика: canonical JSON, SHA-256, проверка документа через `compilePolicy()` UA-1, правило permissionVersion (D6), разбор и проверка write envelope (HMAC-SHA-256), ключи. Без хранилища и Cloudflare API. |
| `schema.mjs` | SQLite-схема v1 и миграция (как `worker/v2/do/schema.mjs`). |
| `PermissionStore.mjs` | `UaPermissionStore` — DO: snapshot, CAS-запись, идемпотентность, версии, хранение. |
| `worker.mjs` | Permission Worker: `PermissionReader`, `PermissionWriter`, экспорт DO-класса, `fetch` → 404. |
| `adapter.mjs` | `createPermissionReader(binding)` — превращает binding к `PermissionReader` в контракт `PermissionStore` из UA-2a. |
| `index.mjs` | Публичный API для Node и Workers (без DO-класса). |

## Контракт

```js
// Gateway (только PermissionReader):
const store = createPermissionReader(env.PERMISSIONS);
await store.snapshot();   // → { policyVersion, document } | throws 'permissions_unavailable'

// Admin plane (только PermissionWriter):
await env.PERMISSIONS.replace(document, expectedPolicyVersion, { envelope });
  // → { ok: true, policyVersion, digest, replayed }
  // → { ok: false, reason, currentVersion?, replayed? }
await env.PERMISSIONS.currentVersion();            // → number, 0 = пусто
await env.PERMISSIONS.getVersion(policyVersion);   // → { policyVersion, document, digest, createdAt, actor, changeId } | null
await env.PERMISSIONS.listVersions({ before, limit }); // → метаданные, новые первыми, limit ≤ 50
```

- `snapshot()` всегда отдаёт одну целую версию head, перечитанную из SQLite и сверенную с её digest и собственным `policyVersion`. Кэша, повторов и запасной копии нет.
- Пустое хранилище, сбой схемы, несовпадение digest, ошибка конфигурации или хранилища → одна общая ошибка `permissions_unavailable`. Gate UA-2a превращает её в DENY 503 `permissions_unavailable`. Политики по умолчанию нет.
- `replace()` — compare-and-swap целого документа. Причины отказа: `version_conflict`, `version_not_next`, `invalid_policy`, `document_too_large`, `idempotency_conflict`, `envelope_invalid`. Сбой — это не отказ, а исключение `permissions_unavailable`.
- Документ проверяется только UA-1 `compilePolicy()`. Второго движка прав здесь нет. Отклонённый документ ничего не меняет в политике.

## RPC-изоляция (G0)

workerd открывает по RPC все публичные методы класса entrypoint, **включая унаследованные** (доказано в `tests/ua-g0-rpc-isolation.test.mjs`). Поэтому:

- `PermissionReader` объявляет только `snapshot()` и не наследует `PermissionWriter` (общий предок — только `WorkerEntrypoint`).
- Вспомогательные функции — функции модуля, не методы.
- Gateway получает service binding **только** с `"entrypoint": "PermissionReader"` и никакого DO binding. Binding без `entrypoint` указывает на default export, который отвечает только 404.
- Write envelope — вторая линия: даже Gateway, ошибочно привязанный к `PermissionWriter`, без действующего ключа ничего не запишет.

## SQLite-схема (v1)

| Таблица | Назначение |
|---|---|
| `meta` | `schema_version` (версия новее кода или нечитаемая → fail closed) и `policy_high_water` — наибольший когда-либо принятый `policyVersion`. |
| `change` | Одна строка на **аутентифицированную** попытку записи, принятую или отклонённую: `change_id`, fingerprint, actor, key_version, base_version, outcome, result_version, digest, decided_at. Это и запись идемпотентности, и ограниченный аудит. Документов, MAC, ключей, токенов и свободного текста там нет. |
| `policy_version` | Одна строка на принятую версию: канонический документ, размер, digest, change_id, время. Никогда не UPDATE. |
| `head` | Ровно одна строка (`id = 1`) после первой записи; отсутствует = пустое хранилище. |
| `principal_version` | Наибольший принятый `permissionVersion` по каждому principal; сохраняется и после удаления principal. |

**Согласованность состояния (F01).** Каждая транзакция начинается с проверки:

- «Пусто» — только состояние совсем нового объекта: нет `head`, `policy_high_water` = 0, нет строк `policy_version`, нет `principal_version`, нет принятых `change`. Отклонённые попытки в `change` — только аудит и пустоту не нарушают.
- Нет `head`, но осталось что-то из перечисленного (например, потерянная строка `head` при живой истории) → `permissions_unavailable` для всех методов. Повторной инициализации (`expected 0`) нет, номер версии не переиспользуется.
- Есть `head` → он обязан быть самой новой версией и равняться `policy_high_water`. `head`, откатанный на старую хранимую версию, лишняя версия выше `head`, отсутствующий или нечитаемый счётчик → fail closed.
- `policy_high_water` растёт в той же транзакции, что и принятая версия, и не удаляется при хранении 50 версий.

Каждая операция чтения-проверки-записи идёт в одной `ctx.storage.transactionSync()` без `await` внутри. Вся асинхронная работа (SHA-256, HMAC) выполняется до транзакции, а транзакция заново читает всё, на чём основано решение.

## Write envelope (R1 6a)

```
{ format: 'ua.pstore.envelope/1', operation: 'policy.replace', store, expectedPolicyVersion,
  nextPolicyVersion, nextDigest, changeId, actor, issuedAt, expiresAt, keyVersion, mac }
```

- `mac` = HMAC-SHA-256 (base64url, 43 символа) над 11 строками через `\n`: `ua.pstore.envelope/1`, `operation=…`, `store=…`, `expected=…`, `next=…`, `digest=…`, `change=…`, `actor=…`, `iat=…`, `exp=…`, `kv=…`. Ни одна грамматика полей не допускает `\n` и `=`.
- Проверки идут до любого обращения к хранилищу: ровно 12 собственных data-ключей, все грамматики, `store` = `POLICY_STORE_ID`, `actor` из `POLICY_WRITE_ACTORS`, версии и `nextDigest` совпадают с аргументами и документом, известный `keyVersion`, `issuedAt − 60 s ≤ now ≤ expiresAt`, срок жизни ≤ 5 минут, затем `crypto.subtle.verify`.
- Любая неудача — один ответ `envelope_invalid`, и ничего не записывается. Actor без действующей подписи не используется нигде.
- Ключи: `POLICY_WRITE_KEYS` — JSON `{ "<keyVersion>": "<base64url>" }`, 1–2 ключа по ≥ 32 байт. Два ключа — окно ротации. Нет или неверная конфигурация → `permissions_unavailable`.
- В UA-2b-I1 ключи есть только в локальном тестовом harness: случайные на каждый прогон, нигде не сохраняются. Production-подписи нет (UA-2d, D13).

## Идемпотентность (R1 6b)

- Fingerprint = SHA-256 от строк `operation`, `store`, `expected`, `next`, `digest`, `actor`. `issuedAt`, `expiresAt` и `keyVersion` в него не входят, поэтому заново подписанный повтор (новый срок, новый ключ) — тот же запрос.
- Тот же `changeId` и тот же fingerprint → прежний результат с `replayed: true`, без новой записи. Тот же `changeId` и другой fingerprint → `idempotency_conflict`.
- Повтор тоже обязан пройти полную проверку envelope (подпись, срок, ключ) **до** поиска записи: просроченный или неверный envelope не получает прежний результат.
- Поиск и запись `change` — в одной транзакции с решением.

## Версии

- `policyVersion` строго растёт: каждая принятая запись — ровно `expected + 1`, где `expected` = текущий head. Документ с другим номером не может нести действительный envelope (`nextPolicyVersion = expected + 1` и равен номеру документа), поэтому на практике это `envelope_invalid`; проверка `version_not_next` в транзакции — вторая линия. Номер не переиспользуется — его гарантирует `meta.policy_high_water`, а не только хранимые строки: откат — это **новая** запись копии старого документа с новым номером.
- `permissionVersion` (D6): для principal, который store уже видел, значение не может опуститься ниже наибольшего принятого (`principal_version.high_water`) и обязано подняться выше него, если изменились эффективные права principal. Эффективные права — по каждому grant: приложение, `enabled`, ресурс и действия роли с их resourceType; для встроенного приложения `ua` — роль. Переименование `grantId` само по себе не изменение. Нарушение → `invalid_policy`. Новый principal может начать с любого значения.

## Хранение (R1 6c)

- Хранятся последние 50 версий, включая head; head не удаляется никогда.
- Строка `change` удаляется только если на неё не ссылается хранимая версия: старше 30 дней, или, сверх 10 000 строк, самые старые первыми — но никогда раньше 6 минут после решения (5 минут срока envelope + 1 минута сдвига часов). Аудит ограничен.
- Удаление записи идемпотентности после 30 дней не открывает повтор: срок envelope ≤ 5 минут, так что такой envelope уже недействителен.

## Безопасность

- Ни один ответ не раскрывает внутреннее сообщение об ошибке.
- В `change` нет документов, MAC и ключей. Ключи не логируются.
- `ua/permissions` импортирует `ua/authz` (только `compilePolicy`). Ни один файл `worker/`, `manager/`, `site/`, `scripts/` не импортирует `ua/permissions`.

## Тесты

- `tests/ua-permissions.test.mjs` — `[unit]`: canonical JSON, envelope, подпись, fingerprint, ключи, правило D6, границы импорта.
- `tests/ua-permissions-do.test.mjs` — `[local-workerd]`: настоящий DO и entrypoints в локальном Wrangler harness (Miniflare / workerd). Fixtures — `tests/fixtures/ua-permissions/`.

## Лицензия

Лицензия на `ua/permissions/` пока не определена, как и для `ua/authz/` и `ua/identity/`. Модуль остаётся внутри приватного репозитория VI; перед переносом в другой репозиторий нужно решение OWNER.
