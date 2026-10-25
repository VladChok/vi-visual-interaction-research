# ua/identity — UA-2a Local Identity Gate

Отдельная LEGO-деталь Universal Admin. Связывает проверенную сессию Private Access v2 с решением UA-1:

```
request + session cookie → validateSession → route (static) → fresh permission snapshot → Principal → authorize() → ALLOW / DENY
```

UA-2a — только локальная реализация. Gateway её не вызывает, в приложения ничего не пересылается, маршруты Gateway и Atlas не меняются, постоянного хранилища прав нет.

## Граница доверия (обязательно к прочтению)

**Личность берётся только из границы проверки сессий.** В production это `accessSessionVerifier(env)` → существующий `createDurableObjectStore(env).validateSession()` (`worker/v2/doStore.mjs`). Он проверяет HMAC routing tag под `ROUTING_SECRET` раньше, чем обращается к объекту, а AccessUser DO в одной транзакции проверяет digest, статус сессии, статус пользователя, current-session, idle TTL и absolute TTL. Новой логики сессий здесь нет.

**PrincipalContext никогда не принимается снаружи.** Gate сам строит Principal, и только после успешной проверки сессии. `id` берётся из ответа `validateSession`, `permissionVersion` — из того же snapshot прав, что и policy. Gate читает ровно `request.method`, `request.url` и заголовки `cookie` и `origin`. Другие заголовки (`x-principal-*`, `x-ua-*`, `authorization`, …), тело и query не читаются вообще, поэтому подделать через них личность, приложение, ресурс или действие нельзя.

**Тестовые verifier'ы отличимы от production.** Gate принимает любой объект с `validateSession(token)`, но `gate.sessionBoundary` равен `access-v2-durable-object` только для объекта из `accessSessionVerifier(env)`; для всего остального — `injected-test-double`.

`sessionBoundary.mjs` — единственный файл `ua/identity`, который импортирует что-то из `worker/` (только `worker/v2/doStore.mjs`, только для чтения). Ни один файл `worker/` не импортирует `ua/identity`.

## API

```js
import { createIdentityGate, accessSessionVerifier, createMemoryPermissionStore } from './ua/identity/index.mjs';

const gate = createIdentityGate({
  sessionVerifier: accessSessionVerifier(env),        // production boundary
  permissionStore: createMemoryPermissionStore(policy), // reference store, in-memory
  routes,                                              // ua.routes/2, trusted server config
  expectedOrigin: 'https://example.test',
});
const result = await gate.authorizeRequest(request);
// { outcome: 'allow' | 'deny' | 'not_protected', status?, reason, principalId?, route?, decision? }
```

Ошибка конфигурации бросает исключение при создании gate (fail closed). `authorizeRequest()` не бросает: любое исключение → DENY `internal_error`. Только `outcome: 'allow'` разрешает запуск приложения. `not_protected` значит «путь не под `/apps`», gate для него ничего не читал.

Порядок (первый отказ решает):

| Шаг | Отказ | status |
|---|---|---|
| форма запроса, host | `malformed_request`, `host_mismatch`, `malformed_path` | 400 |
| сессия: нет cookie / дубль / мусор | `no_session`, `session_invalid` | 401 |
| сессия: `validateSession` → null (нет, истекла, отозвана, пользователь отключён, заменена) | `session_invalid` | 401 |
| сессия: verifier бросил / странный ответ | `session_unavailable` | 503 |
| маршрут | `malformed_path` 400, `route_not_found` 404, `method_not_allowed` 405 | |
| origin для не-GET/HEAD | `cross_origin` | 403 |
| snapshot: store бросил / неверная форма | `permissions_unavailable` | 503 |
| snapshot не компилируется / версии не совпадают | `policy_invalid` | 503 |
| `authorize()` DENY | `forbidden` (+ Decision UA-1) | 403 |

## Маршруты

`ua.routes/2`: `{ schema, effects: [{ action, effect }], routes: [{ method, path, application, resource, action }] }`. Таблица — доверенная серверная конфигурация, компилируется целиком или отклоняется целиком. Методы `GET`, `HEAD`, `POST`.

**Read/write effect (UA2a-F01).** `effects` классифицирует каждое маршрутизируемое действие как `read` или `write`, ровно один раз. Effect берётся только из этого списка: не из имени действия и не из запроса. `GET` и `HEAD` допускают только `read`, `POST` — только `write`. Таблица отклоняется целиком, если действие маршрута не классифицировано (`missing_effect`), классифицировано дважды (`duplicate_effect`, `conflicting_effect`), effect не `read`/`write` (`invalid_effect`) или метод не совпадает с effect (`method_effect_mismatch`). В результате маршрута есть `route.effect`. UA-1 не меняется: effect — свойство маршрута, а не policy.

Остальные правила маршрутов: `path` начинается с `/apps/<application>/`, сегменты — литералы или один `:id`. `resource` — `<application>:<type>/:id` (или точный id), `action` — действие этого же приложения. Пересекающиеся шаблоны отклоняются.

Из запроса берутся только метод и путь. Значение `:id` должно соответствовать `^[A-Za-z0-9_-]{1,64}$`. Под префиксом `/apps` (без учёта регистра, включая `/apps%2F…` и `/apps\…`) любой неканонический путь отклоняется: `%`-escape, `.`/`..`, пустые сегменты, завершающий `/`, `\`, `;`, не-ASCII, длина больше 512, а также путь, который URL-парсер нормализовал бы.

## Права

`createMemoryPermissionStore(document)` — эталонный in-memory store, не постоянный и не production:

- `snapshot()` — свежая глубокая копия всего документа `ua.policy/1` на один момент времени;
- `replace(document, expectedPolicyVersion)` — compare-and-swap: документ должен компилироваться в UA-1, а его `policyVersion` должен быть равен `expectedPolicyVersion + 1`. Сама замена — одно синхронное присваивание, поэтому snapshot видит либо старый документ целиком, либо новый целиком.

Gate берёт новый snapshot на каждый запрос. Кэша нет, устаревшего fallback нет: ошибка store → DENY 503.

## Согласованность и отзыв (явно)

1. **Проверка сессии и чтение snapshot прав — два отдельных чтения, не атомарных.** Между ними сессию могут отозвать или права изменить. Решение основано на сессии, действительной в момент шага 1, и правах из snapshot шага 4.
2. **Отзыв гарантирован для новых запросов, которые начинают проверку после того, как отзыв зафиксирован** (в AccessUser DO для сессии, в PermissionStore для прав). Такой запрос получит DENY.
3. **Запросы, которые уже прошли проверки, не отменяются.** Gate не отслеживает выполняющиеся запросы и не прерывает их.
4. **`permissionVersion` сам по себе не доказывает свежесть.** Gate берёт Principal.permissionVersion и policy из одного и того же snapshot, поэтому проверка `stale_permission_version` в UA-1 здесь всегда проходит. Свежесть обеспечивает только то, что snapshot читается заново на каждый запрос.

## Будущая интеграция: без доверенных заголовков

UA-2a ничего не пересылает приложениям. Рекомендация для следующего этапа: после ALLOW Gateway строит **новый внутренний запрос** с allowlist заголовков, а не пробрасывает исходный. Входящие `x-principal-*`, `x-ua-*` и любые клиентские утверждения о личности не доверяются и не пробрасываются. Gateway в UA-2a не меняется.

## Тесты

```
npm run test:ua-identity
```

- `tests/ua-identity.test.mjs` — `[unit]` (gate, маршруты, principal, store с test doubles) и `[mock-integration]` (gate + UA-1 + reference store + stateful test-double verifier), плюс границы импорта.
- `tests/ua-identity-do.test.mjs` — `[real-DO-local]`: настоящий AccessUser DO и настоящий `createDurableObjectStore` через существующий локальный harness Wrangler (`tests/do/`). Только локально, это не проверка на реальном Cloudflare.

## Лицензия

Лицензия на `ua/identity/` пока не определена, как и для `ua/authz/`. Модуль остаётся внутри приватного репозитория VI.
