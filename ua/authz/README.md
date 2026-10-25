# ua/authz — UA-1 Resource Authorization Core

Отдельная LEGO-деталь Universal Admin. Чистое решение ALLOW / DENY:

```
Principal + Application + Resource + Action + Policy → Decision
```

Модуль синхронный и детерминированный. У него нет I/O, сети, часов, случайности и глобального состояния, он не меняет входные данные, а все результаты заморожены. Он не импортирует ничего за пределами `ua/authz/` и работает под `node --test` без Cloudflare и Minecraft.

## Граница доверия (обязательно к прочтению)

**UA-1 не выполняет authentication.** Principal в этом модуле — входные данные, а не доказательство личности.

**Production caller обязан самостоятельно установить подлинность и актуальность Principal** до вызова `authorize()`. Для VI это значит: результат `AccessUser.validateSession()` в trust zone Gateway плюс актуальный `permissionVersion` из хранилища прав. Ни заголовки, ни тело запроса, ни аргументы другого Worker не годятся. Service Binding не доказывает личность пользователя.

Revocation и `permissionVersion` проверяются в UA-1 **только относительно переданных snapshot-данных**: полей `status`, `session` и `permissionVersion` у Principal и `principals[id].permissionVersion` в policy. Тесты UA-1 доказывают поведение на переданном состоянии, а не реальный отзыв живой сессии. Интеграция с живой сессией — задача UA-2.

В модуле нет и не будет: проверки сессий, cookies, JWT, Cloudflare Access, управления сессиями, identity-заголовков, хранилища пользователей или прав.

## API

```js
import { compilePolicy, authorize, authorizeGrantChange, REASONS } from './ua/authz/index.mjs';

const { ok, policy, problems } = compilePolicy(raw);       // полный успех или полный отказ
const decision = authorize(principal, 'minecraft', 'minecraft:server/main', 'minecraft.server.start', policy);
const change = authorizeGrantChange(actor, { op: 'add', grant }, policy);
```

- `compilePolicy(raw)` возвращает `{ ok: true, policy }` или `{ ok: false, reason: 'malformed_policy', problems }`. Некорректная policy никогда не применяется частично. `policy` — непрозрачный замороженный handle; `authorize()` принимает только handle из `compilePolicy()`, а похожий объект даёт `malformed_policy`. `problems` — отсортированные пути и коды ошибок, без значений полей.
- `authorize(...)` и `authorizeGrantChange(...)` никогда не бросают исключения и возвращают замороженный Decision:

```
{ decision: 'ALLOW' | 'DENY', reason, policyVersion, principalId, applicationId, resourceId, action, matchedGrants }
```

Значения полей, не прошедших формат, заменяются на `null`. При DENY `matchedGrants` пуст.

## Модель

| Тип | Формат |
|---|---|
| Principal | `{ kind: 'user', id, status: 'active'\|'disabled', session: 'active'\|'revoked'\|'expired'\|'none', permissionVersion }`, ровно эти поля |
| PrincipalId | `^[A-Za-z0-9_-]{22}$` |
| ApplicationId | `^[a-z][a-z0-9-]{1,31}$`, `ua` зарезервирован |
| ResourceId | `<app>:<type>/<id>` |
| Capability (action) | `<app>.<area>.<verb>` |

Wildcard не выражается ни в одном формате. Неявных прав нет: роль явно перечисляет свои действия, роли не наследуются и не расширяются. Grant называет одного principal, одно приложение, одну роль этого приложения и один точный ресурс этого приложения. DENY-правил нет: отсутствие grant уже означает DENY. Сравнение идёт только через `===` целых строк, поиск — через `Map`/`Set`, а не через ключи объектов.

Порядок проверок в `authorize()` (первая не пройденная определяет reason): `malformed_policy` → `malformed_input` → `principal_kind_unsupported` → `unknown_principal` → `principal_disabled` → `session_inactive` → `stale_permission_version` → `unknown_application` → `application_disabled` → `resource_application_mismatch` → `unknown_resource_type` → `action_application_mismatch` → `unknown_action` → `action_resource_mismatch` → `no_grant` → ALLOW `granted`. Исключение на любом шаге → `internal_error`.

Policy `ua.policy/1`: поля `schema`, `policyVersion`, `applications`, `principals`, `grants`, неизвестные поля отклоняются на любом уровне. Встроенное приложение `ua` (тип ресурса `application`, действие `ua.grants.write`, роль `grant-admin`) нельзя описать или переопределить в policy.

## Изменение grants

`authorizeGrantChange(actor, change, policy)` только отвечает ALLOW / DENY и ничего не меняет.

- `{ op: 'add', grant: { grantId, principalId, applicationId, role, resourceId } }`
- `{ op: 'remove', applicationId, grantId }`

Нужен grant `grant-admin` на `ua:application/<app>`, и действует он только в `<app>`. Grants приложения `ua` через API не меняются (`reserved_application`) — их задаёт только OWNER в policy. Добавить grant себе нельзя (`self_grant`). Роль, ресурс, получатель и уникальность проверяются (`unknown_role`, `resource_application_mismatch`, `unknown_resource_type`, `unknown_recipient`, `grant_conflict`, `unknown_grant`).

Модель делегирования: `grant-admin` в приложении может выдать другому principal любую роль этого приложения. Это осознанное решение UA-1, а не самоэскалация.

## Тесты

```
npm run test:ua-authz
```

`tests/ua-authz.test.mjs` — матрица U1–U18 и P1–P5, детерминизм, неизменяемость. `tests/ua-authz-policy.test.mjs` — компиляция и конфликты. `tests/ua-authz-boundary.test.mjs` — границы импорта и запрещённые API.

## Лицензия

Лицензия на `ua/authz/` пока не определена. `LICENSE.md` не распространяет MIT из `LICENSE-CODE.txt` на `ua/`, и автоматического распространения не предполагается. Модуль остаётся внутри приватного репозитория VI; перед переносом в другой репозиторий нужно решение OWNER (L1 в UA-1 IMPLEMENTATION PLAN V1).
