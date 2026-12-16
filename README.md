# @trantuan94/nestjs-iam-sdk

NestJS integration for **nestjs-iam-service**'s authorization endpoint,
`POST /auth/authorize`. One module and one decorator let a resource service ask
IAM whether the end user may do something, and refuse the request if not.

```ts
@Get(':id')
@Authorize('invoices:read', { type: 'invoices', id: fromParam('id') })
findOne(@Param('id') id: string, @AuthorizedUser() userId: string) { … }
```

- **Fail-closed, with no option otherwise.** Only a decision IAM actually gave lets a
  request through. A timeout, a 5xx, a 429 or a body that isn't a decision are all refusals.
- **Express and Fastify** are both supported. The same test suite runs on each.
- **The identity is IAM's.** `@AuthorizedUser()` returns the `userId` IAM verified. This
  service never trusts the token's own claims.
- **Optional decision cache**, off by default, plus request coalescing, which is always on.
- **Reads of IAM itself** with the same key: whether a token is still good, an account, its
  contact details, roles and permissions — `IamServiceClient`, each read behind a permission
  the key is granted.
- **Webhook verification** for IAM's signed account events, on its own entry point with no
  Nest import — `verifyWebhookSignature` and a typed `parseWebhookEvent`.
- **A testing entry point** so your specs need no IAM at all.

## Install

```bash
npm i @trantuan94/nestjs-iam-sdk
```

Peer dependencies are `@nestjs/common` and `@nestjs/core` 10, 11 or 12, `reflect-metadata` and
`rxjs` 7. `@nestjs/swagger` is optional; when present, routes are documented. `@grpc/grpc-js`
and `@grpc/proto-loader` are optional too, for the gRPC transport only. Node 20 or later
is required: the client uses the built-in `fetch`. Nest 12 is ESM-only; this package is
CommonJS and loads it through Node's `require(esm)` (Node 20.19+ / 22.12+).

## Before you start

1. **Register the resource type in IAM** under your tenant's namespace, with its actions
   (`invoices` with `read`, `approve`, …). Its permission codes are `invoices:read` and so on.
   Grant them to roles.
2. **Have an operator issue an API key** for this service's project, on IAM's control plane
   (`POST /master/namespaces/:ns/api-keys`), and keep it in a secret. `@Authorize` and `@Authz()`
   need `authorize:check` — a new key holds it unless created with `permissions: []`, and every
   key that existed when IAM began requiring it was granted it. Grant the permissions of the
   `IamServiceClient` reads you use, too (below).
3. **Check IAM's rate limit.** nestjs-iam-service limits every route per caller IP, and that
   includes `/auth/authorize`, where the caller is *your service*. Every authorized request
   is one call, so size the limit for that, or turn on the cache below.

## Quick start

```ts
import { IamAuthzModule } from '@trantuan94/nestjs-iam-sdk';

@Module({
  imports: [
    IamAuthzModule.forRoot({
      baseUrl: 'https://iam.example.com/api/iam',
      apiKey: process.env.IAM_API_KEY!,
      global: true, // recommended: deny by default, see below
    }),
  ],
  controllers: [InvoicesController],
})
export class AppModule {}
```

Or asynchronously, from your config:

```ts
IamAuthzModule.forRootAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    baseUrl: config.getOrThrow('IAM_BASE_URL'),
    apiKey: config.getOrThrow('IAM_API_KEY'),
  }),
  global: true, // stated here, not in the factory: it decides which providers exist
});
```

Options are validated when the module is built. A missing key or a malformed URL fails the
boot, not the first request.

## Authorizing a route — `@Authorize(action, resource)`

`action` is the **full permission code**, `<resourceType>:<action>`. `resource` needs a `type`,
and may name the object (`id`), the namespace it lives in (`namespaceId` — a claim IAM checks)
and its owner (`ownerId`). **The object's own data goes under `attributes`**, which IAM's ABAC
policies read as `resource.attributes.<name>` — kept apart from the keys above, so an object field
named `type` stays the object's (nestjs-iam-service's ADR-0068). Any other key is refused when the
decorator is applied, and `projectId` is IAM's to set.

```ts
import { Authorize, fromBody, fromHeader, fromParam } from '@trantuan94/nestjs-iam-sdk';

@Controller('invoices')
export class InvoicesController {
  @Get(':id')
  @Authorize('invoices:read', {
    type: 'invoices',
    id: fromParam('id'),
    namespaceId: fromHeader('x-tenant'), // see "Tenant isolation"
  })
  findOne() {}

  @Post()
  @Authorize('invoices:create', { type: 'invoices', attributes: { amount: fromBody('amount') } })
  create() {}

  // Several are ANDed, and asked in parallel.
  @Post(':id/send')
  @Authorize('invoices:read', { type: 'invoices', id: fromParam('id') })
  @Authorize('emails:send', { type: 'emails' })
  send() {}

  // Or compute the whole resource.
  @Get('by-status')
  @Authorize('invoices:read', (req) => ({ type: 'invoices', status: req.query('status') }))
  byStatus() {}
}
```

| Resolver | Reads |
|---|---|
| `fromParam('id')` | a route parameter |
| `fromQuery('status')` | a query-string value |
| `fromHeader('x-tenant')` | a request header |
| `fromBody('invoice.ownerId')` | a body field, by dotted path |
| `fromRequest((req) => …)` | anything else |

An attribute that resolves to `undefined` is left out of the request, not sent as `null`.
A malformed action (`'read'` instead of `'invoices:read'`) or a missing `type` throws when the
class loads, not later on a request.

### Tenant isolation

If you send `resource.namespaceId`, the IAM namespace id of the **record**, IAM refuses any
user from another namespace before looking at permissions at all. For a custom resource type
that is the *only* thing comparing whose row it is, so send it whenever you know it.

## Checking the record itself — `@Authz()`

A guard runs before your handler has loaded anything. Rules about the record (who owns it,
how large it is, what state it is in) are checked inside the handler:

```ts
import { Authz, SkipAuthorize, type BoundAuthz } from '@trantuan94/nestjs-iam-sdk';

@Patch(':id/approve')
@SkipAuthorize('checked in the handler, against the loaded invoice')
async approve(@Param('id') id: string, @Authz() authz: BoundAuthz) {
  const invoice = await this.invoices.findById(id);
  await authz.assert('invoices:approve', {
    type: 'invoices',
    id,
    namespaceId: invoice.namespaceId,
    ownerId: invoice.createdBy,
    attributes: { amount: invoice.amount },
  });
  // …
}
```

- `assert()` throws on a denial (403) and resolves with the decision.
- `check()` resolves `true` or `false`. A refused credential, a misconfiguration or an
  unavailable IAM **still throw** from `check()`, because rendering an outage as "not
  permitted" would hide it.
- Outside a controller, inject `IamAuthz` and pass the request: `iamAuthz.assert(req, action, resource)`.

## The user — `@AuthorizedUser()`

This is the `userId` IAM verified while deciding this request. It throws 401 if nothing has
been decided yet, and it never reads the token itself. `authorizationOf(req)` returns every
decision taken on the request.

## Deny by default — `global: true`

The guard becomes an `APP_GUARD`. An HTTP route with **neither** `@Authorize` **nor**
`@SkipAuthorize(reason)` answers 403, so a route someone forgot to protect is closed, not open.

```ts
@Controller('health')
@SkipAuthorize('liveness probe') // a reason is required
export class HealthController {}
```

At boot the module logs every exempt route with its reason, and warns about every route that
declares nothing. Only HTTP is guarded; RPC and WebSocket contexts pass through.

## Documenting access — `@AccessControl`

The same decorator nestjs-iam-service uses: it writes a route's **endpoint policy** into its
Swagger description, as "***Endpoint policy***" followed by one `Namespace <ns>: <permissions>`
line per policy.

```ts
import { AccessControl, applyAccessControlToSwagger } from '@trantuan94/nestjs-iam-sdk';

@Get(':id')
@AccessControl({ namespace: '*', permissions: 'invoices:read' })        // documents
@Authorize('invoices:read', { type: 'invoices', id: fromParam('id') })  // enforces
findOne() {}

@AccessControl([
  { namespace: 'acme', permissions: ['invoices:read', 'invoices:approve'] },
  { namespace: 'master', permissions: 'invoices:read' },
])
```

```ts
// main.ts: before SwaggerModule.createDocument, which reads what this writes
applyAccessControlToSwagger(app);
const document = SwaggerModule.createDocument(app, config);
```

**It enforces nothing.** It attaches no guard and never calls IAM:

- a route carrying only `@AccessControl` is open, unless you use `global: true`;
- under `global: true` it is still undeclared, and refused with 403.

Enforce with `@Authorize` or `@Authz()`.

`applyAccessControlToSwagger` is idempotent, and harmless in an app without `@nestjs/swagger`.
It does not need `IamAuthzModule` to be imported.

To document what a route ENFORCES rather than declare it a second time, read its `@Authorize`
requirements back with `authorizationRequirementsOf(handler)` — `{ action, resourceType }[]`, the
type `undefined` when it is resolved from the request. A spec checking that every action is one
it declares to IAM needs nothing else.

`endpointPolicyOf(handler, controller)` classifies a route the way the global guard does:
`{ kind: 'authorized', requirements }`, `{ kind: 'exempt', reason }` (the `@SkipAuthorize` reason,
the handler's else its controller's) or `{ kind: 'undeclared' }` — refused with 403. A service
rendering its endpoint policy, or a spec failing on an undeclared route, reads that rather than
the SDK's metadata keys.

## What the client sees

| Situation | Default answer |
|---|---|
| No token on the request | **401** `MISSING_ACCESS_TOKEN`. IAM is not called |
| IAM refused the token: `INVALID_JWT`, `TOKEN_REVOKED`, MFA not completed | **401**, with IAM's `code`, so a client knows whether to sign in again or finish MFA |
| IAM said `allowed: false` | **403** |
| This service is misconfigured: API key invalid or not granted `authorize:check` (`IamPermissionDeniedError`), resource type not registered or owned by another tenant, payload rejected, wrong `baseUrl` | **500** `AUTHORIZATION_MISCONFIGURED`, logged at error level; no detail reaches the client |
| IAM unavailable: timeout, network error, 429, 5xx, a 200 that isn't a decision | **503** `AUTHORIZATION_UNAVAILABLE`, with `Retry-After` when IAM sent one |

When several requirements on one route fail differently, the client hears about its
credential first: signing in again may fix the rest.

IAM limits `POST /auth/authorize` **per API key**: by default 6000 requests per key
per minute, counting every decision, `allowed: false` included. Over the limit it
answers 429 with `Retry-After`, which reaches your client as the 503 above, with the
same `Retry-After`. If the limit is too low for your traffic, ask the IAM operator to
raise `RATE_LIMIT_AUTHORIZE_PER_KEY_LIMIT`, or turn on the [decision
cache](#decision-cache) to cut repeated calls. Splitting one service across several
keys to get more headroom works, but it defeats the point of the limit.

Pass `exceptionFactory: (failure) => …` to render them your way. `failure.kind` is one of
`missing-token`, `unauthenticated`, `denied`, `misconfigured`, `unavailable` and
`undeclared-route`.

## Decision cache

```ts
IamAuthzModule.forRoot({ …, cache: { ttlMs: 3_000, maxEntries: 10_000 } })
```

- **Off by default, and for a reason:** IAM cannot tell your service that a token was revoked
  or a role removed. With the cache on, such a change takes up to `ttlMs` to reach you. Keep
  it short.
- Only decisions are cached, allowed or denied. Errors never are.
- The key is a SHA-256 digest of the token, action, resource and environment. The token is
  never stored in the clear.
- An entry never outlives the token's own `exp`.
- To share the cache across replicas, implement `DecisionCache` (`get` and `set(key, decision, ttlMs)`)
  over Redis and pass it as `cache.store`. A store that throws is treated as a miss.

Independently of the cache, concurrent identical checks share one call to IAM.

## Over gRPC — `transport`

```bash
npm i @grpc/grpc-js @grpc/proto-loader
```

```ts
IamAuthzModule.forRoot({
  baseUrl: 'http://iam:3000/api/iam',
  apiKey: process.env.IAM_API_KEY!,
  // IAM serves plaintext h2c; on a private network say so. TLS is the default.
  transport: { kind: 'grpc', url: 'iam:50051', credentials: 'insecure' },
})
```

Each check then goes to `iam.authorization.v1.Authorization/Authorize` (nestjs-iam-service's
ADR-0072) over one long-lived HTTP/2 connection, instead of `POST /auth/authorize` over
HTTP/1.1. Use it when a service asks IAM on every request it serves.

- **Only `authorize` moves.** `IamServiceClient` keeps reading IAM over HTTP at `baseUrl`, which
  stays required.
- **Same answers, same errors.** A gRPC refusal is read by the same code as an HTTP one, so it
  lands in the same error class (and the same 401 / 403 / 500 / 503). The cache, single-flight
  and `onDecision` work as before. `timeoutMs` is the call's deadline, with no retry.
- `url` is `host:port`, not a URL. `credentials` defaults to TLS on the system roots; pass TLS
  material (`{ ca?, cert?, key? }`, `cert` and `key` together for mutual TLS) or, explicitly,
  `'insecure'` for plaintext. Plaintext carries the API key in the clear, so it is never the
  default. IAM serves plaintext h2c, so without TLS in front of it you need `'insecure'`.
- **The service must have the door open:** `GRPC_ENABLED=true` on IAM, and its port reachable.
- `@grpc/grpc-js` and `@grpc/proto-loader` are optional peers, loaded only for this transport.
  Configured for it without them, the application refuses to boot and names them. The proto
  ships in the package (`proto/`).

## Reading IAM — `IamServiceClient`

The module also provides `IamServiceClient`, for IAM's *service reads* (`/service/*`). It uses
the same `baseUrl`, `apiKey` and `timeoutMs`, and reads only the key's own project. Each method
needs one permission granted to the key:

| Method | Permission | Answers |
|---|---|---|
| `introspectToken(token)` | `tokens:introspect` | `{ active: true, sub, identifier, sessionId, mfaCleared, exp }`, or `{ active: false }` for any refusal — invalid, expired, revoked, a signed-out session, MFA not cleared, another project |
| `listAccounts({ page, limit, status, searchKey })` | `accounts:read` | a page of `{ id, identifier, status, isVerified, createdAt }`, newest first; `searchKey` matches the identifier alone, never an address or a name |
| `getAccount(userId)` | `accounts:read` | `{ id, identifier, status, isVerified, createdAt }` or `null` |
| `lookupAccounts(identifiers)` | `accounts:read` | the accounts found, matched ignoring case; any number, sent 100 a call |
| `getContact(identifier)` | `profiles:read` | `{ email, firstName, lastName }`, `email: null` for any miss. Audited by IAM |
| `getContactById(userId)` | `profiles:read` | the same, or `null`. Audited by IAM |
| `listRoles({ page, limit, searchKey })` | `roles:read` | a page of `{ id, code, name }` |
| `getAccountRoles(userId)` | `roles:read` | `{ id, code, name }[]` or `null` |
| `getAccountPermissions(userId)` | `permissions:read` | the codes held, sorted, or `null` |
| `listResourceTypes({ page, limit, searchKey })` | `permissions:read` | a page of `{ id, code, name, description, allowedActions, serviceId }` |
| `revokeSessions(userId)` | `sessions:revoke` | `true` once every session and device trust is ended, as an operator's Revoke Sessions; `false` for no such account. Audited by IAM |
| `syncResourceTypes(types, { prune, dryRun, service })` | `resource-types:sync` | `{ dryRun, prune, service, results }`, one result per type: `created`, `updated`, `unchanged`, `undeclared` (IAM has it, the manifest does not), with `prune` also `deleted` / `delete-refused`, and for a key bound to a service `adopted` / `conflict`. At most 100 types. Audited by IAM |

```ts
@Injectable()
export class InvitationsService {
  constructor(private readonly iam: IamServiceClient) {}

  async invite(identifier: string) {
    const { email } = await this.iam.getContact(identifier);
    if (!email) return; // no such account, no address, or not active — IAM does not say which
    …
  }
}
```

### Declaring the project's resource types

A resource service can keep IAM's resource types in step with what it serves — at boot, say —
instead of an operator typing them in (nestjs-iam-service's ADR-0066). Each action derives the
permission code `${code}:${action}`, which grants nothing until an operator puts it in a role:

```ts
const { results } = await this.iam.syncResourceTypes([
  { code: 'invoices', name: 'Invoices', allowedActions: ['read', 'create', 'approve'] },
]);
```

Without `prune` nothing is taken away: an action or a type IAM has beyond the manifest is
reported (`undeclaredActions`, `undeclared`), never removed. With `prune: true` undeclared
actions are narrowed away — their grants stripped from every role — and undeclared types deleted
unless a role holds one. The sync is not atomic: each type is written on its own, and sending the
same manifest again finishes one that failed part way. `dryRun: true` answers the same results
and writes nothing.

**Several services in one project** (nestjs-iam-service's ADR-0070): bind each service's API key
to its *project service* in IAM, and its sync reaches that service's types only — converged,
and pruned, without touching another service's. A declared type that belongs to no service (one
synced before services existed, or typed in by an operator) is **adopted**: it becomes the
service's, its grants kept. A code another service already holds answers `conflict` and is left
alone. The answer names the service, and the service may describe itself as it syncs:

```ts
const { service, results } = await this.iam.syncResourceTypes(IAM_RESOURCE_TYPES, {
  service: { name: 'Email API', description: 'Templates, providers and sending' },
});
```

A key bound to no service syncs the project's types of no service, and may not send `service`
(`IamMisconfigurationError`). **Upgrade to this version before binding a key**: earlier versions
refuse the `adopted` and `conflict` outcomes as an unknown answer.

`null` means *no account of this key's project* — unknown, or another project's, alike. Every
other failure throws, by class:

- `IamPermissionDeniedError` — the key lacks the permission; `error.permission` names it. A
  subclass of `IamMisconfigurationError`.
- `IamMisconfigurationError` — the key is refused, the request is invalid, or `baseUrl`
  reaches no such route.
- `IamUnavailableError` — a timeout, a network error, a 429 (`retryAfterSeconds`) or a 5xx.

Introspection is a call per check, counted against the key's rate limit with
`/auth/authorize`. Use it where a revoked token must stop working at once; a guarded route
already gets that from `@Authorize`.

## Receiving webhooks — `@trantuan94/nestjs-iam-sdk/webhooks`

nestjs-iam-service POSTs signed account events (`user.created`, `user.status_changed`,
`user.role_assigned`, …) to a project's webhook endpoints. `parseWebhookEvent` proves a
delivery came from IAM and answers it typed. The entry point imports nothing from Nest, so a
worker or a function can use it too.

```ts
import {
  parseWebhookEvent,
  WebhookSignatureError,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_DELIVERY_ID_HEADER,
} from '@trantuan94/nestjs-iam-sdk/webhooks';

@Post('iam-webhooks')
@HttpCode(204)
receive(@Req() req: RawBodyRequest<Request>, @Headers() headers: Record<string, string>) {
  let event;
  try {
    event = parseWebhookEvent({
      body: req.rawBody!, // the RAW body — see below
      header: headers[WEBHOOK_SIGNATURE_HEADER],
      secret: process.env.IAM_WEBHOOK_SECRET!, // whsec_…, shown once at creation
    });
  } catch (error) {
    if (error instanceof WebhookSignatureError) throw new UnauthorizedException();
    throw error;
  }
  if (alreadyHandled(headers[WEBHOOK_DELIVERY_ID_HEADER])) return;
  if (!event.known) return; // a type or format this SDK predates: acknowledge it, ignore it

  switch (event.type) {
    case 'user.role_revoked':
      return this.access.forget(event.data.userId, event.data.roleCode);
    case 'webhook.ping':
      return;
    // …
  }
}
```

- **Verify the raw body.** The signature is over the bytes IAM sent; a body your framework
  already parsed cannot be verified, and passing one is a `TypeError`. In Nest, create the app
  with `NestFactory.create(AppModule, { rawBody: true })` (Express or Fastify) and read
  `req.rawBody`. In plain Express, `express.raw({ type: 'application/json' })` on that route;
  in Fastify, a `preParsing` hook or `addContentTypeParser('application/json', { parseAs: 'buffer' }, …)`.
- **A refusal is a `WebhookSignatureError`** with a `reason` for your log —
  `missing_header`, `malformed_header`, `timestamp_out_of_tolerance`, `no_matching_signature`.
  Answer it with a 4xx and nothing else.
- **Old deliveries are refused**: the signed timestamp must be within `toleranceSeconds` of
  your clock (300 by default, either way). There is no way to switch that off.
- **Deliveries are at least once.** A retry and a redelivery carry the same
  `X-IAM-Delivery-Id` (`WEBHOOK_DELIVERY_ID_HEADER`); deduplicate on it in your own store.
- **Answer 2xx to what you do not handle**, including `known: false` — an event type added to
  IAM after this SDK, or a newer `formatVersion`. Any other answer is a failed delivery, and five
  in a row disable the endpoint.
- **Rotating the secret**: after `rotate-secret`, IAM signs with both secrets for 24 hours.
  Pass `secret: [newSecret, oldSecret]` while you switch, then drop the old one.
- **The closed sets grow** (`status`, `cause`, `method`): switch on them with a default branch.
- Only `verifyWebhookSignature` is needed if you want the check without the parsing.

## Options

| Option | Default | |
|---|---|---|
| `baseUrl` | required | IAM's base URL **including its global prefix**, e.g. `…/api/iam` |
| `apiKey` | required | sent as `X-API-Key`; redacted from `JSON.stringify`, `inspect` and logs |
| `timeoutMs` | `2000` | per call; there is no retry |
| `transport` | `{ kind: 'http' }` | `{ kind: 'grpc', url, credentials? }` for `authorize`, see above |
| `cache` | `false` | see above |
| `tokenExtractor` | `bearer()` | also `fromTokenHeader('x-user-token')`, `firstOf(a, b)`, or your own `(req) => token` |
| `environment` | none | `(req) => ({ region })`, extra `env.*` attributes for ABAC |
| `onDecision` | none | `(event) => …`, one call per decision: action, type, allowed, userId, cached, latency, error. Never the token |
| `exceptionFactory` | see above | |
| `global` | `false` | deny by default |

The end user's IP is always sent as `environment.ip`, taken from `req.ip`. Neither the
options nor a call site can override it. Whether `req.ip` honours `X-Forwarded-For` is your
application's own `trust proxy` setting; the SDK does not read that header itself.

## Testing your service

```ts
import { IamAuthzTestingModule, FakeIamAuthzClient, allow, deny } from '@trantuan94/nestjs-iam-sdk/testing';

const moduleRef = await Test.createTestingModule({
  imports: [
    IamAuthzTestingModule.forRoot({
      rules: [deny('invoices:approve', { ownerId: 'u-1' }), allow('invoices:approve'), allow('invoices:read')],
      userId: 'u-1',
    }),
  ],
  controllers: [InvoicesController],
}).compile();

const iam = moduleRef.get(FakeIamAuthzClient);
iam.failWith('unavailable', 1); // the next call fails as IAM would
expect(iam.calls[0].resource).toMatchObject({ type: 'invoices', id: 'inv-1' });
// A rule can match an attribute by dotted path: deny('invoices:approve', { 'attributes.status': 'void' })
```

The real guard and decorators run; only IAM is replaced. The first matching rule decides,
`allow('*')` matches any action, and anything no rule allows is denied.

`IamServiceClient` is replaced by `FakeIamServiceClient`, which answers from what you give it,
as IAM would — identifiers ignoring case, an unknown id `null`, a blocked account no address.
`syncResourceTypes` applies a manifest to its resource types as IAM does without `prune` —
scoped to the key's service when `service` (the project service the fake key is bound to) is
given, adopting and reporting conflicts as IAM does — and records each one in
`syncedResourceTypes`:

```ts
IamAuthzTestingModule.forRoot({
  service: {
    accounts: [{ id: 'u-1', identifier: 'ada', contact: { email: 'ada@example.com' }, roles: ['editor'] }],
    roles: [{ id: 'r-1', code: 'editor', name: 'Editor' }],
    tokens: { 'tok-1': { active: true, sub: 'u-1', identifier: 'ada', sessionId: 's-1', mfaCleared: true, exp: 0 } },
    permissions: ['profiles:read', 'roles:read'], // default: all; others throw IamPermissionDeniedError
  },
});

moduleRef.get(FakeIamServiceClient).failWith('unavailable', 1);
```

## Compatibility

The request and response types — `/auth/authorize` and every `/service/*` route — are checked
against a snapshot of nestjs-iam-service's OpenAPI document (`contract/authorize.openapi.json`,
refreshed with `npm run contract:update`). The snapshot records the service revision it was
taken from. `IamServiceClient` needs a service with the `/service/*` reads and their
`ACCOUNT_NOT_FOUND` code; against an older one, every by-id read throws
`IamMisconfigurationError` rather than answering `null`. `syncResourceTypes` needs
one with `PUT /service/resource-types` (its ADR-0066); against an older one it throws
`IamMisconfigurationError`.

The gRPC transport's proto (`proto/`) is copied from the service by the same script, and
checked against the request and response types. It needs a service that serves the
Authorization RPC (its ADR-0072).

The webhook types are checked against the service's published `webhooks.schema.json`
(`contract/webhooks.schema.json`, copied by the same script). They need a service that
publishes it (its ADR-0058, amended); the body itself has been the same since webhooks shipped.

Nest 10 and 11 are tested on Node 20, 22 and 24; Nest 12 on Node 24, where the test runner
can load ESM through `require`.

## License

MIT
