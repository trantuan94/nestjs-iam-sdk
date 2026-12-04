---
'@trantuan94/nestjs-iam-sdk': minor
---

A gRPC transport for `authorize` (nestjs-iam-service ADR-0072):
`transport: { kind: 'grpc', url: 'iam:50051', credentials? }` (TLS by default; `'insecure'`
for plaintext, explicitly) sends each check to
`iam.authorization.v1.Authorization/Authorize` over one long-lived HTTP/2 connection
instead of `POST /auth/authorize`. HTTP stays the default.

- Same answers and the same errors: a gRPC refusal is read by the HTTP client's own
  classification (`decisionFromAnswer`), so the cache, single-flight, `onDecision` and the
  guard's 401 / 403 / 500 / 503 are unchanged. `timeoutMs` is the deadline; no retry.
- `IamServiceClient` keeps speaking HTTP to `baseUrl`.
- `@grpc/grpc-js` and `@grpc/proto-loader` are optional peer dependencies, loaded only for
  this transport; configured for it without them, the application refuses to boot. The
  proto ships in the package and is checked against the request and response types;
  `npm run contract:update` refreshes it with the OpenAPI snapshot.
