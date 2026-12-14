---
'@trantuan94/nestjs-iam-sdk': minor
---

`IamServiceClient.listAccounts({ page, limit, status, searchKey })` lists the accounts of the key's own project, newest first, with the key's `accounts:read`. Each account has the same five fields as `getAccount`. `searchKey` matches the identifier alone, never an address or a name. Needs a nestjs-iam-service that has `GET /service/accounts` (its ADR-0063, amended); an older one answers 404 `NOT_FOUND`, which the client throws as `IamMisconfigurationError`.

`FakeIamServiceClient.listAccounts` answers the same from its accounts. `AccountListQuery`, `AccountStatus` and `ACCOUNT_STATUSES` are exported.
