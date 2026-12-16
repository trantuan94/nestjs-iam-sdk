#!/usr/bin/env node
/**
 * Refreshes contract/authorize.openapi.json from nestjs-iam-service's committed
 * swagger.json — the parts of it this SDK depends on, and nothing else:
 * `/auth/authorize` and the `/service/*` routes `IamServiceClient` calls.
 *
 *   npm run contract:update                       # ../nestjs-iam-service/swagger.json
 *   npm run contract:update -- path/to/swagger.json
 *   npm run contract:update -- https://raw.githubusercontent.com/<owner>/nestjs-iam-service/<ref>/swagger.json
 *
 * It also copies the service's proto/iam/authorization/v1/authorization.proto —
 * the gRPC transport's contract, shipped in this package — and its
 * webhooks.schema.json — the webhook body — from beside it.
 *
 * Then run `npm test`: test/contract.spec.ts fails if the SDK's types no longer
 * match. Commit the snapshot with the change that adapts to it.
 */
import { readFile, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const source = process.argv[2] ?? resolve(here, '../../nestjs-iam-service/swagger.json');

const text = /^https?:\/\//.test(source)
  ? await (await fetch(source)).text()
  : await readFile(source, 'utf8');
const document = JSON.parse(text);

// The routes this SDK calls, and the schemas their bodies are.
const PATHS = {
  '/auth/authorize': ['post'],
  '/service/tokens/introspect': ['post'],
  '/service/accounts': ['get'],
  '/service/accounts/{userId}': ['get'],
  '/service/accounts/lookup': ['post'],
  '/service/accounts/contact': ['post'],
  '/service/accounts/{userId}/contact': ['get'],
  '/service/roles': ['get'],
  '/service/accounts/{userId}/roles': ['get'],
  '/service/accounts/{userId}/permissions': ['get'],
  '/service/resource-types': ['get', 'put'],
  '/service/accounts/{userId}/sessions/revoke': ['post'],
};
const paths = Object.fromEntries(
  Object.entries(PATHS).map(([route, methods]) => {
    const item = document.paths?.[route];
    for (const method of methods) {
      if (!item?.[method]) throw new Error(`${source} has no ${method.toUpperCase()} ${route}`);
    }
    return [route, Object.fromEntries(methods.map((m) => [m, item[m]]))];
  }),
);

const SCHEMAS = [
  'AuthorizeRequestDto',
  'AuthorizeResourceDto',
  'AuthorizeResponseDto',
  'ErrorResponseDto',
  'TokenIntrospectionRequestDto',
  'TokenIntrospectionResponseDto',
  'ServiceAccountResponseDto',
  'ServiceAccountListResponseDto',
  'UserStatus',
  'AccountLookupRequestDto',
  'AccountLookupResponseDto',
  'AccountContactRequestDto',
  'AccountContactResponseDto',
  'ServiceRoleResponseDto',
  'ServiceRoleListResponseDto',
  'AccountRolesResponseDto',
  'AccountPermissionsResponseDto',
  'ServiceResourceTypeResponseDto',
  'ServiceResourceTypeListResponseDto',
  'SyncResourceTypesDto',
  'ResourceTypeDeclarationDto',
  'ServiceSelfDescriptionDto',
  'SyncResourceTypesResponseDto',
  'SyncedServiceDto',
  'ResourceTypeSyncResultDto',
  'ResourceTypeSyncOutcome',
];
const schemas = Object.fromEntries(
  SCHEMAS.map((name) => {
    const schema = document.components?.schemas?.[name];
    if (!schema) throw new Error(`${source} has no schema ${name}`);
    return [name, schema];
  }),
);

let ref = 'unknown';
if (!/^https?:\/\//.test(source)) {
  try {
    ref = execFileSync('git', ['-C', dirname(source), 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  } catch {
    // not a git checkout; the source path is recorded instead
  }
}

const snapshot = {
  'x-source': { document: source.startsWith('http') ? source : 'nestjs-iam-service/swagger.json', ref },
  info: { title: document.info?.title, version: document.info?.version },
  paths,
  components: { schemas },
};
const out = resolve(here, '../contract/authorize.openapi.json');
await writeFile(out, `${JSON.stringify(snapshot, null, 2)}\n`);
console.log(`contract updated from ${source} (${ref})`);

// The gRPC transport's contract (the service's ADR-0072), shipped in the
// package as proto/: copied whole from beside the swagger.json it came with.
const PROTO = 'proto/iam/authorization/v1/authorization.proto';
const protoSource = /^https?:\/\//.test(source)
  ? source.replace(/swagger\.json$/, PROTO)
  : resolve(dirname(source), PROTO);
const proto = /^https?:\/\//.test(protoSource)
  ? await (await fetch(protoSource)).text()
  : await readFile(protoSource, 'utf8');
if (!proto.includes('service Authorization')) throw new Error(`${protoSource} is not the Authorization proto`);
await writeFile(resolve(here, '..', PROTO), proto);
console.log(`proto updated from ${protoSource}`);

// The webhook body (the service's ADR-0058, amended): its published JSON
// Schema, copied whole from beside the swagger.json — `src/webhooks/contract.ts`
// is held to it by test/contract.spec.ts.
const WEBHOOKS = 'webhooks.schema.json';
const webhooksSource = /^https?:\/\//.test(source)
  ? source.replace(/swagger\.json$/, WEBHOOKS)
  : resolve(dirname(source), WEBHOOKS);
const webhooks = JSON.parse(
  /^https?:\/\//.test(webhooksSource)
    ? await (await fetch(webhooksSource)).text()
    : await readFile(webhooksSource, 'utf8'),
);
if (!Array.isArray(webhooks.oneOf)) throw new Error(`${webhooksSource} is not the webhook schema`);
await writeFile(resolve(here, '../contract', WEBHOOKS), `${JSON.stringify(webhooks, null, 2)}\n`);
console.log(`webhook schema updated from ${webhooksSource}`);

