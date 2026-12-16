import { existsSync } from 'node:fs';
import { loadSync } from '@grpc/proto-loader';
import packageJson from '../package.json';
import { AUTHORIZATION_PROTO } from '../src/grpc/grpc-authorization.client';
import snapshot from '../contract/authorize.openapi.json';
import webhookSchema from '../contract/webhooks.schema.json';
import {
  WEBHOOK_EVENT_DATA,
  WEBHOOK_EVENT_TYPES,
  WEBHOOK_FORMAT_VERSION,
  WEBHOOK_PING_DATA,
  WEBHOOK_PING_TYPE,
} from '../src/webhooks/contract';
import {
  AUTHORIZE_REQUEST_KEYS,
  AUTHORIZE_RESOURCE_KEYS,
  AUTHORIZE_REQUEST_REQUIRED,
  AUTHORIZE_RESPONSE_KEYS,
} from '../src/client/contract';
import {
  ACCOUNT_LIST_QUERY_KEYS,
  ACCOUNT_LOOKUP_MAX,
  ACCOUNT_STATUSES,
  RESOURCE_TYPE_DECLARATION_KEYS,
  RESOURCE_TYPE_DECLARATION_REQUIRED,
  RESOURCE_TYPE_SYNC_MAX,
  RESOURCE_TYPE_SYNC_OUTCOMES,
  SERVICE_SELF_DESCRIPTION_KEYS,
  SERVICE_RESPONSE_KEYS,
  SERVICE_ROUTES,
} from '../src/service/contract';

/**
 * The SDK's idea of `POST /auth/authorize` against the service's own OpenAPI
 * document, as snapshotted by `npm run contract:update`.
 *
 * The SDK lives in its own repository, so nothing else notices when the
 * service's DTO changes: refreshing the snapshot is the moment that is found
 * out, and this is what turns it red.
 */
interface Schema {
  type?: string;
  properties?: Record<string, { type?: string; maxItems?: number; nullable?: boolean }>;
  enum?: string[];
  required?: string[];
}

const schemas = snapshot.components.schemas as unknown as Record<string, Schema>;
const operation = snapshot.paths['/auth/authorize'].post as unknown as {
  responses: Record<string, unknown>;
  security?: Record<string, unknown>[];
};

describe('contract with nestjs-iam-service', () => {
  const request = schemas['AuthorizeRequestDto']!;
  const response = schemas['AuthorizeResponseDto']!;

  it('sends exactly the request fields the service declares', () => {
    expect(Object.keys(request.properties ?? {}).sort()).toEqual([...AUTHORIZE_REQUEST_KEYS].sort());
  });

  it('sends a resource with exactly the keys the service takes, type alone required (its ADR-0068)', () => {
    const resource = schemas['AuthorizeResourceDto'];

    expect(Object.keys(resource?.properties ?? {}).sort()).toEqual([...AUTHORIZE_RESOURCE_KEYS].sort());
    expect(resource?.required).toEqual(['type']);
  });

  it('treats as required exactly what the service requires', () => {
    expect([...(request.required ?? [])].sort()).toEqual([...AUTHORIZE_REQUEST_REQUIRED].sort());
  });

  it('agrees on the request field types', () => {
    expect(request.properties).toMatchObject({
      token: { type: 'string' },
      action: { type: 'string' },
      environment: { type: 'object' },
    });
    // The resource is its own schema (ADR-0068), whose keys the test above checks
    expect(JSON.stringify(request.properties?.['resource'])).toContain('#/components/schemas/AuthorizeResourceDto');
  });

  it('reads exactly the response fields the service declares, all required', () => {
    expect(Object.keys(response.properties ?? {}).sort()).toEqual([...AUTHORIZE_RESPONSE_KEYS].sort());
    expect([...(response.required ?? [])].sort()).toEqual([...AUTHORIZE_RESPONSE_KEYS].sort());
    expect(response.properties).toMatchObject({
      allowed: { type: 'boolean' },
      userId: { type: 'string' },
      action: { type: 'string' },
      resourceType: { type: 'string' },
    });
  });

  // The client decides allowed/denied only from a 200; anything else is a refusal.
  it('is answered 200, with the decision in the body', () => {
    expect(Object.keys(operation.responses)).toContain('200');
    expect(Object.keys(operation.responses)).not.toContain('201');
  });

  it('is authenticated by X-API-Key', () => {
    expect(JSON.stringify(operation.security ?? [])).toContain('X-API-Key');
  });

  it('declares the error envelope the client parses', () => {
    expect(Object.keys(schemas['ErrorResponseDto']?.properties ?? {})).toEqual(
      expect.arrayContaining(['statusCode', 'code', 'description']),
    );
  });
});

/**
 * The `/service/*` reads `IamServiceClient` calls (ADR-0063 in the service):
 * every route it calls exists with the method it uses, is keyed by X-API-Key
 * and answers 200, and every response field the client reads is one the
 * service declares — no more, no fewer.
 */
describe('contract with nestjs-iam-service: service reads', () => {
  const paths = snapshot.paths as unknown as Record<
    string,
    Record<string, { responses: Record<string, { description?: string }>; security?: unknown[] }>
  >;

  it.each(SERVICE_ROUTES.map((r) => [r.method.toUpperCase(), r.path, r] as const))(
    '%s %s exists, keyed by X-API-Key, answering what the client expects',
    (_, path, route) => {
      const operation = paths[path]?.[route.method];

      expect(operation).toBeDefined();
      expect(Object.keys(operation!.responses)).toContain(String(route.answers));
      expect(JSON.stringify(operation!.security ?? [])).toContain('X-API-Key');
    },
  );

  it.each(Object.entries(SERVICE_RESPONSE_KEYS))(
    'reads exactly the fields %s declares',
    (name, keys) => {
      expect(Object.keys(schemas[name]?.properties ?? {}).sort()).toEqual([...keys].sort());
    },
  );

  it('answers a by-id miss ACCOUNT_NOT_FOUND, the one 404 the client reads as null', () => {
    const byId = SERVICE_ROUTES.filter((r) => r.path.includes('{userId}'));

    expect(byId.length).toBeGreaterThan(0);
    for (const route of byId) {
      expect(paths[route.path]![route.method]!.responses['404']?.description).toContain('ACCOUNT_NOT_FOUND');
    }
  });

  it('lists accounts by exactly the query keys the client sends', () => {
    const listing = paths['/service/accounts']!.get as unknown as { parameters: { name: string; in: string }[] };

    expect(listing.parameters.filter((p) => p.in === 'query').map((p) => p.name).sort()).toEqual(
      [...ACCOUNT_LIST_QUERY_KEYS].sort(),
    );
  });

  it('knows every account status the service has, and no other', () => {
    expect([...(schemas['UserStatus']?.enum ?? [])].sort()).toEqual([...ACCOUNT_STATUSES].sort());
  });

  it('pages accounts with the fields the client reads', () => {
    expect(Object.keys(schemas['ServiceAccountListResponseDto']?.properties ?? {}).sort()).toEqual(
      ['data', 'hasNext', 'hasPrev', 'limit', 'page', 'total', 'totalPages'],
    );
  });

  it('caps a lookup at the size the client batches by', () => {
    expect(schemas['AccountLookupRequestDto']?.properties?.['identifiers']?.maxItems).toBe(ACCOUNT_LOOKUP_MAX);
  });
});

describe('contract with nestjs-iam-service: resource type sync', () => {
  it('declares a type with exactly the fields the service takes, requiring the same ones', () => {
    const declaration = schemas['ResourceTypeDeclarationDto'];

    expect(Object.keys(declaration?.properties ?? {}).sort()).toEqual([...RESOURCE_TYPE_DECLARATION_KEYS].sort());
    expect([...(declaration?.required ?? [])].sort()).toEqual([...RESOURCE_TYPE_DECLARATION_REQUIRED].sort());
  });

  it('sends a manifest, prune and the service self-description, the manifest required', () => {
    expect(Object.keys(schemas['SyncResourceTypesDto']?.properties ?? {}).sort()).toEqual([
      'prune',
      'resourceTypes',
      'service',
    ]);
    expect(schemas['SyncResourceTypesDto']?.required).toEqual(['resourceTypes']);
  });

  it('describes the bound service with exactly the fields the option takes', () => {
    expect(Object.keys(schemas['ServiceSelfDescriptionDto']?.properties ?? {}).sort()).toEqual(
      [...SERVICE_SELF_DESCRIPTION_KEYS].sort(),
    );
  });

  it('caps a manifest at the size the client refuses beyond', () => {
    expect(schemas['SyncResourceTypesDto']?.properties?.['resourceTypes']?.maxItems).toBe(RESOURCE_TYPE_SYNC_MAX);
  });

  it('knows every outcome the service answers, and no other', () => {
    expect([...(schemas['ResourceTypeSyncOutcome']?.enum ?? [])].sort()).toEqual(
      [...RESOURCE_TYPE_SYNC_OUTCOMES].sort(),
    );
  });
});

/**
 * The gRPC transport's contract (the service's ADR-0072): `proto/`, copied
 * from the service by `npm run contract:update` and shipped in the package.
 * The service holds its proto to its DTOs; this holds the copy to the SDK's
 * own idea of the request and response, so a field the SDK sends over HTTP is
 * one it can send over gRPC.
 */
describe('contract with nestjs-iam-service — gRPC', () => {
  const definition = loadSync(AUTHORIZATION_PROTO, { keepCase: false, defaults: false, oneofs: true });
  const fieldsOf = (message: string): string[] =>
    (definition[`iam.authorization.v1.${message}`] as { type: { field: { name: string }[] } }).type.field
      .map((field) => field.name)
      .sort();

  it('is shipped in the package', () => {
    expect(packageJson.files).toContain('proto');
    expect(existsSync(AUTHORIZATION_PROTO)).toBe(true);
  });

  it('carries exactly the request fields the SDK sends', () => {
    expect(fieldsOf('AuthorizeRequest')).toEqual([...AUTHORIZE_REQUEST_KEYS].sort());
  });

  it('carries exactly the resource keys the SDK sends', () => {
    expect(fieldsOf('Resource')).toEqual([...AUTHORIZE_RESOURCE_KEYS].sort());
  });

  it('answers exactly the response fields the SDK reads', () => {
    expect(fieldsOf('AuthorizeResponse')).toEqual([...AUTHORIZE_RESPONSE_KEYS].sort());
  });
});

interface WebhookField {
  type: string | string[];
  enum?: (string | null)[];
}
interface WebhookBranch {
  title: string;
  properties: Record<string, { const?: unknown }> & {
    data: { properties: Record<string, WebhookField>; required: string[]; additionalProperties: boolean };
  };
  required: string[];
}

/**
 * The SDK's webhook types against the service's published
 * `webhooks.schema.json` (its ADR-0058, amended), as `npm run contract:update`
 * copies it: every type, every `data` key, every closed set and every null.
 */
describe('webhook contract with nestjs-iam-service', () => {
  const branches = webhookSchema.oneOf as unknown as WebhookBranch[];
  const branch = (type: string) => branches.find((b) => b.title === type)!;
  const ours = (type: string): Record<string, { enum?: readonly string[]; nullable?: true }> =>
    type === WEBHOOK_PING_TYPE
      ? WEBHOOK_PING_DATA
      : { userId: {}, ...WEBHOOK_EVENT_DATA[type as keyof typeof WEBHOOK_EVENT_DATA] };

  it('types exactly the events the service publishes, and the ping', () => {
    expect(branches.map((b) => b.title).sort()).toEqual([...WEBHOOK_EVENT_TYPES, WEBHOOK_PING_TYPE].sort());
  });

  it('reads the format version it types', () => {
    expect(webhookSchema.formatVersion).toBe(WEBHOOK_FORMAT_VERSION);
    for (const b of branches) expect(b.properties.formatVersion?.const).toBe(WEBHOOK_FORMAT_VERSION);
  });

  it('has the envelope the service sends, every key required', () => {
    for (const b of branches) {
      expect(Object.keys(b.properties).sort()).toEqual(
        ['data', 'formatVersion', 'id', 'namespace', 'occurredAt', 'project', 'type'],
      );
      expect([...b.required].sort()).toEqual(Object.keys(b.properties).sort());
    }
  });

  it.each([...WEBHOOK_EVENT_TYPES, WEBHOOK_PING_TYPE])('%s: the same data keys, sets and nulls', (type) => {
    const { data } = branch(type).properties;
    const fields = ours(type);
    expect(Object.keys(data.properties).sort()).toEqual(Object.keys(fields).sort());
    expect([...data.required].sort()).toEqual(Object.keys(fields).sort());
    expect(data.additionalProperties).toBe(false);
    for (const [key, field] of Object.entries(fields)) {
      const theirs = data.properties[key]!;
      const nullable = ([] as string[]).concat(theirs.type).includes('null');
      expect({ key, nullable }).toEqual({ key, nullable: field.nullable === true });
      expect({ key, set: theirs.enum?.filter((v) => v !== null) }).toEqual({
        key,
        set: field.enum ? [...field.enum] : undefined,
      });
    }
  });
});
