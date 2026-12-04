import {
  Server,
  ServerCredentials,
  Metadata,
  status,
  type ServerUnaryCall,
  type sendUnaryData,
  type ServiceDefinition,
} from '@grpc/grpc-js';
import * as grpcJs from '@grpc/grpc-js';
import { loadSync } from '@grpc/proto-loader';
import {
  IamMisconfigurationError,
  IamPermissionDeniedError,
  IamUnauthenticatedError,
  IamUnavailableError,
} from '../client/errors';
import { resolveOptions } from '../options';
import { AUTHORIZATION_PROTO, GrpcAuthorizationClient } from './grpc-authorization.client';
import type * as ClientModule from './grpc-authorization.client';

type IsolatedModule = typeof ClientModule;

type Handler = (
  call: ServerUnaryCall<Record<string, unknown>, unknown>,
  callback: sendUnaryData<unknown>,
) => void;

const DECISION = { allowed: true, userId: 'user-1', action: 'docs:read', resourceType: 'docs' };

/** A refusal as IAM sends one: a status, its details, the code in metadata. */
const refuse = (
  code: status,
  details: string,
  errorCode?: string,
  extra: Record<string, string> = {},
): Handler => (_call, callback) => {
  const metadata = new Metadata();
  if (errorCode) metadata.set('iam-error-code', errorCode);
  for (const [k, v] of Object.entries(extra)) metadata.set(k, v);
  callback({ code, details, metadata }, null);
};

/**
 * The gRPC transport against a real in-process server speaking the proto the
 * package ships — the service's own contract (ADR-0072). What it must prove:
 * a decision comes back as one, and every refusal lands in the SAME error
 * class the HTTP transport gives it (`decisionFromAnswer`).
 */
describe('GrpcAuthorizationClient', () => {
  let server: Server;
  let port: number;
  let handler: Handler;
  let received: { request?: Record<string, unknown>; apiKey?: unknown };
  const clients: GrpcAuthorizationClient[] = [];

  const clientFor = async (over: { timeoutMs?: number; url?: string } = {}) => {
    const client = new GrpcAuthorizationClient(
      resolveOptions({
        baseUrl: 'http://iam.test/api/iam',
        apiKey: 'iam_secret',
        timeoutMs: over.timeoutMs ?? 2000,
        transport: { kind: 'grpc', url: over.url ?? `127.0.0.1:${port}`, credentials: 'insecure' },
      }),
    );
    await client.onModuleInit();
    clients.push(client);
    return client;
  };

  const request = {
    token: 'jwt',
    resource: { type: 'docs', id: 'doc-1', attributes: { category: 'digital', n: 2 } },
    action: 'docs:read',
    environment: { ip: '203.0.113.9', region: 'eu' },
  };

  const refusalOf = async (client: GrpcAuthorizationClient) =>
    client.authorize(request).then(
      () => undefined,
      (error: unknown) => error,
    );

  beforeAll(async () => {
    const definition = loadSync(AUTHORIZATION_PROTO, {
      keepCase: false,
      defaults: false,
      oneofs: true,
      enums: String,
    });
    server = new Server();
    server.addService(
      definition['iam.authorization.v1.Authorization'] as ServiceDefinition,
      { Authorize: (call: ServerUnaryCall<Record<string, unknown>, unknown>, cb: sendUnaryData<unknown>) => {
        received = { request: call.request, apiKey: call.metadata.get('x-api-key')[0] };
        handler(call, cb);
      } },
    );
    port = await new Promise((resolve, reject) =>
      server.bindAsync('127.0.0.1:0', ServerCredentials.createInsecure(), (e, p) =>
        e ? reject(e) : resolve(p),
      ),
    );
  });

  beforeEach(() => {
    received = {};
    handler = (_call, callback) => callback(null, DECISION);
  });

  afterEach(() => {
    for (const client of clients.splice(0)) client.onModuleDestroy();
  });

  afterAll(() => server.forceShutdown());

  it('answers the decision', async () => {
    await expect((await clientFor()).authorize(request)).resolves.toEqual(DECISION);
  });

  it('answers allowed: false as a decision', async () => {
    handler = (_call, callback) => callback(null, { ...DECISION, allowed: false });

    await expect((await clientFor()).authorize(request)).resolves.toEqual({
      ...DECISION,
      allowed: false,
    });
  });

  it('sends the key in x-api-key, and the request as the proto carries it', async () => {
    await (await clientFor()).authorize(request);

    expect(received.apiKey).toBe('iam_secret');
    expect(received.request).toMatchObject({
      token: 'jwt',
      action: 'docs:read',
      resource: {
        type: 'docs',
        id: 'doc-1',
        attributes: {
          fields: {
            category: { stringValue: 'digital' },
            n: { numberValue: 2 },
          },
        },
      },
      environment: {
        fields: { ip: { stringValue: '203.0.113.9' }, region: { stringValue: 'eu' } },
      },
    });
    // Unset optionals stay unset, as the HTTP body leaves them out.
    expect(received.request?.resource).not.toHaveProperty('namespaceId');
  });

  // Exactly the classes `decisionFromAnswer` gives the HTTP statuses.
  describe('a refusal, in the class HTTP would give it', () => {
    it('a refused token: IamUnauthenticatedError', async () => {
      handler = refuse(status.UNAUTHENTICATED, 'Invalid or expired token', 'INVALID_JWT');

      const error = await refusalOf(await clientFor());
      expect(error).toBeInstanceOf(IamUnauthenticatedError);
      expect((error as IamUnauthenticatedError).code).toBe('INVALID_JWT');
    });

    it('a token refusal told by its description: IamUnauthenticatedError', async () => {
      handler = refuse(status.UNAUTHENTICATED, 'Namespace not found', 'UNAUTHORIZED_EXCEPTION');

      expect(await refusalOf(await clientFor())).toBeInstanceOf(IamUnauthenticatedError);
    });

    it("this service's key refused: IamMisconfigurationError, 401", async () => {
      handler = refuse(status.UNAUTHENTICATED, 'Invalid or expired API key', 'UNAUTHORIZED_EXCEPTION');

      const error = await refusalOf(await clientFor());
      expect(error).toBeInstanceOf(IamMisconfigurationError);
      expect(error).not.toBeInstanceOf(IamPermissionDeniedError);
      expect((error as IamMisconfigurationError).status).toBe(401);
    });

    it('the key not granted authorize:check: IamPermissionDeniedError', async () => {
      handler = refuse(status.PERMISSION_DENIED, 'not granted', 'API_KEY_PERMISSION_DENIED');

      const error = await refusalOf(await clientFor());
      expect(error).toBeInstanceOf(IamPermissionDeniedError);
      expect((error as IamPermissionDeniedError).permission).toBe('authorize:check');
    });

    it('an invalid request: IamMisconfigurationError, 400', async () => {
      handler = refuse(status.INVALID_ARGUMENT, 'Resource type not found', 'BAD_REQUEST');

      const error = await refusalOf(await clientFor());
      expect(error).toBeInstanceOf(IamMisconfigurationError);
      expect((error as IamMisconfigurationError).status).toBe(400);
      expect((error as Error).message).toContain('Resource type not found');
    });

    it('over a limit: IamUnavailableError, with retry-after', async () => {
      handler = refuse(status.RESOURCE_EXHAUSTED, 'Too many', 'RATE_LIMITED', { 'retry-after': '30' });

      const error = await refusalOf(await clientFor());
      expect(error).toBeInstanceOf(IamUnavailableError);
      expect((error as IamUnavailableError).status).toBe(429);
      expect((error as IamUnavailableError).retryAfterSeconds).toBe(30);
    });

    it("IAM's own failure: IamUnavailableError, 500", async () => {
      handler = refuse(status.INTERNAL, 'Internal server error', 'INTERNAL_SERVER_ERROR');

      const error = await refusalOf(await clientFor());
      expect(error).toBeInstanceOf(IamUnavailableError);
      expect((error as IamUnavailableError).status).toBe(500);
    });
  });

  describe('no answer to read: IamUnavailableError', () => {
    it('past the deadline', async () => {
      handler = () => undefined;

      const error = await refusalOf(await clientFor({ timeoutMs: 100 }));
      expect(error).toBeInstanceOf(IamUnavailableError);
      expect((error as Error).message).toContain('within 100ms');
    });

    it('nothing listening', async () => {
      const error = await refusalOf(await clientFor({ url: '127.0.0.1:1', timeoutMs: 500 }));
      expect(error).toBeInstanceOf(IamUnavailableError);
      // The channel's UNAVAILABLE, not an answer of IAM's: no status of its.
      expect((error as Error).message).toContain('could not be reached');
      expect((error as IamUnavailableError).status).toBeUndefined();
    });

    it('an OK whose body is not a decision', async () => {
      handler = (_call, callback) => callback(null, { allowed: true });

      expect(await refusalOf(await clientFor())).toBeInstanceOf(IamUnavailableError);
    });
  });

  it('connects on its first check when init has not run', async () => {
    const client = new GrpcAuthorizationClient(
      resolveOptions({
        baseUrl: 'http://iam.test/api/iam',
        apiKey: 'iam_secret',
        transport: { kind: 'grpc', url: `127.0.0.1:${port}`, credentials: 'insecure' },
      }),
    );
    clients.push(client);

    await expect(client.authorize(request)).resolves.toEqual(DECISION);
  });

  it('closes nothing it never opened', () => {
    const client = new GrpcAuthorizationClient(
      resolveOptions({
        baseUrl: 'http://iam.test/api/iam',
        apiKey: 'k',
        transport: { kind: 'grpc', url: '127.0.0.1:1' },
      }),
    );

    expect(() => client.onModuleDestroy()).not.toThrow();
  });

  it('refuses to connect for a transport that is not gRPC', async () => {
    const client = new GrpcAuthorizationClient(
      resolveOptions({ baseUrl: 'http://iam.test/api/iam', apiKey: 'k' }),
    );

    await expect(client.onModuleInit()).rejects.toThrow(/not grpc/);
  });

  // IAM's own 503 carries its code; the channel's UNAVAILABLE carries none.
  it("IAM's own UNAVAILABLE: IamUnavailableError, 503", async () => {
    handler = refuse(status.UNAVAILABLE, 'later', 'SERVICE_UNAVAILABLE');

    const error = await refusalOf(await clientFor());
    expect(error).toBeInstanceOf(IamUnavailableError);
    expect((error as IamUnavailableError).status).toBe(503);
  });

  it('a refusal with no code of IAM\'s keeps its status', async () => {
    handler = refuse(status.INTERNAL, 'boom');

    const error = await refusalOf(await clientFor());
    expect(error).toBeInstanceOf(IamUnavailableError);
    expect((error as IamUnavailableError).status).toBe(500);
  });

  it('opens its channel once, and reuses it', async () => {
    const client = await clientFor();
    const first = (client as unknown as { client: unknown }).client;
    await client.authorize(request);
    await client.authorize(request);

    expect((client as unknown as { client: unknown }).client).toBe(first);
    await client.onModuleInit();
    expect((client as unknown as { client: unknown }).client).toBe(first);
  });

  describe('credentials', () => {
    afterEach(() => jest.restoreAllMocks());

    const credentialsFor = async (credentials?: 'insecure' | Record<string, string | Buffer>) => {
      // createSsl checks the PEM; what is asserted is what it is handed.
      const plain = grpcJs.credentials.createInsecure();
      const insecure = jest.spyOn(grpcJs.credentials, 'createInsecure');
      const ssl = jest.spyOn(grpcJs.credentials, 'createSsl').mockReturnValue(plain);
      const client = new GrpcAuthorizationClient(
        resolveOptions({
          baseUrl: 'http://iam.test/api/iam',
          apiKey: 'k',
          transport: { kind: 'grpc', url: '127.0.0.1:1', ...(credentials && { credentials }) },
        }),
      );
      await client.onModuleInit();
      clients.push(client);
      return { insecure, ssl };
    };

    // Plaintext puts the API key on the wire in the clear: only when asked.
    it('is TLS on the system roots by default', async () => {
      const { insecure, ssl } = await credentialsFor(undefined);

      expect(ssl).toHaveBeenCalledWith(null, null, null);
      expect(insecure).not.toHaveBeenCalled();
    });

    it("is plaintext only when told 'insecure'", async () => {
      const { insecure, ssl } = await credentialsFor('insecure');

      expect(insecure).toHaveBeenCalled();
      expect(ssl).not.toHaveBeenCalled();
    });

    it('is TLS with the material given, as Buffers, cert and key for mutual TLS', async () => {
      const { insecure, ssl } = await credentialsFor({ ca: 'CA', cert: 'CERT', key: Buffer.from('KEY') });

      expect(insecure).not.toHaveBeenCalled();
      expect(ssl).toHaveBeenCalledWith(Buffer.from('CA'), Buffer.from('KEY'), Buffer.from('CERT'));
    });

    it('is TLS on the system roots when given no CA', async () => {
      const { ssl } = await credentialsFor({});

      expect(ssl).toHaveBeenCalledWith(null, null, null);
    });
  });
});

describe('GrpcAuthorizationClient without the optional peers', () => {
  afterEach(() => jest.resetModules());

  // Configured for gRPC without the packages: at boot, saying what to install.
  it('fails at module init, naming them', async () => {
    jest.doMock('@grpc/proto-loader', () => {
      throw new Error("Cannot find module '@grpc/proto-loader'");
    });
    const { GrpcAuthorizationClient: Isolated } =
      jest.requireActual<IsolatedModule>('./grpc-authorization.client');
    const client = new Isolated(
      resolveOptions({
        baseUrl: 'http://iam.test/api/iam',
        apiKey: 'k',
        transport: { kind: 'grpc', url: '127.0.0.1:1' },
      }),
    );

    await expect(client.onModuleInit()).rejects.toThrow(
      /needs @grpc\/grpc-js and @grpc\/proto-loader installed/,
    );
  });
});
