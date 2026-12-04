import { join } from 'node:path';
import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import type * as GrpcJs from '@grpc/grpc-js';
import type * as ProtoLoader from '@grpc/proto-loader';
import type { AuthorizationClient } from '../client/iam-authz.client';
import { decisionFromAnswer } from '../client/iam-authz.client';
import type { AuthorizeRequest, AuthorizeResponse, IamErrorBody } from '../client/contract';
import { IamUnavailableError } from '../client/errors';
import { retryAfterOf } from '../http/iam-transport';
import { IAM_AUTHZ_OPTIONS, type ResolvedIamAuthzOptions } from '../options';
import { toStruct } from './struct';

/** The contract, shipped in the package: `proto/` beside `dist/`. */
export const AUTHORIZATION_PROTO = join(
  __dirname,
  '..',
  '..',
  'proto',
  'iam',
  'authorization',
  'v1',
  'authorization.proto',
);

/**
 * A status → the HTTP status it stands for, so `decisionFromAnswer` reads a
 * gRPC refusal exactly as it reads an HTTP one. The service maps the other
 * way (its `toGrpcFailure`).
 */
const HTTP_STATUS_FOR: Readonly<Record<number, number>> = {
  3: 400, // INVALID_ARGUMENT
  5: 404, // NOT_FOUND
  7: 403, // PERMISSION_DENIED
  8: 429, // RESOURCE_EXHAUSTED
  9: 400, // FAILED_PRECONDITION
  12: 501, // UNIMPLEMENTED
  13: 500, // INTERNAL
  14: 503, // UNAVAILABLE
  16: 401, // UNAUTHENTICATED
};

const DEADLINE_EXCEEDED = 4;
const UNAVAILABLE = 14;

type AuthorizeRpc = (
  request: unknown,
  metadata: GrpcJs.Metadata,
  options: GrpcJs.CallOptions,
  callback: (error: GrpcJs.ServiceError | null, response?: unknown) => void,
) => void;

/**
 * `authorize` over gRPC (`transport: { kind: 'grpc' }`): one long-lived
 * HTTP/2 channel per module, multiplexing every check, kept warm by keepalive
 * pings. One attempt per check, bounded by `timeoutMs` as a deadline, never
 * retried — as over HTTP, and for the same reason.
 *
 * The answer is read by `decisionFromAnswer`, the HTTP client's own: a status
 * is first rendered as the HTTP status it stands for, the error's code taken
 * from the `iam-error-code` metadata and its description from the details.
 * So a decision cache, single-flight and the guard above see the same errors
 * whichever transport answered.
 *
 * `@grpc/grpc-js` and `@grpc/proto-loader` are optional peers, loaded here
 * only — at module init, so a service configured for gRPC without them fails
 * at boot rather than on its first request.
 */
@Injectable()
export class GrpcAuthorizationClient implements AuthorizationClient, OnModuleInit, OnModuleDestroy {
  private grpc?: typeof GrpcJs;
  private client?: GrpcJs.Client;
  private rpc?: AuthorizeRpc;

  constructor(@Inject(IAM_AUTHZ_OPTIONS) private readonly options: ResolvedIamAuthzOptions) {}

  async onModuleInit(): Promise<void> {
    await this.connect();
  }

  onModuleDestroy(): void {
    this.client?.close();
    this.client = undefined;
    this.rpc = undefined;
  }

  async authorize(request: AuthorizeRequest): Promise<AuthorizeResponse> {
    const rpc = this.rpc ?? (await this.connect());
    const grpc = this.grpc as typeof GrpcJs;
    const metadata = new grpc.Metadata();
    metadata.set('x-api-key', this.options.apiKey.reveal());

    const { error, response } = await new Promise<{
      error: GrpcJs.ServiceError | null;
      response?: unknown;
    }>((resolve) =>
      rpc(
        encode(request),
        metadata,
        { deadline: Date.now() + this.options.timeoutMs },
        (error, response) => resolve({ error, response }),
      ),
    );

    if (!error) return decisionFromAnswer({ status: 200, body: response, errorBody: {} });

    const errorBody: IamErrorBody = {
      code: firstText(error.metadata, 'iam-error-code'),
      description: error.details || undefined,
    };
    if (error.code === DEADLINE_EXCEEDED) {
      throw new IamUnavailableError(`IAM did not answer within ${this.options.timeoutMs}ms`);
    }
    // UNAVAILABLE with no code of IAM's is the channel's, not the service's.
    if (error.code === UNAVAILABLE && errorBody.code === undefined) {
      throw new IamUnavailableError(`IAM could not be reached: ${error.details}`);
    }
    return decisionFromAnswer({
      status: HTTP_STATUS_FOR[error.code] ?? 500,
      body: undefined,
      errorBody,
      retryAfterSeconds: retryAfterOf(firstText(error.metadata, 'retry-after') ?? null),
    });
  }

  private async connect(): Promise<AuthorizeRpc> {
    if (this.rpc) return this.rpc;
    const transport = this.options.transport;
    if (transport.kind !== 'grpc') {
      throw new Error('GrpcAuthorizationClient: the transport is not grpc');
    }
    let grpc: typeof GrpcJs;
    let loader: typeof ProtoLoader;
    try {
      grpc = await import('@grpc/grpc-js');
      loader = await import('@grpc/proto-loader');
    } catch {
      throw new Error(
        "IamAuthzModule: transport 'grpc' needs @grpc/grpc-js and @grpc/proto-loader installed",
      );
    }
    // The loader's defaults: camelCase fields, and a response with no Struct
    // or oneof to decode, so nothing the service's own options change.
    const definition = loader.loadSync(AUTHORIZATION_PROTO);
    const Authorization = grpc.makeGenericClientConstructor(
      definition['iam.authorization.v1.Authorization'] as GrpcJs.ServiceDefinition,
      'Authorization',
    );
    const credentials =
      transport.credentials === undefined || transport.credentials === 'insecure'
        ? grpc.credentials.createInsecure()
        : grpc.credentials.createSsl(
            bufferOf(transport.credentials.ca),
            bufferOf(transport.credentials.key),
            bufferOf(transport.credentials.cert),
          );
    const client = new Authorization(transport.url, credentials, {
      // IAM permits a ping every 10s on an idle connection.
      'grpc.keepalive_time_ms': 30_000,
      'grpc.keepalive_timeout_ms': 10_000,
      'grpc.keepalive_permit_without_calls': 1,
    });
    this.grpc = grpc;
    this.client = client;
    this.rpc = (client as unknown as { Authorize: AuthorizeRpc }).Authorize.bind(client);
    return this.rpc;
  }
}

/** The request as the proto carries it; free-form objects as Structs. */
const encode = (request: AuthorizeRequest): unknown => ({
  token: request.token,
  resource: {
    type: request.resource.type,
    id: request.resource.id,
    namespaceId: request.resource.namespaceId,
    ownerId: request.resource.ownerId,
    ...(request.resource.attributes && { attributes: toStruct(request.resource.attributes) }),
  },
  action: request.action,
  ...(request.environment && { environment: toStruct(request.environment) }),
});

const firstText = (metadata: GrpcJs.Metadata, key: string): string | undefined => {
  const [value] = metadata.get(key);
  return typeof value === 'string' ? value : undefined;
};

const bufferOf = (pem: Buffer | string | undefined): Buffer | null =>
  pem === undefined ? null : Buffer.isBuffer(pem) ? pem : Buffer.from(pem);
