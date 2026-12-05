import type { HttpException } from '@nestjs/common';
import { inspect } from 'node:util';
import type { AuthorizeResponse } from './client/contract';
import type { IamAuthzError } from './client/errors';
import type { DecisionCache } from './decision/decision-cache';
import type { HttpRequestView } from './http/request-adapter';
import type { TokenExtractor } from './http/token-extractor';

export const IAM_AUTHZ_OPTIONS = Symbol('IAM_AUTHZ_OPTIONS');

/** What a guard or `@Authz()` check produced, for `onDecision`. Never carries the token. */
export interface DecisionEvent {
  action: string;
  resourceType: string;
  allowed: boolean;
  userId?: string;
  cached: boolean;
  latencyMs: number;
  /** Set when no decision was had; `allowed` is then false. */
  error?: IamAuthzError;
}

/** Why a request was not let through — the input to `exceptionFactory`. */
export type AuthzFailure =
  | { kind: 'missing-token' }
  | { kind: 'undeclared-route' }
  | { kind: 'denied'; decision: AuthorizeResponse }
  | { kind: 'unauthenticated'; error: IamAuthzError }
  | { kind: 'misconfigured'; error: IamAuthzError }
  | { kind: 'unavailable'; error: IamAuthzError };

export interface DecisionCacheOptions {
  /** How long a decision is reused. Keep it short: the service cannot invalidate it. */
  ttlMs: number;
  /** In-memory LRU bound. Default 10 000. Ignored with a custom `store`. */
  maxEntries?: number;
  /** Replace the in-memory store, e.g. with Redis shared across replicas. */
  store?: DecisionCache;
}

/** TLS for the gRPC transport: PEM material, as `grpc.credentials.createSsl` takes it. */
export interface GrpcTlsCredentials {
  /** The CA that signed IAM's certificate. Omitted: the system roots. */
  ca?: Buffer | string;
  /** This service's client certificate and key, for mutual TLS. Both or neither. */
  cert?: Buffer | string;
  key?: Buffer | string;
}

/**
 * How `authorize` reaches IAM. Only the per-request check moves: the
 * `/service/*` client (`IamServiceClient`) always speaks HTTP to `baseUrl`.
 *
 * - `http` (the default): `POST {baseUrl}/auth/authorize`.
 * - `grpc`: `iam.authorization.v1.Authorization/Authorize` (the service's
 *   ADR-0072) over one long-lived HTTP/2 connection. Needs `@grpc/grpc-js`
 *   and `@grpc/proto-loader` installed — optional peers, loaded only then.
 */
export type IamTransportOptions =
  | { kind: 'http' }
  | {
      kind: 'grpc';
      /** IAM's gRPC address, `host:port` — e.g. `iam:50051`. Not a URL. */
      url: string;
      /**
       * TLS material, or `'insecure'` for plaintext. Default: TLS on the
       * system roots. Plaintext sends the API key in the clear, so it is
       * never a default — say `'insecure'` for a private network that
       * terminates no TLS (IAM itself serves h2c).
       */
      credentials?: 'insecure' | GrpcTlsCredentials;
    };

export interface IamAuthzOptions {
  /** The service's base URL including its global prefix, e.g. `https://iam.example.com/api/iam`. */
  baseUrl: string;
  /** How `authorize` reaches IAM. Default `{ kind: 'http' }`. */
  transport?: IamTransportOptions;
  /** The `X-API-Key` this service authenticates with. Never logged. */
  apiKey: string;
  /** Per-call timeout. Default 2000 ms. A timeout denies. */
  timeoutMs?: number;
  /**
   * Reuse decisions for a short time. OFF by default: a revoked token or a
   * removed role then takes up to `ttlMs` to reach this service.
   */
  cache?: false | DecisionCacheOptions;
  /** Where the end user's token is read from. Default: `Authorization: Bearer`. */
  tokenExtractor?: TokenExtractor;
  /** Extra `env.*` attributes for every check. `ip` is always the request's own and cannot be set here. */
  environment?: (request: HttpRequestView) => Record<string, unknown>;
  /** Observability hook: one call per decision (or failure). Errors thrown here are swallowed. */
  onDecision?: (event: DecisionEvent) => void;
  /** Turn a failure into the exception the route throws. Default: 401 / 403 / 500 / 503, see README. */
  exceptionFactory?: (failure: AuthzFailure) => HttpException | Error;
  /**
   * Install the guard globally, DENY BY DEFAULT: an HTTP route with neither
   * `@Authorize` nor `@SkipAuthorize` is refused with 403. Default false.
   */
  global?: boolean;
}

/** A secret that does not print: `JSON.stringify`, `inspect` and template strings all redact it. */
export class Secret {
  readonly #value: string;

  constructor(value: string) {
    this.#value = value;
  }

  reveal(): string {
    return this.#value;
  }

  toJSON(): string {
    return '[redacted]';
  }

  toString(): string {
    return '[redacted]';
  }

  [inspect.custom](): string {
    return '[redacted]';
  }
}

export interface ResolvedIamAuthzOptions
  extends Omit<IamAuthzOptions, 'apiKey' | 'timeoutMs' | 'baseUrl' | 'transport'> {
  baseUrl: string;
  apiKey: Secret;
  timeoutMs: number;
  transport: IamTransportOptions;
}

const resolveTransport = (transport: IamTransportOptions | undefined): IamTransportOptions => {
  if (transport === undefined || transport.kind === 'http') return { kind: 'http' };
  if (transport.kind !== 'grpc') {
    throw new Error("IamAuthzModule: `transport.kind` must be 'http' or 'grpc'");
  }
  if (typeof transport.url !== 'string' || transport.url.trim() === '' || transport.url.includes('://')) {
    throw new Error('IamAuthzModule: `transport.url` must be a gRPC address, `host:port` — not a URL');
  }
  const credentials = transport.credentials ?? {};
  if (credentials !== 'insecure') {
    if (typeof credentials !== 'object' || credentials === null) {
      throw new Error("IamAuthzModule: `transport.credentials` must be 'insecure' or TLS material");
    }
    if (!credentials.cert !== !credentials.key) {
      throw new Error('IamAuthzModule: `transport.credentials` takes `cert` and `key` together, or neither');
    }
  }
  return { kind: 'grpc', url: transport.url.trim(), credentials };
};

export const DEFAULT_TIMEOUT_MS = 2000;

/** Validates at module init, so a misconfigured service fails at boot, not on its first request. */
export const resolveOptions = (options: IamAuthzOptions): ResolvedIamAuthzOptions => {
  if (!options || typeof options !== 'object') {
    throw new Error('IamAuthzModule: options are required');
  }
  if (typeof options.apiKey !== 'string' || options.apiKey.trim() === '') {
    throw new Error('IamAuthzModule: `apiKey` is required');
  }
  let url: URL;
  try {
    url = new URL(options.baseUrl);
  } catch {
    throw new Error('IamAuthzModule: `baseUrl` must be an absolute URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('IamAuthzModule: `baseUrl` must be http(s)');
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error('IamAuthzModule: `timeoutMs` must be a positive number');
  }
  if (options.cache && (!Number.isFinite(options.cache.ttlMs) || options.cache.ttlMs <= 0)) {
    throw new Error('IamAuthzModule: `cache.ttlMs` must be a positive number');
  }
  return {
    ...options,
    baseUrl: url.toString().replace(/\/+$/, ''),
    apiKey: new Secret(options.apiKey),
    timeoutMs,
    transport: resolveTransport(options.transport),
  };
};
