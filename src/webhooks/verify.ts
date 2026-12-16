import { createHmac, timingSafeEqual } from 'node:crypto';
import {
  WEBHOOK_EVENT_DATA,
  WEBHOOK_FORMAT_VERSION,
  WEBHOOK_PING_TYPE,
  type ParsedWebhookEvent,
} from './contract';

/** How far a delivery's signed timestamp may be from this clock, either way, unless told otherwise. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;

export type WebhookSignatureFailure =
  | 'missing_header'
  | 'malformed_header'
  | 'timestamp_out_of_tolerance'
  | 'no_matching_signature';

/**
 * A delivery that did not prove it came from nestjs-iam-service. Answer it
 * with a 4xx and nothing more; `reason` is for your log.
 */
export class WebhookSignatureError extends Error {
  constructor(
    readonly reason: WebhookSignatureFailure,
    message: string,
  ) {
    super(message);
    this.name = 'WebhookSignatureError';
  }
}

/** The body exactly as received. A parsed object cannot be verified: its bytes are gone. */
export type WebhookBody = string | Uint8Array;

export interface VerifyWebhookOptions {
  /** The RAW request body (README → Webhooks shows how to keep it in Express and Fastify). */
  body: WebhookBody;
  /** The `X-IAM-Signature` header, as the framework hands it over. */
  header: string | readonly string[] | null | undefined;
  /**
   * The endpoint's secret (`whsec_…`), or several while you rotate: the
   * delivery passes if any of them signed it.
   */
  secret: string | readonly string[];
  /** Default 300. Must be positive: there is no way to switch the check off. */
  toleranceSeconds?: number;
  /** This clock; for tests. */
  now?: Date;
}

const SIGNATURE = /^[0-9a-f]{64}$/;

const bytesOf = (body: unknown): Buffer => {
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  throw new TypeError(
    'verifyWebhookSignature needs the RAW body (a string or a Buffer), not a parsed object: ' +
      'its bytes are what was signed. See the README, "Webhooks", for keeping the raw body.',
  );
};

const parseHeader = (header: VerifyWebhookOptions['header']) => {
  if (header === undefined || header === null || header === '' || (Array.isArray(header) && header.length === 0)) {
    throw new WebhookSignatureError('missing_header', 'no X-IAM-Signature header');
  }
  if (typeof header !== 'string') {
    if (header.length > 1) throw new WebhookSignatureError('malformed_header', 'more than one X-IAM-Signature header');
    return parseHeader(header[0]);
  }
  let timestamp: number | undefined;
  const signatures: Buffer[] = [];
  for (const part of header.split(',')) {
    const at = part.indexOf('=');
    const key = part.slice(0, at).trim();
    const value = part.slice(at + 1).trim();
    if (key === 't' && /^\d+$/.test(value)) timestamp = Number(value);
    // Another scheme (a later `v2`) is skipped, so a rotation of the scheme
    // can sign with both while receivers upgrade.
    else if (key === 'v1' && SIGNATURE.test(value)) signatures.push(Buffer.from(value, 'hex'));
  }
  if (timestamp === undefined || signatures.length === 0) {
    throw new WebhookSignatureError('malformed_header', 'X-IAM-Signature has no t= or no v1=');
  }
  return { timestamp, signatures };
};

/**
 * Proves a delivery came from nestjs-iam-service: an HMAC-SHA256 of
 * `"<t>.<raw body>"` under one of `secret`, signed within
 * `toleranceSeconds` of this clock. Throws `WebhookSignatureError` when it
 * did not; a `TypeError` for a call that could never succeed (a parsed body,
 * no secret, a tolerance that is not positive).
 */
export function verifyWebhookSignature(options: VerifyWebhookOptions): void {
  const body = bytesOf(options.body);
  const secrets = typeof options.secret === 'string' ? [options.secret] : [...options.secret];
  if (secrets.length === 0 || secrets.some((s) => typeof s !== 'string' || s === '')) {
    throw new TypeError('verifyWebhookSignature needs the endpoint secret');
  }
  const tolerance = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (!Number.isFinite(tolerance) || tolerance <= 0) {
    throw new TypeError('toleranceSeconds must be a positive number');
  }

  const { timestamp, signatures } = parseHeader(options.header);
  const now = Math.floor((options.now ?? new Date()).getTime() / 1000);
  if (Math.abs(now - timestamp) > tolerance) {
    throw new WebhookSignatureError(
      'timestamp_out_of_tolerance',
      `signed at ${timestamp}, ${Math.abs(now - timestamp)}s from this clock (tolerance ${tolerance}s)`,
    );
  }

  for (const secret of secrets) {
    const expected = createHmac('sha256', secret).update(`${timestamp}.`).update(body).digest();
    if (signatures.some((signature) => timingSafeEqual(signature, expected))) return;
  }
  throw new WebhookSignatureError('no_matching_signature', 'no v1 signature matches the secret');
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Verifies a delivery (`verifyWebhookSignature`), then parses it. A type and
 * format version this SDK knows answers `known: true`, typed by `type`;
 * anything else answers `known: false` — acknowledge it and move on, since
 * refusing would fail the delivery and, five times over, disable the endpoint.
 *
 * `data` is not re-validated: the signature proves the service sent it, and
 * `test/contract.spec.ts` holds these types to its published schema.
 */
export function parseWebhookEvent(options: VerifyWebhookOptions): ParsedWebhookEvent {
  verifyWebhookSignature(options);
  const parsed: unknown = JSON.parse(bytesOf(options.body).toString('utf8'));
  if (!isRecord(parsed) || typeof parsed['type'] !== 'string' || !isRecord(parsed['data'])) {
    throw new TypeError('a signed body that is not a webhook event');
  }
  const known =
    parsed['formatVersion'] === WEBHOOK_FORMAT_VERSION &&
    (parsed['type'] === WEBHOOK_PING_TYPE || Object.hasOwn(WEBHOOK_EVENT_DATA, parsed['type']));
  return { ...parsed, known } as ParsedWebhookEvent;
}
