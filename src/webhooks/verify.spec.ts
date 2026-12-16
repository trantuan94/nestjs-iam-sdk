import { createHmac } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  WebhookSignatureError,
  parseWebhookEvent,
  verifyWebhookSignature,
  type VerifyWebhookOptions,
} from './verify';

const SECRET = 'whsec_current';
const OLD = 'whsec_previous';
const NOW = new Date('2026-12-16T00:00:00.000Z');
const T = Math.floor(NOW.getTime() / 1000);

/** What nestjs-iam-service's `signWebhookBody` sends, restated. */
const sign = (body: string, timestamp: number, secrets: string[]) =>
  [
    `t=${timestamp}`,
    ...secrets.map((s) => `v1=${createHmac('sha256', s).update(`${timestamp}.${body}`).digest('hex')}`),
  ].join(',');

const envelope = (type: string, data: Record<string, unknown>, formatVersion = 1) =>
  JSON.stringify({
    id: '0190a8b0-0000-7000-8000-000000000001',
    type,
    occurredAt: NOW.toISOString(),
    formatVersion,
    namespace: 'acme',
    project: 'shop',
    data,
  });

const BODY = envelope('user.role_assigned', { userId: 'u-1', roleId: 'r-1', roleCode: 'editor' });

const options = (overrides: Partial<VerifyWebhookOptions> = {}): VerifyWebhookOptions => ({
  body: BODY,
  header: sign(BODY, T, [SECRET]),
  secret: SECRET,
  now: NOW,
  ...overrides,
});

const reasonOf = (o: VerifyWebhookOptions) => {
  try {
    verifyWebhookSignature(o);
  } catch (error) {
    if (error instanceof WebhookSignatureError) return error.reason;
    throw error;
  }
  return 'verified';
};

describe('verifyWebhookSignature', () => {
  it('verifies what the service signs, from a string, a Buffer or a view into one', () => {
    expect(reasonOf(options())).toBe('verified');
    expect(reasonOf(options({ body: Buffer.from(BODY) }))).toBe('verified');
    const padded = Buffer.from(`xx${BODY}yy`);
    expect(reasonOf(options({ body: padded.subarray(2, padded.length - 2) }))).toBe('verified');
  });

  it('verifies a body with characters outside ASCII byte for byte', () => {
    const body = envelope('user.role_revoked', { userId: 'u-1', roleId: 'r-1', roleCode: 'biên-tập' });
    expect(reasonOf(options({ body: Buffer.from(body), header: sign(body, T, [SECRET]) }))).toBe('verified');
  });

  it('refuses a parsed body with a TypeError that says why', () => {
    expect(() => verifyWebhookSignature(options({ body: JSON.parse(BODY) as never }))).toThrow(/RAW body/);
  });

  it('refuses a body changed after signing, and the wrong secret', () => {
    expect(reasonOf(options({ body: BODY.replace('editor', 'admin') }))).toBe('no_matching_signature');
    expect(reasonOf(options({ secret: 'whsec_other' }))).toBe('no_matching_signature');
  });

  it.each([undefined, null, '', []] as const)('answers a missing header (%p) as missing', (header) => {
    expect(reasonOf(options({ header: header as never }))).toBe('missing_header');
  });

  it.each([
    ['no timestamp', `v1=${'a'.repeat(64)}`],
    ['no signature', `t=${T}`],
    ['a signature that is not 32 bytes of hex', `t=${T},v1=abc`],
    ['a timestamp that is not a number', `t=soon,v1=${'a'.repeat(64)}`],
    ['two headers', [sign(BODY, T, [SECRET]), sign(BODY, T, [SECRET])]],
  ])('answers %s as malformed', (_case, header) => {
    expect(reasonOf(options({ header }))).toBe('malformed_header');
  });

  it('takes a header handed over as a one-element array', () => {
    expect(reasonOf(options({ header: [sign(BODY, T, [SECRET])] }))).toBe('verified');
  });

  it(`refuses a timestamp more than ${DEFAULT_WEBHOOK_TOLERANCE_SECONDS}s away, either way`, () => {
    const at = (t: number) => reasonOf(options({ header: sign(BODY, t, [SECRET]) }));
    expect(at(T - 300)).toBe('verified');
    expect(at(T + 300)).toBe('verified');
    expect(at(T - 301)).toBe('timestamp_out_of_tolerance');
    expect(at(T + 301)).toBe('timestamp_out_of_tolerance');
  });

  it('takes a tolerance of its own, and refuses one that would switch the check off', () => {
    const header = sign(BODY, T - 600, [SECRET]);
    expect(reasonOf(options({ header, toleranceSeconds: 900 }))).toBe('verified');
    for (const toleranceSeconds of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => verifyWebhookSignature(options({ toleranceSeconds }))).toThrow(TypeError);
    }
  });

  it('checks the timestamp before any signature: a replayed delivery is refused as old', () => {
    expect(reasonOf(options({ header: sign(BODY, T - 3600, [SECRET]) }))).toBe('timestamp_out_of_tolerance');
  });

  describe('a rotation', () => {
    it('passes while the service signs with both secrets and the receiver holds only the new one', () => {
      expect(reasonOf(options({ header: sign(BODY, T, [SECRET, OLD]), secret: SECRET }))).toBe('verified');
    });

    it('passes while the receiver holds both and the service signs with either', () => {
      expect(reasonOf(options({ header: sign(BODY, T, [OLD]), secret: [SECRET, OLD] }))).toBe('verified');
      expect(reasonOf(options({ header: sign(BODY, T, [SECRET]), secret: [OLD, SECRET] }))).toBe('verified');
    });
  });

  it('skips a scheme it does not know, so the service can add one beside v1', () => {
    expect(reasonOf(options({ header: `${sign(BODY, T, [SECRET])},v2=whatever` }))).toBe('verified');
  });

  it('refuses to run without a secret', () => {
    expect(() => verifyWebhookSignature(options({ secret: [] }))).toThrow(TypeError);
    expect(() => verifyWebhookSignature(options({ secret: '' }))).toThrow(TypeError);
  });
});

describe('parseWebhookEvent', () => {
  const parse = (body: string) => parseWebhookEvent(options({ body, header: sign(body, T, [SECRET]) }));

  it('answers a known event typed by its type', () => {
    const event = parse(BODY);
    expect(event.known).toBe(true);
    if (event.known && event.type === 'user.role_assigned') {
      const code: string = event.data.roleCode;
      expect(code).toBe('editor');
      expect(event.data.userId).toBe('u-1');
    } else {
      throw new Error('narrowing failed');
    }
  });

  it('answers the ping as known', () => {
    const event = parse(envelope('webhook.ping', { endpointId: 'e-1' }));
    expect(event).toMatchObject({ known: true, type: 'webhook.ping', data: { endpointId: 'e-1' } });
  });

  it('answers a type it does not know, or a newer format, as unknown rather than refusing it', () => {
    expect(parse(envelope('user.renamed', { userId: 'u-1' }))).toMatchObject({ known: false, type: 'user.renamed' });
    expect(parse(envelope('user.deleted', { userId: 'u-1' }, 2))).toMatchObject({ known: false, formatVersion: 2 });
  });

  it('does not answer `known` for a type inherited from Object', () => {
    expect(parse(envelope('toString', {})).known).toBe(false);
  });

  it('verifies before it parses', () => {
    expect(() => parseWebhookEvent(options({ secret: 'whsec_other' }))).toThrow(WebhookSignatureError);
  });

  it('refuses a signed body that is not an event', () => {
    expect(() => parse('[1,2]')).toThrow(TypeError);
    expect(() => parse('{"type":"user.deleted"}')).toThrow(TypeError);
  });
});

describe('the webhooks entry point', () => {
  // `@trantuan94/nestjs-iam-sdk/webhooks` must load without Nest: a receiver
  // that is not a Nest application has no @nestjs/* installed.
  it('imports only node:crypto and its own files', () => {
    const imports = (file: string) =>
      [...readFileSync(file, 'utf8').matchAll(/from '([^']+)'/g)].map((m) => m[1]);
    const dir = __dirname;
    const files = readdirSync(dir)
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.spec.ts'))
      .map((f) => join(dir, f));
    const reached = [...files, join(dir, '..', 'service', 'contract.ts')];
    const outside = reached.flatMap(imports).filter((spec) => !/^(\.|\.\.\/service\/contract$|node:crypto$)/.test(spec!));
    expect(outside).toEqual([]);
  });
});
