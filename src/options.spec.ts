import { inspect } from 'node:util';
import { resolveOptions, Secret } from './options';

describe('resolveOptions — checked at boot', () => {
  const base = { baseUrl: 'https://iam.example.com/api/iam/', apiKey: 'iam_key' };

  it('normalises the base URL and defaults the timeout', () => {
    const resolved = resolveOptions(base);

    expect(resolved.baseUrl).toBe('https://iam.example.com/api/iam');
    expect(resolved.timeoutMs).toBe(2000);
  });

  it.each([
    [{ ...base, apiKey: '' }, /apiKey/],
    [{ ...base, apiKey: '   ' }, /apiKey/],
    [{ ...base, baseUrl: 'iam.example.com' }, /baseUrl/],
    [{ ...base, baseUrl: 'ftp://iam.example.com' }, /http/],
    [{ ...base, timeoutMs: 0 }, /timeoutMs/],
    [{ ...base, cache: { ttlMs: -1 } }, /ttlMs/],
    [{ ...base, transport: { kind: 'tcp' } }, /transport\.kind/],
    [{ ...base, transport: { kind: 'grpc' } }, /transport\.url/],
    [{ ...base, transport: { kind: 'grpc', url: '' } }, /transport\.url/],
    [{ ...base, transport: { kind: 'grpc', url: 'http://iam:50051' } }, /not a URL/],
    [{ ...base, transport: { kind: 'grpc', url: 'iam:50051', credentials: 'tls' } }, /credentials/],
    [{ ...base, transport: { kind: 'grpc', url: 'iam:50051', credentials: { cert: 'c' } } }, /together/],
  ])('refuses %j', (options, message) => {
    expect(() => resolveOptions(options as never)).toThrow(message);
  });

  describe('transport', () => {
    it('is HTTP unless told otherwise', () => {
      expect(resolveOptions(base).transport).toEqual({ kind: 'http' });
      expect(resolveOptions({ ...base, transport: { kind: 'http' } }).transport).toEqual({
        kind: 'http',
      });
    });

    it('is gRPC to host:port, over TLS unless told otherwise', () => {
      expect(
        resolveOptions({ ...base, transport: { kind: 'grpc', url: ' iam:50051 ' } }).transport,
      ).toEqual({ kind: 'grpc', url: 'iam:50051', credentials: {} });
      expect(
        resolveOptions({
          ...base,
          transport: { kind: 'grpc', url: 'iam:50051', credentials: 'insecure' },
        }).transport,
      ).toEqual({ kind: 'grpc', url: 'iam:50051', credentials: 'insecure' });
    });

    it('takes TLS material, with or without a client certificate', () => {
      const tls = { ca: 'CA', cert: 'CERT', key: 'KEY' };
      expect(
        resolveOptions({ ...base, transport: { kind: 'grpc', url: 'iam:50051', credentials: tls } })
          .transport,
      ).toEqual({ kind: 'grpc', url: 'iam:50051', credentials: tls });
      expect(() =>
        resolveOptions({
          ...base,
          transport: { kind: 'grpc', url: 'iam:50051', credentials: { ca: 'CA' } },
        }),
      ).not.toThrow();
    });
  });
});

describe('Secret', () => {
  it('prints as [redacted] every way a value gets printed', () => {
    const secret = new Secret('iam_live_value');
    const holder = { apiKey: secret };

    expect(JSON.stringify(holder)).not.toContain('iam_live_value');
    expect(inspect(holder)).not.toContain('iam_live_value');
    expect(`${secret}`).toBe('[redacted]');
    expect(secret.reveal()).toBe('iam_live_value');
  });
});
