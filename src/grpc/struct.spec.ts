import { toStruct } from './struct';

describe('toStruct', () => {
  it('encodes every JSON kind, nested', () => {
    expect(
      toStruct({ s: 'digital', n: 4.5, b: false, z: null, o: { k: 'v' }, l: ['user-5', 1] }),
    ).toEqual({
      fields: {
        s: { stringValue: 'digital' },
        n: { numberValue: 4.5 },
        b: { boolValue: false },
        z: { nullValue: 'NULL_VALUE' },
        o: { structValue: { fields: { k: { stringValue: 'v' } } } },
        l: { listValue: { values: [{ stringValue: 'user-5' }, { numberValue: 1 }] } },
      },
    });
  });

  // What the HTTP transport would send: through JSON.
  it('sends what JSON would: undefined dropped, a Date as its ISO string', () => {
    expect(
      toStruct({ gone: undefined, at: new Date('2026-12-04T00:00:00.000Z') }),
    ).toEqual({ fields: { at: { stringValue: '2026-12-04T00:00:00.000Z' } } });
  });
});
