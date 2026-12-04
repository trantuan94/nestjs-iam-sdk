/** `google.protobuf.Value`, as `@grpc/proto-loader` encodes one. */
export type ProtoValue =
  | { nullValue: 'NULL_VALUE' }
  | { numberValue: number }
  | { stringValue: string }
  | { boolValue: boolean }
  | { structValue: ProtoStruct }
  | { listValue: { values: ProtoValue[] } };

/** `google.protobuf.Struct`. */
export interface ProtoStruct {
  fields: Record<string, ProtoValue>;
}

/**
 * A JSON object → a `google.protobuf.Struct`: `resource.attributes` and
 * `environment` are free-form in both of IAM's contracts.
 *
 * Through JSON first, so the gRPC transport sends exactly what the HTTP one
 * would: `undefined` and functions dropped, a `Date` as its ISO string, a
 * `toJSON` honoured. Numbers are doubles, as in JSON.
 */
export const toStruct = (object: Record<string, unknown>): ProtoStruct =>
  structOf(JSON.parse(JSON.stringify(object)) as Record<string, unknown>);

const structOf = (object: Record<string, unknown>): ProtoStruct => ({
  fields: Object.fromEntries(Object.entries(object).map(([key, value]) => [key, valueOf(value)])),
});

const valueOf = (value: unknown): ProtoValue => {
  if (value === null) return { nullValue: 'NULL_VALUE' };
  if (Array.isArray(value)) return { listValue: { values: value.map(valueOf) } };
  switch (typeof value) {
    case 'number':
      return { numberValue: value };
    case 'boolean':
      return { boolValue: value };
    case 'object':
      return { structValue: structOf(value as Record<string, unknown>) };
    default:
      return { stringValue: value as string };
  }
};
