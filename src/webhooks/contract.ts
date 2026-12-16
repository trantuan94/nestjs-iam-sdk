import { ACCOUNT_STATUSES } from '../service/contract';

/**
 * nestjs-iam-service's webhook body (its ADR-0058), as its published
 * `webhooks.schema.json` describes it. `test/contract.spec.ts` holds every
 * key, set and nullability below to the snapshot `npm run contract:update`
 * copies into `contract/webhooks.schema.json`.
 */

/** The format version this SDK types. A newer one is answered as an `UnknownWebhookEvent`. */
export const WEBHOOK_FORMAT_VERSION = 1;

/** The headers every delivery carries. */
export const WEBHOOK_SIGNATURE_HEADER = 'x-iam-signature';
/** Stable across retries and redeliveries of one event to one endpoint: the key to deduplicate on. */
export const WEBHOOK_DELIVERY_ID_HEADER = 'x-iam-delivery-id';
export const WEBHOOK_EVENT_TYPE_HEADER = 'x-iam-event-type';

export const MFA_METHODS = ['TOTP'] as const;
export const PASSWORD_CHANGE_CAUSES = ['changed', 'reset'] as const;

/** One field of an event's `data`: a string, of a closed set where `enum` is given, null too where `nullable`. */
interface DataField {
  readonly enum?: readonly string[];
  readonly nullable?: true;
}

const ROLE = { roleId: {}, roleCode: {} } as const;

/**
 * What each catalogue event's `data` carries besides `userId`. A closed set
 * may grow in a later service release (a new value is not a new format
 * version): switch on these with a default branch.
 */
export const WEBHOOK_EVENT_DATA = {
  'user.created': { status: { enum: ACCOUNT_STATUSES } },
  'user.status_changed': { status: { enum: ACCOUNT_STATUSES } },
  'user.deletion_requested': { deletionDueAt: {} },
  'user.deleted': {},
  'user.password_changed': { cause: { enum: PASSWORD_CHANGE_CAUSES } },
  'user.role_assigned': ROLE,
  'user.role_revoked': ROLE,
  'user.mfa_enabled': { method: { enum: MFA_METHODS } },
  'user.mfa_disabled': { method: { enum: MFA_METHODS, nullable: true } },
} as const satisfies Record<string, Record<string, DataField>>;

export const WEBHOOK_PING_TYPE = 'webhook.ping';
export const WEBHOOK_PING_DATA = { endpointId: {} } as const satisfies Record<string, DataField>;

export type WebhookEventType = keyof typeof WEBHOOK_EVENT_DATA;
export const WEBHOOK_EVENT_TYPES = Object.keys(WEBHOOK_EVENT_DATA) as WebhookEventType[];

type FieldValue<F extends DataField> =
  | (F extends { enum: readonly (infer V)[] } ? V : string)
  | (F extends { nullable: true } ? null : never);
type DataOf<D extends Record<string, DataField>> = { -readonly [K in keyof D]: FieldValue<D[K]> };

/** The envelope every delivery shares. */
interface Envelope<T extends string, D> {
  /** The event's id: the same for every endpoint it was sent to. */
  id: string;
  type: T;
  /** ISO 8601. */
  occurredAt: string;
  formatVersion: typeof WEBHOOK_FORMAT_VERSION;
  /** The endpoint's namespace and project codes. */
  namespace: string;
  project: string;
  data: D;
}

/** An event about an account: `data.userId` names it. */
export type IamWebhookEvent = {
  [T in WebhookEventType]: Envelope<T, DataOf<(typeof WEBHOOK_EVENT_DATA)[T]> & { userId: string }>;
}[WebhookEventType];

/** `POST …/webhooks/:id/ping` from the control plane: signed like any event, about no account. */
export type WebhookPing = Envelope<typeof WEBHOOK_PING_TYPE, DataOf<typeof WEBHOOK_PING_DATA>>;

/**
 * A verified delivery this SDK does not know: a type added after it, or a
 * newer `formatVersion`. Acknowledge it (2xx) and ignore it — refusing it
 * fails the delivery, and five failures in a row disable the endpoint.
 */
export interface UnknownWebhookEvent {
  known: false;
  id: string;
  type: string;
  occurredAt: string;
  formatVersion: number;
  namespace: string;
  project: string;
  data: Record<string, unknown>;
}

/** What `parseWebhookEvent` answers. Narrow on `known`, then on `type`. */
export type ParsedWebhookEvent = ((IamWebhookEvent | WebhookPing) & { known: true }) | UnknownWebhookEvent;
