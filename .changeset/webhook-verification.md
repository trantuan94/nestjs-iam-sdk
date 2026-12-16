---
"@trantuan94/nestjs-iam-sdk": minor
---

Webhook verification (nestjs-iam-service ADR-0058), on a new entry point with no Nest import, `@trantuan94/nestjs-iam-sdk/webhooks`, and re-exported from the root:

- `verifyWebhookSignature({ body, header, secret, toleranceSeconds?, now? })` checks `X-IAM-Signature`: an HMAC-SHA256 of `"<t>.<raw body>"` under any of the secrets given (pass both while rotating), with the signed timestamp within 300s of the receiver's clock, either way, by default. A refusal is a `WebhookSignatureError` whose `reason` is `missing_header`, `malformed_header`, `timestamp_out_of_tolerance` or `no_matching_signature`. A parsed body, no secret or a tolerance that is not positive is a `TypeError`.
- `parseWebhookEvent(...)` verifies, then answers the event typed by its `type` (`known: true`), the ping included. An event type or `formatVersion` this SDK predates answers `known: false`: acknowledge it, because refusing it would fail the delivery, and five failures disable the endpoint.
- `WEBHOOK_SIGNATURE_HEADER`, `WEBHOOK_DELIVERY_ID_HEADER` and `WEBHOOK_EVENT_TYPE_HEADER` give the header names, and `IamWebhookEvent`, `WebhookPing`, `UnknownWebhookEvent` and `ParsedWebhookEvent` are the types.
- The types are held to the service's published `webhooks.schema.json`, which `npm run contract:update` now copies too.
