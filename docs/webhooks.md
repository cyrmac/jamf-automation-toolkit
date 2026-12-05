# Webhooks

Jamf sends `POST` JSON shaped as `{ "webhook": {...}, "event": {...} }`. This receiver handles two events and accepts the others with `202` so Jamf does not retry events it is not supposed to act on.

| Event | When an incident is opened |
| --- | --- |
| `ComputerAdded` | `WEBHOOK_INCIDENT_ON_ENROLL=true`. The description uses the device name, serial, model, OS, and Jamf id. It does not copy email, phone, or the person's real name. |
| `SmartGroupComputerMembershipChange` | The group name is in `WEBHOOK_ALERT_GROUPS` (comma-separated, or `*` for every group) and `groupAddedDevicesIds` is not empty. Removals alone do not open a ticket. |

Authentication fails closed. Set `WEBHOOK_SHARED_SECRET` and, in the Jamf webhook, Header Authentication:

```json
{"X-Jamf-Webhook-Token": "<the same value>"}
```

`Authorization: Bearer <secret>` is also accepted. If the secret is unset, the receiver returns 503 unless `WEBHOOK_ALLOW_INSECURE=true`, which is only for a local demo.

## ServiceNow

`POST {SERVICENOW_INSTANCE}/api/now/table/{SERVICENOW_TABLE}` with HTTP basic auth. The body uses the standard incident columns `short_description`, `description`, `urgency`, `impact`, and `correlation_id`. `assignment_group` and `category` are sent only when those variables are set, because category values are different on every instance.

`SERVICENOW_DRY_RUN` defaults to true. The receiver then returns a synthetic `DRYRUN` number and does not call ServiceNow. Set `SERVICENOW_DRY_RUN=false` only when the URL and credentials are present. A ServiceNow error returns 502 so Jamf retries the webhook. The response does not include the password.

## Run it

```bash
export WEBHOOK_SHARED_SECRET="example-webhook-secret"
export WEBHOOK_INCIDENT_ON_ENROLL=true
export WEBHOOK_ALERT_GROUPS="FileVault disabled"
export SERVICENOW_DRY_RUN=true
uvicorn jamfkit.webhook.app:app --host 127.0.0.1 --port 8080
```

```bash
curl -sS -X POST http://127.0.0.1:8080/hooks/jamf \
  -H "Content-Type: application/json" \
  -H "X-Jamf-Webhook-Token: example-webhook-secret" \
  -d @examples/webhook-computer-added.json
```

`GET /health` reports whether auth is configured and whether dry-run is on. It does not return secret values.

## Containers and Lambda

The `Dockerfile` listens on `$PORT` (default 8080) as a non-root user. That is the shape Cloud Run and similar container hosts expect. No credentials are baked into the image. Pass them as environment variables at runtime.

AWS Lambda uses the same FastAPI app through Mangum:

```bash
pip install 'jamfkit[aws]'
```

The handler is `jamfkit.webhook.lambda_handler.handler`. It is imported only when the function runs, so unit tests do not need the extra installed.
