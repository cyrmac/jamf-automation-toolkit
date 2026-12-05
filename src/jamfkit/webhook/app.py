"""FastAPI receiver for Jamf Pro webhooks.

Run it locally with ``uvicorn jamfkit.webhook.app:app``. The same app is what
the container and the Lambda adapter serve. Jamf retries non-2xx responses, so
events we deliberately ignore still return 202, and a ServiceNow failure
returns 502.
"""

from __future__ import annotations

import hmac
import json
import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from jamfkit.exceptions import JamfError, WebhookAuthError
from jamfkit.version import __version__
from jamfkit.webhook.handlers import load_settings, plan_incidents
from jamfkit.webhook.servicenow import ServiceNowClient

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 1_000_000

app = FastAPI(title="jamfkit webhook", version=__version__)


@app.get("/health")
def health() -> dict[str, object]:
    settings = load_settings()
    return {
        "status": "ok",
        "auth_configured": bool(settings.shared_secret) or settings.allow_insecure,
        "dry_run": settings.servicenow.dry_run,
        "alert_group_count": len(settings.alert_groups),
        "incident_on_enroll": settings.incident_on_enroll,
    }


@app.post("/hooks/jamf")
async def jamf_hook(request: Request) -> JSONResponse:
    settings = load_settings()
    try:
        _authorize(request, settings.shared_secret, settings.allow_insecure)
    except WebhookAuthError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="payload too large")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON") from exc
    try:
        event_name, planned = plan_incidents(payload, settings)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    incidents: list[dict[str, object]] = []
    client = ServiceNowClient(settings.servicenow)
    try:
        for item in planned:
            try:
                created = client.create_incident(
                    short_description=item.short_description,
                    description=item.description,
                    correlation_id=item.correlation_id,
                    urgency=item.urgency,
                    impact=item.impact,
                )
            except JamfError as exc:
                logger.warning("ServiceNow incident was not created (%s)", type(exc).__name__)
                raise HTTPException(status_code=502, detail="servicenow request failed") from exc
            incidents.append(
                {
                    "correlation_id": created.correlation_id,
                    "dry_run": created.dry_run,
                    "sys_id": created.sys_id,
                    "number": created.number,
                }
            )
    finally:
        client.close()
    logger.info("accepted %s incidents=%s", event_name, len(incidents))
    return JSONResponse(
        status_code=202,
        content={"accepted": True, "event": event_name, "incidents": incidents},
    )


def _authorize(request: Request, secret: str, allow_insecure: bool) -> None:
    if not secret:
        if allow_insecure:
            return
        raise WebhookAuthError("webhook auth is not configured", status=503)
    headers = request.headers
    if "x-jamf-webhook-token" in headers:
        candidate = headers.get("x-jamf-webhook-token", "")
    else:
        authorization = headers.get("authorization", "")
        candidate = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not candidate or not hmac.compare_digest(candidate, secret):
        raise WebhookAuthError("unauthorized", status=401)
