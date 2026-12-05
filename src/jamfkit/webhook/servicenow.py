"""ServiceNow Table API client used by the Jamf webhook receiver.

Dry-run is the default. A real incident is created only when
``SERVICENOW_DRY_RUN=false`` and the instance URL plus basic-auth credentials
are present. The password is never written to logs.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

import httpx

from jamfkit.exceptions import JamfAPIError, JamfConfigError, safe_detail

_TABLE = re.compile(r"^[A-Za-z0-9_]+$")


@dataclass(frozen=True)
class ServiceNowConfig:
    instance_url: str = ""
    username: str = ""
    password: str = ""
    table: str = "incident"
    assignment_group: str = ""
    category: str = ""
    dry_run: bool = True
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class IncidentResult:
    sys_id: str
    number: str
    dry_run: bool
    correlation_id: str


class ServiceNowClient:
    def __init__(self, config: ServiceNowConfig, *, transport: httpx.Client | None = None):
        if not _TABLE.fullmatch(config.table):
            raise JamfConfigError(
                "SERVICENOW_TABLE must contain only letters, numbers, and underscore"
            )
        self.config = config
        self._owns = transport is None
        self._http = transport or httpx.Client(timeout=config.timeout_seconds)

    def close(self) -> None:
        if self._owns:
            self._http.close()
            self._owns = False

    def create_incident(
        self,
        *,
        short_description: str,
        description: str,
        correlation_id: str,
        urgency: str = "3",
        impact: str = "3",
    ) -> IncidentResult:
        if self.config.dry_run:
            return IncidentResult("DRYRUN", "DRYRUN", True, correlation_id)
        if not self.config.instance_url or not self.config.username or not self.config.password:
            raise JamfConfigError(
                "SERVICENOW_INSTANCE, SERVICENOW_USERNAME, and SERVICENOW_PASSWORD "
                "are required when SERVICENOW_DRY_RUN=false"
            )
        base = self.config.instance_url.rstrip("/")
        if not base.startswith("https://"):
            raise JamfConfigError("SERVICENOW_INSTANCE must be an https URL")
        url = f"{base}/api/now/table/{self.config.table}"
        body: dict[str, str] = {
            "short_description": short_description[:160],
            "description": description,
            "urgency": urgency,
            "impact": impact,
            "correlation_id": correlation_id[:100],
        }
        if self.config.assignment_group:
            body["assignment_group"] = self.config.assignment_group
        if self.config.category:
            body["category"] = self.config.category
        raw = f"{self.config.username}:{self.config.password}".encode()
        encoded = base64.b64encode(raw).decode("ascii")
        response = self._http.post(
            url,
            json=body,
            headers={
                "Authorization": f"Basic {encoded}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        if response.status_code >= 400:
            raise JamfAPIError(
                response.status_code,
                f"/api/now/table/{self.config.table}",
                safe_detail(response.text),
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise JamfAPIError(
                response.status_code, url, "ServiceNow response was not JSON"
            ) from exc
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, dict):
            raise JamfAPIError(
                response.status_code, url, "ServiceNow response did not contain result"
            )
        return IncidentResult(
            sys_id=str(result.get("sys_id") or ""),
            number=str(result.get("number") or ""),
            dry_run=False,
            correlation_id=correlation_id,
        )
