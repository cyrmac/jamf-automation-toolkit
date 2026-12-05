"""Turn Jamf webhook JSON into ServiceNow incident plans. No network calls."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass

from jamfkit.webhook.servicenow import ServiceNowConfig

_TRUE = {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class WebhookSettings:
    shared_secret: str
    allow_insecure: bool
    incident_on_enroll: bool
    alert_groups: frozenset[str]
    servicenow: ServiceNowConfig


@dataclass(frozen=True)
class PlannedIncident:
    short_description: str
    description: str
    correlation_id: str
    urgency: str
    impact: str


def load_settings(env: Mapping[str, str] | None = None) -> WebhookSettings:
    source = os.environ if env is None else env
    raw_groups = source.get("WEBHOOK_ALERT_GROUPS", "")
    groups = frozenset(part.strip() for part in raw_groups.split(",") if part.strip())
    return WebhookSettings(
        shared_secret=source.get("WEBHOOK_SHARED_SECRET", ""),
        allow_insecure=_flag(source, "WEBHOOK_ALLOW_INSECURE", False),
        incident_on_enroll=_flag(source, "WEBHOOK_INCIDENT_ON_ENROLL", False),
        alert_groups=groups,
        servicenow=ServiceNowConfig(
            instance_url=source.get("SERVICENOW_INSTANCE", "").strip(),
            username=source.get("SERVICENOW_USERNAME", "").strip(),
            password=source.get("SERVICENOW_PASSWORD", ""),
            table=source.get("SERVICENOW_TABLE", "incident").strip() or "incident",
            assignment_group=source.get("SERVICENOW_ASSIGNMENT_GROUP", "").strip(),
            category=source.get("SERVICENOW_CATEGORY", "").strip(),
            dry_run=_flag(source, "SERVICENOW_DRY_RUN", True),
        ),
    )


def plan_incidents(payload: object, settings: WebhookSettings) -> tuple[str, list[PlannedIncident]]:
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    webhook = payload.get("webhook")
    event = payload.get("event")
    if not isinstance(webhook, dict) or not isinstance(event, dict):
        raise ValueError("payload must contain webhook and event objects")
    name = webhook.get("webhookEvent")
    if not isinstance(name, str) or not name:
        raise ValueError("webhook.webhookEvent is required")
    if name == "ComputerAdded":
        return name, _computer_added(event, settings)
    if name == "SmartGroupComputerMembershipChange":
        return name, _membership(event, settings)
    return name, []


def _computer_added(event: dict, settings: WebhookSettings) -> list[PlannedIncident]:
    if not settings.incident_on_enroll:
        return []
    jss_id = event.get("jssID")
    if isinstance(jss_id, bool) or not isinstance(jss_id, int):
        raise ValueError("ComputerAdded event requires integer jssID")
    name = str(event.get("deviceName") or "").strip() or f"computer {jss_id}"
    serial = str(event.get("serialNumber") or "unknown")
    model = str(event.get("model") or "")
    os_version = str(event.get("osVersion") or "")
    description = (
        "Jamf Pro ComputerAdded webhook.\n"
        f"Name: {name}\n"
        f"Serial: {serial}\n"
        f"Model: {model}\n"
        f"OS: {os_version}\n"
        f"Jamf computer id: {jss_id}\n"
        "Confirm enrollment finished and the Mac received its prestage profiles."
    )
    return [
        PlannedIncident(
            short_description=f"Mac enrolled: {name} ({serial})"[:160],
            description=description,
            correlation_id=f"jamf:ComputerAdded:{jss_id}",
            urgency="3",
            impact="3",
        )
    ]


def _membership(event: dict, settings: WebhookSettings) -> list[PlannedIncident]:
    if event.get("computer") is not True:
        return []
    group_name = str(event.get("name") or "")
    if not _selected(group_name, settings.alert_groups):
        return []
    added = event.get("groupAddedDevicesIds") or []
    if not isinstance(added, list):
        raise ValueError("groupAddedDevicesIds must be a list")
    added_ids: list[int] = []
    for item in added:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError("groupAddedDevicesIds must be integers")
        added_ids.append(item)
    if not added_ids:
        return []
    group_id = event.get("jssid")
    if isinstance(group_id, bool) or not isinstance(group_id, int):
        raise ValueError("jssid is required")
    shown = ", ".join(str(item) for item in added_ids[:50])
    extra = len(added_ids) - 50
    more = f" (+{extra} more)" if extra > 0 else ""
    digest = hashlib.sha256(",".join(str(item) for item in sorted(added_ids)).encode()).hexdigest()[
        :12
    ]
    description = (
        "Jamf Pro SmartGroupComputerMembershipChange webhook.\n"
        f"Group: {group_name} (id {group_id})\n"
        f"Computers added: {shown}{more}\n"
        "Review the computers that entered this group."
    )
    return [
        PlannedIncident(
            short_description=f"Smart group '{group_name}' added {len(added_ids)} Mac(s)"[:160],
            description=description,
            correlation_id=f"jamf:sg:{group_id}:add:{digest}",
            urgency="2",
            impact="2",
        )
    ]


def _selected(name: str, allow: frozenset[str]) -> bool:
    if not allow:
        return False
    if "*" in allow:
        return True
    return name in allow


def _flag(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in _TRUE
