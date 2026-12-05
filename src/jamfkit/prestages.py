"""Automated Device Enrollment prestages and the ABM server-token record.

Prestages are what a Mac lands in when Apple Business Manager assigns it to this
Jamf instance. ``pssoEnabled`` is included because Platform SSO during Setup
Assistant is configured on the prestage, not only by a profile after enrollment.
"""

from __future__ import annotations

from jamfkit.client import JamfClient
from jamfkit.exceptions import JamfError


def list_prestages(client: JamfClient) -> list[dict[str, object]]:
    records = list(client.paginate("/api/v3/computer-prestages"))
    return [summarize_prestage(item) for item in records]


def list_ade_instances(client: JamfClient) -> list[dict[str, object]]:
    """List Device Enrollment connections (the token downloaded from ABM)."""
    payload = client.get_json("/api/v1/device-enrollments")
    return [summarize_ade(item) for item in _collection(payload)]


def summarize_prestage(item: dict) -> dict[str, object]:
    return {
        "id": str(item.get("id") or ""),
        "display_name": str(item.get("displayName") or item.get("name") or ""),
        "default": bool(item.get("defaultPrestage")),
        "psso_enabled": bool(item.get("pssoEnabled")),
        "minimum_os_policy": str(item.get("prestageMinimumOsTargetVersionType") or ""),
        "ade_instance_id": str(item.get("deviceEnrollmentProgramInstanceId") or ""),
        "mdm_removable": item.get("mdmRemovable")
        if isinstance(item.get("mdmRemovable"), bool)
        else None,
    }


def summarize_ade(item: dict) -> dict[str, object]:
    return {
        "id": str(item.get("id") or ""),
        "name": str(item.get("name") or ""),
        "token_expiration": str(item.get("tokenExpirationDate") or item.get("tokenExpiry") or ""),
    }


def _collection(payload: object) -> list[dict]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("results", "deviceEnrollments", "device_enrollments"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    raise JamfError("device enrollment response was not a list")
