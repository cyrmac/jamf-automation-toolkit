"""Classic API macOS configuration profiles, plus local mobileconfig rendering."""

from __future__ import annotations

import plistlib
import uuid
from collections.abc import Callable

from jamfkit.client import JamfClient
from jamfkit.exceptions import JamfError
from jamfkit.models import ProfileSummary


def list_profiles(client: JamfClient) -> list[ProfileSummary]:
    payload = client.get_json("/JSSResource/osxconfigurationprofiles")
    if not isinstance(payload, dict):
        raise JamfError("profile list was not a JSON object")
    items = payload.get("os_x_configuration_profiles") or []
    if not isinstance(items, list):
        raise JamfError("os_x_configuration_profiles was not a list")
    profiles: list[ProfileSummary] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        profiles.append(
            ProfileSummary(
                profile_id=str(item.get("id") or ""),
                name=str(item.get("name") or ""),
            )
        )
    return profiles


def get_profile(client: JamfClient, profile_id: int) -> dict:
    if profile_id < 1:
        raise JamfError("profile id must be a positive integer")
    payload = client.get_json(f"/JSSResource/osxconfigurationprofiles/id/{profile_id}")
    if not isinstance(payload, dict):
        raise JamfError("profile response was not a JSON object")
    return payload


def upload_profile(client: JamfClient, name: str, mobileconfig: str) -> dict:
    """Create an unscoped macOS configuration profile.

    Scope stays empty on purpose. Review the profile in Jamf, then scope it.
    ``general.payloads`` is the mobileconfig XML the Classic API stores.
    """
    body = build_profile_upload(name, mobileconfig)
    payload = client.post_json("/JSSResource/osxconfigurationprofiles/id/0", body)
    return payload if isinstance(payload, dict) else {}


def build_profile_upload(name: str, mobileconfig: str) -> dict:
    if not name.strip():
        raise JamfError("profile name is required")
    text = mobileconfig.strip()
    if not text.startswith("<?xml") and "<plist" not in text:
        raise JamfError("mobileconfig must be an XML plist")
    try:
        plistlib.loads(text.encode("utf-8"))
    except Exception as exc:
        raise JamfError("mobileconfig is not a valid plist") from exc
    return {
        "os_x_configuration_profile": {
            "general": {
                "name": name.strip(),
                "description": "Uploaded by jamfkit. Scope is intentionally empty.",
                "distribution_method": "Install Automatically",
                "user_removable": False,
                "level": "computer",
                "payloads": text,
            }
        }
    }


def render_mobileconfig(
    *,
    display_name: str,
    identifier: str,
    organization: str,
    payloads: list[dict],
    uuid_factory: Callable[[], uuid.UUID] | None = None,
) -> bytes:
    """Wrap payload dictionaries in a Configuration profile."""
    if not display_name.strip() or not identifier.strip():
        raise JamfError("display name and identifier are required")
    if not payloads:
        raise JamfError("at least one payload is required")
    factory = uuid_factory or uuid.uuid4
    content: list[dict] = []
    for index, payload in enumerate(payloads, start=1):
        if not isinstance(payload, dict) or not payload.get("PayloadType"):
            raise JamfError("each payload needs a PayloadType")
        item = dict(payload)
        item.setdefault("PayloadVersion", 1)
        item.setdefault("PayloadIdentifier", f"{identifier}.payload{index}")
        item.setdefault("PayloadUUID", str(factory()))
        item.setdefault("PayloadDisplayName", str(item["PayloadType"]))
        content.append(item)
    profile = {
        "PayloadDisplayName": display_name.strip(),
        "PayloadIdentifier": identifier.strip(),
        "PayloadOrganization": organization.strip() or "Personal toolkit",
        "PayloadType": "Configuration",
        "PayloadScope": "System",
        "PayloadUUID": str(factory()),
        "PayloadVersion": 1,
        "PayloadContent": content,
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=False)
