"""Validate Declarative Device Management declarations before they are uploaded.

The checks follow Apple's declaration envelope (Type, Identifier, ServerToken,
Payload) and the required keys on software-update enforcement. They do not try
to reimplement the full Apple schema.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from jamfkit.exceptions import JamfError

_LOCAL_DEADLINE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")
_ENFORCEMENT = "com.apple.configuration.softwareupdate.enforcement.specific"
_SETTINGS = "com.apple.configuration.softwareupdate.settings"
_ACTIVATION = "com.apple.activation.simple"
_STATUS = "com.apple.configuration.management.status-subscriptions"


class DDMError(JamfError):
    """A declaration file is missing a required key or uses a bad value."""


def validate_declaration(data: object) -> None:
    if not isinstance(data, dict):
        raise DDMError("declaration must be a JSON object")
    declaration_type = data.get("Type")
    if not isinstance(declaration_type, str) or not declaration_type.startswith("com.apple."):
        raise DDMError("Type must be a com.apple.* declaration type")
    identifier = data.get("Identifier")
    if not isinstance(identifier, str) or not identifier.strip():
        raise DDMError("Identifier is required")
    payload = data.get("Payload")
    if not isinstance(payload, dict):
        raise DDMError("Payload must be an object")
    if declaration_type.startswith(("com.apple.configuration.", "com.apple.activation.")):
        token = data.get("ServerToken")
        if not isinstance(token, str) or not token:
            raise DDMError("ServerToken is required")
    if declaration_type == _ENFORCEMENT:
        _require_text(payload, "TargetOSVersion")
        deadline = payload.get("TargetLocalDateTime")
        if not isinstance(deadline, str) or not _LOCAL_DEADLINE.fullmatch(deadline):
            raise DDMError("TargetLocalDateTime must be YYYY-MM-DDTHH:MM:SS with no time zone")
        details = payload.get("DetailsURL")
        if details is not None and not (
            isinstance(details, str) and details.startswith("https://")
        ):
            raise DDMError("DetailsURL must be an https URL when it is set")
    elif declaration_type == _ACTIVATION:
        configs = payload.get("StandardConfigurations")
        valid_ids = isinstance(configs, list) and bool(configs)
        valid_ids = valid_ids and all(isinstance(item, str) and item for item in configs or [])
        if not valid_ids:
            raise DDMError("StandardConfigurations must be a list of declaration identifiers")
    elif declaration_type == _STATUS:
        items = payload.get("StatusItems")
        if not isinstance(items, list) or not items:
            raise DDMError("StatusItems must be a non-empty list")
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("Name"), str):
                raise DDMError("each StatusItems entry needs a Name")
    elif declaration_type == _SETTINGS:
        actions = payload.get("AutomaticActions")
        if actions is not None and not isinstance(actions, dict):
            raise DDMError("AutomaticActions must be an object")


def validate_file(path: Path) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DDMError(f"{path} is not valid JSON") from exc
    try:
        validate_declaration(data)
    except DDMError as exc:
        raise DDMError(f"{path}: {exc}") from exc


def _require_text(payload: dict, key: str) -> None:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise DDMError(f"{key} is required")
