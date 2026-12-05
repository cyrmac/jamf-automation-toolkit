"""Classic API computer groups: smart-group criteria and static membership."""

from __future__ import annotations

import json
from pathlib import Path

from jamfkit.client import JamfClient
from jamfkit.exceptions import JamfError
from jamfkit.models import ComputerGroup

SEARCH_TYPES = {
    "is",
    "is not",
    "like",
    "not like",
    "greater than",
    "less than",
    "matches regex",
    "does not match regex",
    "member of",
    "not member of",
}


def list_groups(client: JamfClient) -> list[ComputerGroup]:
    payload = client.get_json("/JSSResource/computergroups")
    if not isinstance(payload, dict):
        raise JamfError("computer group list was not a JSON object")
    items = payload.get("computer_groups") or []
    if not isinstance(items, list):
        raise JamfError("computer_groups was not a list")
    groups: list[ComputerGroup] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        groups.append(
            ComputerGroup(
                group_id=str(item.get("id") or ""),
                name=str(item.get("name") or ""),
                smart=bool(item.get("is_smart")),
            )
        )
    return groups


def get_group(client: JamfClient, group_id: int) -> dict:
    if group_id < 1:
        raise JamfError("group id must be a positive integer")
    payload = client.get_json(f"/JSSResource/computergroups/id/{group_id}")
    if not isinstance(payload, dict):
        raise JamfError("computer group response was not a JSON object")
    return payload


def create_smart_group(client: JamfClient, name: str, criteria: list[dict]) -> dict:
    body = build_smart_group(name, criteria)
    payload = client.post_json("/JSSResource/computergroups/id/0", body)
    return payload if isinstance(payload, dict) else {}


def update_static_membership(
    client: JamfClient,
    group_id: int,
    *,
    add_ids: list[int],
    remove_ids: list[int],
) -> dict:
    if group_id < 1:
        raise JamfError("group id must be a positive integer")
    body = build_membership_update(add_ids, remove_ids)
    payload = client.put_json(f"/JSSResource/computergroups/id/{group_id}", body)
    return payload if isinstance(payload, dict) else {}


def build_smart_group(name: str, criteria: list[dict]) -> dict:
    """Classic ``POST /JSSResource/computergroups/id/0`` body for a smart group."""
    cleaned = validate_criteria(criteria)
    if not name.strip():
        raise JamfError("smart group name is required")
    if len(name) > 255:
        raise JamfError("smart group name is too long")
    return {
        "computer_group": {
            "name": name.strip(),
            "is_smart": True,
            "criteria": cleaned,
        }
    }


def build_membership_update(add_ids: list[int], remove_ids: list[int]) -> dict:
    _ids(add_ids, "add")
    _ids(remove_ids, "remove")
    if not add_ids and not remove_ids:
        raise JamfError("membership update needs at least one computer id")
    return {
        "computer_group": {
            "computer_additions": [{"id": computer_id} for computer_id in add_ids],
            "computer_deletions": [{"id": computer_id} for computer_id in remove_ids],
        }
    }


def validate_criteria(criteria: list[dict]) -> list[dict]:
    if not criteria:
        raise JamfError("a smart group needs at least one criterion")
    cleaned: list[dict] = []
    opens = 0
    for index, raw in enumerate(criteria):
        if not isinstance(raw, dict):
            raise JamfError("each criterion must be an object")
        name = str(raw.get("name") or "").strip()
        search_type = str(raw.get("search_type") or "").strip()
        value = raw.get("value")
        and_or = str(raw.get("and_or") or "and").strip().lower()
        if not name:
            raise JamfError("criterion name is required")
        if search_type not in SEARCH_TYPES:
            raise JamfError(f"unsupported search_type {search_type!r}")
        if not isinstance(value, str) or value == "":
            raise JamfError(f"criterion {name!r} needs a value")
        if and_or not in {"and", "or"}:
            raise JamfError("and_or must be 'and' or 'or'")
        opening = bool(raw.get("opening_paren", False))
        closing = bool(raw.get("closing_paren", False))
        if opening:
            opens += 1
        if closing:
            opens -= 1
        if opens < 0:
            raise JamfError("closing parenthesis without an opening one")
        cleaned.append(
            {
                "name": name,
                "priority": index,
                "and_or": and_or,
                "search_type": search_type,
                "value": value,
                "opening_paren": opening,
                "closing_paren": closing,
            }
        )
    if opens != 0:
        raise JamfError("smart group parentheses are unbalanced")
    return cleaned


def load_criteria_file(path: Path) -> tuple[str, list[dict]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise JamfError(f"could not read criteria file: {path}") from exc
    if not isinstance(payload, dict):
        raise JamfError("criteria file must be a JSON object")
    name = payload.get("name")
    criteria = payload.get("criteria")
    if not isinstance(name, str) or not isinstance(criteria, list):
        raise JamfError("criteria file needs string 'name' and array 'criteria'")
    return name, criteria


def _ids(values: list[int], label: str) -> None:
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise JamfError(f"{label} ids must be positive integers")
