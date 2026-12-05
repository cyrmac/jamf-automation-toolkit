"""MDM commands: Jamf Pro API v2, and the Classic commands that are still current.

``BlankPush`` and ``DeleteUser`` were removed from the Classic API in Jamf Pro
11.28. Restart, shutdown, and Declarative Management are sent through
``POST /api/v2/mdm/commands``. Destructive commands stay behind an explicit flag.
"""

from __future__ import annotations

import re

from jamfkit.client import JamfClient
from jamfkit.exceptions import JamfError

CLASSIC_COMMANDS = {"Inventory", "DeviceLock", "UnmanageDevice"}
PRO_COMMANDS = {
    "DEVICE_LOCK",
    "RESTART_DEVICE",
    "SHUTDOWN_DEVICE",
    "DECLARATIVE_MANAGEMENT",
    "ENABLE_REMOTE_DESKTOP",
    "DISABLE_REMOTE_DESKTOP",
    "LOG_OUT_USER",
    "ERASE_DEVICE",
}
DESTRUCTIVE = {"ERASE_DEVICE", "UnmanageDevice"}
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_PIN = re.compile(r"^\d{6}$")


def build_pro_command(
    command: str,
    management_ids: list[str],
    *,
    pin: str | None = None,
    message: str | None = None,
    confirm_destructive: bool = False,
) -> dict:
    if command not in PRO_COMMANDS:
        raise JamfError(
            "unsupported Pro API command. Choose one of: " + ", ".join(sorted(PRO_COMMANDS))
        )
    if command in DESTRUCTIVE and not confirm_destructive:
        raise JamfError(f"{command} requires confirm_destructive=True")
    if not management_ids:
        raise JamfError("at least one management id is required")
    for management_id in management_ids:
        if not _UUID.fullmatch(management_id):
            raise JamfError(f"management id is not a UUID: {management_id}")
    command_data: dict[str, str] = {"commandType": command}
    if command == "DEVICE_LOCK":
        if pin is None or not _PIN.fullmatch(pin):
            raise JamfError("DEVICE_LOCK requires a 6-digit pin")
        command_data["pin"] = pin
        if message:
            command_data["message"] = message
    return {
        "clientData": [
            {"managementId": management_id, "clientType": "COMPUTER"}
            for management_id in management_ids
        ],
        "commandData": command_data,
    }


def send_pro_command(client: JamfClient, body: dict) -> dict | list | None:
    return client.post_json("/api/v2/mdm/commands", body)


def classic_command_path(command: str, computer_id: int, pin: str | None = None) -> str:
    if command not in CLASSIC_COMMANDS:
        raise JamfError(
            "unsupported Classic command. Choose one of: " + ", ".join(sorted(CLASSIC_COMMANDS))
        )
    if isinstance(computer_id, bool) or not isinstance(computer_id, int) or computer_id < 1:
        raise JamfError("computer id must be a positive integer")
    if command == "DeviceLock":
        if pin is None or not _PIN.fullmatch(pin):
            raise JamfError("DeviceLock requires a 6-digit pin")
        return f"/JSSResource/computercommands/command/DeviceLock/passcode/{pin}/id/{computer_id}"
    return f"/JSSResource/computercommands/command/{command}/id/{computer_id}"


def send_classic_command(
    client: JamfClient,
    command: str,
    computer_id: int,
    *,
    pin: str | None = None,
    confirm_destructive: bool = False,
) -> dict | list | None:
    if command in DESTRUCTIVE and not confirm_destructive:
        raise JamfError(f"{command} requires confirm_destructive=True")
    path = classic_command_path(command, computer_id, pin)
    # Classic computer commands take an empty JSON object; the command is in the path.
    return client.post_json(path, {})


def list_command_status(client: JamfClient, management_id: str) -> list[dict]:
    """Read recent MDM command status for one computer.

    The filter field is ``clientManagementId``, which the Pro API documents for
    ``GET /api/v2/mdm/commands``.
    """
    if not _UUID.fullmatch(management_id):
        raise JamfError("management id is not a UUID")
    query = [("filter", f'clientManagementId=="{management_id}"')]
    return list(client.paginate("/api/v2/mdm/commands", params=query))
