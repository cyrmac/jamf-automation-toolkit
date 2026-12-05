"""Read computer inventory from the Pro API and the Classic API."""

from __future__ import annotations

from collections.abc import Sequence

from jamfkit.client import JamfClient
from jamfkit.exceptions import JamfError
from jamfkit.models import ComputerRecord
from jamfkit.timeutil import parse_jamf_time

DEFAULT_SECTIONS: tuple[str, ...] = (
    "GENERAL",
    "HARDWARE",
    "OPERATING_SYSTEM",
    "DISK_ENCRYPTION",
    "USER_AND_LOCATION",
    "SECURITY",
)


def list_computers(
    client: JamfClient,
    *,
    inventory_api: str | None = None,
    sections: Sequence[str] = DEFAULT_SECTIONS,
    filter_expression: str | None = None,
) -> list[ComputerRecord]:
    """Page through ``/api/{version}/computers-inventory`` and normalize each record.

    ``v1`` was deprecated by Jamf on 2025-06-30. ``v3`` is the default because
    that is the replacement the current Pro API documents. Set ``v4`` where the
    instance has moved inventory to that path. The section model is the same.
    """
    version = inventory_api or client.config.inventory_api
    path = f"/api/{version}/computers-inventory"
    params: list[tuple[str, str | int]] = [("section", section) for section in sections]
    if filter_expression:
        params.append(("filter", filter_expression))
    return [normalize_pro(item) for item in client.paginate(path, params=params)]


def get_classic_computer(client: JamfClient, computer_id: int) -> ComputerRecord:
    """Read one computer from the Classic API and map it into the same record."""
    if computer_id < 1:
        raise JamfError("computer id must be a positive integer")
    payload = client.get_json(f"/JSSResource/computers/id/{computer_id}")
    if not isinstance(payload, dict) or not isinstance(payload.get("computer"), dict):
        raise JamfError("Classic computer response did not contain a computer object")
    return normalize_classic(payload["computer"])


def normalize_pro(raw: dict) -> ComputerRecord:
    general = _dict(raw.get("general"))
    hardware = _dict(raw.get("hardware"))
    operating = _dict(raw.get("operatingSystem"))
    disk = _dict(raw.get("diskEncryption"))
    user = _dict(raw.get("userAndLocation"))
    security = _dict(raw.get("security"))
    status, enabled = _filevault(disk, operating)
    return ComputerRecord(
        computer_id=str(raw.get("id") or general.get("id") or ""),
        name=str(general.get("name") or ""),
        serial_number=str(hardware.get("serialNumber") or ""),
        username=str(user.get("username") or ""),
        os_version=str(operating.get("version") or ""),
        os_build=str(operating.get("build") or ""),
        filevault_status=status,
        filevault_enabled=enabled,
        last_check_in=parse_jamf_time(general.get("lastContactTime")),
        model=str(hardware.get("model") or ""),
        management_id=str(general.get("managementId") or ""),
        supervised=_bool(general.get("supervised")),
        user_approved_mdm=_bool(general.get("userApprovedMdm")),
        enrolled_via_ade=_bool(general.get("enrolledViaAutomatedDeviceEnrollment")),
        ddm_enabled=_bool(general.get("declarativeDeviceManagementEnabled")),
        recovery_lock_enabled=_bool(security.get("recoveryLockEnabled")),
        platform=str(general.get("platform") or "Mac"),
    )


def normalize_classic(computer: dict) -> ComputerRecord:
    general = _dict(computer.get("general"))
    hardware = _dict(computer.get("hardware"))
    location = _dict(computer.get("location"))
    status = str(
        hardware.get("filevault2_status")
        or _dict(hardware.get("disk_encryption")).get("filevault2_status")
        or ""
    )
    last = general.get("last_contact_time_utc") or general.get("last_contact_time")
    return ComputerRecord(
        computer_id=str(general.get("id") or ""),
        name=str(general.get("name") or ""),
        serial_number=str(general.get("serial_number") or ""),
        username=str(location.get("username") or ""),
        os_version=str(hardware.get("os_version") or ""),
        os_build=str(hardware.get("os_build") or ""),
        filevault_status=status,
        filevault_enabled=None,
        last_check_in=parse_jamf_time(last),
        model=str(hardware.get("model") or ""),
        management_id=str(general.get("management_id") or ""),
        supervised=_bool(general.get("supervised")),
        user_approved_mdm=_bool(general.get("user_approved_mdm")),
        enrolled_via_ade=None,
        ddm_enabled=None,
        recovery_lock_enabled=None,
        platform=str(general.get("platform") or "Mac"),
    )


def _filevault(disk: dict, operating: dict) -> tuple[str, bool | None]:
    flag = disk.get("fileVault2Enabled")
    enabled = flag if isinstance(flag, bool) else None
    details = _dict(disk.get("bootPartitionEncryptionDetails"))
    part = details.get("partitionFileVault2State")
    if isinstance(part, str) and part:
        return part, enabled
    status = operating.get("fileVault2Status")
    if isinstance(status, str) and status:
        return status, enabled
    if enabled is True:
        return "ENCRYPTED", enabled
    if enabled is False:
        return "NOT_ENCRYPTED", enabled
    return "", None


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    return None
