"""FileVault interpretation and compliance decisions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from jamfkit.models import ComputerRecord
from jamfkit.timeutil import days_since
from jamfkit.versions import version_gte

_NEGATIVE = (
    "not encrypted",
    "not_encrypted",
    "decrypted",
    "decrypting",
    "off",
    "disabled",
    "unknown",
    "ineligible",
    "not applicable",
    "not_applicable",
)


def filevault_compliant(status: str | None, enabled_flag: bool | None = None) -> bool:
    """Decide FileVault compliance.

    ``diskEncryption.fileVault2Enabled`` wins when Jamf sends it. Otherwise the
    status string must describe an encrypted volume, not one that is still
    encrypting or explicitly off.
    """
    if enabled_flag is True:
        return True
    if enabled_flag is False:
        return False
    if not status:
        return False
    text = status.strip().lower().replace("-", " ").replace("_", " ")
    if any(token in text for token in _NEGATIVE):
        return False
    if "encrypting" in text and "encrypted" not in text:
        return False
    return "encrypt" in text or text == "on"


@dataclass(frozen=True)
class CompliancePolicy:
    minimum_os: str = "15.0"
    stale_days: int = 14
    require_ddm: bool = False

    def __post_init__(self) -> None:
        if self.stale_days < 1:
            raise ValueError("stale_days must be at least 1")
        version_gte(self.minimum_os, "0")


@dataclass(frozen=True)
class ComplianceRow:
    computer_id: str
    name: str
    serial_number: str
    username: str
    os_version: str
    os_build: str
    filevault_status: str
    filevault_compliant: bool
    last_check_in: str
    days_since_check_in: int | None
    stale: bool
    os_compliant: bool
    user_approved_mdm: bool | None
    compliant: bool
    model: str
    management_id: str
    enrolled_via_ade: bool | None
    ddm_enabled: bool | None
    recovery_lock_enabled: bool | None

    def as_dict(self) -> dict[str, object]:
        return {
            "computer_id": self.computer_id,
            "name": self.name,
            "serial_number": self.serial_number,
            "username": self.username,
            "os_version": self.os_version,
            "os_build": self.os_build,
            "filevault_status": self.filevault_status,
            "filevault_compliant": self.filevault_compliant,
            "last_check_in": self.last_check_in,
            "days_since_check_in": self.days_since_check_in,
            "stale": self.stale,
            "os_compliant": self.os_compliant,
            "user_approved_mdm": self.user_approved_mdm,
            "compliant": self.compliant,
            "model": self.model,
            "management_id": self.management_id,
            "enrolled_via_ade": self.enrolled_via_ade,
            "ddm_enabled": self.ddm_enabled,
            "recovery_lock_enabled": self.recovery_lock_enabled,
        }


def evaluate(record: ComputerRecord, policy: CompliancePolicy, now: datetime) -> ComplianceRow:
    """Score one computer. ``now`` must be timezone-aware."""
    try:
        os_ok = bool(record.os_version) and version_gte(record.os_version, policy.minimum_os)
    except ValueError:
        os_ok = False
    fv_ok = filevault_compliant(record.filevault_status, record.filevault_enabled)
    age = days_since(record.last_check_in, now)
    stale = age is None or age >= policy.stale_days
    approved = record.user_approved_mdm is not False
    ddm_ok = (record.ddm_enabled is True) if policy.require_ddm else True
    last = ""
    if record.last_check_in is not None:
        last = record.last_check_in.isoformat()
    return ComplianceRow(
        computer_id=record.computer_id,
        name=record.name,
        serial_number=record.serial_number,
        username=record.username,
        os_version=record.os_version,
        os_build=record.os_build,
        filevault_status=record.filevault_status,
        filevault_compliant=fv_ok,
        last_check_in=last,
        days_since_check_in=age,
        stale=stale,
        os_compliant=os_ok,
        user_approved_mdm=record.user_approved_mdm,
        compliant=os_ok and fv_ok and not stale and approved and ddm_ok,
        model=record.model,
        management_id=record.management_id,
        enrolled_via_ade=record.enrolled_via_ade,
        ddm_enabled=record.ddm_enabled,
        recovery_lock_enabled=record.recovery_lock_enabled,
    )
