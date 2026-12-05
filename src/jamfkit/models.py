"""Normalized computer inventory records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class ComputerRecord:
    """Fields the compliance report needs, independent of Classic vs Pro JSON."""

    computer_id: str
    name: str
    serial_number: str
    username: str
    os_version: str
    os_build: str
    filevault_status: str
    filevault_enabled: bool | None
    last_check_in: datetime | None
    model: str
    management_id: str
    supervised: bool | None
    user_approved_mdm: bool | None
    enrolled_via_ade: bool | None
    ddm_enabled: bool | None
    recovery_lock_enabled: bool | None
    platform: str


@dataclass(frozen=True)
class ComputerGroup:
    group_id: str
    name: str
    smart: bool


@dataclass(frozen=True)
class ProfileSummary:
    profile_id: str
    name: str
