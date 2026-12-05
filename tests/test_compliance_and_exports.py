"""Compliance decisions, CSV/SQLite export, and the Intune diff."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime

import pytest

from jamfkit.compliance import CompliancePolicy, evaluate, filevault_compliant
from jamfkit.intune import diff_exports
from jamfkit.inventory import normalize_classic, normalize_pro
from jamfkit.models import ComputerRecord
from jamfkit.reporting import render_csv, render_json, write_sqlite
from jamfkit.timeutil import parse_jamf_time
from jamfkit.versions import parse_version, version_gte


def _record(**overrides: object) -> ComputerRecord:
    data: dict[str, object] = {
        "computer_id": "101",
        "name": "sample-macbook",
        "serial_number": "SAMPLESERIAL01",
        "username": "sample.user",
        "os_version": "15.2",
        "os_build": "24C101",
        "filevault_status": "ENCRYPTED",
        "filevault_enabled": True,
        "last_check_in": datetime(2099, 1, 1, tzinfo=UTC),
        "model": "MacBook Air",
        "management_id": "11111111-2222-3333-4444-555555555555",
        "supervised": True,
        "user_approved_mdm": True,
        "enrolled_via_ade": True,
        "ddm_enabled": True,
        "recovery_lock_enabled": True,
        "platform": "Mac",
    }
    data.update(overrides)
    return ComputerRecord(**data)  # type: ignore[arg-type]


def test_version_comparison_accepts_supplemental_builds() -> None:
    assert parse_version("15.3.1 (a)") == (15, 3, 1)
    assert version_gte("15.6", "15.6.0")
    assert version_gte("26.1", "15.6")
    assert not version_gte("14.7.1", "15.0")
    with pytest.raises(ValueError):
        parse_version("macos")


def test_jamf_timestamps() -> None:
    assert parse_jamf_time("2024-01-15T10:30:00.000+0000") == datetime(
        2024, 1, 15, 10, 30, tzinfo=UTC
    )
    assert parse_jamf_time("2024-01-15T10:30:00Z") == datetime(2024, 1, 15, 10, 30, tzinfo=UTC)
    assert parse_jamf_time("2024-01-15 10:30:00") == datetime(2024, 1, 15, 10, 30, tzinfo=UTC)
    assert parse_jamf_time("") is None
    assert parse_jamf_time("not-a-date") is None


@pytest.mark.parametrize(
    ("status", "flag", "expected"),
    [
        ("ALL_ENCRYPTED", None, True),
        ("Boot Partition Encrypted", None, True),
        ("NOT_ENCRYPTED", None, False),
        ("ENCRYPTING", None, False),
        ("On", None, True),
        ("", True, True),
        ("ENCRYPTED", False, False),
        (None, None, False),
    ],
)
def test_filevault_states(status: str | None, flag: bool | None, expected: bool) -> None:
    assert filevault_compliant(status, flag) is expected


def test_compliance_row_and_exports(tmp_path) -> None:
    now = datetime(2026, 6, 1, tzinfo=UTC)
    fresh = evaluate(_record(), CompliancePolicy(minimum_os="15.0", stale_days=14), now)
    stale = evaluate(
        _record(
            computer_id="102",
            serial_number="SAMPLESERIAL02",
            os_version="14.7",
            filevault_enabled=False,
            filevault_status="NOT_ENCRYPTED",
            last_check_in=datetime(2020, 1, 1, tzinfo=UTC),
            user_approved_mdm=False,
            ddm_enabled=False,
        ),
        CompliancePolicy(minimum_os="15.0", stale_days=14, require_ddm=True),
        now,
    )
    missing = evaluate(
        _record(computer_id="103", last_check_in=None, os_version=""),
        CompliancePolicy(),
        now,
    )
    assert fresh.compliant
    assert not fresh.stale
    assert not stale.compliant
    assert stale.stale
    assert missing.stale
    csv_text = render_csv([fresh, stale])
    assert "SAMPLESERIAL01" in csv_text
    assert csv_text.startswith("computer_id,")
    payload = json.loads(render_json([fresh]))
    assert payload[0]["compliant"] is True
    database = tmp_path / "report.sqlite"
    write_sqlite(database, [fresh, stale])
    with sqlite3.connect(database) as connection:
        count = connection.execute("SELECT COUNT(*) FROM non_compliant").fetchone()[0]
    assert count == 1


def test_pro_and_classic_normalizers() -> None:
    pro = normalize_pro(
        {
            "id": 101,
            "general": {
                "name": "sample-macbook",
                "lastContactTime": "2099-01-01T00:00:00Z",
                "managementId": "11111111-2222-3333-4444-555555555555",
                "userApprovedMdm": True,
                "supervised": False,
                "enrolledViaAutomatedDeviceEnrollment": True,
                "declarativeDeviceManagementEnabled": False,
                "platform": "Mac",
            },
            "hardware": {"serialNumber": "SAMPLESERIAL01", "model": "MacBook Air"},
            "operatingSystem": {"version": "15.2", "build": "24C101"},
            "diskEncryption": {
                "fileVault2Enabled": True,
                "bootPartitionEncryptionDetails": {"partitionFileVault2State": "ENCRYPTED"},
            },
            "userAndLocation": {"username": "sample.user"},
            "security": {"recoveryLockEnabled": False},
        }
    )
    assert pro.computer_id == "101"
    assert pro.filevault_status == "ENCRYPTED"
    assert pro.ddm_enabled is False
    classic = normalize_classic(
        {
            "general": {
                "id": 12,
                "name": "classic-mac",
                "serial_number": "SAMPLESERIAL09",
                "last_contact_time_utc": "2024-05-01T00:00:00Z",
                "management_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "user_approved_mdm": False,
            },
            "hardware": {
                "os_version": "13.6.7",
                "os_build": "22G720",
                "model": "Mac mini",
                "filevault2_status": "Not Encrypted",
            },
            "location": {"username": "classic.user"},
        }
    )
    assert classic.os_version == "13.6.7"
    assert filevault_compliant(classic.filevault_status, classic.filevault_enabled) is False
    assert classic.user_approved_mdm is False


def test_intune_diff_against_repo_sample(tmp_path, repo_root) -> None:
    jamf = tmp_path / "jamf.csv"
    jamf.write_text(
        "\ufeffserial_number,os_version,compliant\n"
        "sampleserial01,15.2,true\n"
        "SAMPLESERIAL02,15.1,true\n"
        "SAMPLESERIAL04,15.0,false\n",
        encoding="utf-8",
    )
    result = diff_exports(jamf, repo_root / "examples" / "intune-devices.sample.csv")
    assert result.only_jamf == ["SAMPLESERIAL04"]
    assert result.only_intune == ["SAMPLESERIAL03"]
    assert result.os_mismatch[0]["serial_number"] == "SAMPLESERIAL02"
    assert result.compliance_mismatch[0]["serial_number"] == "SAMPLESERIAL02"
    assert result.skipped_rows == 0
