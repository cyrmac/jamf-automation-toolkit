"""CLI commands against a mocked Jamf Pro."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from jamfkit.cli import main

COMPLIANT = {
    "id": "101",
    "general": {
        "name": "sample-macbook",
        "lastContactTime": "2099-01-01T00:00:00Z",
        "platform": "Mac",
        "supervised": True,
        "userApprovedMdm": True,
        "managementId": "11111111-2222-3333-4444-555555555555",
        "enrolledViaAutomatedDeviceEnrollment": True,
        "declarativeDeviceManagementEnabled": True,
    },
    "hardware": {"serialNumber": "SAMPLESERIAL01", "model": "MacBook Air"},
    "operatingSystem": {"version": "15.6", "build": "24G80", "fileVault2Status": "ALL_ENCRYPTED"},
    "diskEncryption": {"fileVault2Enabled": True},
    "userAndLocation": {"username": "sample.user"},
    "security": {"recoveryLockEnabled": True},
}
STALE = {
    "id": "102",
    "general": {
        "name": "old-mac",
        "lastContactTime": "2020-01-01T00:00:00Z",
        "platform": "Mac",
        "userApprovedMdm": True,
        "managementId": "22222222-2222-4222-8222-222222222222",
    },
    "hardware": {"serialNumber": "SAMPLESERIAL02", "model": "Mac mini"},
    "operatingSystem": {"version": "13.6", "build": "22G120"},
    "diskEncryption": {"fileVault2Enabled": False},
    "userAndLocation": {"username": "old.user"},
}


@pytest.fixture
def mocked_jamf():
    with respx.mock:
        respx.post("https://jamf.example.test/api/oauth/token").mock(
            return_value=httpx.Response(200, json={"access_token": "token-a", "expires_in": 1200})
        )
        respx.get("https://jamf.example.test/api/v3/computers-inventory").mock(
            return_value=httpx.Response(200, json={"totalCount": 2, "results": [COMPLIANT, STALE]})
        )
        respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
            return_value=httpx.Response(200, json={"version": "11.21.0"})
        )
        yield respx


def test_help_and_missing_configuration() -> None:
    with pytest.raises(SystemExit) as caught:
        main([])
    assert caught.value.code == 2
    assert main(["version"]) == 2


def test_version_auth_and_export(
    jamf_env, mocked_jamf, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["version"]) == 0
    version = json.loads(capsys.readouterr().out)
    assert version["jamf_pro"] == "11.21.0"
    assert main(["auth", "status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["authenticated"] is True
    assert "token-a" not in json.dumps(status)
    output = tmp_path / "report.csv"
    database = tmp_path / "report.sqlite"
    assert (
        main(
            [
                "inventory",
                "export",
                "--format",
                "csv",
                "--output",
                str(output),
                "--sqlite",
                str(database),
                "--min-os",
                "15.0",
                "--stale-days",
                "30",
            ]
        )
        == 0
    )
    text = output.read_text(encoding="utf-8")
    assert "SAMPLESERIAL01" in text
    assert "SAMPLESERIAL02" in text
    assert database.is_file()
    assert main(["inventory", "stale", "--format", "json", "--stale-days", "30"]) == 0
    stale_rows = json.loads(capsys.readouterr().out)
    assert len(stale_rows) == 1
    assert stale_rows[0]["serial_number"] == "SAMPLESERIAL02"


def test_mutating_commands_stay_dry_run_until_apply(
    jamf_env, capsys: pytest.CaptureFixture[str], tmp_path: Path, repo_root: Path
) -> None:
    code = main(
        [
            "mdm",
            "send",
            "--command",
            "RESTART_DEVICE",
            "--management-id",
            "11111111-2222-3333-4444-555555555555",
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "dry-run" in captured.err
    assert "RESTART_DEVICE" in captured.out
    assert (
        main(
            [
                "groups",
                "create-smart",
                "--criteria-file",
                str(repo_root / "examples" / "smart-group-os-below-minimum.json"),
            ]
        )
        == 0
    )
    assert "is_smart" in capsys.readouterr().out
    assert (
        main(
            [
                "mdm",
                "send",
                "--command",
                "ERASE_DEVICE",
                "--management-id",
                "11111111-2222-3333-4444-555555555555",
            ]
        )
        == 1
    )
    mobileconfig = repo_root / "profiles" / "mobileconfig" / "filevault.mobileconfig"
    assert (
        main(
            [
                "profiles",
                "upload",
                "--name",
                "FileVault template",
                "--mobileconfig",
                str(mobileconfig),
            ]
        )
        == 0
    )
    assert "dry-run" in capsys.readouterr().err


def test_local_commands(
    repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        main(
            [
                "ddm",
                "validate",
                str(repo_root / "profiles" / "ddm" / "software-update-enforcement.json"),
            ]
        )
        == 0
    )
    payloads = tmp_path / "payloads.json"
    payloads.write_text(
        json.dumps([{"PayloadType": "com.apple.MCX.FileVault2", "Enable": "On"}]), encoding="utf-8"
    )
    output = tmp_path / "out.mobileconfig"
    assert (
        main(
            [
                "mobileconfig",
                "render",
                "--name",
                "Lab",
                "--identifier",
                "com.github.cyrmac.lab",
                "--payloads",
                str(payloads),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert b"com.apple.MCX.FileVault2" in output.read_bytes()
    capsys.readouterr()
    jamf_csv = tmp_path / "jamf.csv"
    jamf_csv.write_text(
        "serial_number,os_version,compliant\nSAMPLESERIAL01,15.2,true\n", encoding="utf-8"
    )
    assert (
        main(
            [
                "diff",
                "intune",
                "--jamf",
                str(jamf_csv),
                "--intune",
                str(repo_root / "examples" / "intune-devices.sample.csv"),
            ]
        )
        == 0
    )
    diff = json.loads(capsys.readouterr().out)
    assert "SAMPLESERIAL02" in diff["only_intune"]
    assert main(["assets", "check", "--root", str(repo_root)]) == 0


@respx.mock
def test_apply_posts_the_mdm_command(jamf_env, capsys: pytest.CaptureFixture[str]) -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "token-a", "expires_in": 1200})
    )
    route = respx.post("https://jamf.example.test/api/v2/mdm/commands").mock(
        return_value=httpx.Response(201, json=[{"id": "cmd-1"}])
    )
    code = main(
        [
            "mdm",
            "send",
            "--command",
            "DEVICE_LOCK",
            "--management-id",
            "11111111-2222-3333-4444-555555555555",
            "--pin",
            "123456",
            "--apply",
        ]
    )
    assert code == 0
    body = json.loads(route.calls[0].request.content)
    assert body["commandData"]["pin"] == "123456"
    assert json.loads(capsys.readouterr().out)[0]["id"] == "cmd-1"


@respx.mock
def test_classic_inventory_and_groups(jamf_env, capsys: pytest.CaptureFixture[str]) -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "token-a", "expires_in": 1200})
    )
    respx.get("https://jamf.example.test/JSSResource/computers/id/12").mock(
        return_value=httpx.Response(
            200,
            json={
                "computer": {
                    "general": {"id": 12, "name": "classic-mac", "serial_number": "SAMPLESERIAL09"},
                    "hardware": {
                        "os_version": "14.5",
                        "filevault2_status": "All Partitions Encrypted",
                    },
                    "location": {"username": "classic.user"},
                }
            },
        )
    )
    respx.get("https://jamf.example.test/JSSResource/computergroups").mock(
        return_value=httpx.Response(
            200, json={"computer_groups": [{"id": 1, "name": "All", "is_smart": True}]}
        )
    )
    respx.get("https://jamf.example.test/api/v3/computer-prestages").mock(
        return_value=httpx.Response(200, json={"totalCount": 0, "results": []})
    )
    respx.get("https://jamf.example.test/api/v1/device-enrollments").mock(
        return_value=httpx.Response(200, json=[])
    )
    assert main(["inventory", "classic", "--id", "12"]) == 0
    assert json.loads(capsys.readouterr().out)["name"] == "classic-mac"
    assert main(["groups", "list"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["smart"] is True
    assert main(["prestages", "list"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert main(["ade", "list"]) == 0
    assert json.loads(capsys.readouterr().out) == []
