"""Groups, profiles, MDM commands, prestages, and DDM validation."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from jamfkit.client import JamfClient
from jamfkit.config import JamfConfig
from jamfkit.ddm import DDMError, validate_declaration, validate_file
from jamfkit.exceptions import JamfError
from jamfkit.groups import (
    build_membership_update,
    build_smart_group,
    list_groups,
    load_criteria_file,
)
from jamfkit.mdm import (
    build_pro_command,
    classic_command_path,
    send_classic_command,
    send_pro_command,
)
from jamfkit.prestages import list_ade_instances, list_prestages
from jamfkit.profiles import build_profile_upload, list_profiles, render_mobileconfig


def _client(http: httpx.Client) -> JamfClient:
    config = JamfConfig(
        url="https://jamf.example.test",
        client_id="client-id",
        client_secret="client-secret",
        requests_per_second=0,
        jitter_seconds=0,
        backoff_seconds=0,
        token_skew_seconds=0,
    )
    return JamfClient(
        config, transport=http, sleeper=lambda _seconds: None, now=lambda: 1_700_000_000.0
    )


def _token() -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "token-a", "expires_in": 900})
    )


def test_smart_group_criteria_and_membership() -> None:
    body = build_smart_group(
        "macOS below minimum",
        [
            {
                "name": "Operating System Version",
                "search_type": "less than",
                "value": "15.6",
                "and_or": "and",
            }
        ],
    )
    criteria = body["computer_group"]["criteria"]
    assert body["computer_group"]["is_smart"] is True
    assert criteria[0]["priority"] == 0
    with pytest.raises(JamfError, match="search_type"):
        build_smart_group("bad", [{"name": "OS", "search_type": "contains", "value": "15"}])
    with pytest.raises(JamfError, match="parenthes"):
        build_smart_group(
            "bad",
            [
                {
                    "name": "OS",
                    "search_type": "is",
                    "value": "15",
                    "closing_paren": True,
                }
            ],
        )
    update = build_membership_update([1, 2], [3])
    assert update["computer_group"]["computer_additions"] == [{"id": 1}, {"id": 2}]
    with pytest.raises(JamfError):
        build_membership_update([], [])


def test_criteria_file(tmp_path: Path, repo_root: Path) -> None:
    name, criteria = load_criteria_file(
        repo_root / "examples" / "smart-group-os-below-minimum.json"
    )
    assert name == "macOS below minimum"
    assert criteria[0]["value"] == "15.6"
    broken = tmp_path / "nope.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(JamfError):
        load_criteria_file(broken)


def test_mdm_command_builders() -> None:
    management_id = "11111111-2222-3333-4444-555555555555"
    lock = build_pro_command("DEVICE_LOCK", [management_id], pin="123456", message="Contact IT")
    assert lock["commandData"]["pin"] == "123456"
    assert lock["clientData"][0]["clientType"] == "COMPUTER"
    with pytest.raises(JamfError, match="6-digit"):
        build_pro_command("DEVICE_LOCK", [management_id], pin="12")
    with pytest.raises(JamfError, match="confirm_destructive"):
        build_pro_command("ERASE_DEVICE", [management_id])
    erased = build_pro_command("ERASE_DEVICE", [management_id], confirm_destructive=True)
    assert erased["commandData"]["commandType"] == "ERASE_DEVICE"
    with pytest.raises(JamfError, match="UUID"):
        build_pro_command("RESTART_DEVICE", ["not-a-uuid"])
    path = classic_command_path("DeviceLock", 15, "654321")
    assert path.endswith("/passcode/654321/id/15")
    assert (
        classic_command_path("Inventory", 15)
        == "/JSSResource/computercommands/command/Inventory/id/15"
    )
    with pytest.raises(JamfError, match="confirm_destructive"):
        send_classic_command(None, "UnmanageDevice", 4)  # type: ignore[arg-type]


def test_mobileconfig_render_roundtrip(tmp_path: Path) -> None:
    uuids = iter(
        [
            __import__("uuid").UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"),
            __import__("uuid").UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2"),
        ]
    )
    rendered = render_mobileconfig(
        display_name="Lab",
        identifier="com.github.cyrmac.lab",
        organization="Personal toolkit",
        payloads=[{"PayloadType": "com.apple.MCX.FileVault2", "Enable": "On"}],
        uuid_factory=lambda: next(uuids),
    )
    import plistlib

    profile = plistlib.loads(rendered)
    assert profile["PayloadType"] == "Configuration"
    assert profile["PayloadContent"][0]["Enable"] == "On"
    upload = build_profile_upload("Lab", rendered.decode())
    assert upload["os_x_configuration_profile"]["general"]["level"] == "computer"
    assert "intentionally empty" in upload["os_x_configuration_profile"]["general"]["description"]
    with pytest.raises(JamfError):
        build_profile_upload("Lab", "not a plist")


def test_ddm_examples_and_rejections(repo_root: Path, tmp_path: Path) -> None:
    for path in (repo_root / "profiles" / "ddm").glob("*.json"):
        validate_file(path)
    with pytest.raises(DDMError, match="TargetLocalDateTime"):
        validate_declaration(
            {
                "Type": "com.apple.configuration.softwareupdate.enforcement.specific",
                "Identifier": "com.example.update",
                "ServerToken": "1",
                "Payload": {
                    "TargetOSVersion": "15.6",
                    "TargetLocalDateTime": "2027-03-31T18:00:00Z",
                },
            }
        )
    with pytest.raises(DDMError, match="ServerToken"):
        validate_declaration(
            {
                "Type": "com.apple.configuration.softwareupdate.settings",
                "Identifier": "com.example.settings",
                "Payload": {},
            }
        )
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(DDMError, match="not valid JSON"):
        validate_file(broken)


@respx.mock
def test_group_profile_and_prestage_reads() -> None:
    _token()
    respx.get("https://jamf.example.test/JSSResource/computergroups").mock(
        return_value=httpx.Response(
            200,
            json={"computer_groups": [{"id": 7, "name": "FileVault disabled", "is_smart": True}]},
        )
    )
    respx.get("https://jamf.example.test/JSSResource/osxconfigurationprofiles").mock(
        return_value=httpx.Response(
            200,
            json={"os_x_configuration_profiles": [{"id": 3, "name": "FileVault"}]},
        )
    )
    respx.get("https://jamf.example.test/api/v3/computer-prestages").mock(
        return_value=httpx.Response(
            200,
            json={
                "totalCount": 1,
                "results": [
                    {
                        "id": "4",
                        "displayName": "ADE Macs",
                        "defaultPrestage": True,
                        "pssoEnabled": True,
                        "prestageMinimumOsTargetVersionType": "MINIMUM_OS_LATEST_MAJOR_VERSION",
                        "deviceEnrollmentProgramInstanceId": "8",
                        "mdmRemovable": False,
                    }
                ],
            },
        )
    )
    respx.get("https://jamf.example.test/api/v1/device-enrollments").mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [
                    {
                        "id": "8",
                        "name": "Apple Business Manager",
                        "tokenExpirationDate": "2027-01-01T00:00:00Z",
                    }
                ]
            },
        )
    )
    created = respx.post("https://jamf.example.test/api/v2/mdm/commands").mock(
        return_value=httpx.Response(
            201,
            json=[{"id": "cmd-1", "href": "https://jamf.example.test/api/v2/mdm/commands/cmd-1"}],
        )
    )
    classic = respx.post(
        url__regex=r".*/JSSResource/computercommands/command/UnmanageDevice/id/9$"
    ).mock(
        return_value=httpx.Response(201, json={"computer_command": {"command": "UnmanageDevice"}})
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http)
        assert list_groups(client)[0].smart is True
        assert list_profiles(client)[0].name == "FileVault"
        prestages = list_prestages(client)
        assert prestages[0]["psso_enabled"] is True
        assert list_ade_instances(client)[0]["name"] == "Apple Business Manager"
        body = build_pro_command(
            "DECLARATIVE_MANAGEMENT",
            ["11111111-2222-3333-4444-555555555555"],
        )
        assert send_pro_command(client, body)[0]["id"] == "cmd-1"
        assert (
            send_classic_command(client, "UnmanageDevice", 9, confirm_destructive=True)[
                "computer_command"
            ]["command"]
            == "UnmanageDevice"
        )
    assert created.call_count == 1
    assert classic.call_count == 1
    assert (
        json.loads(created.calls[0].request.content)["commandData"]["commandType"]
        == "DECLARATIVE_MANAGEMENT"
    )
