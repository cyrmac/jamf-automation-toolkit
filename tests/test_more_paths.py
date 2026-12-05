"""Error branches and commands the happy-path tests do not reach."""

from __future__ import annotations

import plistlib
from pathlib import Path

import httpx
import pytest
import respx

from jamfkit.assets import check_repository
from jamfkit.assets import main as assets_main
from jamfkit.auth import TokenProvider
from jamfkit.client import JamfClient
from jamfkit.config import JamfConfig
from jamfkit.ddm import DDMError, validate_declaration
from jamfkit.exceptions import JamfAuthError, JamfConfigError, JamfError, safe_detail
from jamfkit.groups import get_group, update_static_membership
from jamfkit.intune import diff_exports
from jamfkit.inventory import get_classic_computer
from jamfkit.mdm import list_command_status
from jamfkit.profiles import get_profile, upload_profile
from jamfkit.webhook.handlers import load_settings, plan_incidents
from jamfkit.webhook.servicenow import ServiceNowClient, ServiceNowConfig


def _config() -> JamfConfig:
    return JamfConfig(
        url="https://jamf.example.test",
        client_id="client-id",
        client_secret="client-secret",
        requests_per_second=0,
        jitter_seconds=0,
        backoff_seconds=0,
        token_skew_seconds=0,
    )


def test_safe_detail_redacts_and_truncates() -> None:
    text = "client_secret=hunter2&ok=1\n" + ("x" * 500)
    cleaned = safe_detail(text, limit=80)
    assert "hunter2" not in cleaned
    assert cleaned.endswith("...")


def test_config_bounds() -> None:
    with pytest.raises(JamfConfigError):
        JamfConfig(
            url="https://jamf.example.test",
            client_id="a",
            client_secret="b",
            inventory_api="v9",
        )
    with pytest.raises(JamfConfigError):
        JamfConfig.from_env(
            {
                "JAMF_URL": "https://jamf.example.test",
                "JAMF_CLIENT_ID": "a",
                "JAMF_CLIENT_SECRET": "b",
                "JAMF_REQUESTS_PER_SECOND": "fast",
            }
        )
    with pytest.raises(JamfConfigError, match="API roles"):
        JamfConfig.from_env({"JAMF_URL": "https://jamf.example.test"})


@respx.mock
def test_token_transport_and_bad_json() -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        side_effect=[
            httpx.ConnectError("down"),
            httpx.Response(200, text="not-json"),
        ]
    )
    config = JamfConfig(
        url="https://jamf.example.test",
        client_id="client-id",
        client_secret="client-secret",
        max_retries=0,
        requests_per_second=0,
        backoff_seconds=0,
        jitter_seconds=0,
    )
    with httpx.Client(base_url=config.url) as http:
        provider = TokenProvider(http, config, now=lambda: 1.0, sleep=lambda _seconds: None)
        with pytest.raises(JamfError):
            provider.current()
        with pytest.raises(JamfAuthError, match="not JSON"):
            provider.current()


def test_declaration_shape_errors() -> None:
    with pytest.raises(DDMError, match="JSON object"):
        validate_declaration([])
    with pytest.raises(DDMError, match="Type"):
        validate_declaration({})
    with pytest.raises(DDMError, match="Identifier"):
        validate_declaration({"Type": "com.apple.configuration.softwareupdate.settings"})
    with pytest.raises(DDMError, match="Payload"):
        validate_declaration(
            {
                "Type": "com.apple.configuration.softwareupdate.settings",
                "Identifier": "com.example.settings",
                "ServerToken": "1",
            }
        )
    with pytest.raises(DDMError, match="StatusItems"):
        validate_declaration(
            {
                "Type": "com.apple.configuration.management.status-subscriptions",
                "Identifier": "com.example.status",
                "ServerToken": "1",
                "Payload": {"StatusItems": []},
            }
        )


def test_membership_event_edges() -> None:
    settings = load_settings({"WEBHOOK_ALERT_GROUPS": "*"})
    event = {
        "webhook": {"webhookEvent": "SmartGroupComputerMembershipChange"},
        "event": {
            "computer": True,
            "name": "Any group",
            "jssid": 3,
            "groupAddedDevicesIds": list(range(1, 60)),
        },
    }
    _name, incidents = plan_incidents(event, settings)
    assert "+9 more" in incidents[0].description
    with pytest.raises(ValueError, match="jssID"):
        plan_incidents(
            {"webhook": {"webhookEvent": "ComputerAdded"}, "event": {"deviceName": "mac"}},
            load_settings({"WEBHOOK_INCIDENT_ON_ENROLL": "true"}),
        )
    mobile = {
        "webhook": {"webhookEvent": "SmartGroupComputerMembershipChange"},
        "event": {"computer": False, "name": "Any group", "jssid": 3, "groupAddedDevicesIds": [1]},
    }
    assert plan_incidents(mobile, settings)[1] == []


def test_servicenow_rejects_bad_table_and_bad_body() -> None:
    with pytest.raises(JamfConfigError, match="SERVICENOW_TABLE"):
        ServiceNowClient(ServiceNowConfig(table="incident;drop"))
    with respx.mock:
        respx.post("https://example.service-now.com/api/now/table/incident").mock(
            return_value=httpx.Response(200, text="nope")
        )
        client = ServiceNowClient(
            ServiceNowConfig(
                instance_url="https://example.service-now.com",
                username="api-user",
                password="api-password",
                dry_run=False,
            )
        )
        with pytest.raises(Exception, match="not JSON"):
            client.create_incident(short_description="x", description="y", correlation_id="c")
        client.close()
        client.close()


def test_intune_missing_file(tmp_path: Path) -> None:
    with pytest.raises(JamfError, match="not found"):
        diff_exports(tmp_path / "missing.csv", tmp_path / "also-missing.csv")


@respx.mock
def test_reads_that_need_a_client() -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "token-a", "expires_in": 600})
    )
    respx.get("https://jamf.example.test/JSSResource/computergroups/id/4").mock(
        return_value=httpx.Response(200, json={"computer_group": {"id": 4, "name": "Lab"}})
    )
    respx.get("https://jamf.example.test/JSSResource/osxconfigurationprofiles/id/2").mock(
        return_value=httpx.Response(
            200, json={"os_x_configuration_profile": {"general": {"id": 2}}}
        )
    )
    respx.put("https://jamf.example.test/JSSResource/computergroups/id/4").mock(
        return_value=httpx.Response(201, json={"id": 4})
    )
    respx.post("https://jamf.example.test/JSSResource/osxconfigurationprofiles/id/0").mock(
        return_value=httpx.Response(201, json={"id": 8})
    )
    respx.get("https://jamf.example.test/api/v2/mdm/commands").mock(
        return_value=httpx.Response(
            200,
            json={"totalCount": 1, "results": [{"uuid": "abc", "command": "RESTART_DEVICE"}]},
        )
    )
    respx.get("https://jamf.example.test/JSSResource/computers/id/3").mock(
        return_value=httpx.Response(200, json={"nope": True})
    )
    config = _config()
    with httpx.Client(base_url=config.url) as http:
        client = JamfClient(config, transport=http, sleeper=lambda _s: None, now=lambda: 10.0)
        assert get_group(client, 4)["computer_group"]["name"] == "Lab"
        profile = get_profile(client, 2)
        assert profile["os_x_configuration_profile"]["general"]["id"] == 2
        assert update_static_membership(client, 4, add_ids=[1], remove_ids=[])["id"] == 4
        uploaded = upload_profile(
            client,
            "Lab",
            '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
            "<key>PayloadType</key><string>Configuration</string></dict></plist>",
        )
        assert uploaded["id"] == 8
        status = list_command_status(client, "11111111-2222-3333-4444-555555555555")
        assert status[0]["command"] == "RESTART_DEVICE"
        with pytest.raises(JamfError, match="computer object"):
            get_classic_computer(client, 3)
        with pytest.raises(JamfError):
            get_group(client, 0)


def test_assets_reports_a_broken_tree(tmp_path: Path, repo_root: Path) -> None:
    root = tmp_path / "broken"
    (root / "profiles" / "ddm").mkdir(parents=True)
    (root / "profiles" / "ddm" / "bad.json").write_text("{", encoding="utf-8")
    mobile = root / "profiles" / "mobileconfig"
    mobile.mkdir(parents=True)
    (mobile / "bad.mobileconfig").write_text("not a plist", encoding="utf-8")
    (mobile / "wrong.mobileconfig").write_bytes(
        plistlib.dumps({"PayloadType": "Configuration", "PayloadContent": [{"Nope": True}]})
    )
    nudge = root / "profiles" / "nudge"
    nudge.mkdir()
    (nudge / "bad.json").write_text("{", encoding="utf-8")
    (nudge / "empty.json").write_text(
        '{"osVersionRequirements": [{"about": "x"}]}', encoding="utf-8"
    )
    package = root / "packaging" / "jamfkit-compliance"
    package.mkdir(parents=True)
    (package / "build-info.plist").write_bytes(plistlib.dumps({"identifier": "x"}))
    script_dir = root / "scripts" / "policies"
    script_dir.mkdir(parents=True)
    script = script_dir / "bad.sh"
    script.write_text("#!/bin/bash\nif\n", encoding="utf-8")
    script.chmod(0o644)
    (root / ".gitignore").write_text("nothing\n", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    errors = "\n".join(check_repository(root))
    assert "not a valid XML plist" in errors
    assert "without PayloadType" in errors
    assert "not valid JSON" in errors
    assert "requiredMinimumOSVersion" in errors
    assert "build-info.plist is missing" in errors
    assert "not executable" in errors
    assert ".gitignore must ignore .env" in errors
    assert ".env.example is missing" in errors
    assert "uvicorn" in errors
    assert assets_main([str(repo_root)]) == 0
    assert assets_main([str(root)]) == 1
    assert check_repository(tmp_path / "empty")
