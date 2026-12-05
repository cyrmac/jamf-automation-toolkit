"""Webhook planning and the FastAPI receiver."""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from jamfkit.webhook.app import app
from jamfkit.webhook.handlers import load_settings, plan_incidents
from jamfkit.webhook.servicenow import ServiceNowClient, ServiceNowConfig


def test_plans_ignore_email_and_honor_allowlists(repo_root) -> None:
    added = json.loads((repo_root / "examples" / "webhook-computer-added.json").read_text())
    membership = json.loads((repo_root / "examples" / "webhook-smart-group.json").read_text())
    quiet = load_settings({})
    name, incidents = plan_incidents(added, quiet)
    assert name == "ComputerAdded"
    assert incidents == []
    enroll = load_settings({"WEBHOOK_INCIDENT_ON_ENROLL": "true"})
    _name, incidents = plan_incidents(added, enroll)
    assert incidents[0].correlation_id == "jamf:ComputerAdded:101"
    assert "sample.user@example.com" not in incidents[0].description
    assert "SAMPLESERIAL01" in incidents[0].description
    selected = load_settings({"WEBHOOK_ALERT_GROUPS": "FileVault disabled"})
    _name, incidents = plan_incidents(membership, selected)
    assert len(incidents) == 1
    assert incidents[0].urgency == "2"
    other = load_settings({"WEBHOOK_ALERT_GROUPS": "Some other group"})
    assert plan_incidents(membership, other)[1] == []
    assert (
        plan_incidents({"webhook": {"webhookEvent": "ComputerCheckIn"}, "event": {}}, quiet)[1]
        == []
    )
    with pytest.raises(ValueError):
        plan_incidents({"webhook": {}, "event": {}}, quiet)


def test_receiver_auth_and_dry_run(
    quiet_webhook_env, monkeypatch: pytest.MonkeyPatch, repo_root
) -> None:
    client = TestClient(app)
    assert client.get("/health").json()["dry_run"] is True
    assert client.post("/hooks/jamf", json={"webhook": {}, "event": {}}).status_code == 503
    monkeypatch.setenv("WEBHOOK_SHARED_SECRET", "dev-secret")
    monkeypatch.setenv("WEBHOOK_INCIDENT_ON_ENROLL", "true")
    assert (
        client.post(
            "/hooks/jamf", json={"webhook": {"webhookEvent": "ComputerAdded"}, "event": {}}
        ).status_code
        == 401
    )
    added = json.loads((repo_root / "examples" / "webhook-computer-added.json").read_text())
    response = client.post(
        "/hooks/jamf",
        json=added,
        headers={"X-Jamf-Webhook-Token": "dev-secret"},
    )
    assert response.status_code == 202
    body = response.json()
    assert body["incidents"][0]["dry_run"] is True
    assert body["incidents"][0]["number"] == "DRYRUN"
    bearer = client.post("/hooks/jamf", json=added, headers={"Authorization": "Bearer dev-secret"})
    assert bearer.status_code == 202
    assert (
        client.post(
            "/hooks/jamf",
            content=b"{",
            headers={"X-Jamf-Webhook-Token": "dev-secret", "Content-Type": "application/json"},
        ).status_code
        == 400
    )
    huge = client.post(
        "/hooks/jamf",
        content=b'{"webhook": {}, "event": {}, "pad": "' + b"a" * 1_000_000,
        headers={"X-Jamf-Webhook-Token": "dev-secret", "Content-Type": "application/json"},
    )
    assert huge.status_code == 413


def test_servicenow_table_api() -> None:
    dry = ServiceNowClient(ServiceNowConfig(dry_run=True))
    result = dry.create_incident(
        short_description="Mac enrolled",
        description="details",
        correlation_id="jamf:ComputerAdded:1",
    )
    assert result.dry_run is True
    with pytest.raises(Exception, match="https"):
        ServiceNowClient(
            ServiceNowConfig(
                instance_url="http://example.service-now.com",
                username="api-user",
                password="api-password",
                dry_run=False,
            )
        ).create_incident(short_description="x", description="y", correlation_id="c")
    with respx.mock:
        route = respx.post("https://example.service-now.com/api/now/table/incident").mock(
            return_value=httpx.Response(
                201, json={"result": {"sys_id": "abc", "number": "INC0010001"}}
            )
        )
        client = ServiceNowClient(
            ServiceNowConfig(
                instance_url="https://example.service-now.com",
                username="api-user",
                password="api-password",
                assignment_group="Mac support",
                dry_run=False,
            )
        )
        created = client.create_incident(
            short_description="Smart group added Macs",
            description="ids",
            correlation_id="jamf:sg:7:add:abc",
            urgency="2",
            impact="2",
        )
        client.close()
    assert created.number == "INC0010001"
    sent = route.calls[0].request
    assert sent.headers["Authorization"].startswith("Basic ")
    payload = json.loads(sent.content)
    assert payload["assignment_group"] == "Mac support"
    assert payload["correlation_id"] == "jamf:sg:7:add:abc"
    assert "api-password" not in sent.content.decode()


def test_receiver_returns_502_when_servicenow_fails(
    quiet_webhook_env, monkeypatch: pytest.MonkeyPatch, repo_root
) -> None:
    monkeypatch.setenv("WEBHOOK_SHARED_SECRET", "dev-secret")
    monkeypatch.setenv("WEBHOOK_ALERT_GROUPS", "FileVault disabled")
    monkeypatch.setenv("SERVICENOW_DRY_RUN", "false")
    monkeypatch.setenv("SERVICENOW_INSTANCE", "https://example.service-now.com")
    monkeypatch.setenv("SERVICENOW_USERNAME", "api-user")
    monkeypatch.setenv("SERVICENOW_PASSWORD", "api-password")
    membership = json.loads((repo_root / "examples" / "webhook-smart-group.json").read_text())
    with respx.mock:
        respx.post("https://example.service-now.com/api/now/table/incident").mock(
            return_value=httpx.Response(503, text="down")
        )
        response = TestClient(app).post(
            "/hooks/jamf",
            json=membership,
            headers={"X-Jamf-Webhook-Token": "dev-secret"},
        )
    assert response.status_code == 502
    assert "api-password" not in response.text
