"""Shared fixtures. No test talks to a real Jamf instance."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return ROOT


@pytest.fixture
def jamf_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JAMF_URL", "https://jamf.example.test")
    monkeypatch.setenv("JAMF_CLIENT_ID", "client-id")
    monkeypatch.setenv("JAMF_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("JAMF_REQUESTS_PER_SECOND", "0")
    monkeypatch.setenv("JAMF_JITTER_SECONDS", "0")
    monkeypatch.setenv("JAMF_BACKOFF_SECONDS", "0")
    monkeypatch.setenv("JAMF_TOKEN_SKEW_SECONDS", "60")
    monkeypatch.setenv("JAMF_INVENTORY_API", "v3")


@pytest.fixture
def quiet_webhook_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in (
        "WEBHOOK_SHARED_SECRET",
        "WEBHOOK_ALLOW_INSECURE",
        "WEBHOOK_INCIDENT_ON_ENROLL",
        "WEBHOOK_ALERT_GROUPS",
        "SERVICENOW_INSTANCE",
        "SERVICENOW_USERNAME",
        "SERVICENOW_PASSWORD",
        "SERVICENOW_TABLE",
        "SERVICENOW_ASSIGNMENT_GROUP",
        "SERVICENOW_CATEGORY",
        "SERVICENOW_DRY_RUN",
    ):
        monkeypatch.delenv(name, raising=False)
    yield
