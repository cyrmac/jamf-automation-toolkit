"""Configuration loaded from the environment. Nothing here reads a secret file in git."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

from jamfkit.exceptions import JamfConfigError
from jamfkit.keychain import read_generic_password

INVENTORY_APIS = ("v1", "v3", "v4")


def _text(env: Mapping[str, str], name: str) -> str:
    return env.get(name, "").strip()


def _int_env(env: Mapping[str, str], name: str, default: int) -> int:
    raw = _text(env, name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise JamfConfigError(f"{name} must be an integer") from exc


def _float_env(env: Mapping[str, str], name: str, default: float) -> float:
    raw = _text(env, name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise JamfConfigError(f"{name} must be a number") from exc


@dataclass(frozen=True)
class JamfConfig:
    """Connection settings for one Jamf Pro instance.

    OAuth client credentials (API roles and clients) are preferred. Username and
    password are the legacy bearer-token flow and are used only when no client
    id is set.
    """

    url: str
    client_id: str = ""
    client_secret: str = ""
    username: str = ""
    password: str = ""
    inventory_api: str = "v3"
    page_size: int = 100
    max_retries: int = 4
    backoff_seconds: float = 0.5
    max_backoff_seconds: float = 30.0
    jitter_seconds: float = 0.25
    requests_per_second: float = 5.0
    token_skew_seconds: float = 60.0
    timeout_seconds: float = 30.0
    oauth_scope: str = ""

    def __post_init__(self) -> None:
        url = self.url.strip().rstrip("/")
        object.__setattr__(self, "url", url)
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise JamfConfigError("JAMF_URL must be an https URL")
        if parsed.username or parsed.password:
            raise JamfConfigError("Do not embed credentials in JAMF_URL")
        if self.inventory_api not in INVENTORY_APIS:
            raise JamfConfigError("JAMF_INVENTORY_API must be one of v1, v3, v4")
        if not 1 <= self.page_size <= 2000:
            raise JamfConfigError("JAMF_PAGE_SIZE must be between 1 and 2000")
        if self.max_retries < 0:
            raise JamfConfigError("JAMF_MAX_RETRIES must be zero or greater")
        if self.requests_per_second < 0:
            raise JamfConfigError("JAMF_REQUESTS_PER_SECOND must be zero or greater")
        if self.token_skew_seconds < 0:
            raise JamfConfigError("JAMF_TOKEN_SKEW_SECONDS must be zero or greater")
        if self.timeout_seconds <= 0:
            raise JamfConfigError("JAMF_TIMEOUT_SECONDS must be greater than zero")
        if self.client_id and not self.client_secret:
            raise JamfConfigError("JAMF_CLIENT_SECRET is required when JAMF_CLIENT_ID is set")
        if not self.client_id and not (self.username and self.password):
            raise JamfConfigError(
                "Set JAMF_CLIENT_ID and JAMF_CLIENT_SECRET (API roles and clients)"
            )

    def __repr__(self) -> str:
        return (
            f"JamfConfig(url={self.url!r}, client_id={self.client_id!r}, "
            "client_secret='***', username="
            f"{self.username!r}, password='***', inventory_api={self.inventory_api!r})"
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> JamfConfig:
        """Build a config from process environment variables.

        When ``JAMF_CLIENT_SECRET`` is empty and
        ``JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE`` is set, the secret is read from
        the macOS Keychain. The environment variable wins when both are set.
        """
        source = os.environ if env is None else env
        secret = _text(source, "JAMF_CLIENT_SECRET")
        service = _text(source, "JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE")
        if not secret and service:
            account = _text(source, "JAMF_CLIENT_SECRET_KEYCHAIN_ACCOUNT") or None
            secret = read_generic_password(service, account)
        inventory = _text(source, "JAMF_INVENTORY_API") or "v3"
        return cls(
            url=_text(source, "JAMF_URL"),
            client_id=_text(source, "JAMF_CLIENT_ID"),
            client_secret=secret,
            username=_text(source, "JAMF_USERNAME"),
            password=_text(source, "JAMF_PASSWORD"),
            inventory_api=inventory,
            page_size=_int_env(source, "JAMF_PAGE_SIZE", 100),
            max_retries=_int_env(source, "JAMF_MAX_RETRIES", 4),
            backoff_seconds=_float_env(source, "JAMF_BACKOFF_SECONDS", 0.5),
            max_backoff_seconds=_float_env(source, "JAMF_MAX_BACKOFF_SECONDS", 30.0),
            jitter_seconds=_float_env(source, "JAMF_JITTER_SECONDS", 0.25),
            requests_per_second=_float_env(source, "JAMF_REQUESTS_PER_SECOND", 5.0),
            token_skew_seconds=_float_env(source, "JAMF_TOKEN_SKEW_SECONDS", 60.0),
            timeout_seconds=_float_env(source, "JAMF_TIMEOUT_SECONDS", 30.0),
            oauth_scope=_text(source, "JAMF_OAUTH_SCOPE"),
        )
