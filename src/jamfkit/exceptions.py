"""Errors raised by the Jamf client, webhook, and report helpers."""

from __future__ import annotations

import re

_SECRET_QUERY = re.compile(
    r"(client_secret|password|access_token|token|pin)=([^&\s]+)",
    re.IGNORECASE,
)


def safe_detail(text: str, limit: int = 400) -> str:
    """Truncate a response body and mask values that look like credentials."""
    cleaned = _SECRET_QUERY.sub(r"\1=***", text or "")
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


class JamfError(Exception):
    """Base error for jamfkit."""


class JamfConfigError(JamfError):
    """Local configuration is missing or invalid."""


class JamfAuthError(JamfError):
    """Jamf rejected the credentials or the token response was unusable."""


class JamfTransportError(JamfError):
    """The Jamf host could not be reached after the configured retries."""

    def __init__(self, path: str):
        self.path = path
        super().__init__(f"network error calling {path}")


class JamfAPIError(JamfError):
    """Jamf returned an HTTP error after retries were exhausted."""

    def __init__(self, status: int, path: str, detail: str):
        self.status = status
        self.path = path
        self.detail = detail
        super().__init__(f"{status} {path}: {detail}")


class WebhookAuthError(JamfError):
    """The webhook caller did not present the configured shared secret."""

    def __init__(self, message: str, status: int):
        self.message = message
        self.status = status
        super().__init__(message)
