"""OAuth client-credentials tokens, plus the legacy basic-auth bearer flow.

Jamf access tokens are short lived. Client credentials do not use a refresh
token: a new grant is the refresh. The legacy ``/api/v1/auth/token`` flow can
be extended with ``/api/v1/auth/keep-alive`` and falls back to a new token
request when keep-alive is rejected.
"""

from __future__ import annotations

import base64
import threading
import time
from collections.abc import Callable

import httpx

from jamfkit.config import JamfConfig
from jamfkit.exceptions import JamfAuthError, JamfTransportError
from jamfkit.timeutil import parse_jamf_time
from jamfkit.version import __version__

USER_AGENT = f"jamfkit/{__version__}"
_LEGACY_TOKEN_SECONDS = 20 * 60


class TokenProvider:
    """Cache one bearer token and refresh it before it expires."""

    def __init__(
        self,
        http: httpx.Client,
        config: JamfConfig,
        *,
        now: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ):
        self._http = http
        self._config = config
        self._now = now or time.time
        self._sleep = sleep or time.sleep
        self._token = ""
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def current(self, *, force: bool = False) -> str:
        with self._lock:
            if not force and self._usable():
                return self._token
            self._fetch(refresh=force and bool(self._token))
            return self._token

    def invalidate(self) -> None:
        with self._lock:
            self._token = ""
            self._expires_at = 0.0

    def _usable(self) -> bool:
        return bool(self._token) and self._now() < self._expires_at

    def _remember(self, token: str, expires_in: float) -> None:
        if not token:
            raise JamfAuthError("token response did not include a token")
        skew = self._config.token_skew_seconds
        if expires_in <= 0:
            lifetime = 0.0
        elif expires_in > skew:
            lifetime = expires_in - skew
        else:
            lifetime = expires_in
        self._token = token
        self._expires_at = self._now() + lifetime

    def _fetch(self, *, refresh: bool) -> None:
        if self._config.client_id:
            self._fetch_oauth()
            return
        if refresh and self._token:
            response = self._post(
                "/api/v1/auth/keep-alive",
                headers=self._bearer_headers(),
            )
            if response.status_code == 200:
                self._store_basic(response)
                return
        self._fetch_basic()

    def _fetch_oauth(self) -> None:
        form = {
            "grant_type": "client_credentials",
            "client_id": self._config.client_id,
            "client_secret": self._config.client_secret,
        }
        if self._config.oauth_scope:
            form["scope"] = self._config.oauth_scope
        response = self._post(
            "/api/oauth/token",
            data=form,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        )
        if response.status_code != 200:
            raise JamfAuthError(_oauth_error(response))
        payload = _json_object(response)
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise JamfAuthError("token response did not include access_token")
        try:
            expires_in = float(payload["expires_in"])
        except (KeyError, TypeError, ValueError) as exc:
            raise JamfAuthError("token response did not include expires_in") from exc
        self._remember(token, expires_in)

    def _fetch_basic(self) -> None:
        raw = f"{self._config.username}:{self._config.password}".encode()
        encoded = base64.b64encode(raw).decode("ascii")
        response = self._post(
            "/api/v1/auth/token",
            headers={
                "Authorization": f"Basic {encoded}",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        if response.status_code != 200:
            raise JamfAuthError(_oauth_error(response))
        self._store_basic(response)

    def _store_basic(self, response: httpx.Response) -> None:
        payload = _json_object(response)
        token = payload.get("token")
        if not isinstance(token, str) or not token:
            raise JamfAuthError("token response did not include token")
        self._remember(token, self._basic_lifetime(payload))

    def _basic_lifetime(self, payload: dict) -> float:
        raw = payload.get("expires")
        moment = parse_jamf_time(raw) if isinstance(raw, str) else None
        if moment is None:
            return float(_LEGACY_TOKEN_SECONDS)
        return moment.timestamp() - self._now()

    def _bearer_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }

    def _post(self, path: str, **kwargs: object) -> httpx.Response:
        attempt = 0
        limit = min(2, self._config.max_retries)
        while True:
            try:
                response = self._http.post(path, **kwargs)  # type: ignore[arg-type]
            except httpx.TransportError as exc:
                if attempt >= limit:
                    raise JamfTransportError(path) from exc
                self._backoff(attempt)
                attempt += 1
                continue
            if response.status_code in {429, 503} and attempt < limit:
                self._backoff(attempt)
                attempt += 1
                continue
            return response

    def _backoff(self, attempt: int) -> None:
        delay = self._config.backoff_seconds * (2**attempt)
        if delay > 0:
            self._sleep(min(delay, self._config.max_backoff_seconds))


def _json_object(response: httpx.Response) -> dict:
    try:
        payload = response.json()
    except ValueError as exc:
        raise JamfAuthError("token response was not JSON") from exc
    if not isinstance(payload, dict):
        raise JamfAuthError("token response was not a JSON object")
    return payload


def _oauth_error(response: httpx.Response) -> str:
    error = ""
    description = ""
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        error = str(payload.get("error") or "")
        description = str(payload.get("error_description") or "")
    message = f"token request failed with HTTP {response.status_code}"
    if error or description:
        return f"{message}: {error} {description}".strip()
    return message
