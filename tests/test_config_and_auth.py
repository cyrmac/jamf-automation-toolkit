"""Configuration, Keychain, and token handling."""

from __future__ import annotations

import httpx
import pytest
import respx

from jamfkit.auth import TokenProvider
from jamfkit.client import JamfClient
from jamfkit.config import JamfConfig
from jamfkit.exceptions import JamfAuthError, JamfConfigError


def _config(**overrides: object) -> JamfConfig:
    data: dict[str, object] = {
        "url": "https://jamf.example.test",
        "client_id": "client-id",
        "client_secret": "client-secret",
        "requests_per_second": 0,
        "jitter_seconds": 0,
        "backoff_seconds": 0,
        "token_skew_seconds": 60,
    }
    data.update(overrides)
    return JamfConfig(**data)  # type: ignore[arg-type]


class Clock:
    def __init__(self) -> None:
        self.value = 1_700_000_000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.value += seconds


def test_config_rejects_http_and_embedded_credentials() -> None:
    with pytest.raises(JamfConfigError):
        JamfConfig(url="http://jamf.example.test", client_id="a", client_secret="b")
    with pytest.raises(JamfConfigError):
        JamfConfig(
            url="https://user:secret@jamf.example.test",
            client_id="a",
            client_secret="b",
        )


def test_config_requires_oauth_secret_and_hides_it() -> None:
    with pytest.raises(JamfConfigError):
        JamfConfig(url="https://jamf.example.test", client_id="only-id")
    config = _config()
    text = repr(config)
    assert "client-secret" not in text
    assert "client_secret='***'" in text


def test_from_env_reads_keychain_when_secret_is_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command: list[str], check: bool, capture_output: bool, text: bool) -> object:
        assert command == [
            "security",
            "find-generic-password",
            "-a",
            "example-user",
            "-s",
            "jamfkit-client-secret",
            "-w",
        ]

        class Result:
            returncode = 0
            stdout = "from-keychain\n"
            stderr = ""

        return Result()

    monkeypatch.setattr("jamfkit.keychain.subprocess.run", fake_run)
    config = JamfConfig.from_env(
        {
            "JAMF_URL": "https://jamf.example.test",
            "JAMF_CLIENT_ID": "client-id",
            "JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE": "jamfkit-client-secret",
            "JAMF_CLIENT_SECRET_KEYCHAIN_ACCOUNT": "example-user",
        }
    )
    assert config.client_secret == "from-keychain"


def test_keychain_failure_does_not_echo_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command: list[str], check: bool, capture_output: bool, text: bool) -> object:
        class Result:
            returncode = 44
            stdout = "should-not-leak"
            stderr = "item not found"

        return Result()

    monkeypatch.setattr("jamfkit.keychain.subprocess.run", fake_run)
    with pytest.raises(JamfConfigError) as caught:
        JamfConfig.from_env(
            {
                "JAMF_URL": "https://jamf.example.test",
                "JAMF_CLIENT_ID": "client-id",
                "JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE": "missing",
            }
        )
    assert "should-not-leak" not in str(caught.value)
    assert "item not found" in str(caught.value)


def test_keychain_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> object:
        raise FileNotFoundError("security")

    monkeypatch.setattr("jamfkit.keychain.subprocess.run", fake_run)
    with pytest.raises(JamfConfigError, match="macOS"):
        JamfConfig.from_env(
            {
                "JAMF_URL": "https://jamf.example.test",
                "JAMF_CLIENT_ID": "client-id",
                "JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE": "jamfkit-client-secret",
            }
        )


def test_from_env_rejects_bad_numbers() -> None:
    with pytest.raises(JamfConfigError, match="JAMF_PAGE_SIZE"):
        JamfConfig.from_env(
            {
                "JAMF_URL": "https://jamf.example.test",
                "JAMF_CLIENT_ID": "client-id",
                "JAMF_CLIENT_SECRET": "client-secret",
                "JAMF_PAGE_SIZE": "many",
            }
        )


@respx.mock
def test_oauth_caches_token_and_refreshes_when_it_expires() -> None:
    clock = Clock()
    token_route = respx.post("https://jamf.example.test/api/oauth/token").mock(
        side_effect=[
            httpx.Response(
                200, json={"access_token": "token-a", "expires_in": 100, "token_type": "Bearer"}
            ),
            httpx.Response(
                200, json={"access_token": "token-b", "expires_in": 100, "token_type": "Bearer"}
            ),
        ]
    )
    respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        return_value=httpx.Response(200, json={"version": "11.20.0"})
    )
    config = _config(token_skew_seconds=60)
    with httpx.Client(base_url=config.url) as http:
        client = JamfClient(config, transport=http, sleeper=clock.sleep, now=clock)
        assert client.get_json("/api/v1/jamf-pro-version")["version"] == "11.20.0"
        assert client.get_json("/api/v1/jamf-pro-version")["version"] == "11.20.0"
        assert token_route.call_count == 1
        clock.value += 50
        client.get_json("/api/v1/jamf-pro-version")
        assert token_route.call_count == 2
    form = token_route.calls[0].request.content.decode()
    assert "grant_type=client_credentials" in form
    assert "client_id=client-id" in form
    assert "client_secret=client-secret" in form


@respx.mock
def test_oauth_scope_and_rejected_credentials() -> None:
    route = respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(
            401, json={"error": "invalid_client", "error_description": "rejected"}
        )
    )
    config = _config(oauth_scope="read")
    with httpx.Client(base_url=config.url) as http:
        provider = TokenProvider(http, config, now=Clock(), sleep=lambda _seconds: None)
        with pytest.raises(JamfAuthError, match="invalid_client") as caught:
            provider.current()
    assert "client-secret" not in str(caught.value)
    assert "scope=read" in route.calls[0].request.content.decode()


@respx.mock
def test_oauth_token_missing_fields() -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"token_type": "Bearer"})
    )
    config = _config()
    with httpx.Client(base_url=config.url) as http:
        provider = TokenProvider(http, config, now=Clock(), sleep=lambda _seconds: None)
        with pytest.raises(JamfAuthError, match="access_token"):
            provider.current()


@respx.mock
def test_basic_auth_keep_alive_after_401() -> None:
    token_route = respx.post("https://jamf.example.test/api/v1/auth/token").mock(
        return_value=httpx.Response(
            200, json={"token": "basic-token", "expires": "2099-01-01T00:00:00Z"}
        )
    )
    alive = respx.post("https://jamf.example.test/api/v1/auth/keep-alive").mock(
        return_value=httpx.Response(
            200, json={"token": "kept-alive", "expires": "2099-01-02T00:00:00Z"}
        )
    )
    api = respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        side_effect=[
            httpx.Response(401),
            httpx.Response(200, json={"version": "11.9.0"}),
        ]
    )
    config = JamfConfig(
        url="https://jamf.example.test",
        username="api-user",
        password="api-password",
        requests_per_second=0,
        jitter_seconds=0,
        backoff_seconds=0,
    )
    with httpx.Client(base_url=config.url) as http:
        client = JamfClient(config, transport=http, sleeper=lambda _seconds: None, now=Clock())
        assert client.get_json("/api/v1/jamf-pro-version")["version"] == "11.9.0"
    assert token_route.call_count == 1
    assert alive.call_count == 1
    assert api.calls[1].request.headers["Authorization"] == "Bearer kept-alive"
    encoded = token_route.calls[0].request.headers["Authorization"]
    assert encoded.startswith("Basic ")


@respx.mock
def test_keep_alive_falls_back_to_a_new_basic_token() -> None:
    token_route = respx.post("https://jamf.example.test/api/v1/auth/token").mock(
        side_effect=[
            httpx.Response(200, json={"token": "basic-token"}),
            httpx.Response(200, json={"token": "fresh-token"}),
        ]
    )
    respx.post("https://jamf.example.test/api/v1/auth/keep-alive").mock(
        return_value=httpx.Response(401)
    )
    respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        side_effect=[httpx.Response(401), httpx.Response(200, json={"version": "11.9.0"})]
    )
    config = JamfConfig(
        url="https://jamf.example.test",
        username="api-user",
        password="api-password",
        requests_per_second=0,
        jitter_seconds=0,
        backoff_seconds=0,
    )
    with httpx.Client(base_url=config.url) as http:
        client = JamfClient(config, transport=http, sleeper=lambda _seconds: None, now=Clock())
        assert client.token_ttl_seconds() > 0
        client.get_json("/api/v1/jamf-pro-version")
    assert token_route.call_count == 2
