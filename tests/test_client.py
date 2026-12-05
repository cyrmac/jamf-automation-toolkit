"""Retries, rate limiting, and pagination."""

from __future__ import annotations

import httpx
import pytest
import respx

from jamfkit.client import JamfClient
from jamfkit.config import JamfConfig
from jamfkit.exceptions import JamfAPIError, JamfError


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _client(http: httpx.Client, clock: Clock | None = None, **overrides: object) -> JamfClient:
    data: dict[str, object] = {
        "url": "https://jamf.example.test",
        "client_id": "client-id",
        "client_secret": "client-secret",
        "requests_per_second": 0,
        "jitter_seconds": 0,
        "backoff_seconds": 0.5,
        "max_retries": 4,
        "token_skew_seconds": 0,
    }
    data.update(overrides)
    config = JamfConfig(**data)  # type: ignore[arg-type]
    sleeper = clock.sleep if clock else (lambda _seconds: None)
    kwargs = {"transport": http, "sleeper": sleeper, "now": lambda: 1_700_000_000.0}
    if clock is not None:
        kwargs["clock"] = clock.clock
    return JamfClient(config, **kwargs)  # type: ignore[arg-type]


def _token() -> None:
    respx.post("https://jamf.example.test/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "token-a", "expires_in": 1200})
    )


@respx.mock
def test_retries_503_then_honors_retry_after() -> None:
    _token()
    clock = Clock()
    route = respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        side_effect=[
            httpx.Response(503, text="busy"),
            httpx.Response(429, headers={"Retry-After": "3"}),
            httpx.Response(200, json={"version": "11.21.0"}),
        ]
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http, clock)
        assert client.get_json("/api/v1/jamf-pro-version")["version"] == "11.21.0"
    assert route.call_count == 3
    assert clock.slept == [0.5, 3.0]


@respx.mock
def test_get_stops_after_max_retries_and_post_does_not_retry_500() -> None:
    _token()
    get_route = respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        return_value=httpx.Response(500, text="nope")
    )
    post_route = respx.post("https://jamf.example.test/api/v2/mdm/commands").mock(
        return_value=httpx.Response(500, text="nope")
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http, max_retries=2)
        with pytest.raises(JamfAPIError) as caught:
            client.get_json("/api/v1/jamf-pro-version")
        assert caught.value.status == 500
        with pytest.raises(JamfAPIError):
            client.post_json("/api/v2/mdm/commands", {"commandData": {}})
    assert get_route.call_count == 3
    assert post_route.call_count == 1


@respx.mock
def test_post_retries_429() -> None:
    _token()
    route = respx.post("https://jamf.example.test/api/v2/mdm/commands").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "1"}),
            httpx.Response(201, json={"id": "1"}),
        ]
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http)
        assert client.post_json("/api/v2/mdm/commands", {"ok": True}) == {"id": "1"}
    assert route.call_count == 2


@respx.mock
def test_rate_limiter_spaces_calls() -> None:
    _token()
    respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        return_value=httpx.Response(200, json={"version": "11.0.0"})
    )
    clock = Clock()
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http, clock, requests_per_second=2, backoff_seconds=0)
        client.get_json("/api/v1/jamf-pro-version")
        client.get_json("/api/v1/jamf-pro-version")
    assert clock.slept == [0.5]


@respx.mock
def test_pagination_follows_total_count_and_stops_on_a_repeated_page() -> None:
    _token()

    def pages(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params.get("page", "0"))
        if page == 0:
            return httpx.Response(200, json={"totalCount": 2, "results": [{"id": "1"}]})
        if page == 1:
            return httpx.Response(200, json={"totalCount": 2, "results": [{"id": "2"}]})
        return httpx.Response(200, json={"totalCount": 2, "results": [{"id": "2"}]})

    route = respx.get("https://jamf.example.test/api/v3/computers-inventory").mock(
        side_effect=pages
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http, page_size=1)
        rows = list(client.paginate("/api/v3/computers-inventory", params=[("section", "GENERAL")]))
    assert [row["id"] for row in rows] == ["1", "2"]
    assert route.call_count == 2
    assert route.calls[0].request.url.params.get("page-size") == "1"


@respx.mock
def test_pagination_accepts_a_bare_list_and_rejects_garbage() -> None:
    _token()
    respx.get("https://jamf.example.test/api/v1/device-enrollments").mock(
        return_value=httpx.Response(200, json=[{"id": "9", "name": "ABM"}])
    )
    respx.get("https://jamf.example.test/api/v1/broken").mock(
        return_value=httpx.Response(200, json="nope")
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http)
        assert list(client.paginate("/api/v1/device-enrollments")) == [{"id": "9", "name": "ABM"}]
        with pytest.raises(JamfError):
            list(client.paginate("/api/v1/broken"))


@respx.mock
def test_inventory_404_mentions_the_version_switch() -> None:
    _token()
    respx.get("https://jamf.example.test/api/v3/computers-inventory").mock(
        return_value=httpx.Response(404, text="missing")
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http)
        with pytest.raises(JamfAPIError, match="JAMF_INVENTORY_API") as caught:
            client.get_json("/api/v3/computers-inventory")
    assert caught.value.status == 404


@respx.mock
def test_network_error_on_get_is_retried() -> None:
    _token()
    route = respx.get("https://jamf.example.test/api/v1/jamf-pro-version").mock(
        side_effect=[
            httpx.ConnectError("down"),
            httpx.Response(200, json={"version": "11.1.0"}),
        ]
    )
    with httpx.Client(base_url="https://jamf.example.test") as http:
        client = _client(http, max_retries=2, backoff_seconds=0)
        assert client.get_json("/api/v1/jamf-pro-version")["version"] == "11.1.0"
    assert route.call_count == 2
