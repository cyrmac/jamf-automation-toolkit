"""HTTP client for the Jamf Pro API and the Classic API.

Both APIs accept the same bearer token. Pagination follows the Pro API
``page`` / ``page-size`` / ``totalCount`` contract. GET requests retry on
429 and 5xx. POST and PUT retry only on 429 and 503 so a command Jamf may
already have queued is not sent twice after an ambiguous 500.
"""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

import httpx

from jamfkit.auth import USER_AGENT, TokenProvider
from jamfkit.config import JamfConfig
from jamfkit.exceptions import JamfAPIError, JamfError, safe_detail
from jamfkit.ratelimit import RateLimiter

logger = logging.getLogger(__name__)

Query = Sequence[tuple[str, str | int]]
_PAGE_GUARD = 100_000


class JamfClient:
    """Authenticated Jamf Pro client."""

    def __init__(
        self,
        config: JamfConfig,
        *,
        transport: httpx.Client | None = None,
        sleeper: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
        now: Callable[[], float] | None = None,
        rng: random.Random | None = None,
    ):
        self.config = config
        self._owns_client = transport is None
        self._http = transport or httpx.Client(
            base_url=config.url,
            timeout=config.timeout_seconds,
        )
        self._sleep = sleeper or time.sleep
        self._rng = rng or random.Random()
        self._tokens = TokenProvider(self._http, config, now=now, sleep=self._sleep)
        self._limiter = RateLimiter(
            config.requests_per_second,
            clock=clock,
            sleep=self._sleep,
        )

    def close(self) -> None:
        if self._owns_client:
            self._http.close()
            self._owns_client = False

    def __enter__(self) -> JamfClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"JamfClient({self.config!r})"

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Query | None = None,
        json_body: Any = None,
    ) -> httpx.Response:
        method = method.upper()
        auth_retried = False
        force_token = False
        attempt = 0
        while True:
            self._limiter.wait()
            token = self._tokens.current(force=force_token)
            force_token = False
            headers = {
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
                "User-Agent": USER_AGENT,
            }
            if json_body is not None:
                headers["Content-Type"] = "application/json"
            try:
                response = self._http.request(
                    method,
                    path,
                    params=list(params) if params is not None else None,
                    json=json_body,
                    headers=headers,
                )
            except httpx.TransportError as exc:
                if method not in {"GET", "HEAD"} or attempt >= self.config.max_retries:
                    raise JamfError(f"network error calling {path}") from exc
                logger.warning("retrying %s %s after a network error", method, path)
                self._backoff(attempt, None)
                attempt += 1
                continue

            if response.status_code == 401 and not auth_retried:
                logger.info("refreshing token after HTTP 401 on %s", path)
                auth_retried = True
                force_token = True
                continue

            if response.status_code in _retryable(method) and attempt < self.config.max_retries:
                logger.warning(
                    "retrying %s %s after HTTP %s (attempt %s)",
                    method,
                    path,
                    response.status_code,
                    attempt + 1,
                )
                self._backoff(attempt, response)
                attempt += 1
                continue

            if response.status_code >= 400:
                raise self._error(response, path)
            return response

    def token_ttl_seconds(self) -> int:
        """Fetch a token if needed and report how long the cache will keep it.

        The token itself is not returned.
        """
        self._tokens.current()
        remaining = self._tokens._expires_at - self._tokens._now()
        return max(0, int(remaining))

    def get_json(self, path: str, params: Query | None = None) -> Any:
        response = self.request("GET", path, params=params)
        return _decode(response)

    def post_json(self, path: str, body: Any) -> Any:
        response = self.request("POST", path, json_body=body)
        return _decode(response)

    def put_json(self, path: str, body: Any) -> Any:
        response = self.request("PUT", path, json_body=body)
        return _decode(response)

    def paginate(
        self, path: str, params: Query | None = None, page_size: int | None = None
    ) -> Iterator[dict]:
        """Yield every object from a Pro API collection.

        A bare JSON list is yielded once, for the few endpoints that are not
        paginated. Page loops stop on ``totalCount``, a short page, or a
        repeated first id (a server that ignored ``page``).
        """
        size = page_size or self.config.page_size
        if not 1 <= size <= 2000:
            raise JamfError("page size must be between 1 and 2000")
        page = 0
        seen = 0
        last_first_id: object = None
        while page < _PAGE_GUARD:
            query = list(params or [])
            query.append(("page", page))
            query.append(("page-size", size))
            payload = self.get_json(path, params=query)
            if isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict):
                        yield item
                return
            if not isinstance(payload, dict):
                raise JamfError(f"{path} did not return a JSON object")
            results = payload.get("results", [])
            if not isinstance(results, list):
                raise JamfError(f"{path} did not return a results array")
            if not results:
                return
            first_id = results[0].get("id") if isinstance(results[0], dict) else None
            if first_id is not None and first_id == last_first_id:
                logger.warning("stopping pagination on %s; page parameter was ignored", path)
                return
            last_first_id = first_id
            for item in results:
                if isinstance(item, dict):
                    yield item
                    seen += 1
            total = payload.get("totalCount")
            if isinstance(total, int) and seen >= total:
                return
            if len(results) < size:
                return
            page += 1
        raise JamfError(f"pagination on {path} did not terminate")

    def _backoff(self, attempt: int, response: httpx.Response | None) -> None:
        delay = self.config.backoff_seconds * (2**attempt)
        if response is not None and response.status_code == 429:
            parsed = _retry_after_seconds(response.headers.get("Retry-After"))
            if parsed is not None:
                delay = parsed
        if self.config.jitter_seconds:
            delay += self._rng.uniform(0, self.config.jitter_seconds)
        delay = min(delay, self.config.max_backoff_seconds)
        if delay > 0:
            self._sleep(delay)

    def _error(self, response: httpx.Response, path: str) -> JamfAPIError:
        detail = safe_detail(response.text)
        if response.status_code == 404 and "computers-inventory" in path:
            detail = (
                f"{detail} (this Jamf version may need JAMF_INVENTORY_API=v1, v3, or v4)"
            ).strip()
        return JamfAPIError(response.status_code, path, detail)


def _retryable(method: str) -> set[int]:
    if method in {"GET", "HEAD"}:
        return {429, 500, 502, 503, 504}
    return {429, 503}


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    text = value.strip()
    if text.isdigit():
        return float(text)
    return None


def _decode(response: httpx.Response) -> Any:
    if response.status_code == 204 or not response.content:
        return None
    try:
        return response.json()
    except ValueError as exc:
        raise JamfError("Jamf response was not JSON") from exc
