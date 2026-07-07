"""Unit tests for the Guesty 429 negative-cache (rate_limited_until).

Mirrors the fixtures in test_guesty.py: a FakeClient/FakeResponse pair
standing in for httpx, and the `tmp_cache_dir` fixture from conftest.py
that isolates SCMAINE_TOKENS_CACHE_DIR per test. No network is ever touched.
"""

import pathlib
import time

import pytest

from scmaine_tokens._cache import FileCache
from scmaine_tokens.errors import RateLimitedError
from scmaine_tokens.guesty import (
    _RATE_LIMIT_COOLDOWN_S,
    _REFRESH_BUFFER_S,
    get_guesty_token,
)


# ---------------------------------------------------------------------------
# Fake httpx plumbing (same shape as test_guesty.py, plus headers support)
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status_code: int, body: dict, headers: dict = None) -> None:
        self.status_code = status_code
        self._body = body
        self.text = str(body)
        self.headers = headers or {}

    def json(self) -> dict:
        return self._body


class FakeClient:
    """Context-manager-compatible fake httpx.Client."""

    def __init__(self, response: FakeResponse) -> None:
        self._response = response
        self.call_count = 0
        self.last_kwargs = {}

    def post(self, url: str, **kwargs):
        self.call_count += 1
        self.last_kwargs = kwargs
        return self._response

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def make_factory(status_code: int, body: dict, headers: dict = None):
    client = FakeClient(FakeResponse(status_code, body, headers))
    return (lambda: client), client


def rate_limited_factory(headers: dict = None):
    return make_factory(429, {"error": "rate_limited"}, headers)


def ok_factory(access_token: str = "tok_abc", expires_in: int = 86400):
    return make_factory(200, {"access_token": access_token, "expires_in": expires_in})


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestNegativeCachePersistence:
    def test_429_on_mint_persists_rate_limited_until(self, tmp_cache_dir):
        """A 429 on mint writes rate_limited_until into the cache file."""
        cache_path = tmp_cache_dir / "guesty.json"
        factory, client = rate_limited_factory()
        now = time.time()

        with pytest.raises(RateLimitedError):
            get_guesty_token(
                client_id="cid",
                client_secret="csec",
                cache_path=cache_path,
                now=now,
                http_client_factory=factory,
            )

        written = FileCache(cache_path).read()
        assert written is not None
        assert "rate_limited_until" in written
        assert written["rate_limited_until"] == pytest.approx(now + _RATE_LIMIT_COOLDOWN_S, abs=1)
        assert written["last_429_at"] == pytest.approx(now, abs=1)

    def test_negative_cache_preserves_existing_token_fields(self, tmp_cache_dir):
        """A 429 while a (stale) cached token exists must not clobber it."""
        cache_path = tmp_cache_dir / "guesty.json"
        now = time.time()

        fc = FileCache(cache_path)
        with fc.lock():
            fc.write({
                "access_token": "tok_stale",
                "expires_at": now - 100,  # expired -> forces a mint attempt
                "fetched_at": now - 90000,
                "client_id": "cid",
            })

        factory, client = rate_limited_factory()
        with pytest.raises(RateLimitedError):
            get_guesty_token(
                client_id="cid",
                client_secret="csec",
                cache_path=cache_path,
                now=now,
                http_client_factory=factory,
            )

        written = FileCache(cache_path).read()
        assert written["access_token"] == "tok_stale"
        assert written["expires_at"] == now - 100
        assert written["client_id"] == "cid"
        assert "rate_limited_until" in written


class TestNegativeCacheShortCircuit:
    def test_second_call_within_cooldown_raises_without_http(self, tmp_cache_dir):
        """A call within the cooldown window raises RateLimitedError and never
        touches the mocked http factory a second time."""
        cache_path = tmp_cache_dir / "guesty.json"
        now = time.time()

        factory, client = rate_limited_factory()
        with pytest.raises(RateLimitedError):
            get_guesty_token(
                client_id="cid",
                client_secret="csec",
                cache_path=cache_path,
                now=now,
                http_client_factory=factory,
            )
        assert client.call_count == 1

        # Second call, still within the cooldown window.
        with pytest.raises(RateLimitedError):
            get_guesty_token(
                client_id="cid",
                client_secret="csec",
                cache_path=cache_path,
                now=now + 10,
                http_client_factory=factory,
            )
        # No additional HTTP call was made.
        assert client.call_count == 1

    def test_rate_limited_error_message_includes_remaining_seconds(self, tmp_cache_dir):
        cache_path = tmp_cache_dir / "guesty.json"
        now = time.time()
        factory, client = rate_limited_factory()

        with pytest.raises(RateLimitedError):
            get_guesty_token(
                client_id="cid", client_secret="csec",
                cache_path=cache_path, now=now, http_client_factory=factory,
            )

        with pytest.raises(RateLimitedError, match=r"\d+"):
            get_guesty_token(
                client_id="cid", client_secret="csec",
                cache_path=cache_path, now=now + 10, http_client_factory=factory,
            )


class TestNegativeCacheExpiry:
    def test_call_after_cooldown_attempts_fetch_again(self, tmp_cache_dir):
        """Once rate_limited_until has passed, the next call mints again."""
        cache_path = tmp_cache_dir / "guesty.json"
        now = time.time()

        # Seed a cache with an already-expired cooldown.
        fc = FileCache(cache_path)
        with fc.lock():
            fc.write({
                "rate_limited_until": now - 5,
                "last_429_at": now - _RATE_LIMIT_COOLDOWN_S - 5,
            })

        factory, client = ok_factory("tok_after_cooldown")
        result = get_guesty_token(
            client_id="cid",
            client_secret="csec",
            cache_path=cache_path,
            now=now,
            http_client_factory=factory,
        )
        assert result == "tok_after_cooldown"
        assert client.call_count == 1


class TestFreshTokenIgnoresNegativeCache:
    def test_fresh_cached_token_returned_even_with_stale_rate_limited_until(self, tmp_cache_dir):
        """A still-fresh access_token short-circuits before the negative-cache
        check is ever consulted; rate_limited_until (even if present and in
        the future) is irrelevant and left untouched."""
        cache_path = tmp_cache_dir / "guesty.json"
        now = time.time()

        fc = FileCache(cache_path)
        with fc.lock():
            fc.write({
                "access_token": "tok_fresh",
                "expires_at": now + 7200,
                "fetched_at": now,
                "client_id": "cid",
                "rate_limited_until": now + 999999,  # would block a mint, but unreachable
            })

        factory, client = ok_factory("should_not_be_used")
        result = get_guesty_token(
            client_id="cid",
            client_secret="csec",
            cache_path=cache_path,
            now=now,
            http_client_factory=factory,
        )
        assert result == "tok_fresh"
        assert client.call_count == 0

        written = FileCache(cache_path).read()
        assert written["rate_limited_until"] == now + 999999  # untouched


class TestRetryAfterHeader:
    def test_retry_after_header_sets_cooldown(self, tmp_cache_dir):
        """A Retry-After header on the 429 response sets a custom cooldown
        instead of the default _RATE_LIMIT_COOLDOWN_S."""
        cache_path = tmp_cache_dir / "guesty.json"
        now = time.time()
        custom_cooldown = 120
        factory, client = rate_limited_factory(headers={"Retry-After": str(custom_cooldown)})

        with pytest.raises(RateLimitedError):
            get_guesty_token(
                client_id="cid",
                client_secret="csec",
                cache_path=cache_path,
                now=now,
                http_client_factory=factory,
            )

        written = FileCache(cache_path).read()
        assert written["rate_limited_until"] == pytest.approx(now + custom_cooldown, abs=1)

        # Confirm it actually governs the short-circuit: a call just past the
        # custom cooldown (but still well within the default 3600s) mints again.
        factory2, client2 = ok_factory("tok_after_custom_cooldown")
        result = get_guesty_token(
            client_id="cid",
            client_secret="csec",
            cache_path=cache_path,
            now=now + custom_cooldown + 1,
            http_client_factory=factory2,
        )
        assert result == "tok_after_custom_cooldown"
        assert client2.call_count == 1
