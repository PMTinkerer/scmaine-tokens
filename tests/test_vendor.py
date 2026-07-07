"""Unit tests for remote (vendor) mode — guesty.py / breezeway.py / _vendor.py.

Every test that does NOT set the vendor env exercises the unchanged 0.1.0 direct
path; the rest exercise the vendor path with a fake httpx client. No network.
"""

import json
import threading
import time

import httpx
import pytest

from scmaine_tokens import breezeway, guesty
from scmaine_tokens.breezeway import get_breezeway_token
from scmaine_tokens.errors import ConfigurationError, RateLimitedError, TokenFetchError
from scmaine_tokens.guesty import get_guesty_token
from scmaine_tokens._cache import FileCache
from scmaine_tokens._vendor import fallback_enabled, vendor_config


# --- fake httpx plumbing (supports BOTH .get (vendor) and .post (direct)) -----

class FakeResp:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body
        self.text = json.dumps(body) if isinstance(body, (dict, list)) else str(body)

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeClient:
    def __init__(self, get_resp=None, post_resp=None, get_exc=None):
        self.get_resp = get_resp
        self.post_resp = post_resp
        self.get_exc = get_exc
        self.get_calls = []
        self.post_calls = []

    def get(self, url, **kw):
        self.get_calls.append((url, kw))
        if self.get_exc is not None:
            raise self.get_exc
        return self.get_resp

    def post(self, url, **kw):
        self.post_calls.append((url, kw))
        return self.post_resp

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def vendor_get(access_token="vend_tok", expires_at=None, status=200, body=None):
    """Factory returning a FakeClient whose GET yields a vendor token response."""
    if body is None:
        body = {"access_token": access_token, "expires_at": expires_at, "source": "guesty"}
    client = FakeClient(get_resp=FakeResp(status, body))
    return (lambda: client), client


@pytest.fixture
def vendor_env(monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.secret123")
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_FALLBACK", raising=False)
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_TIMEOUT", raising=False)


# --- (1) compat guard: no vendor env => direct mint unchanged -----------------

def test_no_vendor_env_uses_direct_mint(tmp_cache_dir, monkeypatch):
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_URL", raising=False)
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_KEY", raising=False)
    assert vendor_config() is None
    client = FakeClient(post_resp=FakeResp(200, {"access_token": "direct_tok", "expires_in": 3600}))
    out = get_guesty_token(client_id="cid", client_secret="csec",
                           cache_path=tmp_cache_dir / "guesty.json", now=time.time(),
                           http_client_factory=lambda: client)
    assert out == "direct_tok"
    assert len(client.post_calls) == 1 and client.get_calls == []


# --- (2) vendor env => vendor GET, no upstream Guesty POST --------------------

def test_vendor_mode_fetches_from_vendor(tmp_cache_dir, vendor_env):
    now = time.time()
    factory, client = vendor_get("vend_tok", expires_at=now + 86400)
    out = get_guesty_token(client_id="cid", client_secret="csec",
                           cache_path=tmp_cache_dir / "guesty.json", now=now,
                           http_client_factory=factory)
    assert out == "vend_tok"
    assert len(client.get_calls) == 1
    url, kw = client.get_calls[0]
    assert url == "https://vendor.example/token/guesty"
    assert kw["headers"]["Authorization"] == "Bearer tokid_x.secret123"
    assert client.post_calls == []  # never minted upstream


# --- (3) vendor cache hit => 0 HTTP -------------------------------------------

def test_vendor_cache_hit_no_http(tmp_cache_dir, vendor_env):
    now = time.time()
    cache_path = tmp_cache_dir / "guesty.json"
    fc = FileCache(cache_path)
    with fc.lock():
        fc.write({"access_token": "cached_vend", "expires_at": now + 7200,
                  "fetched_at": now, "source": "guesty", "origin": "vendor"})
    factory, client = vendor_get("should_not_be_used", expires_at=now + 86400)
    out = get_guesty_token(client_id="cid", client_secret="csec",
                           cache_path=cache_path, now=now, http_client_factory=factory)
    assert out == "cached_vend"
    assert client.get_calls == [] and client.post_calls == []


# --- (4) within the 30-min buffer => re-fetch from vendor ----------------------

def test_vendor_within_buffer_refetches(tmp_cache_dir, vendor_env):
    now = time.time()
    cache_path = tmp_cache_dir / "guesty.json"
    fc = FileCache(cache_path)
    with fc.lock():
        fc.write({"access_token": "stale_vend", "expires_at": now + 600,  # 10 min < 30 min buffer
                  "fetched_at": now - 3600, "source": "guesty", "origin": "vendor"})
    factory, client = vendor_get("fresh_vend", expires_at=now + 86400)
    out = get_guesty_token(client_id="cid", client_secret="csec",
                           cache_path=cache_path, now=now, http_client_factory=factory)
    assert out == "fresh_vend"
    assert len(client.get_calls) == 1


# --- (5) activation is KEY-driven: URL alone stays direct; KEY alone activates
#         vendor mode at the default URL. See tests/test_vendor_default_url.py
#         for the dedicated default-URL coverage this split introduced.

def test_only_url_set_stays_direct(tmp_cache_dir, monkeypatch):
    """URL with no KEY no longer half-configures — it's simply ignored and the
    broker stays in direct mode (KEY alone drives vendor activation)."""
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_KEY", raising=False)
    assert vendor_config() is None
    client = FakeClient(post_resp=FakeResp(200, {"access_token": "direct_tok", "expires_in": 3600}))
    out = get_guesty_token(client_id="cid", client_secret="csec",
                           cache_path=tmp_cache_dir / "guesty.json", now=time.time(),
                           http_client_factory=lambda: client)
    assert out == "direct_tok"
    assert client.get_calls == [] and len(client.post_calls) == 1


def test_only_key_set_activates_vendor_at_default_url(tmp_cache_dir, monkeypatch):
    """KEY alone is now sufficient to activate vendor mode, routed to the
    hardcoded production default URL — no ConfigurationError."""
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_URL", raising=False)
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.secret")
    now = time.time()
    factory, client = vendor_get("vend_tok", expires_at=now + 86400)
    out = get_guesty_token(client_id="cid", client_secret="csec",
                           cache_path=tmp_cache_dir / "guesty.json", now=now,
                           http_client_factory=factory)
    assert out == "vend_tok"
    assert len(client.get_calls) == 1 and client.post_calls == []


# --- (6) vendor 5xx + fallback ON + creds present => direct mint, warns --------

def test_vendor_failure_falls_back_to_direct(tmp_cache_dir, vendor_env, caplog):
    now = time.time()
    client = FakeClient(get_resp=FakeResp(500, {"error": "boom"}),
                        post_resp=FakeResp(200, {"access_token": "direct_after_fail", "expires_in": 3600}))
    with caplog.at_level("WARNING"):
        out = get_guesty_token(client_id="cid", client_secret="csec",
                               cache_path=tmp_cache_dir / "guesty.json", now=now,
                               http_client_factory=lambda: client)
    assert out == "direct_after_fail"
    assert len(client.get_calls) == 1 and len(client.post_calls) == 1
    assert "falling back" in caplog.text.lower()


# --- (7) vendor unreachable + fallback OFF => propagate, NO direct mint --------

def test_vendor_failure_fallback_off_propagates(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")
    assert fallback_enabled() is False
    client = FakeClient(get_exc=httpx.ConnectError("no route"),
                        post_resp=FakeResp(200, {"access_token": "should_not", "expires_in": 3600}))
    with pytest.raises(TokenFetchError):
        get_guesty_token(client_id="cid", client_secret="csec",
                         cache_path=tmp_cache_dir / "guesty.json", now=time.time(),
                         http_client_factory=lambda: client)
    assert client.post_calls == []  # never fell back to a direct mint


# --- (8) vendor 429 => RateLimitedError ---------------------------------------

def test_vendor_429_rate_limited(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")  # don't mask with a fallback
    factory, _ = vendor_get(status=429, body={"error": "rate_limited"})
    with pytest.raises(RateLimitedError):
        get_guesty_token(client_id="cid", client_secret="csec",
                         cache_path=tmp_cache_dir / "guesty.json", http_client_factory=factory)


# --- (9) redaction: vendor 500 body with a secret never reaches the message ----

def test_vendor_error_redacts_body(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")
    secret = "SUPERSECRET_CLIENT_VALUE"
    factory, _ = vendor_get(status=500, body={"leak": secret})
    with pytest.raises(TokenFetchError) as ei:
        get_guesty_token(client_id="cid", client_secret="csec",
                         cache_path=tmp_cache_dir / "guesty.json", http_client_factory=factory)
    msg = str(ei.value)
    assert "status=500" in msg
    assert secret not in msg


# --- (10) concurrency: two threads remote-mode => one vendor GET --------------

def test_vendor_concurrency_single_get(tmp_cache_dir, vendor_env):
    cache_path = tmp_cache_dir / "guesty.json"
    shared = FakeClient(get_resp=FakeResp(200, {"access_token": "shared_vend",
                                                "expires_at": time.time() + 86400, "source": "guesty"}))
    errors = []
    barrier = threading.Barrier(2)

    def run():
        try:
            barrier.wait()
            get_guesty_token(client_id="cid", client_secret="csec",
                             cache_path=cache_path, http_client_factory=lambda: shared)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    t1, t2 = threading.Thread(target=run), threading.Thread(target=run)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert errors == []
    assert len(shared.get_calls) == 1  # flock serialized; second saw the cache


# --- (11) breezeway parallels --------------------------------------------------

def test_breezeway_vendor_mode_fetches(tmp_cache_dir, vendor_env):
    now = time.time()
    client = FakeClient(get_resp=FakeResp(200, {"access_token": "bz_vend", "expires_at": now + 86400,
                                                "source": "breezeway"}))
    out = get_breezeway_token(client_id="cid", client_secret="csec",
                              cache_path=tmp_cache_dir / "breezeway.json", now=now,
                              http_client_factory=lambda: client)
    assert out == "bz_vend"
    url, kw = client.get_calls[0]
    assert url == "https://vendor.example/token/breezeway"
    assert kw["headers"]["Authorization"] == "Bearer tokid_x.secret123"


def test_breezeway_vendor_cache_hit_no_http(tmp_cache_dir, vendor_env):
    now = time.time()
    cache_path = tmp_cache_dir / "breezeway.json"
    fc = FileCache(cache_path)
    with fc.lock():
        fc.write({"access_token": "bz_cached", "expires_at": now + 7200,
                  "fetched_at": now, "source": "breezeway", "origin": "vendor"})
    client = FakeClient(get_resp=FakeResp(200, {"access_token": "x", "expires_at": now + 86400}))
    out = get_breezeway_token(client_id="cid", client_secret="csec",
                              cache_path=cache_path, now=now, http_client_factory=lambda: client)
    assert out == "bz_cached"
    assert client.get_calls == []


def test_breezeway_vendor_failure_falls_back_to_full_auth(tmp_cache_dir, vendor_env, caplog):
    """Vendor 500 + fallback on => direct Breezeway client_credentials auth.
    The vendor-origin cache has no refresh_token; the fallback must still work."""
    now = time.time()
    client = FakeClient(
        get_resp=FakeResp(500, {"error": "boom"}),
        post_resp=FakeResp(200, {"access_token": "bz_direct", "refresh_token": "bz_refresh",
                                 "expires_in": 86400, "refresh_expires_in": 2592000}),
    )
    with caplog.at_level("WARNING"):
        out = get_breezeway_token(client_id="cid", client_secret="csec",
                                  cache_path=tmp_cache_dir / "breezeway.json", now=now,
                                  http_client_factory=lambda: client)
    assert out == "bz_direct"
    assert len(client.get_calls) == 1 and len(client.post_calls) == 1
    assert "falling back" in caplog.text.lower()


# --- M2: the REAL backward-compat guard — assert WHAT the direct path does -----

def test_direct_guesty_post_shape_unchanged(tmp_cache_dir):
    """Pin the direct Guesty mint: URL, grant/scope/creds body, and cache schema.
    A refactor that changed the endpoint, dropped scope, or altered the cache
    record would fail here — making the 'byte-for-byte 0.1.0' claim executable."""
    client = FakeClient(post_resp=FakeResp(200, {"access_token": "dt", "expires_in": 3600}))
    now = time.time()
    get_guesty_token(client_id="cid", client_secret="sec",
                     cache_path=tmp_cache_dir / "guesty.json", now=now,
                     http_client_factory=lambda: client)
    url, kw = client.post_calls[0]
    assert url == guesty._TOKEN_URL
    data = kw["data"]
    assert data["grant_type"] == "client_credentials"
    assert data["scope"] == "open-api"
    assert data["client_id"] == "cid" and data["client_secret"] == "sec"
    written = FileCache(tmp_cache_dir / "guesty.json").read()
    assert set(written.keys()) == {"access_token", "expires_at", "fetched_at", "client_id"}


def test_direct_breezeway_post_shape_unchanged(tmp_cache_dir):
    client = FakeClient(post_resp=FakeResp(200, {"access_token": "ba", "refresh_token": "br",
                                                 "expires_in": 86400, "refresh_expires_in": 2592000}))
    now = time.time()
    get_breezeway_token(client_id="cid", client_secret="sec",
                        cache_path=tmp_cache_dir / "breezeway.json", now=now,
                        http_client_factory=lambda: client)
    url, kw = client.post_calls[0]
    assert url == breezeway._AUTH_URL
    assert kw["json"]["client_id"] == "cid" and kw["json"]["client_secret"] == "sec"
    written = FileCache(tmp_cache_dir / "breezeway.json").read()
    assert set(written.keys()) == {"access_token", "refresh_token", "access_expires_at",
                                   "refresh_expires_at", "fetched_at"}


# --- M4: vendor<->direct breezeway cache-schema boundary ----------------------

def test_breezeway_fallback_writes_direct_schema(tmp_cache_dir, vendor_env):
    """After a vendor->full-auth fallback, the cache must hold the DIRECT schema
    (access_expires_at/refresh_expires_at/refresh_token), not a stray vendor key."""
    now = time.time()
    cache_path = tmp_cache_dir / "breezeway.json"
    client = FakeClient(get_resp=FakeResp(500, {"e": 1}),
                        post_resp=FakeResp(200, {"access_token": "ba", "refresh_token": "br",
                                                 "expires_in": 86400, "refresh_expires_in": 2592000}))
    get_breezeway_token(client_id="cid", client_secret="sec", cache_path=cache_path, now=now,
                        http_client_factory=lambda: client)
    w = FileCache(cache_path).read()
    assert "access_expires_at" in w and "refresh_expires_at" in w and "refresh_token" in w
    assert "expires_at" not in w  # no stray vendor-schema key


def test_direct_breezeway_reads_leftover_vendor_cache_cleanly(tmp_cache_dir):
    """A leftover vendor-origin breezeway cache (expires_at, no refresh_token) must
    not crash the direct reader; it treats it as expired and full-auths cleanly."""
    now = time.time()
    cache_path = tmp_cache_dir / "breezeway.json"
    fc = FileCache(cache_path)
    with fc.lock():
        fc.write({"access_token": "old_vend", "expires_at": now + 7200, "fetched_at": now,
                  "source": "breezeway", "origin": "vendor"})
    client = FakeClient(post_resp=FakeResp(200, {"access_token": "fresh", "refresh_token": "r",
                                                 "expires_in": 86400, "refresh_expires_in": 2592000}))
    out = get_breezeway_token(client_id="cid", client_secret="sec", cache_path=cache_path, now=now,
                              http_client_factory=lambda: client)
    assert out == "fresh"


# --- security: https enforcement (M1) -----------------------------------------

def test_http_vendor_url_rejected(tmp_cache_dir, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "http://vendor.example/")
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    with pytest.raises(ConfigurationError, match="https"):
        get_guesty_token(client_id="c", client_secret="s",
                         cache_path=tmp_cache_dir / "guesty.json")


def test_http_localhost_vendor_allowed(tmp_cache_dir, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "http://localhost:8000")
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    now = time.time()
    factory, client = vendor_get("local_tok", expires_at=now + 86400)
    out = get_guesty_token(client_id="c", client_secret="s",
                           cache_path=tmp_cache_dir / "guesty.json", now=now,
                           http_client_factory=factory)
    assert out == "local_tok"
    assert client.get_calls[0][0] == "http://localhost:8000/token/guesty"


# --- correctness should-fixes -------------------------------------------------

def test_vendor_empty_access_token_rejected(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")
    factory, _ = vendor_get(status=200, body={"access_token": "", "expires_at": time.time() + 86400})
    with pytest.raises(TokenFetchError, match="empty"):
        get_guesty_token(client_id="c", client_secret="s",
                         cache_path=tmp_cache_dir / "guesty.json", http_client_factory=factory)


def test_vendor_timeout_invalid_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://v.example")
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    for bad in ("0", "-3", "inf", "nan", "abc"):
        monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_TIMEOUT", bad)
        _, _, t = vendor_config()
        assert t == 10.0


def test_vendor_expires_at_string_is_coerced(tmp_cache_dir, vendor_env):
    now = time.time()
    factory, client = vendor_get("st", expires_at=str(now + 86400))  # STRING expires_at
    out = get_guesty_token(client_id="c", client_secret="s",
                           cache_path=tmp_cache_dir / "guesty.json", now=now, http_client_factory=factory)
    assert out == "st"
    out2 = get_guesty_token(client_id="c", client_secret="s",
                            cache_path=tmp_cache_dir / "guesty.json", now=now + 1, http_client_factory=factory)
    assert out2 == "st" and len(client.get_calls) == 1  # second call is a cache hit


def test_breezeway_fallback_off_propagates(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")
    client = FakeClient(get_exc=httpx.ConnectError("x"),
                        post_resp=FakeResp(200, {"access_token": "no", "refresh_token": "r",
                                                 "expires_in": 86400, "refresh_expires_in": 2592000}))
    with pytest.raises(TokenFetchError):
        get_breezeway_token(client_id="c", client_secret="s",
                            cache_path=tmp_cache_dir / "breezeway.json", http_client_factory=lambda: client)
    assert client.post_calls == []


def test_vendor_fail_no_creds_raises_even_with_fallback_on(tmp_cache_dir, vendor_env, monkeypatch):
    """Fallback default-ON but creds absent => cannot mint => re-raise, no POST."""
    monkeypatch.delenv("GUESTY_CLIENT_ID", raising=False)
    monkeypatch.delenv("GUESTY_CLIENT_SECRET", raising=False)
    client = FakeClient(get_resp=FakeResp(500, {"e": 1}),
                        post_resp=FakeResp(200, {"access_token": "x", "expires_in": 3600}))
    with pytest.raises(TokenFetchError):
        get_guesty_token(cache_path=tmp_cache_dir / "guesty.json", http_client_factory=lambda: client)
    assert client.post_calls == []


def test_vendor_missing_keys_redacts_value(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")
    secret = "LEAKVALUE_SHOULD_NOT_APPEAR"
    factory, _ = vendor_get(status=200, body={"weird_key": secret})  # missing access_token/expires_at
    with pytest.raises(TokenFetchError) as ei:
        get_guesty_token(client_id="c", client_secret="s",
                         cache_path=tmp_cache_dir / "guesty.json", http_client_factory=factory)
    assert secret not in str(ei.value)  # value redacted (the key name may appear)


def test_vendor_invalid_json_redacts(tmp_cache_dir, vendor_env, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")
    secret = "RAWBODYSECRET"

    class BadJsonResp:
        status_code = 200
        text = secret

        def json(self):
            raise ValueError("not json")

    client = FakeClient(get_resp=BadJsonResp())
    with pytest.raises(TokenFetchError) as ei:
        get_guesty_token(client_id="c", client_secret="s",
                         cache_path=tmp_cache_dir / "guesty.json", http_client_factory=lambda: client)
    assert secret not in str(ei.value)
