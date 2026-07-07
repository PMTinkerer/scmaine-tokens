"""Vendor mode ACTIVATION driven by SCMAINE_TOKENS_VENDOR_KEY alone.

Prior contract (0.2.0): vendor mode required BOTH SCMAINE_TOKENS_VENDOR_URL
and SCMAINE_TOKENS_VENDOR_KEY; exactly one set raised ConfigurationError.

New contract: setting ONLY SCMAINE_TOKENS_VENDOR_KEY is enough to activate
vendor mode, routed to a hardcoded production default URL
(``_vendor._DEFAULT_VENDOR_URL``). SCMAINE_TOKENS_VENDOR_URL remains an
optional override (needed for localhost/staging testing and for the vendor
service itself, which must stay in direct mode by setting neither var).

No test here ever hits the network — everything goes through
FakeClient/FakeResp from tests.test_vendor (same fixtures, same pattern as
the rest of the vendor test suite).
"""

import time

from scmaine_tokens.guesty import get_guesty_token
from scmaine_tokens._vendor import _DEFAULT_VENDOR_URL, vendor_config
from scmaine_tokens.errors import RateLimitedError

from tests.test_vendor import FakeClient, FakeResp, vendor_get


# --- (1) KEY set + URL unset => vendor mode active at the default URL ---------

def test_key_only_defaults_to_production_vendor_url(tmp_cache_dir, monkeypatch):
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_URL", raising=False)
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.secret123")

    cfg = vendor_config()
    assert cfg is not None
    url, key, _timeout = cfg
    assert url == _DEFAULT_VENDOR_URL
    assert key == "tokid_x.secret123"

    now = time.time()
    factory, client = vendor_get("vend_tok", expires_at=now + 86400)
    out = get_guesty_token(
        client_id="cid", client_secret="csec",
        cache_path=tmp_cache_dir / "guesty.json", now=now,
        http_client_factory=factory,
    )
    assert out == "vend_tok"
    assert len(client.get_calls) == 1
    called_url, _kw = client.get_calls[0]
    assert called_url == f"{_DEFAULT_VENDOR_URL}/token/guesty"
    assert client.post_calls == []  # never minted upstream directly


# --- (2) KEY set + URL set => env URL overrides the default -------------------

def test_key_and_url_both_set_uses_env_url_override(tmp_cache_dir, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://staging-vendor.example/")
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.secret123")

    cfg = vendor_config()
    assert cfg is not None
    url, _key, _timeout = cfg
    assert url == "https://staging-vendor.example/"
    assert url != _DEFAULT_VENDOR_URL

    now = time.time()
    factory, client = vendor_get("vend_tok", expires_at=now + 86400)
    out = get_guesty_token(
        client_id="cid", client_secret="csec",
        cache_path=tmp_cache_dir / "guesty.json", now=now,
        http_client_factory=factory,
    )
    assert out == "vend_tok"
    called_url, _kw = client.get_calls[0]
    assert called_url == "https://staging-vendor.example/token/guesty"


# --- (3) KEY unset, URL set => stays DIRECT (no vendor HTTP) ------------------

def test_key_unset_url_set_stays_direct(tmp_cache_dir, monkeypatch):
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_KEY", raising=False)

    assert vendor_config() is None

    client = FakeClient(post_resp=FakeResp(200, {"access_token": "direct_tok", "expires_in": 3600}))
    out = get_guesty_token(
        client_id="cid", client_secret="csec",
        cache_path=tmp_cache_dir / "guesty.json", now=time.time(),
        http_client_factory=lambda: client,
    )
    assert out == "direct_tok"
    assert client.get_calls == []
    assert len(client.post_calls) == 1


# --- (4) the vendor-self-call invariant: neither var => DIRECT ----------------
# This is the scenario the vendor service itself runs under: it must never
# route to itself just because a default URL now exists.

def test_vendor_service_itself_stays_direct_with_neither_var(tmp_cache_dir, monkeypatch):
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_URL", raising=False)
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_KEY", raising=False)

    assert vendor_config() is None

    client = FakeClient(post_resp=FakeResp(200, {"access_token": "direct_tok", "expires_in": 3600}))
    out = get_guesty_token(
        client_id="cid", client_secret="csec",
        cache_path=tmp_cache_dir / "guesty.json", now=time.time(),
        http_client_factory=lambda: client,
    )
    assert out == "direct_tok"
    assert client.get_calls == []
    assert len(client.post_calls) == 1


# --- (5) negative cache (prior 429) still works in default-URL vendor mode ----

def test_negative_cache_works_in_default_url_vendor_mode(tmp_cache_dir, monkeypatch):
    monkeypatch.delenv("SCMAINE_TOKENS_VENDOR_URL", raising=False)
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.secret123")
    monkeypatch.setenv("SCMAINE_TOKENS_VENDOR_FALLBACK", "0")  # don't mask with a fallback

    now = time.time()
    factory, client = vendor_get(status=429, body={"error": "rate_limited"})

    with __import__("pytest").raises(RateLimitedError):
        get_guesty_token(
            client_id="cid", client_secret="csec",
            cache_path=tmp_cache_dir / "guesty.json", now=now,
            http_client_factory=factory,
        )
    assert len(client.get_calls) == 1  # the 429 itself made one HTTP call

    # Second call, still within the cooldown window: must NOT hit the vendor
    # again — this is the negative-cache behaviour from the prior commit,
    # and it must keep working when activation is KEY-only + default URL.
    with __import__("pytest").raises(RateLimitedError, match="cooldown"):
        get_guesty_token(
            client_id="cid", client_secret="csec",
            cache_path=tmp_cache_dir / "guesty.json", now=now + 10,
            http_client_factory=factory,
        )
    assert len(client.get_calls) == 1  # still just the one HTTP call — no second GET
