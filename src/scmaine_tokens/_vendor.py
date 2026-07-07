"""Remote (vendor) mode for the token broker.

Vendor mode is DEFAULT-ON infrastructure: activation is keyed on
``SCMAINE_TOKENS_VENDOR_KEY`` alone. Set that one var and a consumer routes
Guesty/Breezeway token requests through the single hosted vendor at
``_DEFAULT_VENDOR_URL`` with no further config. ``SCMAINE_TOKENS_VENDOR_URL``
is an optional override (env wins over the default) for localhost/staging
testing. The broker fetches access tokens from the hosted "token vendor" over
HTTPS instead of minting them itself, so every consumer reuses one upstream
token and the Guesty 5/24h budget stops being exhausted by N independent
minters.

This module is INERT when ``SCMAINE_TOKENS_VENDOR_KEY`` is unset:
``vendor_config()`` returns None and the per-source minters take the direct
path, regardless of whether ``SCMAINE_TOKENS_VENDOR_URL`` happens to be set.
That is the invariant that keeps the vendor service itself out of a
self-referential loop — it runs with NEITHER var set, so it always stays
direct even though a default URL now exists for everyone else.

Network shape: ``GET {base}/token/{source}`` with ``Authorization: Bearer <key>``
→ 200 ``{"access_token": str, "expires_at": <abs unix seconds>, "source": str}``.
The vendor-issued token is cached locally with the SAME FileCache + flock as
direct mode (so a thundering herd of callers collapses to one vendor GET), and
reused until it is within the 30-minute refresh buffer.
"""

import logging
import math
import os
import pathlib
from typing import Optional, Tuple
from urllib.parse import urlsplit

import httpx

from scmaine_tokens._cache import FileCache
from scmaine_tokens.errors import ConfigurationError, RateLimitedError, TokenFetchError

logger = logging.getLogger(__name__)

# Mirror the per-source brokers: refresh 30 min before expiry.
_REFRESH_BUFFER_S = 30 * 60
_DEFAULT_TIMEOUT_S = 10.0
# Mirrors guesty._RATE_LIMIT_COOLDOWN_S: default negative-cache cooldown when
# the vendor 429s without a usable Retry-After header.
_RATE_LIMIT_COOLDOWN_S = 3600
# The single workspace-wide hosted vendor. A consumer that sets ONLY
# SCMAINE_TOKENS_VENDOR_KEY routes here with zero further config. The vendor
# service itself must never resolve to this default — it stays in direct mode
# by setting neither SCMAINE_TOKENS_VENDOR_KEY nor _URL (see vendor_config()).
_DEFAULT_VENDOR_URL = "https://vendor-production-47d7.up.railway.app"


def vendor_config() -> Optional[Tuple[str, str, float]]:
    """Return ``(base_url, key, timeout_s)`` if remote mode is active, else None.

    Active iff ``SCMAINE_TOKENS_VENDOR_KEY`` is set and non-empty — the KEY
    alone drives activation. ``SCMAINE_TOKENS_VENDOR_URL`` is optional: when
    set it overrides the URL used (useful for localhost/staging); when unset,
    ``_DEFAULT_VENDOR_URL`` (the production vendor) is used.

    KEY unset → None (direct mode), regardless of whether URL happens to be
    set — a stray SCMAINE_TOKENS_VENDOR_URL with no key is inert, not an
    error. This is what keeps the vendor service itself (which sets neither
    var) safely in direct mode even though a default URL now always exists.
    """
    key = (os.environ.get("SCMAINE_TOKENS_VENDOR_KEY") or "").strip()
    if not key:
        return None
    url = (os.environ.get("SCMAINE_TOKENS_VENDOR_URL") or "").strip() or _DEFAULT_VENDOR_URL
    # Fail closed on a non-TLS endpoint: the bearer and every minted token travel
    # over this URL, so an http:// misconfig (or a CI-env downgrade) must not
    # silently send them in cleartext. http:// is allowed only for localhost dev.
    split = urlsplit(url)
    if split.scheme != "https" and (split.hostname or "") not in ("localhost", "127.0.0.1", "::1"):
        raise ConfigurationError(
            "SCMAINE_TOKENS_VENDOR_URL must use https:// "
            "(http:// allowed only for localhost)."
        )
    # Reject 0 / negative / inf / nan timeouts; fall back to the default.
    raw = (os.environ.get("SCMAINE_TOKENS_VENDOR_TIMEOUT") or "").strip()
    timeout = _DEFAULT_TIMEOUT_S
    if raw:
        try:
            parsed = float(raw)
        except ValueError:
            parsed = None
        if parsed is not None and math.isfinite(parsed) and parsed > 0:
            timeout = parsed
    return url, key, timeout


def fallback_enabled() -> bool:
    """Whether a vendor failure may fall back to a direct local mint.

    Default ON. Off only when explicitly set to 0/false/no/off. A consumer whose
    client_secret has been removed (vendor is sole minter) can also set this to 0
    so a vendor outage fails loudly instead of attempting an impossible mint.
    """
    v = os.environ.get("SCMAINE_TOKENS_VENDOR_FALLBACK")
    if v is None or v.strip() == "":
        return True
    return v.strip().lower() not in ("0", "false", "no", "off")


def get_token_via_vendor(
    source: str,
    *,
    cache_path,
    now_ts: float,
    http_client_factory=None,
) -> str:
    """Return an access token for ``source`` from the local cache or the vendor.

    Uses the same lockable FileCache as direct mode. Caches the vendor-issued
    token under ``origin: "vendor"`` and reuses it until within the refresh
    buffer. Raises RateLimitedError / TokenFetchError on vendor failure (the
    caller decides whether to fall back to a direct mint).
    """
    base_url, key, timeout = vendor_config()  # not None on this path
    cache = FileCache(pathlib.Path(cache_path))
    with cache.lock():
        cached = cache.read()
        if cached:
            access_token = cached.get("access_token", "")
            expires_at = cached.get("expires_at", 0)
            if access_token and (expires_at - now_ts) > _REFRESH_BUFFER_S:
                return access_token

        # Negative cache: a prior vendor 429 still within its cooldown skips
        # the HTTP call entirely, so a hammering caller stops hitting the
        # vendor (which fronts the same 5/24h-limited Guesty budget).
        rate_limited_until = (cached or {}).get("rate_limited_until", 0) or 0
        if now_ts < rate_limited_until:
            remaining_s = int(rate_limited_until - now_ts)
            raise RateLimitedError(
                f"Token vendor fetch for source={source} is in a local "
                f"cooldown after a prior 429 (remaining: {remaining_s}s). "
                "No HTTP call was made."
            )

        try:
            access_token, expires_at = _http_get_token(
                base_url, key, source, timeout, http_client_factory
            )
        except RateLimitedError as exc:
            cooldown = getattr(exc, "retry_after_s", None) or _RATE_LIMIT_COOLDOWN_S
            negative_cache_entry = dict(cached or {})
            negative_cache_entry.update({
                "rate_limited_until": now_ts + cooldown,
                "last_429_at": now_ts,
            })
            cache.write(negative_cache_entry)
            raise
        cache.write({
            "access_token": access_token,
            "expires_at": expires_at,
            "fetched_at": now_ts,
            "source": source,
            "origin": "vendor",
        })
        return access_token


def _parse_retry_after(headers: Optional[dict]) -> Optional[int]:
    """Best-effort parse of a Retry-After header (seconds form only).

    Mirrors guesty._parse_retry_after. Returns None if headers are absent,
    the key is missing, or the value isn't a plain integer (HTTP-date form
    is not handled — callers fall back to the default cooldown).
    """
    if not headers:
        return None
    raw = headers.get("Retry-After") or headers.get("retry-after")
    if raw is None:
        return None
    try:
        seconds = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return seconds if seconds > 0 else None


def _http_get_token(
    base_url: str,
    key: str,
    source: str,
    timeout: float,
    http_client_factory=None,
) -> Tuple[str, float]:
    """GET {base}/token/{source} with bearer auth. Returns (access_token, expires_at).

    All upstream bodies are redacted from exception messages (they may echo the
    bearer or a minted token); only status + length are surfaced.
    """
    factory = http_client_factory or (lambda: httpx.Client(timeout=timeout))
    url = f"{base_url.rstrip('/')}/token/{source}"
    try:
        with factory() as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {key}"})
    except httpx.HTTPError as exc:
        # Connect/DNS/timeout — the class name is safe; the message could in
        # principle carry the URL but never the bearer/token.
        raise TokenFetchError(
            f"Token vendor unreachable for source={source} "
            f"({exc.__class__.__name__})."
        )

    sc = resp.status_code
    if sc == 429:
        retry_after_s = _parse_retry_after(getattr(resp, "headers", None))
        err = RateLimitedError(
            f"Token vendor rate-limited (429) for source={source}."
        )
        err.retry_after_s = retry_after_s
        raise err
    if sc != 200:
        raise TokenFetchError(
            f"Token vendor fetch failed for source={source} (status={sc}). "
            f"Response body redacted (length={len(resp.text)} chars)."
        )
    try:
        data = resp.json()
    except (ValueError, TypeError):
        raise TokenFetchError(
            f"Token vendor response for source={source} was not valid JSON "
            "(body redacted)."
        )
    if not isinstance(data, dict):
        raise TokenFetchError(
            f"Token vendor response for source={source} was not a JSON object."
        )
    if "access_token" not in data or "expires_at" not in data:
        raise TokenFetchError(
            f"Token vendor response for source={source} missing "
            f"access_token/expires_at. Keys: {sorted(data.keys())} (values redacted)."
        )
    if not data.get("access_token"):
        raise TokenFetchError(
            f"Token vendor returned an empty access_token for source={source}."
        )
    try:
        expires_at = float(data["expires_at"])
    except (TypeError, ValueError):
        raise TokenFetchError(
            f"Token vendor response for source={source} had a non-numeric "
            "expires_at (value redacted)."
        )
    return data["access_token"], expires_at
