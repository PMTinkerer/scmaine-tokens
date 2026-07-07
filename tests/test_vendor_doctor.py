"""Tests for doctor.py's vendor-mode surface (M3 from the 0.2.0 review)."""

import httpx
import pytest

from scmaine_tokens import doctor


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """Isolate the cache dir and start from a clean env (no creds, no vendor)."""
    monkeypatch.setenv("SCMAINE_TOKENS_CACHE_DIR", str(tmp_path))
    for var in ("GUESTY_CLIENT_ID", "GUESTY_CLIENT_SECRET", "BREEZEWAY_CLIENT_ID",
                "BREEZEWAY_CLIENT_SECRET", "NOTION_TOKEN", "SCMAINE_TOKENS_VENDOR_URL",
                "SCMAINE_TOKENS_VENDOR_KEY", "SCMAINE_TOKENS_VENDOR_FALLBACK"):
        monkeypatch.delenv(var, raising=False)
    return monkeypatch


def test_vendor_off_reports_off(isolated, capsys):
    doctor.main([])
    out = capsys.readouterr().out
    assert "Remote (vendor) mode:" in out
    assert "mode: OFF" in out


def test_vendor_on_prints_url_and_redacts_key(isolated, capsys):
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.SUPER_SECRET_VALUE")
    doctor.main([])
    out = capsys.readouterr().out
    assert "mode: ON" in out
    assert "url: https://vendor.example/" in out
    assert "key: set (value redacted)" in out
    assert "SUPER_SECRET_VALUE" not in out  # the bearer value never printed


def test_vendor_url_userinfo_redacted(isolated, capsys):
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://user:hunter2pw@vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    doctor.main([])
    out = capsys.readouterr().out
    assert "hunter2pw" not in out  # embedded password stripped from the printed URL


def test_url_only_no_key_reports_direct_mode_not_error(isolated, capsys):
    """URL-only (no KEY) no longer half-configures — KEY alone drives vendor
    activation, so this is just direct mode, not an error state."""
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")  # KEY missing
    doctor.main([])
    out = capsys.readouterr().out
    assert "half-configured" not in out
    assert "mode: OFF (direct mint)" in out


def test_invalid_vendor_url_scheme_with_key_reports_error(isolated, capsys):
    """A genuine misconfiguration — KEY set with a non-https/non-localhost URL —
    still surfaces as a doctor error (the https enforcement is unchanged)."""
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "http://vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    ret = doctor.main([])
    out = capsys.readouterr().out
    assert "invalid vendor configuration" in out
    assert ret == 1


def test_vendor_mode_suppresses_client_creds_but_flags_notion(isolated, capsys):
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    ret = doctor.main([])
    out = capsys.readouterr().out
    assert "GUESTY_CLIENT_ID: not set — vendor-provided" in out
    assert "BREEZEWAY_CLIENT_SECRET: not set — vendor-provided" in out
    assert "NOTION_TOKEN: MISSING" in out  # Notion is a passthrough, NOT vendor-provided
    assert ret == 1  # the missing NOTION token is still a real issue


# --- --ping-vendor outcomes ---------------------------------------------------

class _PingResp:
    def __init__(self, status):
        self.status_code = status


def _fake_client(status=None, exc=None):
    class FakePingClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def get(self, url):
            if exc is not None:
                raise exc
            return _PingResp(status)
    return FakePingClient


def test_ping_vendor_off_returns_1(isolated, capsys):
    ret = doctor.main(["--ping-vendor"])
    out = capsys.readouterr().out
    assert "vendor mode is OFF" in out
    assert ret == 1


def test_ping_vendor_200_returns_0(isolated, monkeypatch, capsys):
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    monkeypatch.setattr(httpx, "Client", _fake_client(status=200))
    ret = doctor.main(["--ping-vendor"])
    out = capsys.readouterr().out
    assert "OK (status=200" in out
    assert ret == 0


def test_ping_vendor_non200_returns_1(isolated, monkeypatch, capsys):
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    monkeypatch.setattr(httpx, "Client", _fake_client(status=503))
    ret = doctor.main(["--ping-vendor"])
    out = capsys.readouterr().out
    assert "status=503" in out
    assert ret == 1


def test_ping_vendor_unreachable_returns_1(isolated, monkeypatch, capsys):
    isolated.setenv("SCMAINE_TOKENS_VENDOR_URL", "https://vendor.example/")
    isolated.setenv("SCMAINE_TOKENS_VENDOR_KEY", "tokid_x.s")
    monkeypatch.setattr(httpx, "Client", _fake_client(exc=httpx.ConnectError("no route")))
    ret = doctor.main(["--ping-vendor"])
    out = capsys.readouterr().out
    assert "UNREACHABLE" in out
    assert ret == 1
