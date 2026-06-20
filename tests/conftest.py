import os
import pathlib
import tempfile

import pytest


@pytest.fixture(autouse=True)
def _clear_vendor_env(monkeypatch):
    """Hermetic by default: no remote-mode env may leak into direct-path tests.
    Vendor tests opt in via the `vendor_env` fixture, which sets these afterward."""
    for var in (
        "SCMAINE_TOKENS_VENDOR_URL",
        "SCMAINE_TOKENS_VENDOR_KEY",
        "SCMAINE_TOKENS_VENDOR_FALLBACK",
        "SCMAINE_TOKENS_VENDOR_TIMEOUT",
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def tmp_cache_dir(monkeypatch, tmp_path):
    """Isolate every test in its own cache directory."""
    monkeypatch.setenv("SCMAINE_TOKENS_CACHE_DIR", str(tmp_path))
    return tmp_path
