from __future__ import annotations

import asyncio
import atexit
import os
import shutil
import tempfile

if "DATA_DIR" not in os.environ:
    _data_dir = tempfile.mkdtemp(
        prefix="tikpilot-netguard-test-", dir="/tmp/opencode",
    )
    os.environ["DATA_DIR"] = _data_dir
    atexit.register(shutil.rmtree, _data_dir, ignore_errors=True)
os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
os.environ.setdefault("MONITOR_ENABLED", "0")

from app.config import settings
from app.netguard import TrustedProxyScheme, parse_networks


def _run_scheme_middleware(peer: str, headers: list[tuple[bytes, bytes]]) -> str:
    observed: dict[str, str] = {}

    async def app(scope, _receive, _send):
        observed["scheme"] = scope["scheme"]

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(_message):
        return None

    scope = {
        "type": "http",
        "scheme": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": (peer, 12345),
        "server": ("127.0.0.1", 8080),
    }
    asyncio.run(TrustedProxyScheme(app)(scope, receive, send))
    return observed["scheme"]


def test_trusted_proxy_scheme_accepts_https_with_valid_forwarded_headers(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("127.0.0.1"))

    scheme = _run_scheme_middleware(
        "127.0.0.1",
        [
            (b"x-forwarded-for", b"192.0.2.25"),
            (b"x-forwarded-proto", b"https"),
        ],
    )

    assert scheme == "https"


def test_trusted_proxy_without_forwarded_for_does_not_assert_https(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("127.0.0.1"))

    scheme = _run_scheme_middleware(
        "127.0.0.1",
        [(b"x-forwarded-proto", b"https")],
    )

    assert scheme == "http"


def test_untrusted_peer_cannot_spoof_forwarded_https(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", parse_networks("127.0.0.1"))

    scheme = _run_scheme_middleware(
        "192.0.2.25",
        [
            (b"x-forwarded-proto", b"https"),
            (b"x-forwarded-for", b"192.0.2.25"),
        ],
    )

    assert scheme == "http"
