import base64
import hashlib
import threading
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from yoto_up import oauth_pkce


def _free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_code_challenge_is_s256_of_verifier():
    v = oauth_pkce.generate_code_verifier()
    assert 43 <= len(v) <= 128
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    assert oauth_pkce.code_challenge_for(v) == expected


def test_authorization_url_params():
    url = oauth_pkce.build_authorization_url("cid", "http://localhost:1/cb", "chal", "st")
    q = parse_qs(urlparse(url).query)
    assert url.startswith(oauth_pkce.AUTHORIZE_URL)
    assert q["response_type"] == ["code"]
    assert q["code_challenge_method"] == ["S256"]
    assert q["client_id"] == ["cid"] and q["state"] == ["st"]
    assert q["audience"] == [oauth_pkce.AUDIENCE]


def _simulate_browser(url, path_override=None, **overrides):
    """Act as the browser: follow the auth URL's redirect_uri with a code."""
    q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
    params = {"code": "the-code", "state": q["state"], **overrides}

    def go():
        httpx.get(q["redirect_uri"], params=params, timeout=5)

    threading.Thread(target=go, daemon=True).start()
    return q


def test_full_flow_exchanges_code(monkeypatch):
    port = _free_port()
    captured = {}

    def fake_post(url, data, headers, timeout):
        captured.update(data)
        return httpx.Response(200, json={"access_token": "A", "refresh_token": "R"})

    monkeypatch.setattr(oauth_pkce.httpx, "post", fake_post)
    seen = {}
    tokens = oauth_pkce.run_browser_auth(
        "cid",
        on_authorization_url=lambda u: seen.update(_simulate_browser(u)),
        open_browser=False,
        timeout=10,
        port=port,
    )
    assert tokens == {"access_token": "A", "refresh_token": "R"}
    assert captured["code"] == "the-code"
    assert captured["grant_type"] == "authorization_code"
    assert oauth_pkce.code_challenge_for(captured["code_verifier"]) == seen["code_challenge"]
    assert captured["redirect_uri"] == seen["redirect_uri"]


def test_state_mismatch_raises():
    with pytest.raises(oauth_pkce.AuthFlowError, match="State"):
        oauth_pkce.run_browser_auth(
            "cid",
            on_authorization_url=lambda u: _simulate_browser(u, state="evil"),
            open_browser=False,
            timeout=10,
            port=_free_port(),
        )


def test_error_redirect_raises():
    with pytest.raises(oauth_pkce.AuthFlowError, match="denied"):
        oauth_pkce.run_browser_auth(
            "cid",
            on_authorization_url=lambda u: _simulate_browser(
                u, error="access_denied", error_description="denied by user"
            ),
            open_browser=False,
            timeout=10,
            port=_free_port(),
        )


def test_timeout():
    with pytest.raises(TimeoutError):
        oauth_pkce.run_browser_auth("cid", open_browser=False, timeout=0.5, port=_free_port())
