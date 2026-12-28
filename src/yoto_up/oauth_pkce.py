"""OAuth 2.1 authorization code + PKCE sign-in for Yoto.

Replaces the deprecated device-code flow
(https://yoto.dev/authentication/device-code-migration/).

Flow:
  1. Generate a PKCE code verifier/challenge and a random ``state``.
  2. Start a temporary HTTP server on the loopback interface.
  3. Open the user's browser at the Yoto ``/authorize`` endpoint.
  4. Receive the redirect carrying ``code`` on the loopback server.
  5. Exchange the code (plus the verifier) for tokens at ``/oauth/token``.

The redirect URI (default ``http://localhost:8550/oauth_callback``) must be
registered for the public client in the Yoto developer dashboard.
"""

from __future__ import annotations

import base64
import hashlib
import html
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable, Optional
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from loguru import logger

AUTHORIZE_URL = "https://login.yotoplay.com/authorize"
TOKEN_URL = "https://login.yotoplay.com/oauth/token"
AUDIENCE = "https://api.yotoplay.com"
# See https://yoto.dev/authentication/scopes/. The app reads and writes MYO
# content (/content, /media uploads, custom icons), reads the family library,
# and reads/updates player config and status (/device-v2).
DEFAULT_SCOPE = " ".join(
    [
        "offline_access",
        "user:content:manage",  # includes user:content:view and user:icons:manage
        "family:library:view",
        "family:devices:manage",  # includes family:devices:view
        "family:devices:control",
    ]
)

REDIRECT_HOST = "localhost"
BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 8550
CALLBACK_PATH = "/oauth_callback"
DEFAULT_TIMEOUT_SECONDS = 300


class AuthFlowError(Exception):
    """Raised when the browser sign-in flow fails (other than by timing out)."""


def generate_code_verifier(length: int = 64) -> str:
    """Return a high-entropy PKCE code verifier (RFC 7636: 43-128 chars)."""
    if not 43 <= length <= 128:
        raise ValueError("PKCE code verifier length must be between 43 and 128")
    # token_urlsafe yields ~1.3 chars per byte; trim to the exact length.
    return secrets.token_urlsafe(length)[:length]


def code_challenge_for(verifier: str) -> str:
    """Return the S256 code challenge for ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def redirect_uri_for(port: int = DEFAULT_PORT) -> str:
    return f"http://{REDIRECT_HOST}:{port}{CALLBACK_PATH}"


def build_authorization_url(
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    scope: str = DEFAULT_SCOPE,
    audience: str = AUDIENCE,
) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "audience": audience,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{AUTHORIZE_URL}?{urlencode(params)}"


def exchange_code_for_tokens(
    client_id: str,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    timeout: float = 30.0,
) -> dict:
    """Exchange an authorization code for tokens. Returns the token response."""
    data = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    try:
        response = httpx.post(TOKEN_URL, data=data, headers=headers, timeout=timeout)
    except httpx.HTTPError as e:
        raise AuthFlowError(f"Token exchange request failed: {e}") from e
    if not response.is_success:
        logger.error(
            f"oauth_pkce: token exchange failed: {response.status_code} {response.text}"
        )
        raise AuthFlowError(
            f"Token exchange failed ({response.status_code}): {response.text}"
        )
    tokens = response.json()
    if "access_token" not in tokens:
        raise AuthFlowError("Token response did not include an access_token")
    return tokens


class _CallbackResult:
    """Holds what the loopback server received from the browser redirect."""

    def __init__(self) -> None:
        self.params: Optional[dict[str, str]] = None
        self.received = threading.Event()


def _make_handler(result: _CallbackResult):
    class _CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 (http.server API)
            parsed = urlparse(self.path)
            if parsed.path != CALLBACK_PATH:
                # e.g. /favicon.ico; ignore without completing the flow.
                self.send_error(404)
                return
            query = parse_qs(parsed.query)
            result.params = {k: v[0] for k, v in query.items() if v}
            if "error" in result.params:
                message = result.params.get(
                    "error_description", result.params["error"]
                )
                self._respond(f"Sign-in failed: {message}. You can close this window.")
            else:
                self._respond(
                    "Sign-in complete. You can close this window and return to Yoto-UP."
                )
            result.received.set()

        def _respond(self, message: str) -> None:
            body = (
                "<!doctype html><html><head><meta charset='utf-8'>"
                "<title>Yoto-UP sign-in</title></head>"
                "<body style='font-family:sans-serif;padding:2em'>"
                f"<p>{html.escape(message)}</p></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # Route http.server's stderr logging through loguru instead.
            logger.debug(f"oauth_pkce callback server: {format % args}")

    return _CallbackHandler


def run_browser_auth(
    client_id: str,
    on_authorization_url: Optional[Callable[[str], None]] = None,
    open_browser: bool = True,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    port: int = DEFAULT_PORT,
    scope: str = DEFAULT_SCOPE,
) -> dict:
    """Run the full browser-based PKCE sign-in and return the token response.

    Blocks until the browser redirect arrives, ``timeout`` seconds pass
    (raises ``TimeoutError``), or the flow fails (raises ``AuthFlowError``).

    ``on_authorization_url`` is called with the sign-in URL before the browser
    is opened so callers can show it to the user as a fallback.
    """
    if not client_id:
        raise AuthFlowError("A client_id is required for browser sign-in")

    verifier = generate_code_verifier()
    state = secrets.token_urlsafe(32)
    redirect_uri = redirect_uri_for(port)
    auth_url = build_authorization_url(
        client_id, redirect_uri, code_challenge_for(verifier), state, scope=scope
    )

    result = _CallbackResult()
    try:
        server = HTTPServer((BIND_HOST, port), _make_handler(result))
    except OSError as e:
        raise AuthFlowError(
            f"Could not start local sign-in server on port {port} "
            f"(is another app using it?): {e}"
        ) from e

    server_thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True
    )
    server_thread.start()
    logger.debug(f"oauth_pkce: listening for redirect on {redirect_uri}")

    try:
        if on_authorization_url is not None:
            on_authorization_url(auth_url)
        if open_browser:
            try:
                opened = webbrowser.open(auth_url)
            except webbrowser.Error as e:
                logger.warning(f"oauth_pkce: could not open browser: {e}")
                opened = False
            if not opened:
                logger.warning(
                    "oauth_pkce: browser did not open; user must visit the URL manually"
                )

        if not result.received.wait(timeout=timeout):
            raise TimeoutError(f"Timed out after {int(timeout)}s waiting for sign-in")
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5)

    params = result.params or {}
    if "error" in params:
        raise AuthFlowError(
            f"Authorization denied: {params.get('error_description', params['error'])}"
        )
    if not secrets.compare_digest(params.get("state", ""), state):
        raise AuthFlowError("State mismatch in authorization response")
    code = params.get("code")
    if not code:
        raise AuthFlowError("Authorization response did not include a code")

    logger.debug("oauth_pkce: received authorization code, exchanging for tokens")
    return exchange_code_for_tokens(client_id, code, verifier, redirect_uri)
