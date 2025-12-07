"""
Gemini OAuth Plugin for Code Puppy.

Provides OAuth authentication for Google Gemini API and automatic model discovery.
"""

from __future__ import annotations

import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from code_puppy.callbacks import register_callback
from code_puppy.messaging import emit_error, emit_info, emit_success, emit_warning

from code_puppy.plugins.oauth_puppy_html import oauth_failure_html, oauth_success_html
from .config import GEMINI_OAUTH_CONFIG, get_token_storage_path
from .utils import (
    OAuthContext,
    add_models_to_config,
    assign_redirect_uri,
    build_authorization_url,
    exchange_code_for_tokens,
    fetch_gemini_models,
    get_valid_access_token,
    load_gemini_models,
    load_stored_tokens,
    prepare_oauth_context,
    remove_gemini_models,
    save_tokens,
)

logger = logging.getLogger(__name__)


class _OAuthResult:
    """Container for OAuth callback results."""

    def __init__(self) -> None:
        self.code: Optional[str] = None
        self.state: Optional[str] = None
        self.error: Optional[str] = None


class _CallbackHandler(BaseHTTPRequestHandler):
    """HTTP handler for OAuth callback."""

    result: _OAuthResult
    received_event: threading.Event

    def do_GET(self) -> None:  # noqa: N802
        """Handle GET request from OAuth callback."""
        logger.info("Callback received: path=%s", self.path)
        parsed = urlparse(self.path)
        params: Dict[str, List[str]] = parse_qs(parsed.query)

        code = params.get("code", [None])[0]
        state = params.get("state", [None])[0]
        error = params.get("error", [None])[0]

        if error:
            self.result.error = error
            error_desc = params.get("error_description", ["Unknown error"])[0]
            failure_html = oauth_failure_html(
                "Gemini",
                f"OAuth error: {error} - {error_desc}",
            )
            self._write_response(400, failure_html)
        elif code and state:
            self.result.code = code
            self.result.state = state
            success_html = oauth_success_html(
                "Gemini",
                "You're connected to Google Gemini! 🚀",
            )
            self._write_response(200, success_html)
        else:
            self.result.error = "Missing code or state"
            failure_html = oauth_failure_html(
                "Gemini",
                "Missing code or state parameter 🥺",
            )
            self._write_response(400, failure_html)

        self.received_event.set()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        """Suppress default HTTP logging."""
        return

    def _write_response(self, status: int, body: str) -> None:
        """Write HTTP response with HTML body."""
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))


def _start_callback_server(
    context: OAuthContext,
) -> Optional[Tuple[HTTPServer, _OAuthResult, threading.Event]]:
    """Start local HTTP server for OAuth callback."""
    port_range = GEMINI_OAUTH_CONFIG["callback_port_range"]

    for port in range(port_range[0], port_range[1] + 1):
        try:
            server = HTTPServer(("localhost", port), _CallbackHandler)
            assign_redirect_uri(context, port)
            result = _OAuthResult()
            event = threading.Event()
            _CallbackHandler.result = result
            _CallbackHandler.received_event = event

            def run_server() -> None:
                with server:
                    server.serve_forever()

            threading.Thread(target=run_server, daemon=True).start()
            return server, result, event
        except OSError:
            continue

    emit_error("Could not start OAuth callback server; all candidate ports are in use")
    return None


def _await_callback(context: OAuthContext) -> Optional[str]:
    """Start server and wait for OAuth callback."""
    timeout = GEMINI_OAUTH_CONFIG["callback_timeout"]

    started = _start_callback_server(context)
    if not started:
        return None

    server, result, event = started
    redirect_uri = context.redirect_uri
    if not redirect_uri:
        emit_error("Failed to assign redirect URI for OAuth flow")
        server.shutdown()
        return None

    auth_url = build_authorization_url(context)

    try:
        import webbrowser

        from code_puppy.tools.common import should_suppress_browser

        if should_suppress_browser():
            emit_info("[HEADLESS MODE] Would normally open browser for Gemini OAuth…")
            emit_info(f"In normal mode, would visit: {auth_url}")
        else:
            emit_info("Opening browser for Google Gemini OAuth…")
            webbrowser.open(auth_url)
            emit_info(f"If it doesn't open automatically, visit: {auth_url}")
    except Exception as exc:  # pragma: no cover
        from code_puppy.tools.common import should_suppress_browser

        if not should_suppress_browser():
            emit_warning(f"Failed to open browser automatically: {exc}")
            emit_info(f"Please open the URL manually: {auth_url}")

    emit_info(f"Listening for callback on {redirect_uri}")

    if not event.wait(timeout=timeout):
        emit_error("OAuth callback timed out. Please try again.")
        server.shutdown()
        return None

    server.shutdown()

    if result.error:
        emit_error(f"OAuth callback error: {result.error}")
        return None

    if result.state != context.state:
        emit_error("State mismatch detected; aborting authentication.")
        return None

    return result.code


def _custom_help() -> List[Tuple[str, str]]:
    """Return help entries for Gemini OAuth commands."""
    return [
        (
            "gemini-auth",
            "Authenticate with Google Gemini via OAuth and import available models",
        ),
        (
            "gemini-status",
            "Check Gemini OAuth authentication status and configured models",
        ),
        ("gemini-logout", "Remove Gemini OAuth tokens and imported models"),
    ]


def _perform_authentication() -> None:
    """Execute the full OAuth authentication flow."""
    context = prepare_oauth_context()
    code = _await_callback(context)
    if not code:
        return

    emit_info("Exchanging authorization code for tokens…")
    tokens = exchange_code_for_tokens(code, context)
    if not tokens:
        emit_error("Token exchange failed. Please retry the authentication flow.")
        return

    if not save_tokens(tokens):
        emit_error(
            "Tokens retrieved but failed to save locally. Check file permissions."
        )
        return

    emit_success("Google Gemini OAuth authentication successful!")

    access_token = tokens.get("access_token")
    if not access_token:
        emit_warning("No access token returned; skipping model discovery.")
        return

    emit_info("Fetching available Gemini models…")
    models = fetch_gemini_models(access_token)
    if not models:
        emit_warning("Gemini authentication succeeded but no models were returned.")
        return

    emit_info(f"Discovered {len(models)} models from Gemini Code Assist API")
    if add_models_to_config(models):
        emit_success(
            "Gemini models added to your configuration. Use the `gemini-oauth-` prefix!"
        )
        emit_info(
            "Note: OAuth uses Google's Code Assist API which has a limited model selection."
        )
        emit_info("For full model access, you can use GEMINI_API_KEY instead.")


def _handle_custom_command(command: str, name: str) -> Optional[bool]:
    """Handle Gemini OAuth custom commands."""
    if not name:
        return None

    if name == "gemini-auth":
        emit_info("Starting Google Gemini OAuth authentication…")
        tokens = load_stored_tokens()
        if tokens and tokens.get("access_token"):
            emit_warning(
                "Existing Gemini tokens found. Continuing will overwrite them."
            )
        _perform_authentication()
        return True

    if name == "gemini-status":
        tokens = load_stored_tokens()
        if tokens and tokens.get("access_token"):
            emit_success("Gemini OAuth: Authenticated")
            expires_at = tokens.get("expires_at")
            if expires_at:
                remaining = max(0, int(expires_at - time.time()))
                if remaining > 0:
                    hours, remainder = divmod(remaining, 3600)
                    minutes = remainder // 60
                    emit_info(f"Token expires in ~{hours}h {minutes}m")
                else:
                    # Check if we have refresh token
                    if tokens.get("refresh_token"):
                        emit_info("Access token expired but refresh token available")
                        # Try to refresh
                        new_token = get_valid_access_token()
                        if new_token:
                            emit_success("Token refreshed successfully!")
                        else:
                            emit_warning(
                                "Failed to refresh token. Run /gemini-auth to re-authenticate."
                            )
                    else:
                        emit_warning(
                            "Token expired. Run /gemini-auth to re-authenticate."
                        )

            gemini_models = [
                name
                for name, cfg in load_gemini_models().items()
                if cfg.get("oauth_source") == "gemini-oauth-plugin"
            ]
            if gemini_models:
                emit_info(f"Configured Gemini models: {', '.join(gemini_models)}")
            else:
                emit_warning("No Gemini models configured yet.")

            emit_info("OAuth is enabled for Code Assist API.")
            emit_info("For full model access, you can also use GEMINI_API_KEY.")
        else:
            emit_warning("Gemini OAuth: Not authenticated")
            emit_info("Run /gemini-auth to begin the browser sign-in flow.")
        return True

    if name == "gemini-logout":
        token_path = get_token_storage_path()
        if token_path.exists():
            token_path.unlink()
            emit_info("Removed Gemini OAuth tokens")

        removed = remove_gemini_models()
        if removed:
            emit_info(f"Removed {removed} Gemini models from configuration")

        emit_success("Gemini logout complete")
        return True

    return None


register_callback("custom_command_help", _custom_help)
register_callback("custom_command", _handle_custom_command)
