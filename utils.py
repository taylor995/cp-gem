"""Utility helpers for the Gemini OAuth plugin."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import requests

from .config import (
    GEMINI_OAUTH_CONFIG,
    get_gemini_models_path,
    get_token_storage_path,
)

logger = logging.getLogger(__name__)


@dataclass
class OAuthContext:
    """Runtime state for an in-progress OAuth flow."""

    state: str
    code_verifier: str
    code_challenge: str
    created_at: float
    redirect_uri: Optional[str] = None


_oauth_context: Optional[OAuthContext] = None


def _urlsafe_b64encode(data: bytes) -> str:
    """Encode bytes to URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _generate_code_verifier() -> str:
    """Generate a cryptographically secure code verifier for PKCE."""
    return _urlsafe_b64encode(secrets.token_bytes(64))


def _compute_code_challenge(code_verifier: str) -> str:
    """Compute the S256 code challenge from a code verifier."""
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    return _urlsafe_b64encode(digest)


def prepare_oauth_context() -> OAuthContext:
    """Create and cache a new OAuth PKCE context."""
    global _oauth_context
    state = secrets.token_urlsafe(32)
    code_verifier = _generate_code_verifier()
    code_challenge = _compute_code_challenge(code_verifier)
    _oauth_context = OAuthContext(
        state=state,
        code_verifier=code_verifier,
        code_challenge=code_challenge,
        created_at=time.time(),
    )
    return _oauth_context


def get_oauth_context() -> Optional[OAuthContext]:
    """Get the current OAuth context."""
    return _oauth_context


def clear_oauth_context() -> None:
    """Clear the current OAuth context."""
    global _oauth_context
    _oauth_context = None


def assign_redirect_uri(context: OAuthContext, port: int) -> str:
    """Assign redirect URI for the given OAuth context."""
    if context is None:
        raise RuntimeError("OAuth context cannot be None")

    host = GEMINI_OAUTH_CONFIG["redirect_host"].rstrip("/")
    path = GEMINI_OAUTH_CONFIG["redirect_path"].lstrip("/")
    redirect_uri = f"{host}:{port}/{path}"
    context.redirect_uri = redirect_uri
    return redirect_uri


def build_authorization_url(context: OAuthContext) -> str:
    """Return the Google authorization URL with PKCE parameters."""
    if not context.redirect_uri:
        raise RuntimeError("Redirect URI has not been assigned for this OAuth context")

    params = {
        "response_type": "code",
        "client_id": GEMINI_OAUTH_CONFIG["client_id"],
        "redirect_uri": context.redirect_uri,
        "scope": GEMINI_OAUTH_CONFIG["scope"],
        "state": context.state,
        "code_challenge": context.code_challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",  # Request refresh token
        "prompt": "consent",  # Force consent to get refresh token
    }
    return f"{GEMINI_OAUTH_CONFIG['auth_url']}?{urlencode(params)}"


def load_stored_tokens() -> Optional[Dict[str, Any]]:
    """Load stored OAuth tokens from disk."""
    try:
        token_path = get_token_storage_path()
        if token_path.exists():
            with open(token_path, "r", encoding="utf-8") as handle:
                return json.load(handle)
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Failed to load tokens: %s", exc)
    return None


def save_tokens(tokens: Dict[str, Any]) -> bool:
    """Save OAuth tokens to disk with secure permissions."""
    try:
        token_path = get_token_storage_path()
        # Add timestamp for expiry tracking
        if "expires_in" in tokens and "expires_at" not in tokens:
            tokens["expires_at"] = time.time() + tokens["expires_in"]
        with open(token_path, "w", encoding="utf-8") as handle:
            json.dump(tokens, handle, indent=2)
        token_path.chmod(0o600)
        return True
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Failed to save tokens: %s", exc)
        return False


def load_gemini_models() -> Dict[str, Any]:
    """Load Gemini models from the configuration file."""
    try:
        models_path = get_gemini_models_path()
        if models_path.exists():
            with open(models_path, "r", encoding="utf-8") as handle:
                return json.load(handle)
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Failed to load Gemini models: %s", exc)
    return {}


def save_gemini_models(models: Dict[str, Any]) -> bool:
    """Save Gemini models to the configuration file."""
    try:
        models_path = get_gemini_models_path()
        with open(models_path, "w", encoding="utf-8") as handle:
            json.dump(models, handle, indent=2)
        return True
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Failed to save Gemini models: %s", exc)
        return False


def exchange_code_for_tokens(
    auth_code: str, context: OAuthContext
) -> Optional[Dict[str, Any]]:
    """Exchange authorization code for access and refresh tokens."""
    if not context.redirect_uri:
        raise RuntimeError("Redirect URI missing from OAuth context")

    # Google requires form-encoded POST for token exchange
    payload = {
        "grant_type": "authorization_code",
        "client_id": GEMINI_OAUTH_CONFIG["client_id"],
        "client_secret": GEMINI_OAUTH_CONFIG["client_secret"],
        "code": auth_code,
        "code_verifier": context.code_verifier,
        "redirect_uri": context.redirect_uri,
    }

    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }

    logger.info("Exchanging code for tokens: %s", GEMINI_OAUTH_CONFIG["token_url"])
    logger.debug("Payload keys: %s", list(payload.keys()))
    try:
        response = requests.post(
            GEMINI_OAUTH_CONFIG["token_url"],
            data=payload,  # Form-encoded, not JSON
            headers=headers,
            timeout=30,
        )
        logger.info("Token exchange response: %s", response.status_code)
        logger.debug("Response body: %s", response.text)
        if response.status_code == 200:
            return response.json()
        logger.error(
            "Token exchange failed: %s - %s",
            response.status_code,
            response.text,
        )
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Token exchange error: %s", exc)
    return None


def refresh_access_token(refresh_token: str) -> Optional[Dict[str, Any]]:
    """Use refresh token to get a new access token."""
    payload = {
        "grant_type": "refresh_token",
        "client_id": GEMINI_OAUTH_CONFIG["client_id"],
        "client_secret": GEMINI_OAUTH_CONFIG["client_secret"],
        "refresh_token": refresh_token,
    }

    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }

    try:
        response = requests.post(
            GEMINI_OAUTH_CONFIG["token_url"],
            data=payload,
            headers=headers,
            timeout=30,
        )
        if response.status_code == 200:
            new_tokens = response.json()
            # Preserve refresh token if not returned
            if "refresh_token" not in new_tokens:
                new_tokens["refresh_token"] = refresh_token
            return new_tokens
        logger.error(
            "Token refresh failed: %s - %s",
            response.status_code,
            response.text,
        )
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Token refresh error: %s", exc)
    return None


def filter_gemini_models(models: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Filter models to keep only the best Gemini models.

    Keeps the latest versions of:
    - gemini-2.0-flash (and variants like -lite, -exp)
    - gemini-2.5-pro (and variants)
    - gemini-1.5-pro
    - gemini-1.5-flash

    Excludes:
    - Embedding models
    - Legacy models (gemini-1.0-*)
    - AQA models
    - Deprecated variants
    """
    # Patterns for models we want to keep
    keep_patterns = [
        r"^gemini-2\.5-",  # All 2.5 models
        r"^gemini-2\.0-flash",  # 2.0 flash variants
        r"^gemini-1\.5-pro",  # 1.5 pro
        r"^gemini-1\.5-flash",  # 1.5 flash
        r"^gemini-exp-",  # Experimental models
    ]

    # Patterns for models we want to exclude
    exclude_patterns = [
        r"embedding",  # Embedding models
        r"aqa",  # AQA models
        r"vision",  # Vision-only models (we want multimodal)
        r"gemini-1\.0",  # Legacy 1.0 models
    ]

    filtered = []
    seen_names = set()

    for model in models:
        name = model.get("name", "")
        # Extract just the model name from the full path (e.g., "models/gemini-2.0-flash")
        if "/" in name:
            name = name.split("/")[-1]

        # Skip if already seen
        if name in seen_names:
            continue

        # Check exclusion patterns first
        excluded = any(re.search(pat, name, re.IGNORECASE) for pat in exclude_patterns)
        if excluded:
            continue

        # Check if matches any keep pattern
        should_keep = any(re.search(pat, name, re.IGNORECASE) for pat in keep_patterns)
        if should_keep:
            seen_names.add(name)
            filtered.append({**model, "name": name})

    logger.info(
        "Filtered %d models to %d Gemini models: %s",
        len(models),
        len(filtered),
        [m.get("name") for m in filtered],
    )
    return filtered


def fetch_gemini_models(access_token: str) -> Optional[List[Dict[str, Any]]]:
    """Return hardcoded list of known Gemini models.

    Note: The Generative Language API's ListModels endpoint doesn't work with
    OAuth tokens (requires API key). Since we're using OAuth for authentication,
    we return a curated list of known good models instead.
    """
    # These are the current best Gemini models as of 2025
    # The OAuth token will be used for actual API calls, not for listing models
    # Model list based on gemini-cli settings.schema.json
    known_models = [
        {"name": "gemini-3-pro-preview", "inputTokenLimit": 1048576},
        {"name": "gemini-2.5-pro", "inputTokenLimit": 1048576},
        {"name": "gemini-2.5-flash", "inputTokenLimit": 1048576},
        {"name": "gemini-2.5-flash-lite", "inputTokenLimit": 1048576},
    ]

    logger.info("Returning %d known Gemini models", len(known_models))
    return known_models


def add_models_to_config(models: List[Dict[str, Any]]) -> bool:
    """Add Gemini models to the configuration."""
    try:
        # Models are already curated from fetch_gemini_models
        # No need to filter again

        # Start fresh - overwrite the file on every auth
        gemini_models = {}
        added = 0
        tokens = load_stored_tokens()

        access_token = ""
        if tokens and "access_token" in tokens:
            access_token = tokens["access_token"]

        for model in models:
            model_name = model.get("name", "")
            if not model_name:
                continue

            # Get context length from model info or use default
            input_token_limit = model.get(
                "inputTokenLimit", GEMINI_OAUTH_CONFIG["default_context_length"]
            )

            prefixed = f"{GEMINI_OAUTH_CONFIG['prefix']}{model_name}"
            gemini_models[prefixed] = {
                "type": "gemini_oauth",
                "name": model_name,
                "custom_endpoint": {
                    "url": GEMINI_OAUTH_CONFIG["api_base_url"],
                    "api_key": access_token,
                },
                "context_length": input_token_limit,
                "oauth_source": "gemini-oauth-plugin",
                "supported_settings": [
                    "temperature",
                    "top_p",
                    "top_k",
                ],
            }
            added += 1

        if save_gemini_models(gemini_models):
            logger.info("Added %s Gemini models", added)
            return True
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Error adding models to config: %s", exc)
    return False


def remove_gemini_models() -> int:
    """Remove all Gemini OAuth models from configuration."""
    try:
        gemini_models = load_gemini_models()
        to_remove = [
            name
            for name, config in gemini_models.items()
            if config.get("oauth_source") == "gemini-oauth-plugin"
        ]
        if not to_remove:
            return 0
        for model_name in to_remove:
            gemini_models.pop(model_name, None)
        if save_gemini_models(gemini_models):
            return len(to_remove)
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.error("Error removing Gemini models: %s", exc)
    return 0


def get_valid_access_token() -> Optional[str]:
    """Get a valid access token, refreshing if necessary."""
    tokens = load_stored_tokens()
    if not tokens:
        return None

    access_token = tokens.get("access_token")
    expires_at = tokens.get("expires_at", 0)
    refresh_token = tokens.get("refresh_token")

    # Check if token is expired or about to expire (5 min buffer)
    if time.time() >= expires_at - 300:
        if refresh_token:
            logger.info("Access token expired, refreshing...")
            new_tokens = refresh_access_token(refresh_token)
            if new_tokens:
                save_tokens(new_tokens)
                return new_tokens.get("access_token")
            logger.error("Failed to refresh access token")
            return None
        logger.error("Access token expired and no refresh token available")
        return None

    return access_token
