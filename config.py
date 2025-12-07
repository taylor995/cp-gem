"""Configuration for the Gemini OAuth plugin."""

from pathlib import Path
from typing import Any, Dict

from code_puppy import config

# Google Gemini OAuth configuration
GEMINI_OAUTH_CONFIG: Dict[str, Any] = {
    # Google OAuth endpoints
    "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
    "token_url": "https://oauth2.googleapis.com/token",
    "api_base_url": "https://generativelanguage.googleapis.com",
    # OAuth client configuration for installed apps
    # Client ID and secret are safe to include per Google's documentation for installed apps
    # See: https://developers.google.com/identity/protocols/oauth2/native-app
    "client_id": "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com",
    "client_secret": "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",
    # Scopes required for Gemini API access
    "scope": "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
    # Callback handling (we host a localhost callback to capture the redirect)
    "redirect_host": "http://localhost",
    "redirect_path": "callback",
    "callback_port_range": (8800, 8830),
    "callback_timeout": 180,
    # Local configuration (uses XDG_DATA_HOME)
    "token_storage": None,  # Set dynamically in get_token_storage_path()
    # Model configuration
    "prefix": "gemini-oauth-",
    "default_context_length": 1000000,  # Gemini models have large context windows
    "api_key_env_var": "GEMINI_OAUTH_ACCESS_TOKEN",
}


def get_token_storage_path() -> Path:
    """Get the path for storing OAuth tokens (uses XDG_DATA_HOME)."""
    data_dir = Path(config.DATA_DIR)
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return data_dir / "gemini_oauth.json"


def get_config_dir() -> Path:
    """Get the Code Puppy configuration directory (uses XDG_CONFIG_HOME)."""
    config_dir = Path(config.CONFIG_DIR)
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return config_dir


def get_gemini_models_path() -> Path:
    """Get the path to the dedicated gemini_models.json file (uses XDG_DATA_HOME)."""
    data_dir = Path(config.DATA_DIR)
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return data_dir / "gemini_models.json"
