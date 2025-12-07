#!/usr/bin/env python3
"""Manual sanity checks for the Gemini OAuth plugin."""

import os
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Ensure project root on path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Switch to project root for predictable relative paths
os.chdir(PROJECT_ROOT)


def test_plugin_imports() -> bool:
    """Verify the plugin modules import correctly."""
    print("\n=== Testing Plugin Imports ===")

    try:
        from code_puppy.plugins.gemini_oauth.config import (
            GEMINI_OAUTH_CONFIG,
            get_config_dir,
            get_gemini_models_path,
            get_token_storage_path,
        )

        print("✅ Config import successful")
        print(f"✅ Token storage path: {get_token_storage_path()}")
        print(f"✅ Gemini models path: {get_gemini_models_path()}")
        print(f"✅ Config dir: {get_config_dir()}")
        print(f"✅ Known auth URL: {GEMINI_OAUTH_CONFIG['auth_url']}")
    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Config import failed: {exc}")
        return False

    try:
        from code_puppy.plugins.gemini_oauth.utils import (
            OAuthContext,
            add_models_to_config,
            assign_redirect_uri,
            build_authorization_url,
            exchange_code_for_tokens,
            fetch_gemini_models,
            filter_gemini_models,
            get_oauth_context,
            get_valid_access_token,
            load_gemini_models,
            load_stored_tokens,
            prepare_oauth_context,
            refresh_access_token,
            remove_gemini_models,
            save_gemini_models,
            save_tokens,
        )

        _ = (
            OAuthContext,
            add_models_to_config,
            assign_redirect_uri,
            build_authorization_url,
            exchange_code_for_tokens,
            fetch_gemini_models,
            filter_gemini_models,
            get_oauth_context,
            get_valid_access_token,
            load_gemini_models,
            load_stored_tokens,
            prepare_oauth_context,
            refresh_access_token,
            remove_gemini_models,
            save_gemini_models,
            save_tokens,
        )
        print("✅ Utils import successful")
    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Utils import failed: {exc}")
        return False

    try:
        from code_puppy.plugins.gemini_oauth.register_callbacks import (
            _custom_help,
            _handle_custom_command,
        )

        commands = _custom_help()
        print("✅ Callback registration import successful")
        for name, description in commands:
            print(f"  /{name} - {description}")
        # Ensure handler callable exists
        _ = _handle_custom_command
    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Callback import failed: {exc}")
        return False

    return True


def test_pkce_flow() -> bool:
    """Test PKCE flow components - code verifier, challenge, context creation."""
    print("\n=== Testing PKCE Flow ===")

    try:
        from code_puppy.plugins.gemini_oauth.utils import (
            OAuthContext,
            get_oauth_context,
            prepare_oauth_context,
            _compute_code_challenge,
            _generate_code_verifier,
            _urlsafe_b64encode,
        )

        # Test URL-safe base64 encoding
        test_data = b"hello world this is a test"
        encoded = _urlsafe_b64encode(test_data)
        assert "=" not in encoded, "URL-safe base64 should not have padding"
        assert "+" not in encoded and "/" not in encoded, "Should be URL-safe"
        print("✅ URL-safe base64 encoding works correctly")

        # Test code verifier generation
        verifier = _generate_code_verifier()
        assert len(verifier) >= 43, f"Code verifier too short: {len(verifier)}"
        assert len(verifier) <= 128, f"Code verifier too long: {len(verifier)}"
        assert all(c.isalnum() or c in "-._~" for c in verifier), (
            "Code verifier contains invalid characters"
        )
        print(f"✅ Code verifier generated: {len(verifier)} characters")

        # Test code challenge computation
        challenge = _compute_code_challenge(verifier)
        assert len(challenge) == 43, f"Challenge should be 43 chars: {len(challenge)}"
        assert "=" not in challenge, "Challenge should not have padding"
        print("✅ Code challenge computed correctly with S256")

        # Test OAuth context creation
        context = prepare_oauth_context()
        assert isinstance(context, OAuthContext), "Should return OAuthContext instance"
        assert context.state, "Expected non-empty OAuth state"
        assert context.code_verifier, "Expected PKCE code verifier"
        assert context.code_challenge, "Expected PKCE code challenge"
        assert context.created_at > 0, "Expected valid timestamp"
        print("✅ OAuth context created successfully")

        # Test that context is cached globally
        cached_context = get_oauth_context()
        assert cached_context is context, "Context should be cached"
        assert cached_context.state == context.state, "Cached context should match"
        print("✅ OAuth context caching works")

        # Test multiple contexts have different values
        context2 = prepare_oauth_context()
        assert context2.state != context.state, "States should be unique"
        assert context2.code_verifier != context.code_verifier, (
            "Verifiers should be unique"
        )
        print("✅ Multiple OAuth contexts have unique values")

        return True

    except AssertionError as exc:
        print(f"❌ Assertion failed: {exc}")
        return False
    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ PKCE flow test crashed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_token_management() -> bool:
    """Test token loading, saving, expiry handling, and refresh logic."""
    print("\n=== Testing Token Management ===")

    try:
        from code_puppy.plugins.gemini_oauth.utils import (
            get_valid_access_token,
            load_stored_tokens,
            refresh_access_token,
            save_tokens,
        )

        # Test token loading - may have existing tokens from real auth
        tokens = load_stored_tokens()
        if tokens is None:
            print("✅ Token loading handles missing file correctly")
        else:
            print(
                f"✅ Token loading works (found existing tokens with {len(tokens)} keys)"
            )

        # Test token saving with expiry timestamp
        test_tokens = {
            "access_token": "test_access_token_123",
            "refresh_token": "test_refresh_token_456",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
        saved = save_tokens(test_tokens)
        assert saved, "Token saving should return True on success"
        print("✅ Token saving with expiry works")

        # Verify saved tokens include expires_at
        loaded_tokens = load_stored_tokens()
        assert loaded_tokens is not None, "Should be able to load saved tokens"
        assert "expires_at" in loaded_tokens, "Should have expires_at timestamp"
        assert loaded_tokens["access_token"] == test_tokens["access_token"], (
            "Should preserve access token"
        )
        assert loaded_tokens["refresh_token"] == test_tokens["refresh_token"], (
            "Should preserve refresh token"
        )
        print("✅ Token persistence and expiry timestamp works")

        # Test token expiry detection
        # Create expired token
        expired_tokens = {
            **test_tokens,
            "expires_at": time.time() - 100,  # Expired 100 seconds ago
        }
        save_tokens(expired_tokens)

        # Should return None for expired token without refresh capability testing
        valid_token = get_valid_access_token()
        # This might fail if refresh doesn't work without real credentials, which is fine
        print(
            f"✅ Token expiry handling tested (valid_token: {valid_token is not None})"
        )

        # Test refresh token function structure (without actual network call)
        # We can't test the actual refresh without valid credentials, but we can test the function exists
        assert callable(refresh_access_token), "Refresh function should be callable"
        print("✅ Refresh access token function is available")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Token management test failed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_model_filtering() -> bool:
    """Test model filtering logic - keeping gemini-2.5-*, 2.0-flash, 1.5-* models."""
    print("\n=== Testing Model Filtering ===")

    try:
        from code_puppy.plugins.gemini_oauth.utils import filter_gemini_models

        # Test data with various model types
        test_models = [
            {"name": "models/gemini-2.5-pro", "inputTokenLimit": 1000000},
            {"name": "models/gemini-2.5-pro-exp", "inputTokenLimit": 2000000},
            {"name": "models/gemini-2.0-flash", "inputTokenLimit": 100000},
            {"name": "models/gemini-2.0-flash-lite", "inputTokenLimit": 50000},
            {"name": "models/gemini-1.5-pro", "inputTokenLimit": 2000000},
            {"name": "models/gemini-1.5-flash", "inputTokenLimit": 1000000},
            {"name": "models/gemini-1.5-flash-8b", "inputTokenLimit": 1000000},
            {"name": "models/gemini-exp-1206", "inputTokenLimit": 1000000},
            # Models that should be excluded
            {"name": "models/gemini-1.0-pro", "inputTokenLimit": 1000000},  # Legacy
            {"name": "models/embedding-001", "inputTokenLimit": 1000},  # Embedding
            {"name": "models/aqa-model", "inputTokenLimit": 1000},  # AQA
            {
                "name": "models/gemini-1.5-vision",
                "inputTokenLimit": 1000000,
            },  # Vision-only
            {
                "name": "models/text-embedding-004",
                "inputTokenLimit": 1000,
            },  # Another embedding
        ]

        filtered = filter_gemini_models(test_models)

        # Should keep the good models
        expected_names = {
            "gemini-2.5-pro",
            "gemini-2.5-pro-exp",
            "gemini-2.0-flash",
            "gemini-2.0-flash-lite",
            "gemini-1.5-pro",
            "gemini-1.5-flash",
            "gemini-1.5-flash-8b",
            "gemini-exp-1206",
        }

        actual_names = {model["name"] for model in filtered}
        assert actual_names == expected_names, (
            f"Expected {expected_names}, got {actual_names}"
        )

        print(f"✅ Model filtering works: {len(test_models)} -> {len(filtered)} models")
        for model in filtered:
            print(f"  ✓ {model['name']}")

        # Test model name extraction from full paths
        test_with_paths = [
            {"name": "models/gemini-2.0-flash", "displayName": "Gemini 2.0 Flash"},
            {
                "name": "publishers/google/models/gemini-1.5-pro",
                "displayName": "Gemini 1.5 Pro",
            },
        ]

        filtered_paths = filter_gemini_models(test_with_paths)
        assert len(filtered_paths) == 2, "Should extract names from paths correctly"
        assert filtered_paths[0]["name"] == "gemini-2.0-flash", (
            "Should extract from models/ path"
        )
        assert filtered_paths[1]["name"] == "gemini-1.5-pro", (
            "Should extract from publishers path"
        )
        print("✅ Model name extraction from full paths works")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Model filtering test failed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_authorization_url() -> bool:
    """Test authorization URL construction with PKCE parameters."""
    print("\n=== Testing Authorization URL Construction ===")

    try:
        from code_puppy.plugins.gemini_oauth.utils import (
            assign_redirect_uri,
            build_authorization_url,
            prepare_oauth_context,
        )

        # Create OAuth context and assign redirect URI
        context = prepare_oauth_context()
        assign_redirect_uri(context, 8810)

        # Build authorization URL
        auth_url = build_authorization_url(context)

        # Parse URL and verify components
        parsed = urlparse(auth_url)
        params = parse_qs(parsed.query)

        print(f"✅ Authorization URL: {auth_url}")

        # Verify URL structure
        assert parsed.scheme == "https", "Authorization URL must use https"
        assert "accounts.google.com" in parsed.netloc, "Should use Google OAuth domain"

        # Verify required parameters
        required_params = [
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "code_challenge",
            "code_challenge_method",
            "access_type",
            "prompt",
        ]

        for param in required_params:
            assert param in params, f"Missing required parameter: {param}"
            assert params[param], f"Parameter {param} should not be empty"

        # Verify specific parameter values
        assert params["response_type"][0] == "code", (
            "Should use authorization code flow"
        )
        assert params["code_challenge_method"][0] == "S256", (
            "Should use S256 challenge method"
        )
        assert params["access_type"][0] == "offline", (
            "Should request offline access for refresh token"
        )
        assert params["prompt"][0] == "consent", (
            "Should force consent for refresh token"
        )
        assert params["state"][0] == context.state, "State should match context"
        assert params["code_challenge"][0] == context.code_challenge, (
            "Code challenge should match context"
        )

        # Verify redirect URI format
        redirect_uri = params["redirect_uri"][0]
        assert redirect_uri.startswith("http://localhost:"), (
            "Should use localhost redirect"
        )
        assert "/callback" in redirect_uri, "Should use callback path"

        # Verify scope includes required Google scopes
        scope = params["scope"][0]
        required_scopes = [
            "https://www.googleapis.com/auth/cloud-platform",
            "https://www.googleapis.com/auth/userinfo.email",
            "https://www.googleapis.com/auth/userinfo.profile",
        ]

        for required_scope in required_scopes:
            assert required_scope in scope, f"Missing required scope: {required_scope}"

        print("✅ Authorization URL construction is correct")
        print(f"  Client ID: {params['client_id'][0][:20]}...")
        print(f"  Redirect URI: {redirect_uri}")
        print(f"  Scope count: {len(scope.split())} scopes")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Authorization URL test failed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_configuration() -> bool:
    """Validate configuration keys and path functions."""
    print("\n=== Testing Configuration ===")

    try:
        from code_puppy.plugins.gemini_oauth.config import (
            GEMINI_OAUTH_CONFIG,
            get_config_dir,
            get_gemini_models_path,
            get_token_storage_path,
        )

        # Test required configuration keys
        required_keys = [
            "auth_url",
            "token_url",
            "api_base_url",
            "client_id",
            "client_secret",
            "scope",
            "redirect_host",
            "redirect_path",
            "callback_port_range",
            "callback_timeout",
            "token_storage",
            "prefix",
            "default_context_length",
            "api_key_env_var",
        ]

        missing = [key for key in required_keys if key not in GEMINI_OAUTH_CONFIG]
        if missing:
            print(f"❌ Missing configuration keys: {missing}")
            return False

        for key in required_keys:
            value = GEMINI_OAUTH_CONFIG[key]
            print(f"✅ {key}: {str(value)[:50]}{'...' if len(str(value)) > 50 else ''}")

        # Verify URLs use HTTPS
        for url_key in ["auth_url", "token_url", "api_base_url"]:
            url = GEMINI_OAUTH_CONFIG[url_key]
            if not str(url).startswith("https://"):
                print(f"❌ URL must use HTTPS: {url_key} -> {url}")
                return False
            print(f"✅ {url_key} uses HTTPS")

        # Verify callback port range
        port_range = GEMINI_OAUTH_CONFIG["callback_port_range"]
        assert isinstance(port_range, tuple), "Port range should be tuple"
        assert len(port_range) == 2, "Port range should have 2 elements"
        assert port_range[0] < port_range[1], "Port range should be valid"
        print(f"✅ Port range: {port_range[0]}-{port_range[1]}")

        # Test path functions return valid paths
        token_path = get_token_storage_path()
        models_path = get_gemini_models_path()
        config_path = get_config_dir()

        assert isinstance(token_path, Path), "Token path should be Path object"
        assert isinstance(models_path, Path), "Models path should be Path object"
        assert isinstance(config_path, Path), "Config path should be Path object"

        assert token_path.name == "gemini_oauth.json", (
            "Token file should have correct name"
        )
        assert models_path.name == "gemini_models.json", (
            "Models file should have correct name"
        )

        print(f"✅ Token path: {token_path}")
        print(f"✅ Models path: {models_path}")
        print(f"✅ Config dir: {config_path}")

        # Verify prefix is set correctly
        prefix = GEMINI_OAUTH_CONFIG["prefix"]
        assert prefix.endswith("-"), "Prefix should end with hyphen"
        print(f"✅ Model prefix: {prefix}")

        # Verify client configuration
        client_id = GEMINI_OAUTH_CONFIG["client_id"]
        client_secret = GEMINI_OAUTH_CONFIG["client_secret"]
        assert client_id, "Client ID should not be empty"
        assert client_secret, "Client secret should not be empty"
        assert ".apps.googleusercontent.com" in client_id, (
            "Should use Google client ID format"
        )
        print("✅ Client credentials are configured")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Configuration test crashed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_file_operations() -> bool:
    """Test file operations for tokens and models."""
    print("\n=== Testing File Operations ===")

    try:
        from code_puppy.plugins.gemini_oauth.config import (
            get_gemini_models_path,
            get_token_storage_path,
        )
        from code_puppy.plugins.gemini_oauth.utils import (
            load_gemini_models,
            load_stored_tokens,
            save_gemini_models,
            save_tokens,
        )

        # Test token operations
        tokens = {
            "access_token": "test_access_token",
            "refresh_token": "test_refresh_token",
            "expires_in": 3600,
        }

        saved = save_tokens(tokens)
        assert saved, "Token saving should succeed"

        loaded = load_stored_tokens()
        assert loaded is not None, "Should be able to load tokens"
        assert loaded["access_token"] == "test_access_token", (
            "Should preserve access token"
        )
        print("✅ Token save/load operations work")

        # Test models operations
        test_models = {
            "gemini-oauth-gemini-2.0-flash": {
                "type": "gemini_oauth",
                "name": "gemini-2.0-flash",
                "context_length": 1000000,
                "oauth_source": "gemini-oauth-plugin",
            }
        }

        saved = save_gemini_models(test_models)
        assert saved, "Models saving should succeed"

        loaded = load_gemini_models()
        assert loaded == test_models, "Should load saved models correctly"
        print("✅ Models save/load operations work")

        print(f"✅ Token path: {get_token_storage_path()}")
        print(f"✅ Models path: {get_gemini_models_path()}")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ File operations test failed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_command_handlers() -> bool:
    """Smoke-test command handler routing without simulating authentication."""
    print("\n=== Testing Command Handlers ===")

    try:
        from code_puppy.plugins.gemini_oauth.register_callbacks import (
            _handle_custom_command,
            _custom_help,
        )

        # Test help command
        commands = _custom_help()
        assert isinstance(commands, list), "Should return list of commands"
        assert len(commands) == 3, "Should have 3 commands"

        command_names = [cmd[0] for cmd in commands]
        expected_commands = ["gemini-auth", "gemini-status", "gemini-logout"]
        assert set(command_names) == set(expected_commands), (
            f"Expected {expected_commands}, got {command_names}"
        )

        for name, description in commands:
            assert isinstance(name, str), "Command name should be string"
            assert isinstance(description, str), "Description should be string"
            assert description, "Description should not be empty"
        print("✅ Help command returns correct commands")

        # Test unknown command handling
        unknown = _handle_custom_command("/bogus", "bogus")
        assert unknown is None, "Unknown command should return None"
        print("✅ Unknown command handled correctly")

        # Test partial command handling
        partial = _handle_custom_command("/gemini", "gemini")
        assert partial is None, "Partial command should return None"
        print("✅ Partial command handled correctly")

        # Test status command without authentication (should not crash)
        status_result = _handle_custom_command("/gemini-status", "gemini-status")
        assert status_result is True, "Status command should return True"
        print("✅ Status command handles unauthenticated state")

        # Test logout command (should not crash even without tokens)
        logout_result = _handle_custom_command("/gemini-logout", "gemini-logout")
        assert logout_result is True, "Logout command should return True"
        print("✅ Logout command handles no tokens state")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Command handler test failed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def test_model_factory_integration() -> bool:
    """Test that the model factory can create Gemini OAuth models."""
    print("\n=== Testing Model Factory Integration ===")

    try:
        from unittest.mock import patch

        from code_puppy.model_factory import ModelFactory

        # Mock tokens
        mock_tokens = {
            "access_token": "mock_access_token_12345",
            "refresh_token": "mock_refresh_token_67890",
            "expires_at": time.time() + 3600,  # 1 hour from now
        }

        # Create a mock gemini_oauth model config
        mock_config = {
            "gemini-oauth-gemini-2.5-flash": {
                "type": "gemini_oauth",
                "name": "gemini-2.5-flash",
                "context_length": 1048576,
            }
        }

        # Test without tokens (should return None)
        model = ModelFactory.get_model("gemini-oauth-gemini-2.5-flash", mock_config)
        assert model is None, "Model should be None without tokens"
        print("✅ Model factory returns None without tokens")

        # Test with mocked tokens
        with patch(
            "code_puppy.plugins.gemini_oauth.utils.load_stored_tokens",
            return_value=mock_tokens,
        ):
            with patch(
                "code_puppy.plugins.gemini_oauth.utils.get_valid_access_token",
                return_value="mock_access_token_12345",
            ):
                model = ModelFactory.get_model(
                    "gemini-oauth-gemini-2.5-flash", mock_config
                )
                assert model is not None, "Model should be created with tokens"
                assert model.model_name == "gemini-2.5-flash", (
                    f"Model name should be gemini-2.5-flash, got {model.model_name}"
                )
                print(f"✅ Model created: {type(model).__name__}")
                print(f"✅ Model name: {model.model_name}")
                print(f"✅ Provider: {type(model.provider).__name__}")

        return True

    except Exception as exc:  # pragma: no cover - manual harness
        print(f"❌ Model factory integration test failed: {exc}")
        import traceback

        traceback.print_exc()
        return False


def main() -> bool:
    """Run all manual checks."""
    print("Gemini OAuth Plugin Test Suite")
    print("=" * 40)

    tests = [
        test_plugin_imports,
        test_pkce_flow,
        test_token_management,
        test_model_filtering,
        test_authorization_url,
        test_configuration,
        test_file_operations,
        test_command_handlers,
        test_model_factory_integration,
    ]

    passed = 0
    for test in tests:
        try:
            if test():
                passed += 1
            else:
                print("\n❌ Test failed")
        except Exception as exc:  # pragma: no cover - manual harness
            print(f"\n❌ Test crashed: {exc}")

    print("\n=== Test Results ===")
    print(f"Passed: {passed}/{len(tests)}")

    if passed == len(tests):
        print("✅ All sanity checks passed!")
        print("Next steps:")
        print("1. Restart Code Puppy if it was running")
        print("2. Run /gemini-auth")
        print("3. Complete the Google OAuth flow in your browser")
        print("4. Use the imported gemini-oauth-* models")
        return True

    print("❌ Some checks failed. Investigate before using the plugin.")
    return False


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
