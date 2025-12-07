# 🐶 Gemini OAuth Plugin for Code Puppy

Authenticate with Google Gemini using OAuth — no API keys needed! This plugin adds browser-based Google sign-in to [code-puppy](https://github.com/mpfaffenberger/code_puppy), automatically discovering and configuring available Gemini models.

## ✨ Features

- 🔐 **OAuth 2.0 + PKCE** — Secure browser-based authentication
- 🔄 **Auto token refresh** — Stay authenticated without re-logging in
- 🤖 **Model discovery** — Automatically imports available Gemini models
- 🧹 **Clean logout** — Remove tokens and models with one command

## 📦 Installation

```bash
git clone https://github.com/YOUR_USERNAME/cp-gem.git ~/.code_puppy/plugins/gemini_oauth
```

That's it! Code Puppy will automatically load the plugin on next run.

## 🚀 Usage

| Command | Description |
|---------|-------------|
| `/gemini-auth` | Start OAuth flow and import Gemini models |
| `/gemini-status` | Check authentication status and configured models |
| `/gemini-logout` | Remove tokens and imported models |

After authenticating, use the `gemini-oauth-` prefix to access your models:

```
/model gemini-oauth-gemini-2.5-pro
```

## 📄 License

MIT
