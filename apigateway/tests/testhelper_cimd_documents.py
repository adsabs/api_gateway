"""Shared by the MCP OAuth test files: the real apps, their documents and helpers.

The documents were downloaded once on 2026-12-03 and are stored here (REAL_APPS), so no test
reaches the internet.
"""

import json

CLAUDE_CODE = "https://claude.ai/oauth/claude-code-client-metadata"
CHATGPT = "https://chatgpt.com/oauth/client.json"
CODEX = "https://chatgpt.com/oauth/codex/client.json"
VSCODE = "https://vscode.dev/oauth/client-metadata.json"
CLAUDE_WEB = "https://claude.ai/oauth/mcp-oauth-client-metadata"
COPILOT_CLI = "https://github.com/copilot/cli/client-metadata.json"
ZED = "https://zed.dev/oauth/client-metadata.json"
ANTIGRAVITY = "https://antigravity.google/oauth/client-metadata.json"
# The per-server {id} forms ChatGPT and Codex use without iss support (plan, "What MCP
# clients send"), with the real ids the apps make for our servers. Codex: the first 9 bytes
# of SHA-256 of the MCP server URL, base64url (openai/codex, rmcp-client oauth_callback.rs),
# so always 12 characters. ChatGPT: SHAKE-256 of the server origin, 12 characters; this
# method is inferred (it matched 2 public real ids), not confirmed on our server (2026-12-08).
# chatgpt.com serves a document for any well-formed id, so the download alone proves nothing.
# https://mcp.scixplorer.org/mcp
CHATGPT_ID = "https://chatgpt.com/oauth/m2F_oiY6uzo1/client.json"
CODEX_ID = "https://chatgpt.com/oauth/codex/6D4zFyqMdet9/client.json"
# http://localhost:8000/mcp, a local scix-mcp (test guide step 9)
CODEX_ID_LOCAL = "https://chatgpt.com/oauth/codex/f6-uYWGVq5KB/client.json"

# The real documents, byte for byte as each app served them (the first four on 2026-12-03,
# the {id} forms on 2026-12-08, the others on 2026-12-07), so no test reaches the internet.
# Bytes, not dicts: the download tests serve these exact bytes.
REAL_APPS = {
    CLAUDE_CODE: (
        b'{"client_id":"https://claude.ai/oauth/claude-code-client-metadata",'
        b'"client_name":"Claude Code","client_uri":"https://claude.ai",'
        b'"redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],'
        b'"grant_types":["authorization_code","refresh_token"],'
        b'"response_types":["code"],"token_endpoint_auth_method":"none"}'
    ),
    CHATGPT: (
        b'{"client_id":"https://chatgpt.com/oauth/client.json",'
        b'"client_uri":"https://chatgpt.com/",'
        b'"redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],'
        b'"token_endpoint_auth_method":"private_key_jwt",'
        b'"token_endpoint_auth_methods_supported":["none","private_key_jwt"],'
        b'"grant_types":["authorization_code","refresh_token",'
        b'"urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],'
        b'"client_name":"ChatGPT",'
        b'"logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png",'
        b'"token_endpoint_auth_signing_alg":"RS256",'
        b'"jwks_uri":"https://chatgpt.com/oauth/jwks.json"}'
    ),
    CODEX: (
        b'{"client_id":"https://chatgpt.com/oauth/codex/client.json",'
        b'"client_uri":"https://chatgpt.com/codex","application_type":"native",'
        b'"redirect_uris":["http://127.0.0.1/callback","http://localhost/callback"],'
        b'"token_endpoint_auth_method":"none",'
        b'"token_endpoint_auth_methods_supported":["none"],'
        b'"grant_types":["authorization_code","refresh_token"],'
        b'"response_types":["code"],"client_name":"Codex",'
        b'"logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png"}'
    ),
    VSCODE: (
        b'{"client_name":"Visual Studio Code",'
        b'"logo_uri":"https://code.visualstudio.com/assets/branding/code-stable.png",'
        b'"grant_types":["authorization_code","refresh_token",'
        b'"urn:ietf:params:oauth:grant-type:device_code"],"response_types":["code"],'
        b'"token_endpoint_auth_method":"none","application_type":"native",'
        b'"client_id":"https://vscode.dev/oauth/client-metadata.json",'
        b'"client_uri":"https://vscode.dev/product",'
        b'"redirect_uris":["http://127.0.0.1:33418/","https://vscode.dev/redirect"]}'
    ),
    CHATGPT_ID: (
        b'{"client_id":"https://chatgpt.com/oauth/m2F_oiY6uzo1/client.json",'
        b'"client_uri":"https://chatgpt.com/",'
        b'"redirect_uris":["https://chatgpt.com/connector/oauth/m2F_oiY6uzo1"],'
        b'"client_name":"ChatGPT",'
        b'"logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png",'
        b'"token_endpoint_auth_method":"private_key_jwt",'
        b'"token_endpoint_auth_methods_supported":["none",'
        b'"private_key_jwt"],'
        b'"grant_types":["authorization_code",'
        b'"refresh_token"],'
        b'"response_types":["code"],'
        b'"token_endpoint_auth_signing_alg":"RS256",'
        b'"jwks_uri":"https://chatgpt.com/oauth/jwks.json"}'
    ),
    CODEX_ID: (
        b'{"client_id":"https://chatgpt.com/oauth/codex/6D4zFyqMdet9/client.json",'
        b'"client_uri":"https://chatgpt.com/codex",'
        b'"application_type":"native",'
        b'"redirect_uris":["http://127.0.0.1/callback/6D4zFyqMdet9",'
        b'"http://localhost/callback/6D4zFyqMdet9"],'
        b'"token_endpoint_auth_method":"none",'
        b'"token_endpoint_auth_methods_supported":["none"],'
        b'"grant_types":["authorization_code",'
        b'"refresh_token"],'
        b'"response_types":["code"],'
        b'"client_name":"Codex",'
        b'"logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png"}'
    ),
    CODEX_ID_LOCAL: (
        b'{"client_id":"https://chatgpt.com/oauth/codex/f6-uYWGVq5KB/client.json",'
        b'"client_uri":"https://chatgpt.com/codex",'
        b'"application_type":"native",'
        b'"redirect_uris":["http://127.0.0.1/callback/f6-uYWGVq5KB",'
        b'"http://localhost/callback/f6-uYWGVq5KB"],'
        b'"token_endpoint_auth_method":"none",'
        b'"token_endpoint_auth_methods_supported":["none"],'
        b'"grant_types":["authorization_code",'
        b'"refresh_token"],'
        b'"response_types":["code"],'
        b'"client_name":"Codex",'
        b'"logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png"}'
    ),
    CLAUDE_WEB: (
        b'{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata",'
        b'"client_name":"Claude","client_uri":"https://claude.ai",'
        b'"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],'
        b'"grant_types":["authorization_code","refresh_token",'
        b'"urn:ietf:params:oauth:grant-type:jwt-bearer"],'
        b'"response_types":["code"],"token_endpoint_auth_method":"none"}'
    ),
    COPILOT_CLI: (
        b'{"client_id":"https://github.com/copilot/cli/client-metadata.json",'
        b'"client_name":"GitHub Copilot CLI","client_uri":"https://github.com/features/copilot",'
        b'"application_type":"native","grant_types":["authorization_code","refresh_token",'
        b'"urn:ietf:params:oauth:grant-type:device_code"],"response_types":["code"],'
        b'"token_endpoint_auth_method":"none",'
        b'"redirect_uris":["http://127.0.0.1/","http://127.0.0.1/callback"]}'
    ),
    ZED: (
        b'{\n  "client_id": "https://zed.dev/oauth/client-metadata.json",\n'
        b'  "client_name": "Zed",\n  "client_uri": "https://zed.dev",\n'
        b'  "redirect_uris": ["http://127.0.0.1/callback"],\n'
        b'  "grant_types": ["authorization_code", "refresh_token"],\n'
        b'  "response_types": ["code"],\n  "token_endpoint_auth_method": "none",\n'
        b'  "logo_uri": "https://cdn.zed.dev/images/logo-dark.png"\n}\n'
    ),
    ANTIGRAVITY: (
        b'{\n  "client_id": "https://antigravity.google/oauth/client-metadata.json",\n'
        b'  "client_name": "Google Antigravity",\n  "client_uri": "https://antigravity.google",\n'
        b'  "logo_uri": "https://antigravity.google/assets/image/brand/antigravity-icon__full-color.png",\n'
        b'  "redirect_uris": [\n    "https://antigravity.google/oauth-callback"\n  ],\n'
        b'  "grant_types": [\n    "authorization_code",\n    "refresh_token"\n  ],\n'
        b'  "response_types": [\n    "code"\n  ],\n  "token_endpoint_auth_method": "none"\n}\n'
    ),
}


def read_fixture(url) -> bytes:
    """The app's real document, as the bytes it served."""
    return REAL_APPS[url]


def real_document(url) -> dict:
    return json.loads(read_fixture(url))
