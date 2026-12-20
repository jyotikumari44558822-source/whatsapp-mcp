"""Remote Streamable HTTP entry point for the WhatsApp MCP server.

Authentication is fail-closed. Production deployments should use an OAuth 2.1
provider that follows the MCP authorization specification and configure this
resource server to validate that provider's JWT access tokens.
"""
from __future__ import annotations

import hmac
import os
from typing import Any

import jwt
import uvicorn
from jwt import PyJWKClient
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from main import mcp


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


class MCPAuthenticationMiddleware:
    """Pure ASGI bearer-token middleware; preserves MCP streaming responses."""

    def __init__(self, app):
        self.app = app

    @staticmethod
    def _unauthorized(scope, receive, send, error: str = "invalid_token"):
        public_url = os.getenv("MCP_PUBLIC_URL", "").rstrip("/")
        metadata = (
            f'Bearer resource_metadata="{public_url}/.well-known/oauth-protected-resource"'
            if public_url
            else "Bearer"
        )
        response = Response(
            content='{"error":"unauthorized"}',
            status_code=401,
            media_type="application/json",
            headers={"WWW-Authenticate": f'{metadata}, error="{error}"'},
        )
        return response(scope, receive, send)

    def _validate_token(self, token: str) -> bool:
        mode = os.getenv("MCP_AUTH_MODE", "jwt").lower()
        if mode == "bearer":
            return hmac.compare_digest(token, _required("MCP_BEARER_TOKEN"))
        if mode != "jwt":
            raise RuntimeError("MCP_AUTH_MODE must be 'jwt' or 'bearer'")

        signing_key = PyJWKClient(_required("MCP_JWT_JWKS_URL")).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=[
                item.strip()
                for item in os.getenv("MCP_JWT_ALGORITHMS", "RS256").split(",")
                if item.strip()
            ],
            issuer=_required("MCP_JWT_ISSUER"),
            audience=_required("MCP_JWT_AUDIENCE"),
            options={"require": ["exp", "iss", "aud"]},
        )
        required_scopes = {
            item for item in os.getenv("MCP_REQUIRED_SCOPES", "").split() if item
        }
        granted = claims.get("scope", "")
        granted_scopes = set(granted.split()) if isinstance(granted, str) else set(granted or [])
        return required_scopes.issubset(granted_scopes)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in {"/healthz", "/.well-known/oauth-protected-resource"}:
            await self.app(scope, receive, send)
            return

        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        scheme, _, token = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            await self._unauthorized(scope, receive, send)
            return

        try:
            valid = self._validate_token(token)
        except Exception:
            # Do not leak token, issuer, key, or validation details to callers.
            valid = False
        if not valid:
            await self._unauthorized(scope, receive, send, "insufficient_scope")
            return

        await self.app(scope, receive, send)


async def healthz(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "whatsapp-mcp"})


async def protected_resource_metadata(_: Request) -> JSONResponse:
    public_url = _required("MCP_PUBLIC_URL").rstrip("/")
    issuer = _required("MCP_OAUTH_ISSUER")
    return JSONResponse(
        {
            "resource": f"{public_url}/mcp",
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": os.getenv("MCP_OAUTH_SCOPES", "whatsapp.read whatsapp.send").split(),
        }
    )


def create_app():
    app = mcp.streamable_http_app()
    app.routes.insert(0, Route("/healthz", healthz, methods=["GET"]))
    app.routes.insert(
        0,
        Route(
            "/.well-known/oauth-protected-resource",
            protected_resource_metadata,
            methods=["GET"],
        ),
    )
    app.add_middleware(MCPAuthenticationMiddleware)
    return app


if __name__ == "__main__":
    # Validate required settings at startup rather than silently exposing tools.
    mode = os.getenv("MCP_AUTH_MODE", "jwt").lower()
    if mode == "jwt":
        for key in ("MCP_PUBLIC_URL", "MCP_OAUTH_ISSUER", "MCP_JWT_JWKS_URL", "MCP_JWT_ISSUER", "MCP_JWT_AUDIENCE"):
            _required(key)
    elif mode == "bearer":
        _required("MCP_BEARER_TOKEN")
    else:
        raise RuntimeError("MCP_AUTH_MODE must be 'jwt' or 'bearer'")

    uvicorn.run(
        create_app(),
        host=os.getenv("MCP_HOST", "0.0.0.0"),
        port=int(os.getenv("MCP_PORT", "8000")),
        proxy_headers=True,
        forwarded_allow_ips=os.getenv("FORWARDED_ALLOW_IPS", "127.0.0.1"),
    )
