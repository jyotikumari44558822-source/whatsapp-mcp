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


class MCPAuthenticationMiddleware(BaseHTTPMiddleware):
    """Validate bearer tokens before requests reach the MCP tool handlers."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path in {"/healthz", "/.well-known/oauth-protected-resource"}:
            return await call_next(request)

        authorization = request.headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return self._unauthorized()

        mode = os.getenv("MCP_AUTH_MODE", "jwt").lower()
        try:
            if mode == "bearer":
                expected = _required("MCP_BEARER_TOKEN")
                if not hmac.compare_digest(token, expected):
                    return self._unauthorized()
            elif mode == "jwt":
                jwks_url = _required("MCP_JWT_JWKS_URL")
                issuer = _required("MCP_JWT_ISSUER")
                audience = _required("MCP_JWT_AUDIENCE")
                algorithms = [
                    item.strip()
                    for item in os.getenv("MCP_JWT_ALGORITHMS", "RS256").split(",")
                    if item.strip()
                ]
                signing_key = PyJWKClient(jwks_url).get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=algorithms,
                    issuer=issuer,
                    audience=audience,
                    options={"require": ["exp", "iss", "aud"]},
                )
                required_scopes = {
                    item for item in os.getenv("MCP_REQUIRED_SCOPES", "").split() if item
                }
                granted = claims.get("scope", "")
                granted_scopes = set(granted.split()) if isinstance(granted, str) else set(granted or [])
                if not required_scopes.issubset(granted_scopes):
                    return self._unauthorized("insufficient_scope")
            else:
                raise RuntimeError("MCP_AUTH_MODE must be 'jwt' or 'bearer'")
        except Exception:
            # Do not leak token, issuer, key, or validation details to callers.
            return self._unauthorized()

        request.state.authenticated = True
        return await call_next(request)

    @staticmethod
    def _unauthorized(error: str = "invalid_token") -> Response:
        public_url = os.getenv("MCP_PUBLIC_URL", "").rstrip("/")
        metadata = (
            f'Bearer resource_metadata="{public_url}/.well-known/oauth-protected-resource"'
            if public_url
            else "Bearer"
        )
        return Response(
            content='{"error":"unauthorized"}',
            status_code=401,
            media_type="application/json",
            headers={"WWW-Authenticate": f'{metadata}, error="{error}"'},
        )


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
