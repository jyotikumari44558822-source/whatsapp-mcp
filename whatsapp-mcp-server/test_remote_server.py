import asyncio

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

import remote_server


async def protected_endpoint(request):
    return PlainTextResponse("protected")


def make_test_app():
    app = Starlette(routes=[
        Route("/mcp", protected_endpoint, methods=["GET", "POST"]),
        Route("/healthz", lambda request: JSONResponse({"status": "ok"}), methods=["GET"]),
    ])
    return remote_server.MCPAuthenticationMiddleware(app)


def request(app, method="GET", path="/mcp", headers=None):
    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.request(method, path, headers=headers)
    return asyncio.run(run())


def test_missing_bearer_is_rejected(monkeypatch):
    monkeypatch.setenv("MCP_AUTH_MODE", "bearer")
    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-secret")
    response = request(make_test_app())
    assert response.status_code == 401
    assert "WWW-Authenticate" in response.headers


def test_valid_bearer_is_accepted(monkeypatch):
    monkeypatch.setenv("MCP_AUTH_MODE", "bearer")
    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-secret")
    response = request(
        make_test_app(),
        headers={"Authorization": "Bearer test-secret"},
    )
    assert response.status_code == 200
    assert response.text == "protected"


def test_invalid_bearer_is_rejected(monkeypatch):
    monkeypatch.setenv("MCP_AUTH_MODE", "bearer")
    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-secret")
    response = request(
        make_test_app(),
        headers={"Authorization": "Bearer wrong-secret"},
    )
    assert response.status_code == 401


def test_health_endpoint_is_public(monkeypatch):
    monkeypatch.setenv("MCP_AUTH_MODE", "bearer")
    monkeypatch.setenv("MCP_BEARER_TOKEN", "test-secret")
    response = request(make_test_app(), path="/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_jwt_scope_validation(monkeypatch):
    class FakeSigningKey:
        key = "test-public-key"

    class FakeJwkClient:
        def __init__(self, url):
            assert url == "https://issuer.example/jwks"

        def get_signing_key_from_jwt(self, token):
            assert token == "signed-test-token"
            return FakeSigningKey()

    claims = {
        "iss": "https://issuer.example/",
        "aud": "https://mcp.example/mcp",
        "exp": 2_000_000_000,
        "scope": "whatsapp.read whatsapp.send",
    }
    monkeypatch.setenv("MCP_AUTH_MODE", "jwt")
    monkeypatch.setenv("MCP_JWT_JWKS_URL", "https://issuer.example/jwks")
    monkeypatch.setenv("MCP_JWT_ISSUER", "https://issuer.example/")
    monkeypatch.setenv("MCP_JWT_AUDIENCE", "https://mcp.example/mcp")
    monkeypatch.setenv("MCP_REQUIRED_SCOPES", "whatsapp.read whatsapp.send")
    monkeypatch.setattr(remote_server, "PyJWKClient", FakeJwkClient)
    monkeypatch.setattr(remote_server.jwt, "decode", lambda *args, **kwargs: claims)
    assert remote_server.MCPAuthenticationMiddleware._validate_token(
        remote_server.MCPAuthenticationMiddleware.__new__(remote_server.MCPAuthenticationMiddleware),
        "signed-test-token",
    )


def test_jwt_missing_required_scope_is_rejected(monkeypatch):
    class FakeSigningKey:
        key = "test-public-key"

    class FakeJwkClient:
        def __init__(self, url):
            pass

        def get_signing_key_from_jwt(self, token):
            return FakeSigningKey()

    claims = {
        "iss": "https://issuer.example/",
        "aud": "https://mcp.example/mcp",
        "exp": 2_000_000_000,
        "scope": "whatsapp.read",
    }
    monkeypatch.setenv("MCP_AUTH_MODE", "jwt")
    monkeypatch.setenv("MCP_JWT_JWKS_URL", "https://issuer.example/jwks")
    monkeypatch.setenv("MCP_JWT_ISSUER", "https://issuer.example/")
    monkeypatch.setenv("MCP_JWT_AUDIENCE", "https://mcp.example/mcp")
    monkeypatch.setenv("MCP_REQUIRED_SCOPES", "whatsapp.read whatsapp.send")
    monkeypatch.setattr(remote_server, "PyJWKClient", FakeJwkClient)
    monkeypatch.setattr(remote_server.jwt, "decode", lambda *args, **kwargs: claims)
    middleware = remote_server.MCPAuthenticationMiddleware.__new__(
        remote_server.MCPAuthenticationMiddleware
    )
    assert not middleware._validate_token("signed-test-token")
