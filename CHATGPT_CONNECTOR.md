# Connect this WhatsApp MCP server to ChatGPT

This repository now has a Remote MCP entry point using Streamable HTTP.

## Endpoint

After deployment, the MCP endpoint is:

`https://<your-domain>/mcp`

The public resource metadata endpoint is:

`https://<your-domain>/.well-known/oauth-protected-resource`

The unauthenticated health endpoint is:

`https://<your-domain>/healthz`

## Important: OAuth provider is required

WhatsApp contains private messages and the MCP server exposes write tools. Do not expose it anonymously.

The repository implements resource-server JWT validation (JWKS, issuer, audience, expiration, and optional scopes). It does **not** create an OAuth authorization server or user-login page. Before connecting ChatGPT, configure an established OAuth 2.1 identity provider (for example, a provider that supports MCP authorization, authorization-code + PKCE S256, refresh tokens, and the `resource` parameter).

Configure that provider to:
- publish OAuth authorization-server metadata;
- support authorization-code flow with PKCE S256;
- support ChatGPT's configured client-registration mode (CIMD or DCR);
- issue signed JWT access tokens with `iss`, `aud`, and `exp`;
- publish a JWKS endpoint;
- issue the configured audience `MCP_JWT_AUDIENCE`;
- include scopes such as `whatsapp.read` and, when write access is approved, `whatsapp.send`;
- issue refresh tokens / offline access so ChatGPT can renew the connection.

Set the issuer, JWKS URL, issuer claim, and audience in `.env`. The authorization server's resource metadata and token claims must agree exactly. Do not guess these values.

## Deploy

1. Create DNS A/AAAA records for `MCP_DOMAIN` pointing to the deployment host.
2. Copy `.env.example` to `.env` and fill in the real OAuth provider values.
3. Keep `.env` private; never commit it or paste tokens into issues.
4. Start the services with `docker compose up -d --build`.
5. Check `https://<your-domain>/healthz`.
6. Scan the WhatsApp QR code from the bridge container logs:
   `docker compose logs -f whatsapp-bridge`.
7. Check the MCP endpoint and OAuth metadata before adding it to ChatGPT.

Caddy obtains and renews the HTTPS certificate automatically when DNS and inbound ports 80/443 are correctly configured.

## Add in ChatGPT

In ChatGPT on the web, open Plugins, choose **Add custom MCP server**, enter the HTTPS MCP endpoint (`https://<your-domain>/mcp`), choose OAuth, complete the provider's consent flow, and create the plugin. Review the discovered tools and keep write actions disabled until you have tested the connection.

**Plan limitation:** OpenAI's current Help Center says custom MCP server connections are available on ChatGPT Business and Enterprise/Edu (web). They are not listed as available on Free. Because this GitHub account is currently using ChatGPT Free, the server can be prepared and hosted, but it cannot be added directly to this Free ChatGPT account unless the plan/workspace changes. See https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt.

## Deployment readiness and limitations

The Docker Compose stack is intended for a small VPS or another host that supports Docker Compose, persistent named volumes, inbound TCP ports 80/443, and a stable public DNS name. The WhatsApp bridge session and message database must remain on persistent storage; do not deploy this stack to a free tier that sleeps or discards its filesystem. The MCP process now honors the platform-provided `PORT` variable when `MCP_PORT` is not set.

A real deployment is not complete until the operator supplies a domain, host, and OAuth authorization-server settings, then scans the WhatsApp QR code and verifies the actual ChatGPT OAuth handshake. Those account-specific steps cannot be safely fabricated in a repository commit.

## Local-only bearer-token smoke test

For a private local test only, set `MCP_AUTH_MODE=bearer` and a long random `MCP_BEARER_TOKEN`. This is not a replacement for the OAuth flow expected for a user-linked ChatGPT connector.

## Data and reconnection

The Docker named volume `whatsapp-data` persists the WhatsApp device session and message database across container restarts. The bridge service uses Docker's `unless-stopped` restart policy. If WhatsApp explicitly logs the linked device out, scan a fresh QR code; restarting the container cannot bypass WhatsApp re-authentication.

The bridge REST API is only exposed on the internal Docker network, not published to the public host. Only the authenticated MCP endpoint is reverse-proxied through Caddy.
