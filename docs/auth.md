# ADR: Client authentication for hexos-mcp ("Can I use OAuth / my HexOS user?")

- **Status:** Accepted (2026-12-18), with the user's choices recorded in section 4
- **Date:** 2026-12-18
- **Scope:** How MCP clients authenticate to hexos-mcp. The separate leg from hexos-mcp to TrueNAS is covered only where it matters (section 5).

Citations like [S3] point to the [Sources](#sources) list at the end. All sources were checked on the date above. Statements marked **(unverified)** are our reading or inference and have not been tested.

## Summary

- **"My HexOS user": no.** HexOS has no public OAuth or OIDC provider and no public API [S20–S23]. We will not build on the private `api.hexos.com` API.
- **"OAuth": not needed today.** The MCP spec makes authorization optional [S1]. Every Claude surface can send a static bearer token [S6, S7, S9], so the current token keeps working.
- **The real limit is reachability, not auth.** claude.ai, Claude Desktop and Claude mobile reach custom connectors from Anthropic's cloud over public HTTPS on port 443 [S7]. A LAN-only server works only from Claude Code.
- **Decision (the user's choice):**
  - The server must be reachable from Claude Code and from claude.ai, Desktop and mobile, so it needs a public HTTPS address.
  - **Now:** HexOS Anywhere (which the user already has) with "Require sign-in" off for this app only, plus the static bearer token, generated with `openssl rand -hex 32`. The server stays read-only. This is option C with HexOS Anywhere as the public path.
  - **Upgrade path:** Cloudflare Tunnel + Cloudflare Access in **Managed OAuth** mode (option D), if write tools are ever added or per-person access is wanted.
  - Make the auth layer pluggable now (done in this branch). Don't run our own authorization server. Don't map identities to TrueNAS users.

## 1. Context

There are two separate auth layers today:

1. **Client → hexos-mcp:** a static bearer token (`MCP_AUTH_TOKEN`, at least 32 characters), compared in constant time. `/healthz` is open. The server speaks plain HTTP on the LAN (default port 8765).
2. **hexos-mcp → TrueNAS:** a TrueNAS API key for a read-only user. It is sent with `auth.login_ex` / `API_KEY_PLAIN` over `wss://`, and the certificate is pinned.

The user asked whether they can log in with OAuth, ideally with their HexOS account. Constraints:

- This is a single-household home NAS.
- The server is read-only.
- The project should stay small, with no hosted backend.
- Secrets live in files on the box.

## 2. Findings

### 2.1 The MCP authorization spec (latest revision: 2026-07-28)

From the authorization spec [S1] and its discovery page [S2]:

- **Authorization is optional.** The spec says "Authorization is **OPTIONAL** for MCP implementations." *If* an HTTP server supports it, it SHOULD follow the spec. A static bearer token is therefore allowed; it just isn't "MCP OAuth".
- **Roles.** The MCP server is an OAuth 2.1 *resource server*. The authorization server (AS) can be separate, and the spec leaves its implementation out of scope.
- **Protected resource metadata (RFC 9728) is a MUST for an OAuth-enabled server.** The server advertises its AS in an `authorization_servers` list, using one or both of:
  - `WWW-Authenticate: Bearer resource_metadata="…"` on the 401
  - a well-known URI: `/.well-known/oauth-protected-resource[/<mcp-path>]`
- **AS discovery.** Clients MUST support both RFC 8414 metadata and OpenID Connect Discovery, and MUST check that the `issuer` matches.
- **Client registration.** Clients MUST obtain a client ID in one of three ways:
  - Client ID Metadata Documents (CIMD): SHOULD
  - pre-registration
  - Dynamic Client Registration (RFC 7591): MAY, and now marked *deprecated*, kept only for backwards compatibility
- **Resource indicators (RFC 8707).** Clients MUST send `resource=<canonical server URI>`. Servers MUST validate that each token was issued for them (its audience).
- **No token passthrough.** "MCP servers **MUST NOT** accept or transit any other tokens." This matters for section 5.
- **Other requirements:** PKCE is required, and RFC 9207 `iss` validation is new in this revision.

### 2.2 What Claude clients support today

From Anthropic's connector docs [S6, S7] and the Claude Code MCP docs [S9]:

| Surface | Static bearer header? | OAuth | Reaches a LAN-only server? |
|---|---|---|---|
| claude.ai (web) custom connector | **Yes.** "Request headers" / "API key" (`static_headers`), on Free, Pro, Max, Ultra, Team and Enterprise [S6, S7] | Yes: CIMD, DCR, or your own client ID and secret; callback `https://claude.ai/api/mcp/auth_callback` [S6] | **No.** "Claude connects to the server from Anthropic's infrastructure … reach it from the public internet on port 443" [S7] |
| Claude Desktop / mobile (connectors) | Same as claude.ai, because they share the connector infrastructure [S6] | Same as claude.ai [S6] | **No**, for remote connectors (same path as claude.ai) [S6, S7]. A local desktop extension (MCPB) runs on your computer [S7]; a local bridge to a LAN server would be a workaround **(unverified)**. |
| Claude Code | **Yes.** `claude mcp add --transport http … --header "Authorization: Bearer …"`, or a `headersHelper` [S9] | Yes: `/mcp` or `claude mcp login`, with a loopback redirect [S6, S9] | **Yes.** It connects from your machine. The docs say so only indirectly: they discuss refusing `http://` token endpoints "on your local network" [S9]. |
| Enterprise "MCP tunnels" | n/a | n/a | Lets claude.ai reach private servers, but only on Claude Enterprise (and in research preview on Claude Platform) [S8]. Not relevant for a home user. |

Details that matter for any future OAuth work:

- **Static credentials.** Anthropic says a static credential must not be used "to identify the user" (on a Team plan, everyone in the organization shares it) [S6]. That's fine for a single user.
- **Discovery.** Claude needs a `401` that carries a `resource_metadata` pointer. It uses only the *first* `authorization_servers` entry, and the AS must be reachable from Anthropic's egress IP range [S6].
- **No client credentials grant.** A machine-to-machine `client_credentials` grant "isn't supported" [S6]. So an OAuth "client credentials shim" would not help Claude.
- **OAuth and headers combined.** An OAuth connection can also send extra request headers, but not `Authorization`, because OAuth uses it [S7].

### 2.3 The official `mcp` Python SDK (resource-server side)

Checked in the SDK repository [S10] at tags `v1.10.0`, `v1.12.0`, `v1.29.1`, `v1.30.0` and `v2.3.0`:

- **`TokenVerifier`** (in `mcp.server.auth.provider`) is a protocol with `async verify_token(token) -> AccessToken | None`.
  - It exists since **1.10.0**.
  - `AccessToken` has `token`, `client_id`, `scopes`, `expires_at` and `resource`. `subject` and `claims` were added by 1.29.x.
- **`AuthSettings`** (in `mcp.server.auth.settings`) takes `issuer_url`, `resource_server_url` and `required_scopes`. Pass it to `FastMCP(auth=…, token_verifier=…)` and the SDK will:
  - wrap the Streamable HTTP endpoint in `RequireAuthMiddleware`, which returns a 401 with `resource_metadata`
  - serve the RFC 9728 metadata route

  This works in 1.12, which is the repo's current floor (`mcp>=1.12,<2`).
- **`validate_token_resource`** (refuses tokens whose `resource` ≠ `resource_server_url`) exists only from **1.30.0**. Unset, it gives a deprecation warning; 3.0 will make it the default.
- **SDK 2.x** has shipped (2.0.0 on 2026-07-28, latest 2.3.0). `FastMCP` is now `MCPServer` (`from mcp.server import MCPServer`). `TokenVerifier` is still there. Moving beyond `<2` is a separate migration.
- **Implication:** any real OAuth support should use the SDK's `TokenVerifier` and `AuthSettings` rather than hand-rolled metadata routes. Our own `Authenticator` interface (section 6) mirrors `AccessToken` so an adapter is trivial. We still need our own middleware for the static-token mode, because `AuthSettings` would publish an AS that doesn't exist.

### 2.4 Can a HexOS account be the identity provider?

**No. There is no public HexOS OAuth/OIDC provider, and no public API.**

- **Forum statements.** In the "Introducing HexOS Local" thread (2025-11-25), staff wrote: "We also do have plans to implement oAuth and 2FA in the future" [S20]. That is a plan, not a shipped feature, and it concerns logging in to HexOS, not acting as a provider for third parties.
- **SSO request.** The "SSO Support" feature request (from 2024-12, asking for OAuth2/OIDC/LDAP) got an admin reply, "We'll add this to the list", and no further status [S21].
- **The private API.** The "Rest API" thread describes `api.hexos.com` as an undocumented API that uses cookies and "could change at any moment". That comes from a community member, not staff [S22].
- **Our own checks.**
  - We found no HexOS developer, OAuth or OIDC documentation.
  - Fetching `/.well-known/openid-configuration` on `api.hexos.com` and `deck.hexos.com` returned no discovery document [S23].
  - This is weak negative evidence: the fetches returned empty bodies, not a clear 404, and the docs site renders client-side.
- **TrueNAS Connect** (iXsystems' cloud management service) has its users sign in to Connect with Google, GitHub or Microsoft [S16]. It is not documented as a provider for third parties, and HexOS does not use it **(unverified)**.

We already decided not to build on the cookie-only private API. Nothing found changes that.

## 3. Options

Each option is rated for a home user on setup effort, security, what it enables, and what breaks.

### A. Keep the static bearer token (status quo), on LAN or a VPN

- **Effort:** none.
- **Security:**
  - The server only enforces a minimum length (32 characters), not randomness. Generated with `openssl rand -hex 32` (256 bits) and compared in constant time, the token can't realistically be brute-forced. A predictable token, such as a word or a repeated character, passes the length check but offers no such protection. That matters most if the server is exposed publicly (option C).
  - The risks are a token leaking (shell history, client config) and the lack of identity and expiry. Rotation is manual: change the file, restart the app, update the clients.
  - Plain HTTP on the LAN means anyone who can sniff LAN traffic can read the token. Accepted for a home LAN.
- **Enables:** Claude Code [S9]. claude.ai only if the server is also public (see option C).
- **Breaks:** nothing.

### B. Tailscale (Serve on the tailnet, optionally identity headers or tsnet)

- **What it is:** Tailscale Serve proxies a local service to your tailnet over HTTPS. It adds `Tailscale-User-Login` and `Tailscale-User-Name` headers, strips spoofed copies, and does not set them for tagged devices [S11].
- **Caveat on identity headers:** Tailscale warns the backend must listen only on localhost, or "any user that can call your service directly … could trivially provide their own values" [S11].
  - Our container publishes a port on the LAN, so we must not trust these headers unless the port is unpublished and only the Tailscale sidecar can reach it.
  - Funnel traffic carries no identity headers [S11].
- **tsnet** (embedding Tailscale in the server) is a Go library, which doesn't fit a Python server **(unverified for Python bindings)**.
- **Availability:** a Tailscale app is in the TrueNAS community catalog [S18]. Whether HexOS's own catalog offers it is **unverified** (HexOS supports "Install via YAML" either way).
- **Effort:** low.
- **Security:** good. The server is never on the public internet, and the bearer token is still required.
- **Enables:** Claude Code from anywhere on your tailnet.
- **Breaks:** claude.ai, Desktop and mobile connectors, because Anthropic's cloud is not on your tailnet.

### C. Public HTTPS plus the static token (HexOS Anywhere, Tailscale Funnel, or Cloudflare Tunnel without Access)

- **What it is:**
  - Funnel exposes a local service publicly on ports 443, 8443 or 10000. It is in beta and available on all plans [S12].
  - Then add the token in claude.ai under **Request headers → Authorization: Bearer** [S7].
- **Effort:** low.
- **Security:**
  - The read-only NAS API is now on the internet, guarded only by one static token.
  - A leaked token gives anyone read access to app configs (redacted), pools and shares.
  - There is no MFA and no per-user revocation.
  - You could restrict access to Anthropic's published egress IPs [S6] at a proxy. Funnel itself has no such filter **(unverified)**.
- **Enables:** every Claude surface, with no code change.
- **Breaks:** nothing, but the exposure goes up.

### D. Cloudflare Tunnel + Cloudflare Access with Managed OAuth (the upgrade path)

> **Managed OAuth, not the browser login.** Access's ordinary mode puts an interactive browser sign-in page in front of the app. claude.ai's connector can't complete that, so plain Access breaks claude.ai. That is what `docs/deploy-hexos.md` warns about. This option is different: Managed OAuth makes Access an OAuth authorization server, which claude.ai talks to through the MCP authorization flow **(unverified end-to-end, see below)**.

- **What it is:**
  - **Tunnel:** `cloudflared` makes an outbound-only connection, so there's no port-forward. It's in the TrueNAS community catalog [S18].
  - **Managed OAuth:** turns Access into "a standard OAuth 2.0 authorization server for your application". It serves RFC 8414/9728 metadata, supports DCR (including loopback redirects for CLI clients) and returns a 401 with `WWW-Authenticate` to non-browser clients [S13].
  - **Logins:** users sign in with an identity provider configured in Access (GitHub, Google, or one-time PIN). A policy then allows only your email address.
- **What the origin receives:** a signed `Cf-Access-Jwt-Assertion` header, which it must validate [S13, S14].
- **Cost:** the Zero Trust Free plan includes Access and tunnels for up to 50 users [S15].
- **Effort:** medium.
  - You need a domain on Cloudflare.
  - Configuration: Access app, Access policy, enable Managed OAuth.
  - One new authenticator in hexos-mcp to validate the Access JWT (signature against the team's JWKS, the `aud` tag, expiry). This adds a JWT dependency.
- **Security:** strong for a home user.
  - Real per-person identity. MFA only if the chosen identity provider enforces it: one-time PIN alone is not MFA, and GitHub or Google sign-in is only as strong as that account's own MFA settings.
  - The policy is enforced at Cloudflare's edge, before traffic reaches the box.
  - Revoke access with one click.
  - TLS is terminated at Cloudflare. Cloudflare therefore sees the traffic, which is a privacy trade-off.
- **What's not verified:** claude.ai talking to Access Managed OAuth end-to-end has not been tested **(unverified)**. Claude supports DCR by default [S6], and Access needs RFC 8707 support from the client [S13], which the MCP spec requires of clients [S1].
- **Breaks:** if Cloudflare Access is down or misconfigured, remote access stops. LAN access through option A keeps working when combined with `AnyOfAuthenticator`.

### E. Self-hosted identity provider on the box (Pocket ID, Authelia, Authentik, Keycloak)

- **Availability:** all four are in the TrueNAS **community** catalog [S17, S18]. What HexOS's own catalog offers is **unverified**.
- **Effort:** medium to high. You run another stateful app with its own database and backups.
  - For claude.ai, the identity provider must *also* be publicly reachable over HTTPS from Anthropic's IP range [S6], so you need option C or D's exposure anyway.
  - Claude Code refuses `http://` token endpoints on the LAN [S9], so the identity provider needs a real TLS certificate.
- **Compatibility caveats:**
  - Claude falls back to DCR, or you register a client and enter its client ID and secret in the connector dialog [S7]. Pre-registration avoids needing DCR.
  - RFC 8707 support varies. A third-party report (Dec 2025) says Authelia did not implement resource indicators and had DCR only on its roadmap [S19]; Authelia's roadmap still lists DCR [S19b].
  - We could not confirm DCR or RFC 8707 support for Pocket ID.
  - Without RFC 8707, the token's audience is usually the client ID. hexos-mcp would then have to pin the expected audience and issuer itself, which is weaker than the spec's resource binding but acceptable for one user **(our assessment)**.
- **Security:** good once set up, but you now operate an authentication system on the same box you're protecting. Its compromise or misconfiguration is your problem.
- **Enables:** the full MCP OAuth flow, multiple household users, and passkeys (Pocket ID).
- **Breaks:** more moving parts, and certificate and DNS work.

### F. GitHub or Google directly as the authorization server, with an allowlist

- **The fit is poor.**
  - The MCP server must validate that a token was issued *for it* [S1].
  - GitHub OAuth access tokens are opaque GitHub API tokens. The only way to check one is to call GitHub with it, which is close to the token passthrough and confused-deputy patterns the spec warns about [S1].
  - GitHub added PKCE support in 2025 but doesn't require it [S25].
  - Google access tokens for its own APIs aren't meant to be validated by third-party resource servers either **(our assessment)**.
- **Better use:** as the *upstream* login behind a broker that issues tokens for hexos-mcp: Cloudflare Access (option D), Authentik, or Keycloak.
- **Verdict:** use only via D or E.

### G. Static token plus an OAuth "client credentials" shim

- **Rejected.** Claude does not support the `client_credentials` grant [S6].
- **Claude Code and claude.ai both accept static headers,** so no Claude client needs a shim.
- **A fake authorization-code server** that auto-approves would be OAuth theatre: more code and more attack surface, and no stronger than the token it wraps.

### H. TrueNAS as the identity provider, or per-user TrueNAS tokens

See section 5. **Rejected.**

## 4. Decision

The user decided (2026-12-18):

- **Surfaces:** Claude Code and claude.ai, Desktop and mobile. So the server needs a public HTTPS address.
- **Public path:** HexOS Anywhere, which the user already has.

1. **Now:** option C via HexOS Anywhere: the static bearer token as the only supported mechanism, read-only tools only.
   - Turn Anywhere's "Require sign-in" off for this app only; it would block the MCP client. The token is then the only lock, so generate it with `openssl rand -hex 32` and keep it in the secrets file.
   - Use the Anywhere HTTPS address from every client, Claude Code included. The LAN port is plain HTTP, and the same token opens the public address.
   - Still to verify on the box: that a YAML app gets an Anywhere address, and that Anywhere passes `/mcp` and the `Authorization` header through (`docs/deploy-hexos.md`).
   - Refactor client auth into a pluggable `Authenticator` interface (done in this branch, section 6).
2. **Upgrade path (option D):** Cloudflare Tunnel + Access Managed OAuth, with an email allowlist. Trigger it if write tools are ever added, if per-person access is wanted, or if Anywhere doesn't work for a YAML app.
   - Implement a `CloudflareAccessAuthenticator` and run it next to the static token with `AnyOfAuthenticator`, so the LAN keeps working.
3. **Only for several household users, or a strong preference for self-hosting:** option E as a pure resource server using the SDK's `TokenVerifier` and `AuthSettings`. Pin the issuer and audience, and serve RFC 9728 metadata.
4. **Not planned:**
   - a HexOS-account login (no provider exists)
   - TrueNAS as an identity provider, or per-user TrueNAS tokens
   - GitHub or Google directly as the authorization server
   - a client-credentials shim
   - running our own authorization server inside hexos-mcp

## 5. TrueNAS as an identity provider, and per-user TrueNAS tokens

### What TrueNAS offers

- **No OIDC or OAuth in either direction.** The TrueNAS API docs for 25.10 and 27.1 list these `auth.login_ex` mechanisms: `API_KEY_PLAIN`, `PASSWORD_PLAIN`, `TOKEN_PLAIN` and `OTP_TOKEN`, plus `SCRAM` (API keys only) in 27.x [S26, S27].
  - There is a `REDIRECT` response type ("authentication must be performed on a different server"), but no named protocol.
  - Nothing documents TrueNAS *issuing* OIDC tokens to third parties.
- **No external login for the web UI either.** A 2026 community feature request for native OIDC web-UI login is open, with no iXsystems decision in the thread. A non-staff commenter there expects external auth to be tied to a TrueNAS Connect subscription or an Enterprise license [S28]. That last point is hearsay.
- **`auth.generate_token(ttl=600, attrs={}, match_origin=true, single_use=false)`** returns a TrueNAS session token for the *already authenticated* caller [S29, S30].
  - `ttl=null` means it never expires.
  - Its required roles are not listed in the docs.
  - As we read it, you cannot mint a token for *another* user without first authenticating as that user **(unverified)**.

### Mapping an end user's identity to TrueNAS permissions

Doing this means one of two things:

- hexos-mcp stores a TrueNAS credential per mapped user (an identity → API-key table), or
- the user's TrueNAS token travels through the MCP client.

### Risks

1. **Token passthrough.** Accepting TrueNAS tokens as MCP bearer tokens, or handing them out, breaks "MUST NOT accept or transit any other tokens" [S1]. It would also put a TrueNAS session credential into Anthropic's connector storage.
2. **More secrets, larger blast radius.** One credential per user, plus a mapping table. A mapping bug becomes a privilege escalation.
3. **Long-lived tokens.** `ttl=null` gives a token that never expires. `match_origin` helps only when the origin is stable.
4. **Login rate limits.** TrueNAS rate-limits logins (see `truenas.py`). Per-user sessions multiply the logins and break the single-connection design.
5. **Little benefit.** The tools are read-only, and the box serves one household. Real per-user permissions in TrueNAS mostly matter for write access.
6. **HexOS owns its own keys.** HexOS uses its own TrueNAS API keys, and its docs warn not to delete them [S23b]. Per-user automation that touches users or keys risks interfering with HexOS.

### Not ruled out

The *server → TrueNAS* leg could later move from `API_KEY_PLAIN` to `SCRAM` on TrueNAS 27+, so the raw key is never sent [S27]. That is independent of client auth. Which TrueNAS version HexOS ships is **unverified**.

## 6. What changed in this branch

The change is a refactor only. Behaviour is unchanged, and `server.py` still uses one static token.

- `hexos_mcp.auth.Authenticator`: a protocol, `async authenticate(headers) -> Principal | None`.
- `Principal(subject, client_id, scopes)`: mirrors the SDK's `AccessToken` fields.
- `StaticTokenAuthenticator`: today's constant-time token check.
- `AnyOfAuthenticator`: tries several authenticators in order, for migrations (for example, static token *or* Cloudflare Access JWT).
- `AuthMiddleware(app, authenticator, challenge=…)`:
  - keeps `/healthz` open and lets lifespan scopes pass through
  - fails closed if an authenticator raises
  - puts the `Principal` in the ASGI scope under `hexos_mcp.principal`
  - takes a configurable `WWW-Authenticate` challenge, so a later OAuth mode can add `resource_metadata="…"`
- `BearerAuthMiddleware(app, token)`: kept as a compatible wrapper.
- `tests/test_auth.py`: covers the above.

No new dependencies or configuration variables were added.

## 7. Phased plan

| Phase | What | Code | User effort |
|---|---|---|---|
| 0 (this branch) | Pluggable `Authenticator` and ADR | Done | none |
| 1 (chosen) | HexOS Anywhere + static token: deploy-guide section with the hardening steps and a test on the box; Claude Code `--header` example; state that claude.ai needs public HTTPS | Docs only | low |
| 2a (optional) | README: Funnel + static-token recipe for claude.ai, with the exposure warning | Docs only | low |
| 2b (upgrade path) | `CloudflareAccessAuthenticator`: validates `Cf-Access-Jwt-Assertion` (JWKS from the team domain, `aud` tag, `exp`). Config: `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`. Combined with the static token through `AnyOfAuthenticator`. Test end-to-end with claude.ai and Claude Code. | New module, adds a JWT dependency | medium |
| 3 (only if needed) | OAuth resource-server mode with a self-hosted identity provider: SDK `TokenVerifier` adapter to `Authenticator`, RFC 9728 metadata, issuer and audience pinning. Consider moving to `mcp>=1.30` for `validate_token_resource`, or to 2.x. | Moderate | medium to high |

## 8. Open questions for the user

Answered on 2026-12-18: Claude Code plus claude.ai, Desktop and mobile; public exposure via HexOS Anywhere (already in use). Still open:

1. Is it only you, or should other household members have their own identity? (Decides whether option E is ever needed.)
2. Which TrueNAS version does your HexOS box run? This decides whether SCRAM is available for the TrueNAS leg.

## Sources

- [S1] MCP spec 2026-07-28, Authorization: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization (also at `/specification/latest/…`)
- [S2] MCP spec 2026-07-28, Authorization Server Discovery: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery
- [S6] Claude docs, Authentication for connectors: https://claude.com/docs/connectors/building/authentication
- [S7] Claude docs, Add a connector that isn't in the directory: https://claude.com/docs/connectors/custom/add-unlisted
- [S8] Claude Platform docs, MCP tunnels: https://platform.claude.com/docs/en/agents-and-tools/mcp-tunnels/overview
- [S9] Claude Code docs, MCP: https://code.claude.com/docs/en/mcp
- [S10] MCP Python SDK: https://github.com/modelcontextprotocol/python-sdk (`src/mcp/server/auth/provider.py`, `settings.py`, `fastmcp/server.py` at tags v1.10.0, v1.12.0, v1.29.1, v1.30.0, v2.3.0)
- [S11] Tailscale, Serve (identity headers): https://tailscale.com/kb/1312/serve
- [S12] Tailscale, Funnel: https://tailscale.com/kb/1223/funnel
- [S13] Cloudflare, Access Managed OAuth: https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/
- [S14] Cloudflare, Secure MCP servers / SaaS MCP with Access: https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/saas-mcp/
- [S15] Cloudflare Zero Trust plans: https://www.cloudflare.com/plans/zero-trust-services/
- [S16] TrueNAS Connect, Getting started: https://connect.truenas.com/docs/tutorial/getting-started/
- [S17] TrueNAS Apps, Pocket ID (community): https://apps.truenas.com/catalog/pocket-id_community/
- [S18] TrueNAS Apps catalog (Authelia, Authentik, Keycloak, Cloudflared, Tailscale, Pocket ID, all on the community train): https://apps.truenas.com/catalog/
- [S19] Third-party research note on Authelia and MCP OAuth (Dec 2025; may be outdated): https://glama.ai/mcp/servers/@cameronsjo/mouse-mcp/blob/d8a1a53fcb9b0945c53e16a23645c161b8187f38/docs/roadmap/research-authelia-oauth.md
- [S19b] Authelia roadmap, OpenID Connect 1.0 Provider: https://www.authelia.com/roadmap/active/openid-connect-1.0-provider/
- [S20] HexOS Hub, "Introducing HexOS Local" (2025-11-25): https://hub.hexos.com/topic/4065-introducing-hexos-local/
- [S21] HexOS Hub, "SSO Support" feature request: https://hub.hexos.com/topic/513-sso-support/
- [S22] HexOS Hub, "Rest API": https://hub.hexos.com/topic/672-rest-api/
- [S23] Our own fetches of `https://api.hexos.com/.well-known/openid-configuration` and `https://deck.hexos.com/.well-known/openid-configuration` (2026-12-18): no discovery document returned.
- [S23b] HexOS docs, Connection issues (mentions the HexOS TrueNAS API keys; per search snippet, as the page renders client-side): https://docs.hexos.com/troubleshooting/connection
- [S25] GitHub changelog, PKCE support for OAuth and GitHub App authentication (2025-07-14): https://github.blog/changelog/2025-07-14-pkce-support-for-oauth-and-github-app-authentication/
- [S26] TrueNAS API v25.10, `auth.login_ex`: https://api.truenas.com/v25.10/api_methods_auth.login_ex.html
- [S27] TrueNAS API v27.1.0, `auth.login_ex`: https://api.truenas.com/v27.1.0/api_methods_auth.login_ex.html
- [S28] TrueNAS forums, "Native OIDC … Authentication for Web UI Login" (2026): https://forums.truenas.com/t/native-oidc-openid-connect-azure-entra-id-authentication-for-web-ui-login/66149
- [S29] TrueNAS API v25.10, `auth.generate_token`: https://api.truenas.com/v25.10/api_methods_auth.generate_token.html
- [S30] TrueNAS API v27.1.0, `auth.generate_token`: https://api.truenas.com/v27.1.0/api_methods_auth.generate_token.html
