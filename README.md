# hexos-mcp

An **unofficial** [MCP](https://modelcontextprotocol.io) server for [HexOS](https://hexos.com), the home-NAS OS built on TrueNAS SCALE. It lets an AI assistant such as Claude look at your NAS: system health, apps and their configuration, storage and folders.

> **Not affiliated with, endorsed by, or supported by HexOS or iXsystems/TrueNAS.** It uses the public TrueNAS API that HexOS runs on. HexOS has no public API, and this project does not use HexOS's private dashboard API.

**Status: early skeleton (v0.1).** The tools are read-only. Nothing has been tested against a real HexOS box yet; see [Known gaps](#known-gaps).

## What it does

The tools use HexOS terms and call the TrueNAS JSON-RPC API (`wss://<box>/api/current`) underneath. The server ships its own HexOS knowledge, so you don't need to install a separate skill or prompt:

- **Tool code** does the mapping between HexOS and TrueNAS.
- **Tool descriptions** say when to use each tool, for example: "apps from the HexOS catalog are managed by HexOS; change them in the HexOS dashboard".
- **Server instructions** set the ground rules: read-only, check live state first, don't touch what HexOS owns.
- **`get_hexos_guide(topic)`** returns longer background write-ups.

| Tool | What it returns |
|---|---|
| `system_overview` | TrueNAS version, whether the HexOS app is running, uptime, hardware, pool usage and health, active alerts, app counts by state |
| `list_apps` | Apps with state, version, images, available updates, portals, how TrueNAS installed them, and whether HexOS manages them where that's known |
| `app_details(name)` | Containers, images, ports, volume mounts and app config, including the Compose file for custom apps. **Secrets are redacted.** |
| `storage_health` | Pools, last scrub/resilver, devices with errors, disks, scrub schedules, storage alerts |
| `list_folders` / `folder_details(folder)` | Datasets with usage and SMB/NFS shares. Datasets that HexOS shows as folders (those with an SMB share) are marked. |
| `get_hexos_guide(topic)` | Background on `overview`, `apps`, `storage` or `safety` |

## Install on HexOS

The full walkthrough, including how Claude can reach the server and what is still unverified, is in [docs/deploy-hexos.md](docs/deploy-hexos.md). In short:

1. **Publish the image** (maintainer, once). Push a `v*` tag so the release workflow publishes `ghcr.io/timostaudinger/hexos-mcp:<version>`, then make the GHCR package **public**. New packages are private, and the box pulls without credentials.
2. **Open the TrueNAS UI.** HexOS has no screens for the next steps. In the Command Deck, go to **Settings** > **TrueNAS** and click **TrueNAS**, or browse to `https://<box>/ui/`.
3. **Create a read-only user and API key.**
   - Add a group with the **Read-Only Administrator** privilege, and a user (for example `mcp-readonly`) in it.
   - Create an API key for that user. Don't use your admin account.
   - Don't touch HexOS's own `HexOS2` key.
4. **Get the certificate fingerprint** of the TrueNAS web UI. From a machine on your LAN, run:
   ```sh
   openssl s_client -connect <box-ip>:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```
   If HexOS "direct connections at home" moved the TrueNAS UI off 443, use that port here and in `TRUENAS_HOST`.
5. **Create the secrets folder.** Put two files, `truenas_api_key` and `mcp_auth_token` (generate the token with `openssl rand -hex 32`), in a folder readable by **uid 568**. That is the TrueNAS `apps` user, which the container runs as.
6. **Install the app.** In the TrueNAS UI, open Apps > Discover Apps > Custom App > **Install via YAML**. Name the app `hexos-mcp` and paste [`compose.yaml`](compose.yaml) with every `<placeholder>` filled in.
   - You can also set `TRUENAS_API_KEY` and `MCP_AUTH_TOKEN` directly instead of using files, but then they show up in the app's config.
7. **Connect Claude** to `http://<box>:8765/mcp` (Streamable HTTP) with the header `Authorization: Bearer <token>`.
   - **Claude Code** connects from your computer, so a LAN or Tailscale address works.
   - **claude.ai, Claude Desktop and mobile custom connectors** connect from Anthropic's cloud. They need a public HTTPS URL, such as Cloudflare Tunnel or possibly HexOS Anywhere; see the guide.
   - Never port-forward 8765.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `TRUENAS_HOST` | yes* | Host or IP of the box (`host[:port]`). Builds `wss://<host>/api/current`. |
| `TRUENAS_URL` | yes* | Full URL instead of `TRUENAS_HOST`. Must be `wss://`. |
| `TRUENAS_USERNAME` | yes | The user the API key belongs to |
| `TRUENAS_API_KEY` / `TRUENAS_API_KEY_FILE` | yes | The API key, or a path to a file containing it |
| `TRUENAS_CERT_FINGERPRINT` | recommended | SHA-256 fingerprint of the TrueNAS certificate to pin (hex, colons optional) |
| `TRUENAS_CA_FILE` | alternative | CA bundle, if the box has a certificate from your own CA |
| `MCP_AUTH_TOKEN` / `MCP_AUTH_TOKEN_FILE` | yes | Bearer token that clients must send (at least 32 characters) |
| `MCP_PORT` / `MCP_HOST` | no | Listen port and address. Defaults: `8765`, `0.0.0.0`. |
| `TRUENAS_TIMEOUT` | no | Seconds per API call. Default: `30`. |

\* Set exactly one of `TRUENAS_HOST` and `TRUENAS_URL`.

If neither `TRUENAS_CERT_FINGERPRINT` nor `TRUENAS_CA_FILE` is set, the server uses normal certificate verification against the system CA store. That fails for a self-signed certificate, and the error message says how to fix it.

## Security

- **Read-only.** Every tool is read-only and annotated `readOnlyHint`. Use a read-only TrueNAS user as well, so the TrueNAS side enforces it too.
- **Authentication is always on.** The server refuses to start without `MCP_AUTH_TOKEN`. Every request except `GET /healthz` needs the bearer token, and the token is compared in constant time. OAuth and HexOS-account login are not supported; see [docs/auth.md](docs/auth.md) for why and for the options.
- **TLS to TrueNAS is never skipped.** You either pin the certificate's SHA-256 fingerprint or verify it against a CA. With pinning, the certificate is checked before the API key is sent. Plain `ws://` is refused, because API-key login sends the raw key.
- **Secrets are redacted server-side** before anything reaches the model:
  - values under secret-looking keys (`password`, `token`, `api_key`, `secret`, …)
  - `KEY=value` and `key: value` lines in env lists and Compose YAML
  - auth headers
  - credentials in URLs
  - well-known token formats: Dynatrace, GitHub, GitLab, Slack, AWS, JWT, PEM private keys

  This is best effort. A secret stored under an innocent-looking name can slip through.
- **One persistent connection.** The server logs in to TrueNAS once and keeps the connection open, because TrueNAS rate-limits logins (20 per minute, then a 10-minute cooldown).
- **Hardened container.** The image runs as the non-root TrueNAS `apps` user (568:568). The sample compose file sets `read_only` (with a `/tmp` tmpfs), `no-new-privileges` and `cap_drop: ALL`.

## Known gaps

- **Untested against a real box.** The deployment steps also have open points; see [Needs verification on the box](docs/deploy-hexos.md#needs-verification-on-the-box). The API method names and response shapes come from the TrueNAS 25.04 API docs, and the unit tests use a mocked client. Calls marked `VERIFY` in `src/hexos_mcp/tools.py` were not confirmed in those docs: `pool.query`, `pool.dataset.query`, `disk.query` and `sharing.smb.query`.
- **HexOS mapping is partly known.** [docs/mapping.md](docs/mapping.md) lists the findings and their sources. It also explains how to run `scripts/discover_hexos_mapping.py` on your box to fill in the rest. Still open, marked `TODO(hexos-mapping)` in `src/hexos_mcp/hexos.py`:
  - telling HexOS-installed apps from TrueNAS-installed ones (`hexos_managed` is `"unknown"` for every app except HexOS itself)
  - which name HexOS shows for a folder, and how it handles system folders
  - where the HexOS version is exposed
- **No container logs yet.** TrueNAS exposes logs only as an event subscription (`app.container_log_follow`), which isn't implemented.
- **No file contents.** Files inside app volumes can't be read through the API. For example, if a collector reads its config from a host path, `app_details` shows the mount but not the file.
- **No write tools.** These may come later, behind a separate key and flag, and only for things HexOS doesn't own, such as custom YAML apps.

## Development

```sh
pip install -e ".[dev]"
pytest
```

The tests under `tests/` use a fake TrueNAS client (`tests/fake_truenas.py`) whose data is shaped after the API docs. Replacing it with recorded, scrubbed responses from a real box is a TODO.

### Releases

Pushing a `v*` tag runs the tests, then builds a multi-arch image (amd64 and arm64) and pushes it as `ghcr.io/timostaudinger/hexos-mcp:<version>` and `:latest`.

## License and third-party code

MIT, see [LICENSE](LICENSE).

The server talks to the TrueNAS API with its own small JSON-RPC client (`src/hexos_mcp/truenas.py`), written from the public API documentation. It does not use the official [`truenas_api_client`](https://github.com/truenas/api_client), which is LGPL-3.0 and synchronous. Using it as an unmodified dependency would also be compatible with MIT, but it isn't needed. No code is taken from the official [TrueNAS MCP server](https://github.com/truenas/mcp) (AGPL-3.0).

Runtime dependencies: [`mcp`](https://github.com/modelcontextprotocol/python-sdk) (MIT), `websockets` (BSD-3-Clause), `PyYAML` (MIT), `uvicorn` (BSD-3-Clause).
