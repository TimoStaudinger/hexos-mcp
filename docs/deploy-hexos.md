# Deploy hexos-mcp on a HexOS box

This guide takes you from a released image to Claude calling the tools. It covers three ways for Claude to reach the server: on your home network only, over Tailscale, or at a public HTTPS address.

Nothing here has been tried on a real HexOS box yet. Claims about HexOS, TrueNAS and Claude link to a public source in [Sources](#sources). Anything I couldn't confirm is marked **(unverified)** or **(guess)** and is also listed under [Needs verification on the box](#needs-verification-on-the-box).

## Contents

1. [Decide how Claude will reach the server](#1-decide-how-claude-will-reach-the-server)
2. [Publish the image](#2-publish-the-image)
3. [Open the TrueNAS web UI](#3-open-the-truenas-web-ui)
4. [Create a read-only user and API key](#4-create-a-read-only-user-and-api-key)
5. [Find the TrueNAS address, port and certificate fingerprint](#5-find-the-truenas-address-port-and-certificate-fingerprint)
6. [Create the secrets folder](#6-create-the-secrets-folder)
7. [Install the app via YAML](#7-install-the-app-via-yaml)
8. [Check that it works](#8-check-that-it-works)
9. [Connect Claude](#9-connect-claude)
10. [HexOS Anywhere: should you use it?](#10-hexos-anywhere-should-you-use-it)
11. [Needs verification on the box](#needs-verification-on-the-box)
12. [Sources](#sources)

## 1. Decide how Claude will reach the server

This comes first because it depends on which Claude app you use.

| Claude app | Where it connects from | What the server needs |
|---|---|---|
| **Claude Code** (CLI) | Your own computer [C3] | Any address your computer can reach: LAN IP or Tailscale |
| **claude.ai, Claude Desktop, Claude mobile, Cowork** (custom connectors) | Anthropic's cloud, not your device [C1][C2] | A public HTTPS URL on port 443 [C1] |

A custom connector on claude.ai can't reach `http://192.168.x.x:8765`, even when your laptop is at home. Its requests come from Anthropic's servers [C1].

Custom connectors support a fixed bearer token. Under **Request headers**, set `authorization` to `Bearer <token>`, including the word `Bearer` and the space. This works on Free, Pro, Max, Ultra, Team and Enterprise plans [C1][C2]. You don't need OAuth.

### The options

| | A. LAN only | B. Tailscale | C1. HexOS Anywhere | C2. Cloudflare Tunnel | C3. Tailscale Funnel |
|---|---|---|---|---|---|
| Claude Code | yes | yes, from tailnet devices | yes | yes | yes |
| claude.ai / Desktop / mobile | no | no | **maybe**, see [section 10](#10-hexos-anywhere-should-you-use-it) | yes | yes (guess, see below) |
| Public exposure | none | none (tailnet only) | public URL, home IP hidden [H1] | public URL, home IP hidden [CF1] | public URL [T2] |
| Where TLS ends | no TLS (plain HTTP on LAN) | WireGuard encrypts the link (plain HTTP inside it) | on your box; relay can't decrypt [H1] | at Cloudflare (unverified) | on your box; relay can't decrypt [T2] |
| Cost | free | free tier | $29/year per server [H1] | free tier (unverified) | free tier |
| Effort | lowest | low: TrueNAS Tailscale app [TN15] | low, if it works for custom apps | medium: domain on Cloudflare plus cloudflared app [TN7] | medium: CLI inside the Tailscale container (guess) |

**Recommendation:**

- **Claude Code only: use B (Tailscale), or A if you only use it at home.** Nothing is exposed to the internet.
- **claude.ai (web, mobile, Desktop connectors): you need a public HTTPS URL.**
  - If your box already has HexOS Anywhere, try **C1** first, with the caveats in section 10.
  - Otherwise, or if C1 doesn't work for a YAML app, use **C2 (Cloudflare Tunnel)**.
  - Don't port-forward 8765 on your router.

## 2. Publish the image

This step is for the repository owner and is done once.

The compose file pulls `ghcr.io/timostaudinger/hexos-mcp:0.1.0`. That image only exists after a release, and GHCR makes it private at first.

1. Push a tag such as `v0.1.0`. The `Release image` workflow builds amd64 and arm64 images and pushes `:0.1.0` and `:latest`. When this was written, the repository had no tags and no published package.
2. Make the package public. A newly published package is private by default [G1], and the box pulls without credentials, so a private image fails with an authentication or "not found" error.
   - Open the package page and click **Package settings**.
   - Under **Danger Zone**, click **Change visibility**, choose **Public**, and confirm [G1].
   - **This can't be undone.** Once public, a package can't be made private again [G1].
   - Linking the repository with the `org.opencontainers.image.source` label, which the Dockerfile sets, gives the package the repository's *access permissions*. It does **not** give it the repository's visibility [G1].

To keep the image private, the box needs registry credentials instead. I haven't checked how TrueNAS 25.04/25.10 stores those **(unverified)**.

## 3. Open the TrueNAS web UI

HexOS runs on top of TrueNAS, and the full TrueNAS UI is still there [TN1][TN2]. Every remaining step happens in the TrueNAS UI, apart from where noted. HexOS has no screen that I could find for TrueNAS users, API keys or YAML apps.

- In the HexOS Command Deck, open **Settings** > **TrueNAS** and click the **TrueNAS** button.
- Sign in as `truenas_admin` with your server password [H1].
- You can also browse to `https://<box-ip>/ui/` [H8]. If HexOS direct connections moved the UI to other ports, use the address the Command Deck's TrueNAS button opens. See [section 5](#5-find-the-truenas-address-port-and-certificate-fingerprint).

> **Don't touch HexOS's own API keys.** HexOS talks to TrueNAS with an API key named `HexOS2`, and older servers also have one named `HexOS`. Don't delete either [H5]. The key you create below is separate.

## 4. Create a read-only user and API key

This has to be done in the TrueNAS UI. HexOS doesn't expose TrueNAS users or API keys **(unverified: based on not finding any such screen in the HexOS docs)**.

1. **Create a group with read-only rights** [TN3]:
   - Go to **Credentials** > **Groups** and click **Add**. Name it, for example, `mcp-readonly`.
   - Set **Privileges** to **Read-Only Administrator**. Don't give it sudo [TN3].
2. **Create the user.** In **Credentials** > **Users**, add a user such as `mcp-readonly` and add it to that group. Give it a long random password. Whether TrueNAS lets you skip the password for an API-only account is **(unverified)**.
3. **Create the API key** [TN4]:
   - Open the **User API Keys** screen: the **API Keys** button on the **Users** screen, or the user menu at the top right > **My API Keys**.
   - Click **Add**, enter a name, and choose `mcp-readonly` in **Username**.
   - Choose **Non-expiring**, or set an expiry date.
   - Click **Save**. The 64-character key is shown **once**, so copy it now [TN4].

Notes:

- The key is password-equivalent and bypasses 2FA. TrueNAS revokes a user-linked key that is sent over plain HTTP [TN4]. hexos-mcp only sends it over `wss://` and refuses `ws://`.
- TrueNAS role checks apply to WebSocket sessions but not to the old REST API. A Read-Only Administrator key got 403s on REST but worked over WebSocket on 25.04.2.6 [TN5]. hexos-mcp uses the WebSocket API, so this should be fine. Whether every method it calls is allowed for this role is **(unverified)**.

## 5. Find the TrueNAS address, port and certificate fingerprint

**Address.** The container reaches TrueNAS at the box's LAN IP. Give the box a DHCP reservation in your router so the IP doesn't change. HexOS asks for the same thing for direct connections [H3]. HexOS doesn't update custom apps when the server's address changes [H7].

**Port.** TrueNAS normally serves its UI and API on 443. HexOS's "direct connections at home" feature can **move TrueNAS's web interface to new ports**, so that apps can use the standard web ports [H3]. You can move it back in **Settings** > **TrueNAS** [H3].

- If you have that feature on, set `TRUENAS_HOST` to `<box-ip>:<port>`.
- To find the port, look at the address the Command Deck's TrueNAS button opens. The docs don't name the new ports **(unverified)**.
- Don't use HexOS's own ports 43705/43706. They belong to the HexOS service, not TrueNAS [H4].

**Fingerprint.** TrueNAS ships a self-signed certificate for its web UI [TN8]. From a computer on your LAN, run:

```sh
openssl s_client -connect <box-ip>:<port> -servername <box-ip> </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

Copy the `AB:CD:...` value into `TRUENAS_CERT_FINGERPRINT`.

- Check it against the certificate in **Credentials** > **Certificates**. Whether that screen shows a SHA-256 fingerprint is **(unverified)**. The 25.04 docs don't mention one [TN8].
- If someone or something replaces the certificate later, hexos-mcp refuses to connect. Its log says the fingerprint doesn't match. Run the command again and update the value.

## 6. Create the secrets folder

The container runs as **uid/gid 568**, the TrueNAS `apps` user and group. That is TrueNAS's default for custom apps [TN6]. The folder and both files must be readable by uid 568.

> Earlier versions of this repo ran the container as uid 10001. Nothing on TrueNAS owns that uid, so you would have needed a hand-made owner or ACL just for this app. It now uses 568, like other TrueNAS apps.

Choose a place on a pool that **isn't shared over SMB/NFS**, for example a `hexos-mcp/secrets` folder under your applications dataset.

Then open a root shell. The TrueNAS UI has **System** > **Shell**; the exact menu location on your version is **(unverified)**. Run:

```sh
D=/mnt/<pool>/<path>/hexos-mcp/secrets
sudo install -d -m 0750 -o 568 -g 568 "$D"

# Paste the TrueNAS API key, press Enter, then Ctrl-D. This keeps it out of shell history.
sudo sh -c "umask 077; cat > '$D/truenas_api_key'"

# Generate the MCP bearer token. Then print it once so you can put it in your Claude client.
sudo sh -c "umask 077; openssl rand -hex 32 > '$D/mcp_auth_token'"
sudo cat "$D/mcp_auth_token"

sudo chown 568:568 "$D"/*
sudo chmod 0400 "$D"/*
```

If `chmod`/`chown` fail with "Operation not permitted", the dataset probably uses a restricted NFSv4 ACL mode **(guess)**. You can either:

- create a dedicated dataset for it, or
- add an ACL entry that gives user 568 read access. The TrueNAS Custom App screen's host-path **Enable ACL** option does the same thing [TN6].

**Simpler fallback.** Skip the folder:

- In the compose file, replace `TRUENAS_API_KEY_FILE` with `TRUENAS_API_KEY: <key>` and `MCP_AUTH_TOKEN_FILE` with `MCP_AUTH_TOKEN: <token>`.
- Remove the `volumes:` block.

The trade-off: the values are then stored in the app's configuration. Anyone who can view apps in the TrueNAS UI can see them. API users with read rights can probably see them too **(unverified)**. hexos-mcp's `app_details` tool redacts them before they reach the model, but that is best-effort.

## 7. Install the app via YAML

1. In the TrueNAS UI, go to **Apps** > **Discover Apps** > **Custom App** > **Install via YAML** [TN6].
2. Name the app **`hexos-mcp`**. A custom app must not use the name of an app in the HexOS catalog, or installation fails [H6].
3. Paste [`compose.yaml`](../compose.yaml) with every `<placeholder>` filled in, then save.

TrueNAS only checks that the YAML is valid. It doesn't validate the Compose settings [TN6]. The hardening keys in the sample should all be accepted:

- `read_only`, `tmpfs`, `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]` are plain Compose keys.
- TrueNAS's own catalog apps drop all capabilities and set `no-new-privileges` by default [TN10].
- Another user ran `security_opt` in a YAML app on 25.10.7 [TN11].
- That all four work together on your box is **(unverified)**.

HexOS should then show the app among your apps. A 2026-04 release fixed custom apps installed through TrueNAS not appearing in the dashboard [H9].

**Networking.** The sample uses the default bridge network and publishes 8765, so the container reaches TrueNAS at the box's LAN IP. Other users reach the TrueNAS UI from apps at the LAN IP [TN12]. Things to know:

- `host.docker.internal` / `host-gateway` aren't set up automatically on TrueNAS [TN12], so don't use them.
- **Don't use macvlan.** A container on macvlan can't reach its own host [TN13].
- **Don't turn on host networking.** It isn't needed, and HexOS Anywhere can't give a host-network app an address [H1].
- If you set **System** > **Advanced Settings** > **Allowed IP Addresses** in TrueNAS, the container's connections may be refused. They come from a Docker bridge address [H10] **(guess: which address it is is unverified)**.

**Alternative: HexOS Custom Install.** HexOS can also install a non-catalog image. Turn on experimental features in **Settings** > **Preferences**, open **Custom Install** (Expert Mode), and paste a `custom: true` install script [H11][H12]. It runs on TrueNAS's generic `ix-app` chart [CC1]. That chart:

- can set `portals`, which an Anywhere address needs;
- has no `read_only` setting;
- appears to remove `no-new-privileges` and the default capability drop [TN14].

I haven't written such a script. Stick to Install via YAML unless you need HexOS Anywhere and the YAML app gets no Anywhere tab.

## 8. Check that it works

From a computer on your LAN. First put the bearer token from section 6 into a shell variable. `read -s` keeps it out of your shell history and off the screen:

```sh
read -rs TOKEN   # paste the token, press Enter

# Health check, no token needed
curl -fsS http://<box-ip>:8765/healthz

# Without a token: expect 401
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://<box-ip>:8765/mcp

# With the token: expect 200
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://<box-ip>:8765/mcp \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
```

If the container keeps restarting, check the app's logs in the TrueNAS UI. hexos-mcp refuses to start, with a clear message, when:

- a setting is missing or invalid,
- it can't read a secrets file.

Everything that involves TrueNAS happens later. A successful `initialize` doesn't contact TrueNAS; the first tool call does. So a container that looks healthy (`/healthz` answers, `initialize` returns 200) can still fail every tool call, when:

- the certificate doesn't match `TRUENAS_CERT_FINGERPRINT`,
- TrueNAS can't be reached at `TRUENAS_HOST`,
- the login is rejected. After a rejected login, hexos-mcp waits 60 seconds before trying again, to stay clear of TrueNAS's login lockout.

The tool call then returns an error, and the details (including the address it tried) are in the app's log. Ask Claude for `system_overview` to test the TrueNAS side.

## 9. Connect Claude

### A. LAN only, with Claude Code

```sh
claude mcp add --transport http hexos http://<box-ip>:8765/mcp \
  --header "Authorization: Bearer <token>"
```

This syntax comes from the Claude Code docs [C3]. Traffic is plain HTTP on your LAN, so only use this on a network you trust.

Claude Desktop's own connectors connect from Anthropic's cloud, so they can't reach a LAN address [C1]. A local bridge that Desktop starts as a stdio server, such as the community `mcp-remote` package, could reach it **(guess, untested)**.

### B. Tailscale

1. Install the **Tailscale** app from the TrueNAS community catalog. It runs on the host network by default, so the box joins your tailnet [TN15].
   - HexOS's docs have a community guide that sets Tailscale up through the TrueNAS UI [H13].
   - That guide's current URL returned 404 when I checked. Treat it as **(unverified)**.
2. In Claude Code, use the box's tailnet IP or MagicDNS name instead of the LAN IP:

   ```sh
   claude mcp add --transport http hexos http://<box-tailnet-name>:8765/mcp \
     --header "Authorization: Bearer <token>"
   ```

WireGuard encrypts the traffic between your devices. Port 8765 isn't reachable from the internet. Use Tailscale ACLs to limit which devices can reach port 8765.

### C. Public HTTPS, for claude.ai and the Claude apps

Set the connector up in Claude:

1. Go to **Customize** > **Connectors** > **Add** > **Add custom connector**. On Team/Enterprise, an Owner does this under **Organization settings** > **Connectors** [C1].
2. **URL:** `https://<public-host>/mcp`.
3. **Sign-in:** choose **No sign-in**, or **API key** if offered. Then:
   - under **Request headers**, add `authorization` with the value `Bearer <token>`, or
   - with **API key**, choose **Send as: Authorization: Bearer** and enter the token alone [C1].

The header value can't be edited later. To change the token, remove the connector and add it again [C1].

Ways to get the public URL:

- **C1. HexOS Anywhere.** See [section 10](#10-hexos-anywhere-should-you-use-it).
- **C2. Cloudflare Tunnel.** Install the **cloudflared** app from the TrueNAS community catalog, which takes a tunnel token [TN7]. In Cloudflare, route a public hostname to `http://<box-ip>:8765`.
  - The tunnel is outbound-only, so no inbound port is opened [CF1].
  - You need a domain on Cloudflare, and Cloudflare terminates TLS, so it sees the bearer token. Both are **(unverified here)**.
  - Don't put Cloudflare Access's ordinary **browser login** in front: claude.ai's connector can't complete an interactive sign-in page. Access service-token headers are custom header names that Anthropic must approve [C1] **(unverified)**.
  - Access's **Managed OAuth** mode is different: it makes Access an OAuth server that claude.ai can talk to. It is the planned upgrade path in [`docs/auth.md`](auth.md) (option D), but untested end-to-end and it needs a code change in hexos-mcp.
  - A WAF rule that only allows Anthropic's published egress IPs is a sensible extra layer [C1][C2].
- **C3. Tailscale Funnel.** Funnel publishes a node's service at `https://<node>.<tailnet>.ts.net`.
  - It only uses ports 443, 8443 or 10000. It needs MagicDNS, HTTPS certificates and a `funnel` node attribute [T2].
  - TLS ends on your node, and Funnel's relays don't decrypt [T2].
  - The TrueNAS Tailscale app has no Funnel setting [TN15]. You would have to run `tailscale funnel` inside its container **(guess, untested)**.
- **Port-forwarding and your own reverse proxy:** not recommended. HexOS's own write-up calls port-forwarding the least secure option [H2].

Whichever you pick, the bearer token is the only lock on a server that can read your whole NAS configuration. So:

- keep the token long and random: `openssl rand -hex 32` (64 hex characters), never a word or a pattern,
- keep the TrueNAS user read-only,
- **once the server has a public address, use that HTTPS address from every client, Claude Code included.** Port 8765 on the LAN is plain HTTP, and the same token opens the public address. Anyone who can watch your LAN traffic (a compromised device, guest Wi-Fi without isolation) could read the token there. Keep the LAN address for the health check, which needs no token,
- if the token may have leaked, rotate it: write a new one to `mcp_auth_token`, restart the app, and re-add the connector in each client,
- remove the connector when you no longer need it.

## 10. HexOS Anywhere: should you use it?

**Short answer: maybe.** Only for the claude.ai / Claude apps case, only if the YAML app gets an Anywhere tab, and only with HexOS's own sign-in **turned off** for this app. For Claude Code, LAN or Tailscale is simpler and exposes nothing.

### What it is

HexOS Anywhere gives each app you choose its own public HTTPS address, such as `https://jellyfin.k7pqm4tz.relay.hexos.com` [H1]. It works like this:

- A visitor connects to a HexOS relay. The relay passes the connection to your server over a private encrypted link and doesn't decrypt it [H1].
- Your server holds the certificate. It shows the sign-in page and decides who gets in [H1].
- The marketing page says it uses NetBird's TLS passthrough and a WireGuard tunnel [H14].
- No router changes are needed, and visitors see the relay's IP, never yours [H1].

It is not Tailscale and not a VPN. Clients need no software.

### Can it expose a custom app's port?

Not directly. An app gets an **Anywhere** tab only when TrueNAS lists a web page (portal) for it, and not for apps on host networking [H1]. So:

- For an **Install via YAML** app, TrueNAS has to know a portal. Forum reports say a Compose `x-portals` key works only when it's set at creation, and even then not reliably [TN16]. Whether HexOS then offers an Anywhere tab for it is **(unverified)**.
- For a **HexOS Custom Install** on the `ix-app` chart, `portals` is a supported setting [TN14]. This is more likely to work, but you lose `read_only` and the default hardening (section 7) **(unverified)**.

If neither shows an Anywhere tab, Anywhere isn't an option for hexos-mcp.

### What URL and TLS a client gets

- The URL is `https://hexos-mcp.<server-label>.relay.hexos.com`, or `hexos-mcp.<your-domain>` once you verify a custom domain [H1]. The MCP endpoint would be that address plus `/mcp`. That the path is passed through unchanged is **(unverified)**.
- The certificate is publicly trusted and held by your server [H1]. A new address can take minutes to hours to get its certificate [H1].
- `http://` is redirected to `https://` [H1].

### Does its login block an MCP client?

**Yes, with "Require sign-in" on.** That is the default for every app [H1][H14].

- A browser sees the HexOS password/PIN page first [H1].
- A non-browser client can only get through if it tells HexOS which device it is, so that it lands in **Waiting for approval**. Clients that send nothing recognisable are turned away and never appear there [H1].
- An MCP client sending `Authorization: Bearer` falls into that second group **(unverified, but it matches the documented behaviour for Subsonic and Nextcloud clients)**.

**With "Require sign-in" off**, anyone with the address reaches the app directly, and the app's own auth decides [H1]. Here that is hexos-mcp's bearer token. HexOS still blocks a visitor for 30 minutes when the app turns them away 10 times in 10 minutes [H1]. Whether a `401` counts as being turned away is **(unverified)**.

### Can a claude.ai custom connector reach it?

**Probably, with sign-in off.** The address is public HTTPS on 443, which is what custom connectors need [C1]. Watch out for two things:

- **Geo-restrictions.** These apply to every address on the server, and the relay drops anything from outside the allowed regions [H1]. claude.ai connects from Anthropic's egress IPs [C1], not from your country. If you restrict regions, the region those IPs map to must be allowed **(unverified which region that is)**. Anywhere can block IPs, but it has no IP allowlist [H1].
- **Throughput.** It is limited to 10 Mbit/s per server [H1]. That is plenty for MCP JSON. The marketing page lists higher tiers [H14]; the docs and the marketing page disagree.

### Cost and privacy

- **Cost.** It is an add-on to HexOS Lifetime at $29/year per server [H1][H14]. A Lifetime licence doesn't include it [H15].
- **What the relay sees.** It sees the address visited, your visitor's IP, the time and the data volume, but not the content [H1]. HexOS keeps visitor-IP connection logs for 7 days [H14].
- **Terms.** They describe forwarding encrypted traffic without decrypting it, and allow HexOS to request certificates for your hostnames [H15].

### Setting it up (the chosen setup for this project)

This is the configuration chosen in [`docs/auth.md`](auth.md): HexOS Anywhere with the static bearer token, read-only tools only.

1. **Install and check on the LAN first** (sections 6–8), with a token from `openssl rand -hex 32`.
2. **Turn on Anywhere for `hexos-mcp`** in the HexOS dashboard, if it has an **Anywhere** tab. If it doesn't, stop here and use Cloudflare Tunnel (C2).
3. **Turn "Require sign-in" off for this app only.** Leave it on for every other app.
4. **Don't add geo-restrictions** unless the region of Anthropic's egress IPs is allowed (see above).
5. **Test from outside your network**, e.g. a phone on mobile data:

   ```sh
   read -rs TOKEN   # paste the token
   URL=https://hexos-mcp.<server-label>.relay.hexos.com

   # Health check: expect {"status": "ok"}. Proves the relay reaches the app.
   curl -fsS "$URL/healthz"

   # No token: expect 401. If you get a HexOS sign-in page or a redirect, "Require sign-in" is still on.
   curl -s -o /dev/null -w '%{http_code}\n' -X POST "$URL/mcp"

   # With the token: expect 200. Proves /mcp and the Authorization header get through.
   curl -s -o /dev/null -w '%{http_code}\n' -X POST "$URL/mcp" \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
   ```

6. **Connect the clients to the HTTPS address only:**
   - claude.ai / Desktop / mobile: add a custom connector with URL `$URL/mcp` and the request header `authorization: Bearer <token>` (section 9C).
   - Claude Code: `claude mcp add --transport http hexos <URL>/mcp --header "Authorization: Bearer <token>"`.
7. **Don't add write tools to a server exposed this way.** If you ever want them, move to the upgrade path in [`docs/auth.md`](auth.md) first.

### Compared with the alternatives

| | HexOS Anywhere | Tailscale | Cloudflare Tunnel | LAN only |
|---|---|---|---|---|
| claude.ai connector | probably, with sign-in off | no | yes | no |
| Claude Code | yes | yes | yes | yes |
| Extra login in front | must be **off** for MCP | the tailnet itself is the gate | Access browser login would break claude.ai; Managed OAuth is the upgrade path ([`auth.md`](auth.md), unverified) | none |
| Third party sees plaintext | no [H1] | no | yes, Cloudflare (unverified) | no |
| Restrict to Anthropic's IPs | no, blocklist only [H1] | n/a | yes, WAF (unverified) | n/a |
| Cost | $29/yr [H1] | free tier | free tier (unverified) | free |

**Verdict:**

- **No** for Claude Code users: use Tailscale.
- **Maybe** for claude.ai users who already pay for Anywhere:
  1. Install via YAML first.
  2. Check whether `hexos-mcp` gets an **Anywhere** tab.
  3. If it does, turn it on, turn **Require sign-in** off for this app only, and connect claude.ai with the bearer header.
  4. If it doesn't, use Cloudflare Tunnel instead.
- Don't buy Anywhere just for this.

## Needs verification on the box

1. TrueNAS version on the box (25.04.x or 25.10.x). HexOS needs 25.04.2.6 or newer [TN2], and menu names differ between versions.
2. **Install via YAML** accepts the sample unchanged: `user`, `read_only`, `tmpfs`, `cap_drop`, `security_opt`.
3. The container reaches `wss://<box-ip>[:port]/api/current` from the default apps bridge.
4. Whether HexOS direct connections moved the TrueNAS UI off 443 on this box, and to which port.
5. Whether **Allowed IP Addresses** is set in TrueNAS. If it is, which source address the container's connections come from.
6. A **Read-Only Administrator** user's API key can call every method hexos-mcp uses over WebSocket. Watch for permission errors in tool output.
7. Whether the TrueNAS user can be created without a password.
8. The secrets folder works with 568:568 ownership and mode 0400 on the chosen dataset, or what ACL is needed instead.
9. Whether **Credentials** > **Certificates** shows a SHA-256 fingerprint to compare against.
10. HexOS lists the YAML app and leaves it alone. HexOS says it changes nothing in custom apps it doesn't know [H7].
11. HexOS Anywhere:
    - whether a YAML app with `x-portals` gets an **Anywhere** tab,
    - whether the gateway passes `/mcp`, the `Authorization` header and streamed responses through unchanged,
    - whether `401`s count toward its "turned away" block.
12. Tailscale: whether the HexOS community guide is still current, and whether Funnel can be set up inside the TrueNAS Tailscale app.
13. GHCR: the first release is published and the package made public.

## Sources

Most HexOS docs pages render client-side. Their text is in the public source repo [eshtek/hexos-docs](https://github.com/eshtek/hexos-docs), read at commit `ed8bd79` (2026-12-17). Each page's path in the repo matches its URL.

**HexOS**

- [H1] HexOS Anywhere: https://docs.hexos.com/features/remote-access
- [H2] Introducing HexOS Anywhere (blog): https://docs.hexos.com/blog/2026-11-13
- [H3] Direct connections at home: https://docs.hexos.com/features/remote-access/direct-connection
- [H4] Network ports: https://docs.hexos.com/troubleshooting/network-ports
- [H5] Connection troubleshooting (HexOS API keys): https://docs.hexos.com/troubleshooting/connection
- [H6] App troubleshooting (custom app name conflicts): https://docs.hexos.com/troubleshooting/apps
- [H7] Apps and an old server address: https://docs.hexos.com/troubleshooting/apps-old-server-address
- [H8] Importing existing pools (TrueNAS UI at `/ui/signin`): https://docs.hexos.com/troubleshooting/migrating/import-existing-pools
- [H9] Release notes 2026-04-21: https://docs.hexos.com/release-notes/command-deck/2026-04-21
- [H10] TrueNAS access restrictions: https://docs.hexos.com/troubleshooting/truenas-access-restrictions
- [H11] Install scripts (Custom Install): https://docs.hexos.com/features/apps/install-scripts
- [H12] Experimental features: https://docs.hexos.com/features/settings/experimental-features
- [H13] Setting up Tailscale (community guide; the URL returned 404 when checked): https://docs.hexos.com/community/community-guides/SettingUpTailscale.html
- [H14] HexOS Anywhere product page: https://hexos.com/anywhere
- [H15] HexOS Anywhere terms: https://hexos.com/terms/anywhere

**TrueNAS**

- [TN1] HexOS App Launch, TrueNAS forum: https://forums.truenas.com/t/hexos-app-launch/69150
- [TN2] HexOS in the TrueNAS app catalog: https://apps.truenas.com/catalog/hexos_community/
- [TN3] TrueNAS 25.04 admin roles: https://www.truenas.com/docs/scale/25.04/scaletutorials/credentials/adminroles/
- [TN4] TrueNAS 25.04 managing API keys: https://www.truenas.com/docs/scale/25.04/scaletutorials/toptoolbar/managingapikeys/
- [TN5] Read-only API key works over WebSocket, not REST: https://forums.truenas.com/t/unable-to-use-a-limited-api-key-successfully/59479
- [TN6] TrueNAS 25.04 Custom App screens (Install via YAML, 568 default, host network, ACLs): https://www.truenas.com/docs/scale/25.04/scaleuireference/apps/installcustomappscreens/
- [TN7] cloudflared app (tunnel token): https://github.com/truenas/apps/tree/master/trains/community/cloudflared
- [TN8] TrueNAS 25.04 certificates: https://www.truenas.com/docs/scale/25.04/scaleuireference/credentials/certificates/
- [TN10] TrueNAS apps library defaults (`cap_drop: ALL`, `no-new-privileges`): https://github.com/truenas/apps/blob/master/library/2.3.24/container.py and https://github.com/truenas/apps/blob/master/library/2.3.24/security_opts.py
- [TN11] `security_opt` in a YAML custom app: https://forums.truenas.com/t/is-there-a-way-to-add-custom-security-opts-to-applications/68157
- [TN12] host.docker.internal request (apps reach the UI at the LAN IP): https://forums.truenas.com/t/add-support-for-host-docker-internal/63842
- [TN13] Macvlan can't reach the host: https://forums.truenas.com/t/app-unable-to-reach-custom-container/56127
- [TN14] Generic `ix-app` chart (portals; clears caps and removes `no-new-privileges`): https://github.com/truenas/apps/tree/master/trains/stable/ix-app
- [TN15] Tailscale app (host network on by default, no Funnel setting): https://github.com/truenas/apps/tree/master/trains/community/tailscale
- [TN16] Portals for YAML apps (`x-portals`): https://forums.truenas.com/t/how-to-define-portals-other-truenas-specific-features-for-app-created-via-yaml-import/33191

**Community**

- [CC1] Community HexOS app catalog (custom scripts on `ix-app`): https://github.com/TheByteGuy/hexos-app-catalog

**Claude**

- [C1] Add a connector that isn't in the directory: https://claude.com/docs/connectors/custom/add-unlisted
- [C2] Authentication for connectors: https://claude.com/docs/connectors/building/authentication
- [C3] Claude Code MCP: https://code.claude.com/docs/en/mcp

**GitHub, Tailscale, Cloudflare**

- [G1] GitHub package visibility: https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility
- [T2] Tailscale Funnel: https://tailscale.com/kb/1223/funnel
- [CF1] Cloudflare Tunnel: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
