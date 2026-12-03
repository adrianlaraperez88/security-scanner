# 📡 OAST Blind Callback Mode — Interactive Guide (HTTP, DNS, Interactsh & Remote Relay)

**OAST** (**Out-of-Band Application Security Testing**) verifies **blind vulnerabilities**—such as **Blind SSRF** (`ssrf-surface`), **Blind XXE** (`xxe-injection`), and out-of-band command/template execution—where the target server returns an ordinary response (`200 OK` or generic error) and reveals no direct proof inline.

Instead of guessing from response timing or error messages, Security Scanner injects a **cryptographically signed callback URL or hostname** and listens for the **target server itself** to connect back out-of-band.

---

## 🎬 Interactive Walkthroughs (GIF & MP4)

### 1. Web UI Walkthrough — Smart `auto` Mode, Multi-Protocol Options & Live SSE Feed

![Web UI OAST Blind Callback Mode Walkthrough](media/oast-blind-callback-flow.gif)

> 🎥 **HD Video:** [Download / Play `oast-blind-callback-flow.mp4`](media/oast-blind-callback-flow.mp4)

### 2. CLI Walkthrough — Ephemeral Local Listener, HMAC Proof & Anti-Spoofing

![CLI OAST Blind Callback Verification Demo](media/cli-oast-demo.gif)

> 🎥 **HD Video:** [Download / Play `cli-oast-demo.mp4`](media/cli-oast-demo.mp4)

---

## 🧠 How OAST Blind Verification Works

```mermaid
sequenceDiagram
    autonumber
    participant Scanner as 🛡️ Security Scanner
    participant OAST as 📡 OAST Listener / Relay
    participant Target as 🎯 Target Application

    Scanner->>OAST: Start listener (auto / explicit mode) & issueProbe()
    OAST-->>Scanner: Signed callback: /oast/<tokenId>/<hmacSig> (or DNS label)
    Scanner->>Target: Inject callback URL / XML DTD into ?url=, webhooks, or XML body
    Target-->>Scanner: Generic HTTP 200 OK (blind — no inline proof)
    Target->>OAST: Out-of-Band HTTP GET/POST or UDP DNS Query
    OAST->>OAST: Verify HMAC-SHA256 in constant time (timingSafeEqual) & check TTL
    OAST-->>Target: HTTP 200 oast_ack_<tokenId> (or DNS answer)
    OAST-->>Scanner: Confirmed interaction (100% Out-of-Band Proof)
```

---

## 🎛️ All 6 OAST Modes & When to Use Each

Configured via **Web UI** (`Tab 1 → ⚙️ Advanced Options → OAST Blind Callback Mode`), **CLI** (`--oast-mode`), **`.secscanrc`** (`oastMode`), or **REST API** (`POST /api/scan`):

| Mode | Default? | Listener / Transport | Best Used For |
| :--- | :---: | :--- | :--- |
| **`auto`** | **Yes (Default)** | Automatically starts **`local-http`** for localhost/private targets, switches to **`remote-relay`** if `OAST Relay URL` is set, and stays **`off`** for public internet targets without a relay. | Day-to-day scanning across both local dev/labs and public targets with zero manual toggling. |
| **`off`** | No | Disabled. No OAST listener starts. | Fast passive/minimal-noise scans where you want zero out-of-band callback probes even on localhost. |
| **`local-http`** | No | Ephemeral local HTTP server (`OastServer` on `127.0.0.1:0`, OS-assigned free port). | Explicitly forcing local HTTP OAST callbacks for local apps, Docker labs, or reachable hosts. |
| **`local-dns-http`** | No | Local HTTP server **plus** local RFC 1035 UDP DNS server (`OastDnsServer`). | Local/lab targets where outbound HTTP is firewalled or when testing **DNS-based blind exfiltration** (`<tokenId>.<hmacSig>.<domain>`). |
| **`interactsh`** | No | External Interactsh-compatible relay via **OAST Relay URL** (`--oast-relay`). | **Public/internet-facing targets** when your scanner sits behind NAT or a corporate firewall. |
| **`remote-relay`** | No | Custom self-hosted HTTPS OAST relay via **OAST Relay URL** (`--oast-relay`). | Enterprise/self-hosted OAST relay infrastructure with bearer token auth (`SECSCAN_OAST_TOKEN`). |

---

## ⚡ How Smart `auto` Default Resolution Works

`resolveAutoOastMode()` in [`core/oast-server.js`](../core/oast-server.js) makes local OAST effortless without wasting time or firing unreachable `127.0.0.1` callbacks against public internet websites:

1. **If `OAST Relay URL` (`--oast-relay` / `oastRelay`) is set:** `auto` resolves to **`remote-relay`**.
2. **If any scan target is local or private:** `auto` resolves to **`local-http`** and automatically starts an ephemeral `127.0.0.1:<free-port>` callback server for the duration of the scan, then shuts it down cleanly in `finally`.
   - Recognized local/private targets: `localhost`, `*.localhost`, `*.local`, `*.localdomain`, `*.internal`, `*.lan`, `*.home.arpa`, `host.docker.internal`, `gateway.docker.internal`, IPv4 loopback (`127.0.0.0/8`), RFC1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), IPv6 loopback (`::1`), and IPv6 ULA (`fc00::/7`).
   - **Security exclusion:** Cloud metadata hosts and IPs (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `instance-data.ec2.internal`, `fd00:ec2::254`) are **never** treated as local OAST targets and remain strictly blocked.
3. **If all scan targets are public internet domains/IPs (and no relay URL is set):** `auto` safely skips the local listener (`oastResolvedMode: "off"`) and logs a hint reminding you to configure `interactsh` or `remote-relay` if you want internet-facing blind callbacks.

---

## 🖥️ Step-by-Step: Using OAST in the Web UI

1. Start the Web UI (`npm run ui`) and open `http://127.0.0.1:4321`.
2. In **Tab 1 (`🚀 New Scan`)**, enter your target URL (for local/LAN targets, check **`🏢 Allow Internal / Private Targets`**).
3. Expand **`⚙️ Advanced Options`** (or click **`🚀 Configure SPA & OAST in New Scan`** inside **Tab 10 → `🕸️ SPA & OAST Discovery`**).
4. Review **`OAST Blind Callback Mode`** (`#opt-oast-mode`):
   - Leave it on **`auto`** for automatic local-http on local/private targets.
   - Switch to **`local-dns-http`** to test both DNS + HTTP blind callbacks locally.
   - Switch to **`interactsh`** or **`remote-relay`** and enter your HTTPS endpoint in **`OAST Relay URL`** (`#opt-oast-relay`) when scanning public internet targets.
   - Switch to **`off`** to disable OAST completely.
5. Click **`🚀 Start Security Scan`** and watch the **Live Activity Feed** (`#live-activity-feed`) for the `📡 OAST blind callback listener active (...)` status event.

---

## 🧰 CLI & REST API Recipes

### CLI Examples

```bash
# 1. Local target — Smart auto mode automatically starts local-http
secscan http://127.0.0.1:3000 --allow-private --html

# 2. Local target — Explicitly enable dual-protocol UDP DNS + HTTP callbacks
secscan http://127.0.0.1:3000 --allow-private --oast-mode local-dns-http --html

# 3. Public target — Use external Interactsh or self-hosted HTTPS relay
SECSCAN_OAST_TOKEN="your-relay-token" \
secscan https://app.example.com \
  --oast-mode interactsh \
  --oast-relay https://oast.example.com \
  --spa --html --json

# 4. Disable OAST completely (even on localhost)
secscan http://127.0.0.1:3000 --allow-private --oast-mode off
```

### REST API Example (`POST /api/scan`)

```bash
# Launch a local scan — oastMode defaults to "auto" (resolves to "local-http")
curl -s -X POST http://127.0.0.1:4321/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://127.0.0.1:3000",
    "allowPrivate": true,
    "oastMode": "auto"
  }'
```

The `202 Accepted` response and final scan result report both the requested and resolved modes:

```json
{
  "scanId": "8f2c...",
  "oastMode": "auto",
  "oastResolvedMode": "local-http"
}
```

### `.secscanrc` Configuration

```json
{
  "oastMode": "auto",
  "oastRelay": "https://oast.example.com"
}
```

---

## 🛡️ Built-In Security Guardrails

- **Cryptographic Anti-Spoofing:** Every probe binds `(tokenId, checkId, target)` with a per-session random 256-bit secret via `HMAC-SHA256` (`/oast/<tokenId>/<hmacSig>` for HTTP, `<tokenId>.<hmacSig>.<domain>` for DNS) and verifies callbacks with `crypto.timingSafeEqual`. Tampered or unsigned requests receive `403 {"verified":false}` and are never recorded.
- **Bounded Memory & Token Expiry:** Tokens automatically expire after a TTL (default `5 minutes`) and stored interactions are strictly capped (`maxInteractions`, `maxInteractionsPerToken`, body preview cap `8 KiB`, socket drain cap `64 KiB`).
- **Hardened DNS Wire Parser:** `parseDnsQueryPacket()` enforces RFC 1035 packet bounds (`12..512` bytes), label length (`<= 63` bytes), total hostname length (`<= 253` chars), and circular compression pointer loop protection.
- **Relay SSRF & Credential Guardrails:** `--oast-relay` / `oastRelay` is validated via `validateOastRelayUrl()` and `resolveAndValidateTarget()`, requires `https://` unless `allowPrivate` is enabled, rejects embedded credentials (`https://user:pass@...`), disables redirects (`redirect: 'manual'`), caps poll responses at `256 KiB`, masks sensitive query keys in logs, and authenticates via the `SECSCAN_OAST_TOKEN` header.

---

## ❓ Troubleshooting & FAQ

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| **`oastResolvedMode` is `"off"` when scanning `https://example.com`** | Smart `auto` mode skips `127.0.0.1` for public sites because an external server cannot reach your loopback address. | Set `--oast-mode interactsh` or `--oast-mode remote-relay` with `--oast-relay https://your-relay.example`. |
| **`oastRelay must use https:// unless allowPrivate is enabled`** | Plaintext `http://` relay URLs are blocked by default for public scans. | Use an `https://` relay URL (or enable `--allow-private` only for authorized internal lab relays). |
| **Target is on another LAN machine (`192.168.x.x`) and never hits `127.0.0.1`** | Local OAST binds `127.0.0.1` by default so the scanner never exposes an open port to the LAN unexpectedly. | Run an HTTPS `remote-relay` reachable from the LAN target, or scan from the same host/container network. |
| **Live feed shows `⚠️ OAST provider (...) could not start`** | Local port bind restriction or unreachable remote relay. | The scan continues gracefully without OAST; inspect the error detail or verify your relay URL & `SECSCAN_OAST_TOKEN`. |
