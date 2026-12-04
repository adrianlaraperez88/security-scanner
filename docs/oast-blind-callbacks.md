# 📡 OAST Blind Callback Mode — Interactive Guide (HTTP, DNS, Interactsh & Remote Relay)

**OAST** (**Out-of-Band Application Security Testing**) verifies **blind vulnerabilities**—such as **Blind SSRF** (`ssrf-surface`), **Blind XXE** (`xxe-injection`), and out-of-band command/template execution—where the target server returns an ordinary response (`200 OK` or generic error) and reveals no direct proof inline.

Instead of guessing from response timing or error messages, Security Scanner injects a **cryptographically signed callback URL or hostname** and listens for the **target server itself** to connect back out-of-band.

---

## 🎬 Interactive Walkthroughs (GIF & MP4)

### 1. Web UI Walkthrough — Local OAST Callback Generator, Loopback Self-Test & Live Telemetry

![Web UI OAST Blind Callback Generator, Self-Test and Live Telemetry](media/02-oast-blind-callbacks.gif)

> 🎥 **HD Video:** [Download / Play `02-oast-blind-callbacks.mp4`](media/02-oast-blind-callbacks.mp4)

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
5. Click **`🚀 Start Security Scan`** and watch both **`#live-oast-panel`** (real-time OAST monitor) and **Live Activity Feed** (`#live-activity-feed`) for the `📡 OAST blind callback listener active (...)` status event and incoming verified callbacks.

---

## 📡 Live UI OAST Telemetry & Interactive OAST Workbench

Security Scanner v2.8 surfaces OAST activity across **three synchronized Web UI panels** and a dedicated **Interactive OAST Workbench API**:

### 1. Tab 1 Live SSE Telemetry (`#live-oast-panel`)
During an active scan in **Tab 1 (`🚀 New Scan`)**, `#live-oast-panel` listens to SSE events from `GET /api/scan/:id/stream`:
- **`oast_status` events**: Updates the requested $\rightarrow$ resolved mode pill (`#live-oast-mode-pill`, e.g., `auto → local-http`), active endpoint (`#live-oast-endpoint`), and resolution reason (`#live-oast-reason`).
- **`oast_interaction` events**: Streams verified out-of-band hits in real time into `#live-oast-interactions` and increments `#live-oast-hits-pill` (`N Verified Hits`).

### 2. Tab 2 Scan Results OAST Telemetry Card (`#results-oast-card`)
When a scan completes (or when loading a historical scan), **Tab 2 (`📊 Scan Results & Evidence`)** renders `#results-oast-card` (reachable via the **`📡 OAST`** quick-jump pill) from `result.oastSummary` (`mode`, `resolvedMode`, `reason`, `enabled`, `httpBaseUrl`, `httpPort`, `dnsPort`, `baseDomain`, `relayUrl`, `issuedTokensCount`, `verifiedInteractionsCount`, `interactions`, `interactionsTruncated`).

### 3. Tab 10 Interactive OAST Callback Workbench (`#es-oast-workbench-card`)
Open **Tab 10 (`🏢 DevSecOps & Enterprise`) → `🕸️ SPA & OAST Discovery`** to access `#es-oast-workbench-card` (**`📡 Local OAST Callback Generator & Live Inspector`**):
- **`▶️ Start Local Listener`**: Starts a tenant-scoped loopback-bound listener (`local-http` or `local-dns-http`) on `127.0.0.1` (ephemeral OS-assigned port).
- **`🔑 Generate Callback URL`**: Mints an HMAC-SHA256 signed probe URL (`/oast/<tokenId>/<hmacSig>`) and DNS label with optional `checkId` / `parameter` labels, plus **`📋 Copy URL`** for manual SSRF/XXE testing.
- **`🧪 Run Loopback Self-Test`**: Fires a genuine loopback callback (`200 oast_ack_<tokenId>`) and a forged-signature probe (`403` rejected) directly against the active `127.0.0.1` listener to verify end-to-end cryptographic anti-spoofing.
- **`🔄 Refresh Hits`**: Polls issued probes and verified incoming callbacks (with masked HMAC previews and redacted sensitive headers).
- **`⏹️ Stop Listener`**: Shuts down the active tenant listener immediately.

### Interactive OAST Workbench REST API (`/api/oast/workbench/*`)

| Method & Path | RBAC Permission | Request / Purpose | Security Controls |
|---|---|---|---|
| `GET /api/oast/workbench/status` | `scans:read` | Return current tenant listener state (`running`, `mode`, `httpBaseUrl`, `dnsPort`, `issuedProbes`, `interactions`, `idleTimeoutMs`) | Strict tenant isolation (`callerTenantId`), refreshes idle activity timer |
| `POST /api/oast/workbench/start` | `scans:write` | Start tenant workbench listener (`{ mode: "local-http" \| "local-dns-http" }`) | Loopback-only `127.0.0.1` binding (port `0`), max `4` concurrent tenant workbenches, `15-min` idle auto-stop |
| `POST /api/oast/workbench/probe` | `scans:write` | Generate a signed callback URL (`{ checkId?, target?, parameter? }`) returning `201` with `callbackUrl`, `dnsHost`, `hmacPreview`, `expiresAt` | Control-char sanitization (`<= 128` chars), masked `hmacPreview` in response |
| `POST /api/oast/workbench/self-test` | `scans:write` | Verify genuine loopback callback (`200`) vs. tampered HMAC rejection (`403`) on the active listener (`{}`) | **Zero-SSRF**: rejects external `url`/`callbackUrl`/`httpUrl`/`targetUrl`/`endpoint`/`host`/`port` keys (`400`) and connects strictly to `127.0.0.1:<actualPort>` |
| `POST /api/oast/workbench/stop` | `scans:write` | Stop the caller tenant's active OAST workbench listener (`{}`) | Tenant-scoped shutdown (`{ stopped: true, running: false }`) |

> **Privacy & Redaction:** All UI and workbench responses mask raw HMAC signatures (`maskOastHmacSig`) and redact sensitive HTTP callback headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, etc. via `serializeOastInteractionForUi`).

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
