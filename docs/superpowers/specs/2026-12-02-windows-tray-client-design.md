# Windows Tray Client for VPN Director — Design Document

**Date:** 2026-12-02  
**Branch:** `feat/windows-tray`  
**Status:** Ready for approval (builder check complete)

---

## 1. Intent and Why

Household members using Windows PCs behind a `vpn-director` router often need to check whether their machine's internet traffic is currently routed through VPN, temporarily turn VPN off/on for that machine, or switch which tunnel it uses — without having administrator access to the router's Web UI or Telegram bot, and without running Windows as an administrator.

Today, every API endpoint in `webui` requires router administrator credentials (`/etc/shadow` or `/opt/etc/passwd`), and managing a client means opening a browser, bypassing a self-signed certificate warning, logging in as router admin, and navigating to the Clients tab. That exposes the entire router configuration to anyone who needs a simple toggle, and is too cumbersome for everyday use.

This project adds:
1. A tightly scoped, passwordless **self-control API** in the router's existing `webui` daemon, explicitly opt-in per single-IP LAN client by the router admin.
2. A lightweight native **Windows system tray application** in Rust that runs under any Windows account (including standard non-admin users) and controls only that PC's own VPN state and route.
3. An administrator-run **per-machine Inno Setup installer** that installs the tray app once for all users on a Windows PC.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **At-a-glance status in the Windows tray:** color-coded tray icon + hover tooltip showing whether VPN is active, paused, on a failover tunnel, blocked on a down tunnel, globally stopped on the router, not permitted for this PC, or unreachable.
- **Minimal, single-PC control:** toggle VPN on/off (pause/resume) and switch this PC's route (`xray` or any router tunnel offered by `vpn-director`), matching the Clients tab in Web UI — nothing else.
- **Passwordless, zero-elevation runtime:** no password prompt and no Windows UAC prompts during daily use; works cleanly for standard (non-admin) Windows users.
- **Explicit admin opt-in on the router:** per-client self-control switch in the Web UI Clients tab, disabled by default for all clients.
- **Zero-touch LAN connection:** auto-detects the router via Windows IPv4 default gateway (`https://<gateway>:8444`) strictly over IPv4, handles the router's self-signed TLS certificate via TOFU (Trust On First Use) SHA-256 pinning, and supports optional router-address override.
- **Bilingual UI (RU/EN):** automatically follows the Windows user UI language (Russian on Russian Windows, English otherwise), with a manual language selector in the tray menu.
- **All-users Windows installation:** elevated Inno Setup installer installs into `Program Files`, registers machine-wide autostart (`HKLM\...\Run`), optionally writes a machine-wide default router address to `%ProgramData%`, and cleanly handles upgrades and uninstallation across user sessions.

### Non-Goals
- Managing other LAN clients, switching shared Xray outbound servers, editing subscriptions, editing exclusions, viewing router logs, or starting/stopping VPN Director globally.
- Supporting subnet/CIDR clients (e.g., `192.168.50.0/24`) — only clients explicitly configured by an individual IPv4 address are eligible.
- Auto-registering unknown/unlisted LAN devices when they open the app.
- macOS or Linux desktop clients (Windows x64 only for now, though the router HTTP API itself is OS-agnostic).
- Built-in auto-updater in the Windows tray app (updates are applied by running the new installer).
- Authenticode code signing (no signing certificate is configured in this repository).
- Adding a self-control toggle button to the Telegram bot (Web UI Clients tab is the admin UI for this; the bot only cleans up the permission when deleting a client).

### Anti-Goals
- **No IP spoofing:** no LAN host may ever read or mutate another host's VPN state via headers (`X-Forwarded-For`, `X-Real-IP`), query parameters, or request bodies.
- **No cross-origin browser CSRF:** no website visited in a browser on an allowed PC may silently trigger `/api/self/*` mutations (e.g., pausing VPN to leak traffic to the ISP), even if the browser trusts the router's TLS certificate.
- **No silent exposure on router upgrade:** updating `vpn-director` on an existing router must never allow any client to self-control until the admin explicitly enables it for that client.
- **No accidental un-stop:** a LAN client toggling VPN or switching routes must never clear an admin's global `vpn-director.sh stop` fence.
- **No non-admin runtime breakage:** standard Windows users must never fail to save language preferences, TOFU certificate pins, or router overrides due to write permissions in `Program Files` or `HKLM`.
- **No router CPU hammering:** periodic status polling from multiple Windows PCs must not spawn `vpn-director.sh platform` on every request.
- **No IPv6 misidentification:** dual-stack LANs must not cause Windows to connect over IPv6 and get locked out of an IPv4-only client list.

---

## 3. Constraints

- **Router platforms:** Asuswrt-Merlin and KeeneticOS (Entware), tight RAM/flash/CPU. Must live inside the existing `webui` Go daemon; no new router daemon, no new open port, and no changes to the fragile `updater.Daemons` table or `install.sh` daemon list.
- **Router configuration lock:** all writes to `vpn-director.json` must use `ConfigService.UpdateVPNConfig` (`flock` on `.vpn-director.json.lock`), and all shell-running mutations must serialize on `Deps.OpMutex` with `lockLongOp` and `applyDeadline`.
- **Shell compatibility:** `router/opt/vpn-director/lib/config.sh` and `configure.sh` must continue to work unchanged (`configure.sh` merges existing `vpn-director.json` over the template, preserving daemon-owned top-level keys such as `paused_clients`).
- **Windows multi-user environment:** multiple Windows users (admins and standard users) may share one PC, including concurrently via Fast User Switching / RDP. Each logged-in session must be able to run its own tray icon independently, while all users share the installed binary in `Program Files`.
- **CI / release infrastructure:** Go (`server/`), Vue (`web/`), and Bats (`router/`) run on `ubuntu-latest`. Windows compilation, Windows tests, and Inno Setup packaging run on `windows-latest` in GitHub Actions (where `iscc` is preinstalled), while Rust core logic tests also run on `ubuntu-latest`.

---

## 4. Approaches Considered

### Router Side
There is one sensible approach: **extend the existing `webui` daemon** (`server/internal/webapi/`, `server/internal/vpnconfig/`, `web/src/components/ClientsTab.vue`). `webui` already terminates HTTPS on `:8444`, owns `ConfigStore`, `OpMutex`, and `VPNDirector`, and is already deployed by `install.sh` and updated by the self-updater. A separate daemon would duplicate TLS, config locking, and shell execution while consuming router RAM/flash and touching the fragile self-update daemon table.

### Windows Client + Installer
Electron, Wails, Tauri, and Python/PyInstaller were dropped upfront because a menu-only tray app with no main window does not justify bundling a browser engine or Python runtime.

The remaining alternatives considered were:
1. **Go (pure Win32, `CGO_ENABLED=0`) + NSIS (`Setup.exe`):** same language as `server/`, cross-compiles and packages entirely on Linux (`ubuntu-latest` + `makensis`), ~6–8 MB standalone `.exe`. Trade-off: NSIS wizard UI and Restart Manager are older than Inno Setup, and Win32 code in Go is verbose.
2. **Go (pure Win32) + Inno Setup / WiX on Windows CI:** same Go binary, packaged on `windows-latest`.
3. **C# / .NET 8 (WinForms) + Inno Setup / WiX:** idiomatic Windows UI with minimal Win32 boilerplate. Trade-off: adds .NET SDK to the repo and either requires .NET Desktop Runtime on target PCs or ships a ~65 MB self-contained binary.
4. **Rust (native Win32) + Inno Setup (Chosen by user):** tiny standalone native `.exe` (~1–3 MB, zero runtime dependencies), clean Rust architecture with official `windows-sys` Win32 bindings and pure-Rust TLS (`rustls`), core logic fully unit- and integration-testable on Linux and Windows, packaged with Inno Setup (`iscc` on `windows-latest`) for a clean bilingual per-machine Windows installer.

---

## 5. Detailed Design

### 5.1 Router Configuration (`server/internal/vpnconfig`)

#### Schema
Add a top-level field to `VPNDirectorConfig` right beside `PausedClients`:

```go
SelfControlClients []string `json:"self_control_clients,omitempty"`
```

- Stores normalized bare IPv4 addresses only (e.g., `"192.168.50.10"`, never `/32`, never subnets like `/24`, never IPv6).
- Ignored by shell scripts (`lib/config.sh` does not read it); preserved automatically across `configure.sh` runs because `configure.sh` merges existing `vpn-director.json` over the template.
- Exposed in `GET /api/config` (contains no secrets).

#### Eligibility and Helpers
- **Single-host eligibility (`vpnconfig.IsSingleHostIPv4(addr string) (string, bool)`):**
  - Calls `NormalizeClientAddr(addr)`.
  - Eligible iff normalization succeeds, the normalized string contains no `"/"` (i.e. bare IPv4 or `/32`; rejects `/0`–`/31` subnets and legacy non-IPv4 entries), and `TDCarries(norm)` is true (RFC1918 LAN IPv4, since only LAN RFC1918 callers are accepted by `/api/self/*`).
  - **Route `"main"` excluded *(designer call)*:** a client whose only configured route is `"main"` is ineligible for self-control. In `vpn-director`, `"main"` is a direct-routing / subnet carve-out route (never offered in the Web UI route dropdown), and pausing a `"main"` carve-out entry removes it from `"main"`, which would send the host *into* a covering subnet's VPN tunnel instead of turning VPN off.
- **`ClientInfo` extension:**
  - Add `SelfControl bool `json:"self_control"`` to `ClientInfo`.
  - `CollectClients(cfg)` populates `SelfControl` by matching the normalized client IP against normalized entries of `cfg.SelfControlClients` (only true for eligible single-host non-`"main"` entries).
- **Mutation helpers in `vpnconfig`:**
  - `SetSelfControl(cfg, ip, enabled)` — normalizes `ip`, adds (deduplicated) or removes all equivalent spellings from `cfg.SelfControlClients`.
  - `HasSelfControl(cfg, ip) bool` — reports whether normalized `ip` is in `cfg.SelfControlClients`.
  - `RemoveSelfControl(cfg, ip)` — removes normalized `ip` from `cfg.SelfControlClients`.
- **Lifecycle preservation and cleanup:**
  - `MoveClient` preserves `SelfControlClients` when moving between `"xray"` and VPN tunnels, and calls `RemoveSelfControl(cfg, addr)` if `route == "main"`.
  - Deleting a client in **both** Web UI (`DELETE /api/clients`) and Telegram bot (`server/internal/handler/clients.go` `handleRemove`) calls `RemoveSelfControl(cfg, ip)` so a later device receiving the same IP does not inherit stale self-control permission.

---

### 5.2 Router Admin API and Web UI (`server/internal/webapi` + `web/`)

#### Admin Endpoint (authenticated via existing `authMiddleware`)
- `POST /api/clients/self-control`
  - Request body: `{ "ip": "192.168.50.10", "enabled": true }`
  - Validates `ip` via `IsSingleHostIPv4` + `TDCarries`: returns `400` if missing, invalid, a subnet, or non-private IPv4.
  - Updates `vpn-director.json` under `deps.Config.UpdateVPNConfig` (**no `vpn-director.sh apply` and no `OpMutex` needed**, because routing/firewall rules do not change):
    - Verifies the client is currently configured (`findClient(cfg, norm)` finds a single-host entry); returns `404 "client not found"` otherwise.
    - When `req.Enabled` is `true`, verifies the client has at least one non-`"main"` route (returns `400 "self-control is not supported for clients on main"` otherwise). Disabling (`enabled: false`) is always permitted to clean up any stale entry.
    - Calls `vpnconfig.SetSelfControl(cfg, norm, req.Enabled)`.
  - Response: `200 {"ok": true}`.

#### Web UI (`web/src/components/ClientsTab.vue`)
- Add a **Self-Control** column to the Clients table (between `Status` and `Actions`).
- For each row where the client is a single RFC1918 IPv4 host (bare IPv4 or `/32`) AND `client.route !== 'main'`, render a checkbox/toggle bound to `client.self_control`, disabled while an action on that row is in progress.
- For subnet rows (e.g., `192.168.50.0/24`), `"main"` rows, or legacy non-IPv4 rows, render `—` with a tooltip explaining that self-control applies to individual LAN VPN clients only.
- Toggling calls `POST /api/clients/self-control` and reloads `loadClients()`, reporting errors via `reportError`.
- During staged failover (when one IP appears in two rows), both rows reflect the same per-IP `self_control` value.

---

### 5.3 Router Passwordless Self-Control API (`server/internal/webapi/handler_self.go`)

#### Routing & Access Boundary
Registered on the top-level `mux` in `server/internal/webapi/router.go` **outside** `authMiddleware`:
- `GET /api/self`
- `POST /api/self/pause`
- `POST /api/self/resume`
- `POST /api/self/route`

#### Caller Identification & Security Rules
1. **Source IP only:** extract caller IP exclusively from `r.RemoteAddr` via `net.SplitHostPort` → `netip.ParseAddr` → `.Unmap()` (unmaps IPv4-mapped IPv6 `::ffff:192.168.x.y` from dual-stack listeners). **Never** consult `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, query strings, or body fields for client identity.
2. **IPv4 required:** if `!addr.Is4()`, return `403`:
   ```json
   { "service": "vpn-director", "error": "ipv4_required", "message": "self-control requires an IPv4 connection" }
   ```
3. **LAN restriction:** in production (`!deps.DevMode`), require RFC1918 private IPv4 (`vpnconfig.TDCarries(ip)`). Non-LAN callers receive `403 {"error": "forbidden", "message": "LAN IPv4 address required"}` (without revealing internal config). In `--dev` mode (`deps.DevMode == true`), `127.0.0.1` is also accepted so developers can test the tray client locally against `webui --dev`.
4. **Explicit single-host allowlist check:** load `vpn-director.json` and require BOTH:
   - `vpnconfig.HasSelfControl(cfg, callerIP)` is true, AND
   - `callerIP` matches an explicit single-host client entry on at least one non-`"main"` route (exact normalized IP match in `xray.clients` or a non-`"main"` tunnel in `tunnel_director.tunnels`, NOT a containing `/24` subnet and NOT a `"main"`-only entry).
   - If either check fails, return `403`:
     ```json
     {
       "service": "vpn-director",
       "error": "not_allowed",
       "ip": "192.168.50.10",
       "message": "self-control is not enabled for this IP"
     }
     ```
   - Including `"service": "vpn-director"` and the caller's own `"ip"` lets the Windows tray app verify it reached a genuine `vpn-director` server during TOFU and display the machine's IP so the admin knows which IP to opt in.
5. **Cross-origin browser CSRF defense *(designer call)*:**
   - Every mutating endpoint (`POST /api/self/pause`, `POST /api/self/resume`, `POST /api/self/route`) MUST require header `X-VPN-Director-Self: 1` (else `403 {"service": "vpn-director", "error": "csrf_required", "message": "X-VPN-Director-Self header required"}`).
   - Every mutating endpoint MUST also reject requests carrying an `Origin` header or a `Sec-Fetch-Site` header whose value is not `"none"` (`403`).
   - `POST /api/self/route` MUST require `Content-Type` media type `application/json` (`415` otherwise).
   - Because `webui` sends no CORS `Access-Control-Allow-*` headers, browsers cannot send a custom header or `application/json` cross-origin without a blocked preflight, closing silent browser-driven CSRF attacks even if the browser trusts the router's certificate.
6. **Mutation rate limit *(designer call)*:** per-IP rate limiter on mutating `/api/self/*` endpoints (e.g., 10 requests per minute per IP, returning `429 {"error": "rate_limited", "message": "too many requests, try again shortly"}`) so a misbehaving client cannot starve `OpMutex`.
7. **Global stop fence:** `Deps` receives `StoppedMarker string` (wired in `cmd/webui/main.go` from `p.StoppedMarker`, `/tmp/vpn-director/stopped` in prod and `testdata/dev/stopped` in dev).
   - When `StoppedMarker` exists on disk, `GET /api/self` reports `"stopped": true` and `"active": false`.
   - All mutating endpoints (`pause`, `resume`, `route`) return `409`:
     ```json
     { "service": "vpn-director", "error": "vpn_stopped", "message": "VPN Director is stopped on the router" }
     ```
     before modifying config or running `vpn-director.sh apply`.

#### Platform Tunnel Cache *(designer call)*
- Add a lightweight `platformCache` inside `webapi` (TTL **20 seconds**, singleflight deduplication so concurrent requests share one `vpn-director.sh platform` call).
- `GET /api/self` uses the cache by default; `?refresh=1` bypasses the cache and refreshes it.
- If `Platform()` fails or returns no firmware tunnels while RCI is silent, `GET /api/self` degrades gracefully (still returns `200` with `xray`, tunnels already configured in `vpn-director.json`, and the client's current route, with `"tunnels_degraded": true`).
- `POST /api/self/route` validates against fresh platform info when the target route is not `"xray"` and not already configured in `cfg.TunnelDirector.Tunnels` (matching `checkClientRoute`), and refreshes the cache on success.

#### Endpoint Contracts

##### `GET /api/self` (optional `?refresh=1`)
Returns `200`:
```json
{
  "service": "vpn-director",
  "ip": "192.168.50.10",
  "active": true,
  "paused": false,
  "stopped": false,
  "route": "xray",
  "effective_route": "wgc1",
  "failover": true,
  "routes": [
    { "id": "xray", "type": "xray", "connected": true, "description": "" },
    { "id": "wgc1", "type": "wireguard", "connected": true, "description": "Germany" },
    { "id": "ovpnc1", "type": "openvpn", "connected": false, "description": "Netherlands" }
  ],
  "tunnels_degraded": false
}
```
- **Route & failover derivation:**
  - Inspect `vpnconfig.ClientRoutes(cfg, callerIP)` (filtering out `"main"`) and `cfg.Xray.Failover`.
  - If `cfg.Xray.Failover != nil` and `callerIP` is in `cfg.Xray.Failover.Clients` and present on `cfg.Xray.Failover.Tunnel`: `route = "xray"`, `effective_route = cfg.Xray.Failover.Tunnel`, `failover = true`.
  - Otherwise: `route` is the first non-`"main"` route from `ClientRoutes` (`"xray"` takes priority over tunnels, matching packet flow), `effective_route = route`, `failover = false`.
- **`active` derivation:** `active = !paused && !stopped`. (Whether `effective_route` is currently up is communicated separately via that route's `connected` field in `routes`; `"xray"` has `connected: true` here since Xray health is managed by `watchd`/failover, while Tunnel Director tunnels reflect `PlatformTunnel.Connected`.)
- **`routes` list:** `"xray"` first, then every tunnel from `PlatformInfo.Tunnels` (excluding `"main"`). If `tunnels_degraded` is true, also include configured tunnel names from `cfg.TunnelDirector.Tunnels` (excluding `"main"`, with `connected: true` / type `"configured"`). Always ensure the client's current `route` and `effective_route` are present so the menu never blanks out an unlisted route; mark an unlisted non-`"xray"` tunnel with `connected: false`.

##### `POST /api/self/pause`
- Empty body.
- Checks caller allowed, rate limit, and not globally stopped (`409`).
- Acquires `lockLongOp(w, r, deps, applyDeadline)`.
- Inside `updateAndApply` callback:
  - Re-checks `HasSelfControl(cfg, callerIP)` and `storedSpellings(cfg, callerIP)` (guards against admin revocation while waiting on `OpMutex` or config lock).
  - Re-checks global stop marker under the lock (guards against `stop` running while queued).
  - If every stored spelling of `callerIP` is already in `cfg.PausedClients`, aborts with sentinel `errNoChange` and returns `200 {"ok": true}` without writing config or running `Apply()`.
  - Otherwise updates `cfg.PausedClients` (exact same spelling logic as `handlePauseClient`) and applies.
- Response: `200 {"ok": true}` (or standard `writeSaveApplyResult` errors).

##### `POST /api/self/resume`
- Empty body.
- Same access, rate-limit, stop-fence, and lock re-check guarantees as `pause`.
- If `callerIP` is not in `cfg.PausedClients`, returns `200 {"ok": true}` idempotently without writing or applying.
- Otherwise removes `callerIP` from `cfg.PausedClients` and applies.

##### `POST /api/self/route`
- Headers: `X-VPN-Director-Self: 1`, `Content-Type: application/json`.
- Request body: `{ "route": "wgc1" }`.
- Rejects empty route or `"main"` with `400` (turning VPN off is `pause`, not moving to `main`).
- Validates route via `checkClientRoute` (must be `"xray"`, a configured tunnel, or a tunnel listed by `Platform()`).
- Same access, CSRF, rate-limit, stop-fence, and lock re-check guarantees.
- **Committed Xray failover handling *(designer call)*:** handled explicitly in `handler_self.go` (preserving `vpnconfig.MoveClient`'s existing contract for Web UI and bot):
  - When `callerIP` is in committed failover (`cfg.Xray.Failover != nil && cfg.Xray.Failover.Committed`, `callerIP` is in `Failover.Clients` and on `Failover.Tunnel`):
    - If `req.Route == "xray"`: return `200 {"ok": true}` as a no-op without mutating config or applying (`xray` is already the client's configured intent, and `watchd` owns restoring clients once Xray recovers; moving back onto broken Xray would just cause `watchd` to re-failover it).
    - If `req.Route == cfg.Xray.Failover.Tunnel`: detach `callerIP` from failover (`vpnconfig.DetachFailoverClient(cfg, callerIP)`) inside `UpdateVPNConfig` and **skip** `vpn-director.sh apply` (kernel routing is already on that tunnel; this cleanly makes the fallback tunnel the client's permanent route so the tray checkmark moves there and `failover` clears).
  - In all other cases (normal state, staged failover, or switching to a different third tunnel): run `updateAndApply` with `vpnconfig.MoveClient(cfg, callerIP, req.Route)` (make-before-break move, preserves pause state, detaches failover, inherits `xray.exclude_sets` on a newly used tunnel). If `ClientAlreadyThere`, returns `200 {"ok": true}` without write/apply.

---

### 5.4 Windows Tray Application (`windows/` — Rust)

#### Project Structure & Platform Split
Lives in top-level `windows/` with its own `Cargo.toml` (crate/binary `vpn-director-tray`):
- **Cross-platform core (`src/config.rs`, `src/api.rs`, `src/tofu.rs`, `src/state.rs`, `src/i18n.rs`):**
  - Compiles and runs full unit + local-TLS integration tests under `cargo test` on both `ubuntu-latest` and `windows-latest`.
- **Windows shell (`#[cfg(windows)]`: `src/win/` — `net.rs`, `paths.rs`, `locale.rs`, `tray.rs`, `dialogs.rs`, `icons.rs`, `main.rs`):**
  - `#![cfg_attr(windows, windows_subsystem = "windows")]` — no console window ever opens.
  - Uses `windows-sys` directly (no heavy GUI framework, no WebView2, no external DLLs beyond standard Windows system DLLs: `user32`, `shell32`, `kernel32`, `gdi32`, `iphlpapi`, `ole32`).
  - `build.rs` + `winresource` embeds application icon and Windows `VERSIONINFO` metadata from build version.

#### Configuration Layering & Storage (Multi-User Safe)
Two JSON config files, both optional:
1. **Machine-wide defaults (read-only for standard users):** `%ProgramData%\VPN Director Tray\config.json` (created by the elevated installer if the admin configures a router address):
   ```json
   {
     "router": "192.168.50.1:8444",
     "cert_sha256": ""
   }
   ```
2. **Per-user settings (always writable by standard users):** `%AppData%\VPN Director Tray\config.json`:
   ```json
   {
     "router": "",
     "cert_host": "192.168.50.1:8444",
     "cert_sha256": "a1b2c3...64hex",
     "language": "auto"
   }
   ```
- **Precedence:**
  - Effective router address: non-empty user `router` → non-empty machine `router` → auto-detected IPv4 default gateway with port `8444`.
  - Effective pinned cert fingerprint: user `cert_sha256` (when `cert_host` matches effective router `host:port`) → machine `cert_sha256` (if set and `router` matches).
  - Effective language: user `language` (`"ru"` | `"en"` | `"auto"`, default `"auto"` → Windows `GetUserDefaultUILanguage()`, Russian if primary language is `LANG_RUSSIAN` `0x19`, English otherwise).
- **Atomic writes:** user config is written via temp file in the same `%AppData%\VPN Director Tray\` directory and renamed atomically, so a crash never corrupts it.
- **Diagnostics log *(designer call)*:** small size-capped log file (`%LocalAppData%\VPN Director Tray\tray.log`, e.g. 256 KB with one `.old` backup) so troubleshooting never requires a console or admin rights.

#### Router Discovery & IPv4-Only Transport
- **Auto-discovery (`win::net::default_ipv4_gateway`):**
  - Calls `GetIpForwardTable2(AF_INET, ...)` (`iphlpapi.dll`), selects the default route (`DestinationPrefix` `0.0.0.0/0`) with the lowest effective metric (`route.Metric + iface.Metric`, ignoring loopback and disconnected interfaces), and formats `https://<gateway_ipv4>:8444`.
  - Re-evaluated when auto-mode is active on network change or resume from sleep (e.g., laptop moving between Ethernet and Wi-Fi).
- **Strict IPv4 dialing & anti-CSRF headers:**
  - Custom `ureq` transport / connector resolves hostnames filtering strictly to `SocketAddr::V4` (rejecting AAAA / IPv6), ensuring the router always sees an IPv4 source address.
  - Sends `X-VPN-Director-Self: 1` on all `POST /api/self/*` requests (and `Content-Type: application/json` on `POST /api/self/route`).
  - Default scheme is always `https://`. Plain `http://` is only permitted if explicitly entered with an `http://` prefix (useful for `webui --dev` testing); bare `host` or `host:port` always uses `https://` and defaults port to `8444`.

#### TOFU TLS Certificate Pinning (`src/tofu.rs`)
- Uses `rustls` with a custom `ServerCertVerifier` that inspects the leaf X.509 certificate's SHA-256 fingerprint (DER bytes):
  - **No pin stored for this `host:port`:** accepts the TLS handshake in probe mode and records the presented SHA-256 in memory for this request. The caller persists the pin into `%AppData%` **only** if the HTTP response from `GET /api/self` decodes as JSON with `"service": "vpn-director"` (on `200` or `403 not_allowed`). Any non-`vpn-director` HTTPS server is rejected without saving a pin.
  - **Pin stored and matches:** handshake succeeds normally.
  - **Pin stored and differs:** handshake is aborted with `CertMismatch { host, expected, actual }`. The tray transitions to the amber warning state (`Сертификат роутера изменился` / `Router certificate changed`). Selecting the menu item «Принять новый сертификат…» / `Trust new certificate…` opens a `MessageBoxW` displaying both old and new SHA-256 fingerprints (formatted cleanly in colon-separated hex groups) and asks for confirmation; clicking Yes updates the user pin and refreshes immediately.
- Changing the router address via «Адрес роутера…» clears any mismatched user pin for the old host and re-runs TOFU against the new address.

#### Tray Icon States, Tooltip, and Menu
- **Single-instance per session:** creates session-local named mutex `Local\VPNDirectorTray` (explicitly `Local\`, **never** `Global\`, so multiple users logged in simultaneously via Fast User Switching each run their own tray icon). Launching a second copy in the same user session exits quietly.
- **Explorer restart resilience:** registers `TaskbarCreated` via `RegisterWindowMessageW` and re-adds the tray icon whenever `explorer.exe` restarts.
- **Four embedded multi-resolution `.ico` icons (16/24/32 px for crisp standard & HiDPI trays):**
  - **Green:** VPN active (`active == true`, current route connected, no failover).
  - **Grey:** VPN paused/off (`paused == true`, router running).
  - **Amber (warning):** active on failover tunnel (`failover == true`), OR active on a route whose tunnel is `connected == false` (blocked by kill switch), OR VPN Director globally stopped on router (`stopped == true`), OR router certificate changed (`CertMismatch`).
  - **Red:** router unreachable / network error, OR self-control not allowed for this PC (`NotAllowed`), OR IPv6-only error.
- **Click behavior *(designer call)*:** both left-click and right-click on the tray icon immediately open the context menu (avoids accidental VPN toggles on stray clicks and feels natural to non-technical users).
- **Menu layout (Russian / English):**
  ```text
  ● VPN включён (xray)                       [disabled status line; adapts to every state]
  ───────────────────────────────────
    Выключить VPN                            [or "Включить VPN"; disabled when stopped/offline/not_allowed/cert_mismatch/busy]
  ───────────────────────────────────
    • xray                                   [radio checkmark on current configured route; disabled when stopped/offline/not_allowed/cert_mismatch/busy]
      wgc1 — Germany
      ovpnc1 — Netherlands (down)
  ───────────────────────────────────
    Обновить                                 [triggers immediate GET /api/self?refresh=1]
    Адрес роутера...                         [opens small Win32 input dialog]
    Язык                                 ▸   [Авто (Windows) / Русский / English]
  ───────────────────────────────────
    Выход                                    [exits tray process for current session]
  ```
  - **Special status headers:**
    - Active normal: `● VPN включён (xray)` / `● VPN active (xray)` (with tunnel description if present: `wgc1 — Germany`)
    - Active failover: `▲ VPN включён (xray → wgc1, failover)` / `▲ VPN active (xray → wgc1, failover)`
    - Active but tunnel down: `▲ Туннель ovpnc1 не работает (трафик заблокирован)` / `▲ Tunnel ovpnc1 is down (traffic blocked)`
    - Paused: `○ VPN выключен (xray)` / `○ VPN paused (xray)`
    - Router stopped: `▲ VPN Director остановлен на роутере` / `▲ VPN Director stopped on router`
    - Not allowed: `✕ Управление не разрешено (192.168.50.10)` / `✕ Not allowed on router (192.168.50.10)`
    - Cert mismatch: `▲ Сертификат роутера изменился` / `▲ Router certificate changed` + clickable item `Принять новый сертификат…` / `Trust new certificate…`
    - Offline: `✕ Нет связи с роутером` / `✕ Router unreachable`
    - Busy (mutation in progress): `⏳ Применение изменений…` / `⏳ Applying changes…`
- **Down-tunnel warning:** before calling `POST /api/self/route` for a tunnel currently marked `connected: false`, show a `MessageBoxW` warning (matching Web UI `ClientsTab.vue`) that Tunnel Director blocks traffic until the tunnel is up, and ask Yes/No confirmation.
- **Route switch behavior:**
  - Clicking the already-checked route (`route`, e.g., `xray` even while failed over) is a no-op; clicking the fallback tunnel (`wgc1`) during committed failover sends `POST /api/self/route` to detach failover and make that tunnel permanent.
  - Switching a route while VPN is paused preserves the paused state (matching Web UI `ClientsTab.vue`; user explicitly clicks «Включить VPN» when ready).
- **Router Address dialog (`Адрес роутера…`):** tiny native Win32 modal dialog (`DialogBoxIndirectParamW`) with one text input pre-filled with the current override (or empty if using default), helper label showing the effective address (e.g. `По умолчанию: 192.168.50.1:8444` / `Default: 192.168.50.1:8444`), and OK / Cancel buttons. Submitting an empty value clears the user override (reverting to machine default or auto-gateway).
- **Concurrency & polling:**
  - Main thread runs only the Win32 message loop (never blocks on I/O).
  - Background worker thread handles HTTP requests and posts `WM_APP` notifications back to the window.
  - Background poll every **15 seconds** (uses router's cached tunnel list); mutations use a longer HTTP timeout (e.g., 120 seconds, matching `vpn-director.sh apply` worst case) while polls use a short timeout (5 seconds).
  - Immediate refresh triggered on: app startup, menu click «Обновить» (`?refresh=1`), Windows wake from sleep (`WM_POWERBROADCAST` `PBT_APMRESUMEAUTOMATIC`), and Windows IPv4 interface/route change (`NotifyIpInterfaceChange` / `NotifyRouteChange2`, debounced by ~2 seconds).
  - Opening the menu displays the last known state immediately (zero UI lag) and kicks off a background refresh if data is older than 5 seconds.

---

### 5.5 Per-Machine Windows Installer (`windows/installer/vpn-director-tray.iss` — Inno Setup)

- **Elevation & scope:**
  - `PrivilegesRequired=admin` (always elevated, always per-machine — no per-user fallback).
  - `ArchitecturesAllowed=x64compatible` and `ArchitecturesInstallIn64BitMode=x64compatible`.
  - Install directory: `{autopf}\VPN Director Tray` (`C:\Program Files\VPN Director Tray`).
  - Languages: English (`Languages\English.isl`) and Russian (`Languages\Russian.isl`), auto-selected by Windows UI language.
- **All-users autostart & shortcuts:**
  - Registry `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, value `VPNDirectorTray` = `"{app}\vpn-director-tray.exe"` (`uninsdeletevalue`).
  - Start Menu shortcut for all users: `{commonprograms}\VPN Director Tray\VPN Director Tray.lnk`.
  - Standard Add/Remove Programs uninstaller entry.
  - Note: because autostart is enforced machine-wide via `HKLM`, the tray menu intentionally omits a per-user «Запускать при входе» checkbox (which non-admin users could not toggle for `HKLM` anyway).
- **Optional Router Address page:**
  - Custom Inno Setup page (`CreateInputQueryPage`) with one optional field: Router address (`host` or `host:port`, blank = auto-detect default gateway `:8444`).
  - Also supports silent/scripted parameter `/ROUTER=<addr>` (e.g. `vpn-director-tray-setup.exe /VERYSILENT /ROUTER=192.168.50.1:8444`).
  - On upgrade, reads any existing `%ProgramData%\VPN Director Tray\config.json` and pre-fills the field so upgrades preserve the admin's setting.
  - Writes `%ProgramData%\VPN Director Tray\config.json` when non-empty (or deletes/clears the `router` key if cleared), with standard `Users` read-only / `Admins` full-control ACLs (inherited default for `%ProgramData%` subfolders).
- **Multi-session upgrade & uninstall handling:**
  - Before replacing or removing `vpn-director-tray.exe`, stops running instances across **all** logged-in Windows user sessions (`taskkill /F /IM vpn-director-tray.exe`, ignoring exit code 128 when not running), so Fast User Switching / background sessions never lock the binary during upgrade or uninstall.
  - On install completion (non-silent), launches `vpn-director-tray.exe` using `Flags: nowait postinstall skipifsilent runasoriginaluser` so it starts immediately without elevation in the user's desktop session.
  - On uninstall, removes `Program Files\VPN Director Tray`, `HKLM\...\Run` value, Start Menu shortcut, and `%ProgramData%\VPN Director Tray\config.json`.

---

### 5.6 CI, Build, and Release Pipeline

- **`.github/workflows/test.yml`:**
  - Add `rust-linux` job (`ubuntu-latest`): `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` in `windows/`.
  - Add `rust-windows` job (`windows-latest`): `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`, and compile `windows/installer/vpn-director-tray.iss` with `iscc` to verify installer packaging on every PR.
- **`.github/workflows/telegram-bot.yml` (release workflow):**
  - Add a `build-windows` job (`windows-latest`) that injects the release version (from tag or `0.0.0-dev`), builds `vpn-director-tray.exe` (`x86_64-pc-windows-msvc`), compiles the Inno Setup installer into `vpn-director-tray-setup.exe`, uploads as artifact, and attaches `vpn-director-tray-setup.exe` to the GitHub Release alongside the router binaries.
- **Root `Makefile`:**
  - Add `test-windows` target (`cd windows && cargo test`).
- **Docs:**
  - Update `.claude/rules/webui.md` with `/api/self/*`, `POST /api/clients/self-control`, `self_control_clients`, and the platform cache.
  - Update `README.md` and `README.ru.md` with a concise section on installing the Windows tray app and enabling self-control per client in Web UI.

---

## 6. Decisions Made by User vs. Designer Calls

### Explicitly Decided by User
- Only clients explicitly configured by an individual IPv4 address are supported (no subnet hole-punching, no auto-adding unlisted clients).
- Per-client admin permission in Web UI (`Clients` tab), off by default for all clients.
- Passwordless operation; client controls only its own VPN on/off and tunnel/route, nothing else.
- Native Windows system tray icon + context menu only (no main window).
- UI language auto-detected from Windows UI language, with manual switching in the menu.
- Rust for the Windows tray application; Inno Setup for the elevated per-machine installer that installs once for all users.

### Designer Calls (for user review)
1. **Global `stop` fence:** when `/tmp/vpn-director/stopped` exists, `/api/self/*` mutations return `409` and the tray shows «VPN Director остановлен на роутере» instead of letting a LAN client silently start VPN Director back up.
2. **Delete cleanup:** deleting a client in Web UI or Telegram bot automatically revokes its self-control permission in `self_control_clients`.
3. **Browser CSRF defense:** mutating `/api/self/*` endpoints require custom header `X-VPN-Director-Self: 1`, reject `Origin` / non-`"none"` `Sec-Fetch-Site`, and require `Content-Type: application/json` on `/api/self/route`, preventing websites visited in a browser from silently pausing VPN even if the browser trusts the router's cert.
4. **Route `"main"` excluded from self-control:** single-host clients on `"main"` (direct/carve-out route) are ineligible for self-control (shown as `—` in Web UI, rejected by `/api/self/*`, and permission revoked if moved to `"main"`), preventing a pause from removing a `"main"` carve-out and routing the PC into a covering subnet's VPN tunnel.
5. **Committed failover route selection:** while an `xray` client is in committed failover on e.g. `wgc1`, selecting `wgc1` in the tray detaches failover and makes `wgc1` permanent (config-only write without `apply`, since routing is already on `wgc1`), while clicking `xray` is a no-op (`watchd` owns restoring Xray on recovery).
6. **TOFU TLS pinning:** first valid `"service": "vpn-director"` response pins the router's cert SHA-256 in `%AppData%`; later cert changes prompt the user with both fingerprints.
7. **Route switch while paused:** preserves paused state (matching Web UI); user toggles VPN on separately.
8. **Click behavior:** both left-click and right-click on the tray icon open the menu (prevents accidental toggles).
9. **Platform cache & mutation rate limit:** `webui` caches `Platform()` for 20s (singleflight, bypassed by `?refresh=1`) and rate-limits `/api/self/*` mutations to 10/min per IP.
10. **Eligibility restricted to RFC1918 single-host IPv4:** Web UI hides the self-control toggle for subnets and non-private IPs.
11. **Per-user diagnostics log:** capped 256 KB log in `%LocalAppData%\VPN Director Tray\tray.log`.

---

## 7. Left to the Builder

- Exact Rust crate versions (`windows-sys`, `ureq`, `rustls`, `serde`, `serde_json`, `sha2`, `winresource`) compatible with the current Rust toolchain and zero-CGO MSVC builds.
- Exact icon pixel/vector design for the 4 tray icon states (16/24/32 px `.ico` resources).
- Exact Win32 menu command IDs, dialog box template geometry, and font selection (`MS Shell Dlg 2` / `Segoe UI`).
- Internal Go decomposition of `platformCache`, `handler_self.go`, and test fixtures (including `devmode` handling so `webui --dev` can exercise `/api/self/*` over localhost).
- Exact Inno Setup `[Code]` implementation for reading/writing `%ProgramData%\VPN Director Tray\config.json` without external dependencies.
