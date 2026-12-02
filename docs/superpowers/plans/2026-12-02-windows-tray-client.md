# Windows Tray Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add per-client passwordless VPN self-control to `vpn-director`'s router `webui` and Web UI, a native Rust Windows system tray client for standard (non-admin) users, and an elevated all-users Inno Setup installer built and released via GitHub Actions.

**Architecture:** The router side extends `server/internal/vpnconfig` with an opt-in `self_control_clients` allowlist, exposes an admin toggle (`POST /api/clients/self-control`) on the Vue `Clients` tab, and adds a passwordless `/api/self/*` API in `webui` strictly scoped to the caller's TCP IPv4 source address with CSRF defense, a 20s singleflight platform cache, and respect for `/tmp/vpn-director/stopped`. The Windows client lives in top-level `windows/` as a Rust crate split between cross-platform core modules (config layering, RU/EN i18n, TOFU `rustls` IPv4-only HTTP/1.1 client, state machine — all tested on Linux and Windows) and a thin `windows-sys` Win32 tray shell packaged by Inno Setup (`PrivilegesRequired=admin`).

**Tech Stack:** Go 1.25 (`server/`), Vue 3 + TypeScript (`web/`), Rust (`windows/`: `rustls` 0.23 with `ring`, `httparse`, `serde`/`serde_json`, `sha2`, `windows-sys`, `winresource`), Inno Setup (`iscc` on `windows-latest`), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-02-windows-tray-client-design.md`

---

## Global Constraints

- **No new router daemon or port:** router-side changes live exclusively inside `webui` (HTTPS `:8444`) and delete-cleanup in `telegram-bot`; do not modify `updater.Daemons`, `install.sh`, or `router/files.manifest`.
- **Single-host RFC1918 clients only, excluding `"main"`:** self-control applies only to explicitly configured individual RFC1918 IPv4 addresses (bare IP or `/32`) on at least one non-`"main"` route; subnets (e.g. `192.168.50.0/24`), `"main"`-only clients, non-private IPs, and unlisted IPs are ineligible.
- **Opt-in by default:** `self_control_clients` defaults to empty so upgrading `vpn-director` never enables passwordless control automatically.
- **Strict source-IP identity:** `/api/self/*` reads caller identity solely from `r.RemoteAddr` (IPv4 only, unmapped from `::ffff:`), ignoring `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, query parameters, and body fields.
- **CSRF defense on `/api/self/*` mutations:** `POST /api/self/pause`, `POST /api/self/resume`, and `POST /api/self/route` require header `X-VPN-Director-Self: 1`, reject any `Origin` header or `Sec-Fetch-Site` != `"none"`, and `POST /api/self/route` requires `Content-Type` media type `application/json`.
- **Global stop fence:** when `Deps.StoppedMarker` (`/tmp/vpn-director/stopped` in prod, `testdata/dev/stopped` in dev) exists, `GET /api/self` reports `"stopped": true, "active": false` and `/api/self/*` mutations return `409` without writing config or calling `Apply()`.
- **Router CPU & lock hygiene:** `GET /api/self` caches `Platform()` for 20 s (singleflight, bypassed by `?refresh=1`); `/api/self/*` mutations are rate-limited to 10/min per IP and serialized via `lockLongOp(w, r, deps, applyDeadline)` + `Config.UpdateVPNConfig`.
- **Non-admin multi-user Windows safety:** runtime writes only to `%AppData%\VPN Director Tray\config.json` (atomic temp+rename) and `%LocalAppData%\VPN Director Tray\tray.log` (capped 256 KiB); single-instance mutex MUST be session-local `Local\VPNDirectorTray` (never `Global\`).
- **Strict IPv4 + TOFU:** Windows client dials IPv4 only, defaults to `https://<default_gateway>:8444`, and pins a leaf cert SHA-256 only after receiving JSON containing `"service": "vpn-director"`.
- **Zero-CGO / no CMake Windows Rust build:** `rustls` uses the `ring` crypto provider (`default-features = false, features = ["ring", "std", "tls12"]`), no `tokio`/`reqwest`/`aws-lc-rs`.
- **Per-machine Inno Setup installer:** `PrivilegesRequired=admin`, x64, EN + RU languages, `HKLM\...\Run` all-users autostart, `%ProgramData%\VPN Director Tray\config.json` optional default, multi-session `taskkill` before upgrade/uninstall, `runasoriginaluser` post-install launch.

## Review Focus

1. **Legacy `/32` spelling in `vpn-director.json` (`192.168.50.10/32`):** `r.RemoteAddr` is always bare `192.168.50.10`, while `lib/config.sh` subtracts `paused_clients` by exact stored string; eligibility, lookup, pause, resume, route move, and delete cleanup must normalize for matching while preserving exact stored spellings in `paused_clients`. *(Pinned in Task 1 & Task 3.)*
2. **IPv4-mapped IPv6 remote address (`[::ffff:192.168.50.10]:54321`) & spoofed `X-Forwarded-For`:** Go's `:8444` listener delivers IPv4 connections as `::ffff:192.168.50.10`; `extractCallerIPv4` must unmap `::ffff:`, reject true IPv6 (`fe80::1`), and ignore `X-Forwarded-For` / `X-Real-IP`. *(Pinned in Task 3.)*
3. **TOFU probe against a foreign HTTPS server on port 8444:** When a laptop connects to a hotel/office gateway serving non-`vpn-director` HTTPS on `:8444`, `RouterClient` must NOT persist any pin and must report an offline/unexpected-server error — whereas a genuine `vpn-director` `403 not_allowed` response (`"service": "vpn-director"`) DOES pin the cert and returns `NotAllowed { ip }`. *(Pinned in Task 6.)*
4. **Admin stop or permission revocation racing a queued `/api/self/*` mutation:** While `POST /api/self/resume` waits behind `OpMutex`, the admin runs `stop` (creates `StoppedMarker`) or revokes `self_control_clients`; once the lock is acquired, the handler must re-check both inside the lock and abort (`409` / `403`) without calling `Apply()`. *(Pinned in Task 3.)*
5. **Router address input normalization & config layering:** Entering `192.168.50.1`, `192.168.50.1:9444`, `https://192.168.50.1:8444/`, or clearing to `""` must canonicalize cleanly, fall back `user -> machine -> auto_gateway`, and reject IPv6 literals / invalid ports without corrupting `%AppData%\VPN Director Tray\config.json`. *(Pinned in Task 5.)*

---

## File Structure

### Router Go (`server/`)
- Modify `server/internal/vpnconfig/vpnconfig.go` — add `SelfControlClients []string` to `VPNDirectorConfig`, `SelfControl bool` to `ClientInfo`, populate `SelfControl` in `CollectClients`.
- Create `server/internal/vpnconfig/selfcontrol.go` — `IsSingleHostIPv4`, `ClientHasNonMainRoute`, `HasSelfControl`, `SetSelfControl`, `RemoveSelfControl`.
- Create `server/internal/vpnconfig/selfcontrol_test.go` — unit tests for self-control config helpers, `CollectClients`, and `MoveClient` interaction.
- Modify `server/internal/vpnconfig/clients.go` — call `RemoveSelfControl(cfg, addr)` when `MoveClient` moves a client to `"main"`.
- Modify `server/internal/handler/clients.go` & `server/internal/handler/clients_test.go` — call `vpnconfig.RemoveSelfControl(c, ip)` in Telegram bot `handleRemove`.
- Modify `server/internal/webapi/handler_clients.go` & `server/internal/webapi/handler_clients_test.go` — add `handleSetClientSelfControl` (`POST /api/clients/self-control`), call `vpnconfig.RemoveSelfControl` in `handleDeleteClient`.
- Create `server/internal/webapi/platform_cache.go` & `server/internal/webapi/platform_cache_test.go` — 20 s TTL + singleflight cache over `VPNDirector.Platform()`.
- Create `server/internal/webapi/handler_self.go` & `server/internal/webapi/handler_self_test.go` — passwordless `/api/self`, `/api/self/pause`, `/api/self/resume`, `/api/self/route`, IPv4 extraction, CSRF guard, per-IP mutation limiter, stop-fence check, committed-failover handling.
- Modify `server/internal/webapi/router.go` & `server/internal/webapi/router_test.go` — add `StoppedMarker`, `DevMode`, `platformCache`, `selfLimiter` to `Deps`; register `POST /api/clients/self-control` (protected) and `/api/self*` (public).
- Modify `server/cmd/webui/main.go` — wire `StoppedMarker: p.StoppedMarker` and `DevMode: *devFlag` into `webapi.Deps`.

### Web UI (`web/`)
- Modify `web/src/types.ts` — add `self_control: boolean` to `ClientInfo`.
- Modify `web/src/api.ts` — add `setClientSelfControl(ip: string, enabled: boolean)`.
- Modify `web/src/components/ClientsTab.vue` — add `isSelfControlEligible`, `toggleSelfControl`, and the `Self-Control` column.
- Create `web/test/clients-self-control.cjs` & modify `web/package.json` — SFC VM test verifying eligibility, toggle calls, reload, and error handling.

### Windows Tray Client (`windows/`)
- Create `windows/Cargo.toml` & `windows/build.rs` — crate manifest (`vpn-director-tray`), Windows resource embedding (`winresource` + `APP_VERSION`).
- Create `windows/assets/{app,green,grey,amber,red}.ico` — multi-resolution (16/24/32 px) tray & app icons.
- Create `windows/src/lib.rs` — exports cross-platform core modules (`config`, `i18n`, `tofu`, `api`, `state`, `platform`, `worker`).
- Create `windows/src/config.rs` — `RouterTarget`, `MachineConfig`, `UserConfig`, `EffectiveConfig`, normalization, layered resolution, atomic save.
- Create `windows/src/i18n.rs` — `LanguagePref`, `Lang`, `Strings` table for Russian and English.
- Create `windows/src/tofu.rs` — `TofuVerifier` (`rustls::client::danger::ServerCertVerifier`), SHA-256 calculation & colon-hex formatting, `CertMismatch`.
- Create `windows/src/api.rs` — IPv4-only TCP + `rustls` + `httparse` HTTP/1.1 client for `/api/self*`, TOFU `"service": "vpn-director"` validation, local TLS server integration tests.
- Create `windows/src/state.rs` — `TrayIconKind`, `AppState`, `MenuModel`, `derive_state`, `build_menu`, down-tunnel/failover/stopped/not-allowed mapping.
- Create `windows/src/platform.rs` — cross-platform pure helpers (gateway metric selection, Windows LCID-to-`Lang` mapping, ICO header validation, capped 256 KiB rotating `Logger`).
- Create `windows/src/worker.rs` — cross-platform background polling & command-dispatch worker (`WorkerCommand`, `Backend` trait) testable on Linux and Windows.
- Create `windows/src/win/{mod,paths,locale,net,icons,dialogs,tray}.rs` — focused Win32 modules (`#[cfg(windows)]`).
- Create `windows/src/main.rs` — `#![cfg_attr(windows, windows_subsystem = "windows")]` entrypoint.

### Installer, CI & Docs
- Create `windows/installer/vpn-director-tray.iss` — elevated per-machine Inno Setup script (EN + RU, `HKLM\...\Run`, optional Router Address page + `/ROUTER=`, `%ProgramData%` upgrade preservation, multi-session `taskkill`, `runasoriginaluser` launch).
- Modify `.github/workflows/test.yml` — add `rust-linux` and `rust-windows` (with `iscc` verification) jobs; run `npm test` in `web` job.
- Modify `.github/workflows/telegram-bot.yml` — add `build-windows` job building `vpn-director-tray.exe` + `vpn-director-tray-setup.exe` and attaching `vpn-director-tray-setup.exe` to GitHub Releases.
- Modify `Makefile` — add `test-windows` target.
- Modify `.claude/rules/webui.md`, `README.md`, `README.ru.md` — document self-control API, config field, and Windows tray client.

---

### Task 1: Router Config Model, Self-Control Eligibility & Bot Delete Cleanup

**Files:**
- Create: `server/internal/vpnconfig/selfcontrol.go`
- Create: `server/internal/vpnconfig/selfcontrol_test.go`
- Modify: `server/internal/vpnconfig/vpnconfig.go:129-137,297-302,408-443`
- Modify: `server/internal/vpnconfig/clients.go:52-103`
- Modify: `server/internal/handler/clients.go:251-263`
- Modify: `server/internal/handler/clients_test.go`

**Interfaces:**
- Consumes: `vpnconfig.NormalizeClientAddr`, `vpnconfig.TDCarries`, `vpnconfig.ClientRoutes`, `vpnconfig.addrKey`, `vpnconfig.withoutAddr`
- Produces:
  - `VPNDirectorConfig.SelfControlClients []string` (`json:"self_control_clients,omitempty"`)
  - `ClientInfo.SelfControl bool` (`json:"self_control"`)
  - `vpnconfig.IsSingleHostIPv4(addr string) (string, bool)` — true iff normalized bare RFC1918 IPv4 (no `/`, `TDCarries(norm)` true)
  - `vpnconfig.ClientHasNonMainRoute(cfg *VPNDirectorConfig, addr string) bool`
  - `vpnconfig.HasSelfControl(cfg *VPNDirectorConfig, addr string) bool`
  - `vpnconfig.SetSelfControl(cfg *VPNDirectorConfig, addr string, enabled bool)`
  - `vpnconfig.RemoveSelfControl(cfg *VPNDirectorConfig, addr string)`

- [ ] **Step 1: Write failing unit tests in `server/internal/vpnconfig/selfcontrol_test.go` and `server/internal/handler/clients_test.go`**

Write tests pinning:
- `TestIsSingleHostIPv4`: accepts `"192.168.50.10"`, `"192.168.50.10/32"` (returns `"192.168.50.10", true`), `"10.0.0.5"`, `"172.16.1.2"`; rejects `"192.168.50.0/24"`, `"8.8.8.8"`, `"127.0.0.1"`, `"::1"`, `"invalid"`.
- `TestSelfControl_SetHasRemove`: adding `"192.168.50.10/32"` stores `"192.168.50.10"` once (deduplicated on repeat); `HasSelfControl` matches both `"192.168.50.10"` and `"192.168.50.10/32"`; `RemoveSelfControl` removes all spellings.
- `TestCollectClients_SelfControl`: populates `SelfControl: true` for `"192.168.50.10/32"` on `"xray"` and `"192.168.50.20"` on `"wgc1"` when listed in `SelfControlClients` (**Review Focus #1**); leaves `SelfControl: false` for `"192.168.50.0/24"` and for `"192.168.50.30"` on `"main"` even if present in `SelfControlClients`.
- `TestMoveClient_SelfControlPreservedOnTunnelRevokedOnMain`: moving `"192.168.50.10"` from `"xray"` to `"wgc1"` keeps it in `SelfControlClients`; moving it to `"main"` removes it from `SelfControlClients`.
- In `server/internal/handler/clients_test.go`, `TestClientsHandler_HandleRemove_ClearsSelfControl`: deleting `"192.168.50.10/32"` via bot `rm_yes:` removes `"192.168.50.10"` from `savedConfig.SelfControlClients`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd server && go test ./internal/vpnconfig ./internal/handler -run 'TestIsSingleHostIPv4|TestSelfControl|TestCollectClients_SelfControl|TestMoveClient_SelfControl|TestClientsHandler_HandleRemove_ClearsSelfControl' -v`
Expected: FAIL (compile errors for undefined `SelfControlClients`, `SelfControl`, `IsSingleHostIPv4`, `RemoveSelfControl`).

- [ ] **Step 3: Implement config fields and self-control helpers**

- In `server/internal/vpnconfig/vpnconfig.go`:
  - Add `SelfControlClients []string `json:"self_control_clients,omitempty"`` to `VPNDirectorConfig` right after `PausedClients`.
  - Add `SelfControl bool `json:"self_control"`` to `ClientInfo`.
  - In `CollectClients(cfg)`: set `SelfControl: name != "main" && eligible && HasSelfControl(cfg, ip)` (for xray `route == "xray"`, for tunnels `name != "main"`).
- Create `server/internal/vpnconfig/selfcontrol.go` implementing:
  - `IsSingleHostIPv4(addr string) (string, bool)`: `NormalizeClientAddr(addr)` must succeed, contain no `"/"`, and satisfy `TDCarries(norm)`.
  - `ClientHasNonMainRoute(cfg *VPNDirectorConfig, addr string) bool`: checks `ClientRoutes(cfg, addr)` for any route `!= "main"`.
  - `HasSelfControl(cfg *VPNDirectorConfig, addr string) bool`: compares normalized `addrKey` against `cfg.SelfControlClients`.
  - `SetSelfControl(cfg *VPNDirectorConfig, addr string, enabled bool)`: removes equivalent spellings via `withoutAddr`, then appends normalized `addrKey` when `enabled` is true.
  - `RemoveSelfControl(cfg *VPNDirectorConfig, addr string)`: delegates to `SetSelfControl(cfg, addr, false)`.
- In `server/internal/vpnconfig/clients.go`: inside `MoveClient`, when `route == "main"`, call `RemoveSelfControl(cfg, addr)`.
- In `server/internal/handler/clients.go`: inside `handleRemove`'s `UpdateVPNConfig` callback, call `vpnconfig.RemoveSelfControl(c, ip)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd server && go test ./internal/vpnconfig ./internal/handler -count=1`
Expected: PASS (all existing and new tests green).

- [ ] **Step 5: Commit**

```bash
git add server/internal/vpnconfig/vpnconfig.go server/internal/vpnconfig/selfcontrol.go server/internal/vpnconfig/selfcontrol_test.go server/internal/vpnconfig/clients.go server/internal/handler/clients.go server/internal/handler/clients_test.go
git commit -m "feat(vpnconfig): add per-client self-control allowlist and cleanup"
```

---

### Task 2: Router Admin Endpoint `POST /api/clients/self-control` & Delete Cleanup

**Files:**
- Modify: `server/internal/webapi/handler_clients.go:268-299` (add `handleSetClientSelfControl`, update `handleDeleteClient`)
- Modify: `server/internal/webapi/router.go:105-112` (register `POST /api/clients/self-control`)
- Modify: `server/internal/webapi/handler_clients_test.go`

**Interfaces:**
- Consumes: `vpnconfig.IsSingleHostIPv4`, `vpnconfig.ClientHasNonMainRoute`, `vpnconfig.SetSelfControl`, `vpnconfig.RemoveSelfControl` (from Task 1)
- Produces:
  - Authenticated route `POST /api/clients/self-control` accepting `{"ip": string, "enabled": bool}` and returning `200 {"ok": true}`, `400`, or `404`
  - `DELETE /api/clients` clears `SelfControlClients` for the deleted IP

- [ ] **Step 1: Write failing tests in `server/internal/webapi/handler_clients_test.go`**

Write tests pinning:
- `TestHandleSetClientSelfControl_EnableAndDisable`: enables `192.168.50.10/32` (stored as `192.168.50.10` in `SelfControlClients`), verifies `mv.applyCalls == 0` (no shell `apply` invoked!), then disables it and verifies `SelfControlClients` is empty.
- `TestHandleSetClientSelfControl_RejectsSubnetAndNonPrivate`: `"192.168.50.0/24"` and `"8.8.8.8"` return `400`.
- `TestHandleSetClientSelfControl_RejectsMainOnlyClientOnEnable`: client whose only route is `"main"` returns `400` on `enabled: true`, but `200` on `enabled: false` (allows cleaning up stale entries).
- `TestHandleSetClientSelfControl_NotFound`: unknown IP `"192.168.50.99"` returns `404`.
- `TestHandleSetClientSelfControl_RequiresAuth`: unauthenticated `POST /api/clients/self-control` through `NewRouter` returns `401`.
- `TestHandleDeleteClient_ClearsSelfControl`: deleting `"192.168.50.10/32"` via `DELETE /api/clients?ip=192.168.50.10` removes `"192.168.50.10"` from `SelfControlClients`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd server && go test ./internal/webapi -run 'TestHandleSetClientSelfControl|TestHandleDeleteClient_ClearsSelfControl' -v`
Expected: FAIL (`handleSetClientSelfControl` undefined, `SelfControlClients` not cleaned on delete).

- [ ] **Step 3: Implement `handleSetClientSelfControl` and update `handleDeleteClient` & `router.go`**

- In `server/internal/webapi/handler_clients.go`:
  - Define `type setSelfControlRequest struct { IP string `json:"ip"`; Enabled bool `json:"enabled"` }`.
  - Implement `handleSetClientSelfControl(deps *Deps) http.HandlerFunc`:
    - `decodeJSON(r, &req)` (`400` on error).
    - Validate `norm, ok := vpnconfig.IsSingleHostIPv4(req.IP)`; if `!ok`, return `400 "self-control is only supported for individual LAN IPv4 clients"`.
    - Call `deps.Config.UpdateVPNConfig` directly (NO `OpMutex`, NO `deps.VPN.Apply()`):
      - If `_, found := findClient(cfg, norm); !found`, return `&httpError{status: http.StatusNotFound, msg: "client not found"}`.
      - If `req.Enabled && !vpnconfig.ClientHasNonMainRoute(cfg, norm)`, return `&httpError{status: http.StatusBadRequest, msg: "self-control is not supported for clients on main"}`.
      - Call `vpnconfig.SetSelfControl(cfg, norm, req.Enabled)`.
    - Pass result to `writeSaveApplyResult(w, err)`.
  - In `handleDeleteClient`: add `vpnconfig.RemoveSelfControl(cfg, ip)` alongside `cfg.PausedClients = removeAddr(cfg.PausedClients, ip)`.
- In `server/internal/webapi/router.go`: inside `registerProtectedRoutes`, add `mux.HandleFunc("POST /api/clients/self-control", handleSetClientSelfControl(deps))`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd server && go test ./internal/webapi -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/internal/webapi/handler_clients.go server/internal/webapi/handler_clients_test.go server/internal/webapi/router.go
git commit -m "feat(webapi): add admin self-control toggle endpoint and delete cleanup"
```

---

### Task 3: Router Platform Cache & Passwordless `/api/self/*` API

**Files:**
- Create: `server/internal/webapi/platform_cache.go`
- Create: `server/internal/webapi/platform_cache_test.go`
- Create: `server/internal/webapi/handler_self.go`
- Create: `server/internal/webapi/handler_self_test.go`
- Modify: `server/internal/webapi/router.go:25-70`
- Modify: `server/internal/webapi/router_test.go`
- Modify: `server/internal/webapi/test_helpers_test.go` (add `platformCalls` counter to `mockVPN`, `StoppedMarker` default in `newTestDeps`)
- Modify: `server/cmd/webui/main.go:193-214` (wire `StoppedMarker: p.StoppedMarker`, `DevMode: *devFlag`)

**Interfaces:**
- Consumes: `vpnconfig.HasSelfControl`, `vpnconfig.ClientHasNonMainRoute`, `vpnconfig.ClientRoutes`, `vpnconfig.MoveClient`, `vpnconfig.DetachFailoverClient`, `vpnconfig.TDCarries`, `checkClientRoute`, `updateAndApply`, `lockLongOp`, `writeSaveApplyResult`, `storedSpellings`, `removeAddr`
- Produces:
  - `Deps.StoppedMarker string`, `Deps.DevMode bool`
  - `platformCache.Get(force bool, fetch func() (vpnconfig.PlatformInfo, error)) (vpnconfig.PlatformInfo, error)` (20 s TTL + singleflight)
  - Public routes registered outside `authMiddleware`:
    - `GET /api/self` (optional `?refresh=1`) → `200` `selfStatusResponse` (`service`, `ip`, `active`, `paused`, `stopped`, `route`, `effective_route`, `failover`, `routes`, `tunnels_degraded`) or `403` (`ipv4_required` / `forbidden` / `not_allowed` with `"service": "vpn-director"` and `"ip"`)
    - `POST /api/self/pause` (header `X-VPN-Director-Self: 1`) → `200 {"ok": true}` / `403` / `409 vpn_stopped` / `429 rate_limited`
    - `POST /api/self/resume` (header `X-VPN-Director-Self: 1`) → `200 {"ok": true}` / `403` / `409 vpn_stopped` / `429 rate_limited`
    - `POST /api/self/route` (headers `X-VPN-Director-Self: 1`, `Content-Type: application/json`, body `{"route": "..."}`) → `200 {"ok": true}` / `400` / `403` / `409` / `415` / `429`

- [ ] **Step 1: Write failing tests in `server/internal/webapi/platform_cache_test.go`, `handler_self_test.go`, and `router_test.go`**

In `platform_cache_test.go`:
- `TestPlatformCache_TTLSingleflightAndForce`: 5 concurrent `Get(false, ...)` calls execute `fetch` once; second call within TTL hits cache; `Get(true, ...)` forces refresh; errors are NOT cached; after TTL expires (injectable `now func() time.Time`), `fetch` runs again.

In `handler_self_test.go`:
- `TestSelf_CallerIPExtraction`:
  - IPv4-mapped IPv6 `[::ffff:192.168.50.10]:54321` resolves to `192.168.50.10` (**Review Focus #2**).
  - Spoofed `X-Forwarded-For: 192.168.50.10` / `X-Real-IP: 192.168.50.10` from `192.168.50.99` is ignored and denied with `"ip": "192.168.50.99"` (**Review Focus #2**).
  - Pure IPv6 `[fe80::1]:54321` returns `403` with `error: "ipv4_required"`, `service: "vpn-director"`.
  - Non-RFC1918 WAN IP `203.0.113.5:54321` returns `403` with `error: "forbidden"` (no `ip` echoed).
  - `127.0.0.1:54321` returns `403 forbidden` when `DevMode == false`, allowed when `DevMode == true` and configured in `SelfControlClients`.
- `TestSelf_EligibilityAndLegacySlash32`:
  - Unlisted IP or subnet-only match (`192.168.50.0/24`) or `"main"`-only client returns `403` with `service: "vpn-director"`, `error: "not_allowed"`, `ip: "192.168.50.10"`.
  - Client stored as `"192.168.50.10/32"` in `xray.clients` with `"192.168.50.10"` in `SelfControlClients` gets `200`, and `POST /api/self/pause` writes `"192.168.50.10/32"` (exact stored spelling!) into `PausedClients` (**Review Focus #1**).
- `TestSelf_StatusFailoverDegradedAndStopped`:
  - Active client returns `service: "vpn-director"`, `active: true`, `paused: false`, `stopped: false`, `route: "xray"`, `effective_route: "xray"`, `failover: false`, `routes` starting with `xray` + platform tunnels (`wgc1` connected, `ovpnc1` down).
  - Committed failover client (`xray.failover.tunnel == "wgc1"`, `Committed: true`) returns `route: "xray"`, `effective_route: "wgc1"`, `failover: true`.
  - When `Platform()` errors, returns `200` with `tunnels_degraded: true` and fallback routes (`xray` + configured tunnels).
  - When `StoppedMarker` file exists, `GET /api/self` returns `stopped: true, active: false`.
  - `?refresh=1` bypasses platform cache (`platformCalls` increments).
- `TestSelf_CSRFDefense`:
  - `POST /api/self/pause`, `/resume`, `/route` without `X-VPN-Director-Self: 1` → `403` `error: "csrf_required"`.
  - With `X-VPN-Director-Self: 1` AND `Origin: https://evil.test` → `403`.
  - With `X-VPN-Director-Self: 1` AND `Sec-Fetch-Site: cross-site` → `403` (`Sec-Fetch-Site: none` allowed).
  - `POST /api/self/route` with `Content-Type: text/plain` → `415`.
- `TestSelf_PauseResumeIdempotentAndStopFence`:
  - `POST /api/self/pause` pauses client and calls `Apply()` once; second `pause` returns `200` with NO extra `Apply()`.
  - `POST /api/self/resume` removes from `PausedClients` and calls `Apply()`; second `resume` is a no-op `200`.
  - When `StoppedMarker` exists before request OR is created while the request is queued behind `OpMutex`, mutation returns `409` `error: "vpn_stopped"` with `applyCalls == 0` (**Review Focus #4**).
  - When admin removes caller from `SelfControlClients` while request is queued behind `OpMutex`, mutation returns `403` `error: "not_allowed"` with `applyCalls == 0` (**Review Focus #4**).
- `TestSelf_RouteMoveAndCommittedFailover`:
  - Moving `xray -> wgc1` calls `MoveClient` + `Apply()`, preserves paused state.
  - Rejects `{"route": "main"}` with `400`.
  - During committed failover (`route: "xray"`, `effective_route: "wgc1"`): `{"route": "xray"}` returns `200` with no save and `applyCalls == 0`; `{"route": "wgc1"}` detaches failover in saved config and returns `200` with `applyCalls == 0`.
- `TestSelf_MutationRateLimit`: 11th mutation within 1 minute from same IP returns `429` `error: "rate_limited"`.
- In `router_test.go`, `TestRouter_SelfRoutesBypassAuthMiddleware`: unauthenticated `GET /api/self` from LAN IP reaches self handler (`403 not_allowed`, NOT `401`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd server && go test ./internal/webapi -run 'TestPlatformCache|TestSelf_|TestRouter_SelfRoutes' -v`
Expected: FAIL (compile errors).

- [ ] **Step 3: Implement `platform_cache.go`, `handler_self.go`, `router.go`, and `cmd/webui/main.go`**

- Create `server/internal/webapi/platform_cache.go`:
  - `type platformCache struct` holding `ttl time.Duration`, `now func() time.Time`, `mu sync.Mutex`, cached `vpnconfig.PlatformInfo`, `expiresAt time.Time`, `valid bool`, and an in-flight channel/result for singleflight deduplication.
  - `newPlatformCache(ttl time.Duration) *platformCache` (default TTL 20 s).
  - `Get(force bool, fetch func() (vpnconfig.PlatformInfo, error)) (vpnconfig.PlatformInfo, error)`: when `!force` and cache valid before `expiresAt`, return cached copy; otherwise coalesce concurrent callers onto one `fetch` call, caching only successful results where `info.HasFirmwareTunnels() || len(info.Tunnels) > 0` (wait: cache any non-error `Platform()` answer with `info.HasFirmwareTunnels()` or valid Merlin empty list — specifically cache whenever `err == nil`).
- Create `server/internal/webapi/handler_self.go`:
  - Response types: `selfRouteInfo { ID, Type string; Connected bool; Description string }`, `selfStatusResponse { Service, IP string; Active, Paused, Stopped bool; Route, EffectiveRoute string; Failover bool; Routes []selfRouteInfo; TunnelsDegraded bool }`.
  - `extractCallerIPv4(r *http.Request, allowLoopback bool) (ip string, errCode string, errMsg string, status int)`: parses `r.RemoteAddr` via `net.SplitHostPort` + `netip.ParseAddr` + `.Unmap()`. Enforces IPv4 (`ipv4_required`), then RFC1918 `TDCarries(ip)` (or `127.0.0.1` when `allowLoopback`).
  - `checkSelfCSRF(w http.ResponseWriter, r *http.Request, requireJSON bool) bool`: enforces `r.Header.Get("X-VPN-Director-Self") == "1"`, rejects non-empty `Origin`, rejects `Sec-Fetch-Site` when non-empty and `!= "none"`, and when `requireJSON` checks `mime.ParseMediaType(r.Header.Get("Content-Type"))` == `"application/json"` (`415` otherwise).
  - Per-IP sliding-window mutation limiter (`selfMutationLimiter`: 10 mutations / 1 minute per IP, returns `429`).
  - `isGloballyStopped(deps *Deps) bool`: `deps.StoppedMarker != ""` and `_, err := os.Stat(deps.StoppedMarker); err == nil`.
  - `selfClientState(cfg *vpnconfig.VPNDirectorConfig, callerIP string)`: checks `HasSelfControl(cfg, callerIP)` AND explicit single-host non-`"main"` route match (iterating `CollectClients` entries where `sameAddr(c.IP, callerIP) && c.Route != "main"` — ensures subnet entries never match because `sameAddr("192.168.50.0/24", "192.168.50.10")` is false!). Also detects committed/staged failover for `callerIP`.
  - Handlers: `handleSelfStatus`, `handleSelfPause`, `handleSelfResume`, `handleSelfRoute` implementing the exact spec contracts (including committed-failover detachment without `Apply()`, idempotent no-op sentinel `errSelfNoChange`, and lock-internal re-check of `HasSelfControl` + `isGloballyStopped`).
- In `server/internal/webapi/router.go`:
  - Add `StoppedMarker string`, `DevMode bool`, `platformCache *platformCache`, `selfLimiter *selfMutationLimiter` to `Deps`.
  - Initialize `deps.platformCache` (20 s TTL) and `deps.selfLimiter` (10 / min) in `NewRouter` when nil.
  - Register `GET /api/self`, `POST /api/self/pause`, `POST /api/self/resume`, `POST /api/self/route` on the outer `mux` before `mux.Handle("/api/", authMW(protectedMux))`.
- In `server/cmd/webui/main.go`: set `StoppedMarker: p.StoppedMarker` and `DevMode: *devFlag` in `webapi.Deps`.

- [ ] **Step 4: Run Go tests and vet**

Run: `cd server && go vet ./... && go test ./... -count=1`
Expected: PASS across all Go packages.

- [ ] **Step 5: Commit**

```bash
git add server/internal/webapi/platform_cache.go server/internal/webapi/platform_cache_test.go server/internal/webapi/handler_self.go server/internal/webapi/handler_self_test.go server/internal/webapi/router.go server/internal/webapi/router_test.go server/internal/webapi/test_helpers_test.go server/cmd/webui/main.go
git commit -m "feat(webapi): add passwordless /api/self endpoints and platform cache"
```

---

### Task 4: Web UI `ClientsTab.vue` Self-Control Toggle & Tests

**Files:**
- Modify: `web/src/types.ts:77-81`
- Modify: `web/src/api.ts:116-131`
- Modify: `web/src/components/ClientsTab.vue`
- Create: `web/test/clients-self-control.cjs`
- Modify: `web/package.json:7`

**Interfaces:**
- Consumes: `GET /api/clients` returning `ClientInfo.self_control: boolean`, `POST /api/clients/self-control` accepting `{ ip, enabled }` (from Tasks 1 & 2)
- Produces: `api.setClientSelfControl(ip: string, enabled: boolean)`, `ClientsTab.vue` Self-Control column with eligibility rules

- [ ] **Step 1: Write failing frontend test in `web/test/clients-self-control.cjs`**

Using the same Node VM + `vue/compiler-sfc` harness pattern as `web/test/watch-status.cjs`:
- Mount `ClientsTab.vue` with synthetic clients:
  - `192.168.50.10` (`route: 'xray'`, `self_control: false`) → eligible, renders unchecked checkbox.
  - `192.168.50.20/32` (`route: 'wgc1'`, `self_control: true`) → eligible, renders checked checkbox.
  - `192.168.50.0/24` (`route: 'xray'`, `self_control: false`) → ineligible, renders `—` (no checkbox).
  - `192.168.50.30` (`route: 'main'`, `self_control: false`) → ineligible, renders `—` (no checkbox).
  - `8.8.8.8` (`route: 'xray'`, `self_control: false`) → ineligible, renders `—`.
- Toggle checkbox for `192.168.50.10` to `true`: assert `POST /api/clients/self-control` with body `{ ip: '192.168.50.10', enabled: true }`, then reloads `GET /api/clients` and updates checked state.
- Simulate `404` / `500` error on toggle: assert alert shown and clients reloaded (`reportError`).
- Add `node test/clients-self-control.cjs` to `web/package.json` `"test"` script.

- [ ] **Step 2: Run frontend test to verify it fails**

Run: `cd web && npm test`
Expected: FAIL (`setClientSelfControl` missing, Self-Control column/checkbox not rendered).

- [ ] **Step 3: Implement types, API helper, and `ClientsTab.vue` Self-Control column**

- In `web/src/types.ts`: add `self_control?: boolean` (or `self_control: boolean`) to `ClientInfo`.
- In `web/src/api.ts`: add `setClientSelfControl: (ip: string, enabled: boolean) => api.post<OkResponse>('/api/clients/self-control', { ip, enabled })`.
- In `web/src/components/ClientsTab.vue`:
  - Add `isSelfControlEligible(client: ClientInfo): boolean`: true iff `client.route !== 'main'`, address is bare IPv4 or `/32` (no leading zeros, octets 0–255), AND RFC1918 (`10.*`, `172.16-31.*`, `192.168.*`).
  - Add `toggleSelfControl(client: ClientInfo, event: Event)`: sets `actionLoading.value = 'self:' + client.ip`, calls `await api.setClientSelfControl(client.ip, target.checked)`, reloads `loadClients()`, handles failure via `reportError` (and resets checkbox on error).
  - Add `<th>Self-Control</th>` between `Status` and `Actions` with `<input type="checkbox" :checked="!!client.self_control" :disabled="!!actionLoading" @change="toggleSelfControl(client, $event)" />` for eligible rows and `<span title="Self-control is only available for individual LAN IPv4 VPN clients">—</span>` otherwise.

- [ ] **Step 4: Run Web UI tests and TypeScript/Vite build**

Run: `cd web && npm test && npm run build`
Expected: PASS (all tests pass, `vue-tsc -b && vite build` succeeds with zero errors).

- [ ] **Step 5: Commit**

```bash
git add web/src/types.ts web/src/api.ts web/src/components/ClientsTab.vue web/test/clients-self-control.cjs web/package.json
git commit -m "feat(web): add per-client Self-Control toggle to Clients tab"
```

---

### Task 5: Rust Crate Scaffold, Layered Config & RU/EN Localization

**Files:**
- Create: `windows/Cargo.toml`
- Create: `windows/build.rs`
- Create: `windows/src/lib.rs`
- Create: `windows/src/config.rs`
- Create: `windows/src/i18n.rs`
- Create: `windows/src/main.rs`

**Interfaces:**
- Consumes: none (first Rust task)
- Produces:
  - `config::RouterTarget { pub scheme: Scheme, pub host: String, pub port: u16 }` with `parse_router_addr(input: &str) -> Result<RouterTarget, ConfigError>` and `authority(&self) -> String`
  - `config::MachineConfig { pub router: Option<String>, pub cert_sha256: Option<String> }`
  - `config::UserConfig { pub router: Option<String>, pub cert_host: Option<String>, pub cert_sha256: Option<String>, pub language: LanguagePref }`
  - `config::EffectiveConfig { pub target: Option<RouterTarget>, pub target_source: TargetSource, pub pinned_sha256: Option<String>, pub language: LanguagePref }`
  - `config::resolve_effective(machine: &MachineConfig, user: &UserConfig, auto_gateway: Option<Ipv4Addr>) -> EffectiveConfig`
  - `config::load_machine_config(path: &Path) -> MachineConfig`, `load_user_config(path: &Path) -> UserConfig`, `save_user_config_atomic(path: &Path, cfg: &UserConfig) -> io::Result<()>`
  - `i18n::LanguagePref` (`Auto`, `Ru`, `En`), `i18n::Lang` (`Ru`, `En`), `i18n::resolve_lang(pref: LanguagePref, os_lang: Lang) -> Lang`, `i18n::strings(lang: Lang) -> &'static Strings`

- [ ] **Step 1: Create `windows/Cargo.toml`, `windows/build.rs`, `windows/src/lib.rs`, `windows/src/main.rs`, and write failing tests in `config.rs` and `i18n.rs`**

In `windows/Cargo.toml`:
- Package `name = "vpn-director-tray"`, `version = "0.1.0"`, `edition = "2021"`.
- Dependencies:
  - `rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }`
  - `rustls-pki-types = "1"`
  - `httparse = "1"`
  - `serde = { version = "1", features = ["derive"] }`
  - `serde_json = "1"`
  - `sha2 = "0.10"`
- `[target.'cfg(windows)'.dependencies]`: `windows-sys = { version = "0.59", features = ["Win32_Foundation", "Win32_Globalization", "Win32_Graphics_Gdi", "Win32_NetworkManagement_IpHelper", "Win32_Networking_WinSock", "Win32_System_Com", "Win32_System_LibraryLoader", "Win32_System_Threading", "Win32_UI_Controls", "Win32_UI_Shell", "Win32_UI_WindowsAndMessaging"] }`
- `[target.'cfg(windows)'.build-dependencies]`: `winresource = "0.1"`
- `[dev-dependencies]`: `rcgen = "0.13"`, `tempfile = "3"`
- `[profile.release]`: `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true`

In `windows/src/config.rs` (`#[cfg(test)]`), write failing tests pinning (**Review Focus #5**):
- `parse_router_addr_normalizes_valid_inputs`: `"192.168.50.1"` → `Https`, `"192.168.50.1"`, `8444`; `"192.168.50.1:9444"` → `Https`, `"192.168.50.1"`, `9444`; `"https://192.168.50.1:8444/"` → `Https`, `"192.168.50.1"`, `8444`; `"http://127.0.0.1:8444"` → `Http`, `"127.0.0.1"`, `8444`.
- `parse_router_addr_rejects_invalid_and_ipv6`: rejects `""`, `"[::1]:8444"`, `"fe80::1"`, `"192.168.1.1:0"`, `"192.168.1.1:70000"`, `"192.168.1.1\r\n"`, `"ftp://192.168.1.1"`, `"192.168.1.1/api/self"`.
- `resolve_effective_layering_and_pin_precedence`:
  - User override wins over machine config and auto-gateway; empty user `router: Some("")` falls back to machine `router`; empty both falls back to `auto_gateway:8444`.
  - User `cert_sha256` applies ONLY when `user.cert_host` matches effective `host:port`; otherwise falls back to machine `cert_sha256` (when machine `router` matches) or `None`.
- `save_user_config_atomic_roundtrip`: creates parent directories, writes valid JSON via temp file + rename, leaves no stray `.tmp` files, reads back identically; corrupt JSON on load falls back safely to defaults without panicking.

In `windows/src/i18n.rs` (`#[cfg(test)]`), write failing tests pinning:
- `resolve_lang_auto_and_overrides`: `Auto` follows `os_lang`, `Ru` forces `Ru`, `En` forces `En`.
- `strings_non_empty_for_both_languages`: every field of `Strings` is non-empty for both `Lang::Ru` and `Lang::En`, and Russian/English labels differ.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd windows && cargo test`
Expected: FAIL (unimplemented stubs / missing implementations).

- [ ] **Step 3: Implement `windows/src/config.rs`, `windows/src/i18n.rs`, `windows/build.rs`, and stub `windows/src/main.rs`**

- `windows/src/config.rs`: implement `RouterTarget`, `parse_router_addr`, `resolve_effective`, `load_machine_config`, `load_user_config`, `save_user_config_atomic` (temp file in same directory + `sync_all` + `rename`, fallback remove+rename on Windows if target exists).
- `windows/src/i18n.rs`: implement `LanguagePref` (serde `"auto"` | `"ru"` | `"en"`), `Lang`, `resolve_lang`, and `Strings` covering all tray menu items, status headers, tooltips, Router Address dialog labels, down-tunnel warning, cert-changed prompt, and error messages in Russian and English.
- `windows/build.rs`: emit `cargo:rerun-if-changed=assets/app.ico` and `cargo:rerun-if-env-changed=APP_VERSION`; when `CARGO_CFG_TARGET_OS == "windows"`, configure `winresource::WindowsResource` with `assets/app.ico` (guarded with `Path::new("assets/app.ico").exists()` until Task 8 adds the icon) and version from `APP_VERSION` env var.
- `windows/src/main.rs`: `#![cfg_attr(windows, windows_subsystem = "windows")]`; calls `win::run()` on Windows (stubbed until Task 9) and prints a short note on non-Windows.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd windows && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS with zero warnings.

- [ ] **Step 5: Commit**

```bash
git add windows/Cargo.toml windows/Cargo.lock windows/build.rs windows/src/lib.rs windows/src/config.rs windows/src/i18n.rs windows/src/main.rs
git commit -m "feat(windows): scaffold Rust tray crate with layered config and i18n"
```

---

### Task 6: Rust TOFU TLS Verifier & IPv4-Only Router API Client

**Files:**
- Create: `windows/src/tofu.rs`
- Create: `windows/src/api.rs`
- Modify: `windows/src/lib.rs` (export `tofu`, `api`)

**Interfaces:**
- Consumes: `config::RouterTarget`, `config::Scheme` (from Task 5)
- Produces:
  - `tofu::CertMismatch { pub expected: String, pub actual: String }`
  - `tofu::format_fingerprint(hex64: &str) -> String` (colon-separated uppercase hex pairs)
  - `tofu::TofuVerifier` implementing `rustls::client::danger::ServerCertVerifier` (verifies TLS 1.2 & 1.3 signatures via `rustls::crypto::ring::default_provider().signature_verification_algorithms`, records presented leaf SHA-256, rejects mismatch when pinned)
  - `api::RouteInfo { pub id: String, pub route_type: String, pub connected: bool, pub description: String }`
  - `api::SelfStatus { pub service: String, pub ip: String, pub active: bool, pub paused: bool, pub stopped: bool, pub route: String, pub effective_route: String, pub failover: bool, pub routes: Vec<RouteInfo>, pub tunnels_degraded: bool }`
  - `api::StatusOutcome { pub status: SelfStatus, pub observed_cert_sha256: Option<String> }`
  - `api::ApiError` enum: `NotAllowed { ip: String, observed_cert_sha256: Option<String> }`, `Ipv4Required`, `RouterStopped`, `RateLimited`, `CertMismatch(CertMismatch)`, `UnexpectedServer(String)`, `HttpError { status: u16, message: String }`, `Transport(String)`
  - `api::RouterClient::new(target: RouterTarget, pinned_sha256: Option<String>)` with `get_status(&self, refresh: bool) -> Result<StatusOutcome, ApiError>`, `pause(&self) -> Result<(), ApiError>`, `resume(&self) -> Result<(), ApiError>`, `set_route(&self, route: &str) -> Result<(), ApiError>`

- [ ] **Step 1: Write failing unit & local-TLS integration tests in `windows/src/tofu.rs` and `windows/src/api.rs`**

In `tofu.rs`:
- `format_fingerprint_groups_uppercase_hex`: 64-char hex becomes `"AA:BB:..."`.
- `tofu_verifier_probe_captures_sha256_and_pinned_rejects_mismatch`: using `rcgen` to generate two distinct self-signed certs `certA` and `certB`, verify probe mode captures `sha256(certA)`, pinned mode accepts `certA` and rejects `certB` recording `actual == sha256(certB)`.

In `api.rs` (spinning up a real ephemeral `rustls::ServerConnection` on `127.0.0.1:0` with `rcgen` certs):
- `get_status_tofu_pins_on_valid_vpn_director_200`: probe mode returns `Ok(StatusOutcome { status, observed_cert_sha256: Some(fpA) })`.
- `get_status_tofu_pins_on_valid_vpn_director_403_not_allowed`: returns `Err(ApiError::NotAllowed { ip: "192.168.50.10", observed_cert_sha256: Some(fpA) })` (**Review Focus #3**).
- `get_status_foreign_https_server_never_returns_pin`: server returning `200 <html>Router Admin</html>` or `200 {"ok":true}` without `"service": "vpn-director"` returns `Err(ApiError::UnexpectedServer(_))` and does NOT expose a pin to persist (**Review Focus #3**).
- `get_status_pinned_cert_mismatch_returns_cert_mismatch`: server presenting `certB` when client pinned `certA` returns `Err(ApiError::CertMismatch { expected: fpA, actual: fpB })`.
- `mutations_send_csrf_header_and_json_content_type`: server asserts `POST /api/self/pause`, `POST /api/self/resume` send `X-VPN-Director-Self: 1`; `POST /api/self/route` sends `X-VPN-Director-Self: 1`, `Content-Type: application/json`, and body `{"route":"wgc1"}`; verifies `409` maps to `ApiError::RouterStopped` and `429` maps to `ApiError::RateLimited`.
- `ipv4_only_resolver_filters_out_ipv6`: helper `resolve_ipv4_addrs` returns only `SocketAddr::V4` entries and errors when given an IPv6-only address list.
- `chunked_and_content_length_http11_parsing`: verifies response reader decodes both `Content-Length` and `Transfer-Encoding: chunked` JSON payloads and rejects oversized bodies (> 256 KiB).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd windows && cargo test`
Expected: FAIL (`tofu` and `api` modules unimplemented).

- [ ] **Step 3: Implement `windows/src/tofu.rs` and `windows/src/api.rs`**

- `windows/src/tofu.rs`:
  - Implement `TofuVerifier` holding `pinned: Option<String>`, `observed: Mutex<Option<String>>`, and `algs: WebPkiSupportedAlgorithms` from `rustls::crypto::ring::default_provider().signature_verification_algorithms`.
  - In `verify_server_cert`: compute lowercase hex SHA-256 of `end_entity.as_ref()`, store in `observed`; if `pinned` is `Some(exp)` and `exp != actual`, return `Err(rustls::Error::General(format!("cert_mismatch:{exp}:{actual}")))`; else `Ok(ServerCertVerified::assertion())`.
  - In `verify_tls12_signature` / `verify_tls13_signature`: delegate to `rustls::crypto::verify_tls12_signature` / `rustls::crypto::verify_tls13_signature` with `self.algs` so TLS handshake cryptographic authentication always runs!
- `windows/src/api.rs`:
  - Resolve `target.host:target.port` via `ToSocketAddrs`, filter strictly to `SocketAddr::V4`, connect via `TcpStream::connect_timeout` (5 s poll timeout, 120 s read timeout for mutations).
  - Wrap stream in `rustls::StreamOwned<ClientConnection, TcpStream>` for `Scheme::Https` (or raw `TcpStream` for `Scheme::Http`), send HTTP/1.1 request with `Host`, `Connection: close`, `User-Agent: vpn-director-tray`, `X-VPN-Director-Self: 1` on `POST`, and `Content-Type: application/json` + `Content-Length` on JSON body.
  - Parse headers with `httparse::Response`, decode `Content-Length` or `Transfer-Encoding: chunked` (capped at 256 KiB).
  - Verify `"service": "vpn-director"` on `GET /api/self` responses before returning `observed_cert_sha256`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd windows && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS (all unit + local TLS integration tests green).

- [ ] **Step 5: Commit**

```bash
git add windows/src/lib.rs windows/src/tofu.rs windows/src/api.rs
git commit -m "feat(windows): add TOFU rustls verifier and IPv4-only self-control API client"
```

---

### Task 7: Rust Tray State Machine & Menu Model

**Files:**
- Create: `windows/src/state.rs`
- Modify: `windows/src/lib.rs` (export `state`)

**Interfaces:**
- Consumes: `api::{SelfStatus, RouteInfo, ApiError}`, `tofu::CertMismatch`, `i18n::{Lang, LanguagePref, Strings}` (from Tasks 5 & 6)
- Produces:
  - `state::TrayIconKind` (`Green`, `Grey`, `Amber`, `Red`)
  - `state::AppState` enum (`Loading`, `Active(SelfStatus)`, `Failover(SelfStatus)`, `TunnelDown(SelfStatus)`, `Paused(SelfStatus)`, `RouterStopped(SelfStatus)`, `NotAllowed { ip: String }`, `Ipv4Required`, `CertMismatch { host: String, mismatch: CertMismatch }`, `Offline { message: String }`)
  - `state::derive_state(res: Result<SelfStatus, ApiError>, host: &str) -> AppState`
  - `state::MenuRouteItem { pub id: String, pub label: String, pub checked: bool, pub connected: bool }`
  - `state::MenuModel { pub icon: TrayIconKind, pub tooltip: String, pub header: String, pub toggle_label: Option<String>, pub toggle_enabled: bool, pub toggle_action_is_pause: bool, pub routes: Vec<MenuRouteItem>, pub routes_enabled: bool, pub show_trust_cert: bool, pub busy: bool }`
  - `state::build_menu(state: &AppState, busy: bool, lang: Lang) -> MenuModel`
  - `state::route_click_decision(state: &AppState, clicked_route: &str) -> RouteClickDecision` (`NoOp`, `ConfirmDownThenMove(String)`, `MoveNow(String)`)

- [ ] **Step 1: Write failing tests in `windows/src/state.rs`**

Write tests pinning:
- `derive_state_maps_all_outcomes`:
  - `active: true, failover: false`, current route connected → `Active`, icon `Green`.
  - `active: true, failover: true` (`route: "xray"`, `effective_route: "wgc1"`) → `Failover`, icon `Amber`, header includes `xray → wgc1`.
  - `active: true`, current route `ovpnc1` with `connected: false` → `TunnelDown`, icon `Amber`.
  - `paused: true, stopped: false` → `Paused`, icon `Grey`, toggle label is Enable/«Включить VPN» (`toggle_action_is_pause == false`).
  - `stopped: true` → `RouterStopped`, icon `Amber`, toggle & routes disabled.
  - `ApiError::NotAllowed { ip: "192.168.50.10" }` → `NotAllowed`, icon `Red`, header contains `"192.168.50.10"`.
  - `ApiError::CertMismatch` → `CertMismatch`, icon `Amber`, `show_trust_cert == true`.
  - `ApiError::Transport` → `Offline`, icon `Red`.
- `build_menu_disables_controls_while_busy`: when `busy == true`, `toggle_enabled == false`, `routes_enabled == false`, header shows applying message.
- `build_menu_formats_route_labels_with_description_and_down`: `"wgc1"` + `"Germany"` connected → `"wgc1 — Germany"`; `"ovpnc1"` + `"Netherlands"` down → `"ovpnc1 — Netherlands (down)"`; radio check is on `status.route` (`"xray"` during failover).
- `route_click_decision_handles_noop_failover_and_down_warning`:
  - Clicking already-checked `status.route` (`"xray"`, even during failover) → `NoOp`.
  - Clicking fallback tunnel `"wgc1"` during committed failover (`connected: true`) → `MoveNow("wgc1")`.
  - Clicking down tunnel `"ovpnc1"` (`connected: false`) → `ConfirmDownThenMove("ovpnc1")`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd windows && cargo test`
Expected: FAIL (`state` module missing).

- [ ] **Step 3: Implement `windows/src/state.rs` and export in `lib.rs`**

Implement `TrayIconKind`, `AppState`, `derive_state`, `MenuRouteItem`, `MenuModel`, `build_menu`, and `route_click_decision` using `i18n::strings(lang)`. Keep tooltips within Win32 `NOTIFYICONDATAW.szTip` 127-UTF16-unit limit (truncate cleanly with `…` if needed).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd windows && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add windows/src/lib.rs windows/src/state.rs
git commit -m "feat(windows): add tray state machine and menu model"
```

---

### Task 8: Windows Tray Icons, Platform Helpers & Win32 Adapters (`paths`, `locale`, `net`, `icons`)

**Files:**
- Create: `windows/assets/app.ico`, `windows/assets/green.ico`, `windows/assets/grey.ico`, `windows/assets/amber.ico`, `windows/assets/red.ico`
- Create: `windows/src/platform.rs`
- Modify: `windows/src/lib.rs` (export `platform`)
- Create: `windows/src/win/mod.rs`
- Create: `windows/src/win/paths.rs`
- Create: `windows/src/win/locale.rs`
- Create: `windows/src/win/net.rs`
- Create: `windows/src/win/icons.rs`

**Interfaces:**
- Consumes: `i18n::Lang`, `state::TrayIconKind` (from Tasks 5 & 7)
- Produces:
  - Cross-platform (`windows/src/platform.rs`):
    - `platform::RouteCandidate { pub dest: Ipv4Addr, pub prefix_len: u8, pub next_hop: Ipv4Addr, pub effective_metric: u64, pub is_loopback: bool, pub is_up: bool }` and `platform::select_best_gateway(routes: &[RouteCandidate]) -> Option<Ipv4Addr>`
    - `platform::lang_from_win_lcid(lcid: u16) -> Lang` (primary lang ID `0x19` → `Lang::Ru`, else `Lang::En`)
    - `platform::Logger` capped 256 KiB rotating logger with `.old` backup
  - Windows (`#[cfg(windows)]`):
    - `win::paths::AppPaths { pub machine_config: PathBuf, pub user_config: PathBuf, pub log_file: PathBuf }` via `resolve_app_paths() -> AppPaths` (`FOLDERID_ProgramData`, `FOLDERID_RoamingAppData`, `FOLDERID_LocalAppData`)
    - `win::locale::detect_os_lang() -> Lang` (calls `GetUserDefaultUILanguage` → `platform::lang_from_win_lcid`)
    - `win::net::default_ipv4_gateway() -> Option<Ipv4Addr>` (`GetIpForwardTable2(AF_INET)` → `platform::select_best_gateway`)
    - `win::net::RouteWatcher::start(on_change: Box<dyn Fn() + Send + Sync>) -> Option<RouteWatcher>` (`NotifyRouteChange2(AF_INET, ...)`, cleaned up on `Drop` via `CancelMibChangeNotify2`)
    - `win::icons::TrayIcons` loading embedded `.ico` bytes into `HICON` per `TrayIconKind` (`DestroyIcon` on `Drop`)

- [ ] **Step 1: Write failing unit tests in `windows/src/platform.rs`**

Write tests (compiled & run on BOTH Linux and Windows):
- `select_best_gateway_picks_lowest_effective_metric`: tests `select_best_gateway` over synthetic `RouteCandidate` rows — skips non-`/0` routes, skips `0.0.0.0` next-hop, skips loopback/down interfaces, picks lowest metric.
- `lang_from_win_lcid_maps_russian_and_other`: `0x0419` (ru-RU) → `Lang::Ru`; `0x0409` (en-US) and `0x0407` (de-DE) → `Lang::En`.
- `ico_assets_are_valid_multi_size_icos`: asserts all 5 `.ico` files (`include_bytes!("../assets/<name>.ico")`) parse with valid ICO header (`reserved=0, type=1, count>=3`) containing 16, 24, and 32 px entries.
- `rotating_logger_caps_at_256kib`: writes > 256 KiB to temp dir, verifies rotation to `.old` and bounded size.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd windows && cargo test`
Expected: FAIL (missing assets and `platform` module).

- [ ] **Step 3: Generate `.ico` assets and implement `windows/src/platform.rs` and `windows/src/win/{mod,paths,locale,net,icons}.rs`**

- Generate and save `windows/assets/{app,green,grey,amber,red}.ico` (valid multi-size 16/24/32 px RGBA PNG-in-ICO files with high-contrast shapes distinguishable in light and dark Windows taskbars).
- Implement `windows/src/platform.rs` (`select_best_gateway`, `lang_from_win_lcid`, `Logger`).
- Implement `win/paths.rs` (`SHGetKnownFolderPath` + `CoTaskMemFree` for `FOLDERID_ProgramData`, `FOLDERID_RoamingAppData`, `FOLDERID_LocalAppData` with subfolder `"VPN Director Tray"`).
- Implement `win/locale.rs` (`GetUserDefaultUILanguage` → `platform::lang_from_win_lcid`).
- Implement `win/net.rs` (`GetIpForwardTable2(AF_INET)` + `GetIpInterfaceEntry` for interface metric + `FreeMibTable` → `platform::select_best_gateway`; `NotifyRouteChange2` + `CancelMibChangeNotify2`).
- Implement `win/icons.rs` (`LookupIconIdFromDirectoryEx` + `CreateIconFromResourceEx` at `GetSystemMetrics(SM_CXSMICON)`).

- [ ] **Step 4: Run tests and checks**

Run: `cd windows && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add windows/assets/ windows/src/lib.rs windows/src/platform.rs windows/src/win/
git commit -m "feat(windows): add tray icons, platform helpers, and Win32 adapters"
```

---

### Task 9: Background Polling Worker, Win32 Dialogs & Tray Message Loop

**Files:**
- Create: `windows/src/worker.rs`
- Modify: `windows/src/lib.rs` (export `worker`)
- Create: `windows/src/win/dialogs.rs`
- Create: `windows/src/win/tray.rs`
- Modify: `windows/src/win/mod.rs` (wire `pub fn run()`)
- Modify: `windows/src/main.rs` (call `win::run()` on `#[cfg(windows)]`)

**Interfaces:**
- Consumes: `config::*`, `i18n::*`, `tofu::*`, `api::*`, `state::*`, `platform::Logger`, `win::{paths, locale, net, icons}` (from Tasks 5–8)
- Produces: `worker::{WorkerCommand, WorkerHandle, Backend}`, complete `vpn-director-tray.exe` Windows tray application (`win::run()`)

- [ ] **Step 1: Write failing unit tests in `windows/src/worker.rs`**

Parameterize the cross-platform `worker` module by a `Backend` trait (implemented by `RouterClient` in prod and a mock in tests) so the polling, TOFU pin persistence, busy-gating, cert-trust acceptance, router-address change, and language-change flows are 100% unit-tested on Linux and Windows:
  - `worker_persists_tofu_pin_on_first_valid_status_and_not_allowed`: first poll receiving `observed_cert_sha256: Some(fp)` saves `cert_host` + `cert_sha256` to `UserConfig` (on both `200` and `403 not_allowed`), while `UnexpectedServer` saves nothing.
  - `worker_trust_new_cert_updates_pin_and_refreshes`: accepting a `CertMismatch` saves the new `cert_sha256` and immediately polls again.
  - `worker_set_router_address_updates_config_clears_old_pin_and_refreshes`: setting a new router address clears stale pin for the old host; setting `""` clears `user.router` so machine default or auto-gateway takes over.
  - `worker_mutation_sets_busy_then_refreshes_status`: calling `Pause` / `Resume` / `SetRoute` emits `busy = true`, executes mutation, then refreshes `GET /api/self` and emits `busy = false`; rejects concurrent mutation while already busy.
  - `worker_set_language_persists_preference`: updates `UserConfig.language` and re-emits `MenuModel` in the chosen language immediately.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd windows && cargo test`
Expected: FAIL (`worker` module not yet implemented).

- [ ] **Step 3: Implement `windows/src/worker.rs`, `windows/src/win/dialogs.rs`, `windows/src/win/tray.rs`, and wire `main.rs`**

- `windows/src/worker.rs`:
  - `WorkerCommand` (`Poll { force_refresh: bool }`, `Pause`, `Resume`, `SetRoute(String)`, `SetRouterAddr(String)`, `TrustCert { host: String, sha256: String }`, `SetLanguage(LanguagePref)`, `Shutdown`).
  - Background thread running 15 s poll loop (`recv_timeout`), invoking `RouterClient`, persisting `UserConfig` atomically on TOFU pin / language / router override changes, and notifying UI callback (`PostMessageW(hwnd, WM_APP_STATE_UPDATED, ...)` on Windows).
- `windows/src/win/dialogs.rs`:
  - `show_router_address_dialog(parent: HWND, current_override: &str, effective_display: &str, strings: &Strings) -> Option<String>`: builds an in-memory `DLGTEMPLATE` (`DialogBoxIndirectParamW`, `DS_MODALFRAME | DS_CENTER | DS_SETFONT`, `Segoe UI` 9pt) with label showing current default/effective address, single `EDIT` control pre-filled with `current_override`, OK & Cancel buttons; validates via `parse_router_addr` when non-empty (shows `MessageBoxW` error without closing if invalid), returns `Some(trimmed)` on OK or `None` on Cancel.
  - `confirm_down_tunnel(parent: HWND, route_id: &str, strings: &Strings) -> bool`: `MessageBoxW` with `MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2`.
  - `confirm_cert_change(parent: HWND, host: &str, expected: &str, actual: &str, strings: &Strings) -> bool`: `MessageBoxW` displaying formatted old & new SHA-256 fingerprints with `MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2`.
  - `show_error_box(parent: HWND, message: &str, strings: &Strings)`: `MessageBoxW` with `MB_OK | MB_ICONERROR`.
- `windows/src/win/tray.rs`:
  - Session-local single-instance mutex `CreateMutexW(null, 0, w!("Local\\VPNDirectorTray"))` — exit `0` quietly if `GetLastError() == ERROR_ALREADY_EXISTS`.
  - Hidden message window class `VPNDirectorTrayWindow`:
    - Registers `TaskbarCreated` (`RegisterWindowMessageW`) to re-register tray icon on `explorer.exe` restart.
    - Handles `WM_POWERBROADCAST` (`PBT_APMRESUMEAUTOMATIC`) → triggers immediate `Poll { force_refresh: false }`.
    - Handles `WM_APP_NET_CHANGE` (debounced ~2 s from `RouteWatcher`) → triggers `Poll { force_refresh: false }`.
    - Handles `WM_APP_TRAY`: both `WM_LBUTTONUP` and `WM_RBUTTONUP` call `SetForegroundWindow(hwnd)`, open native `CreatePopupMenu` built from current `MenuModel` + `Language` submenu (`Авто (Windows)` / `Русский` / `English`), dispatch `TrackPopupMenuEx`, and trigger background `Poll` if last update > 5 s old.
    - Handles `WM_CLOSE` / `WM_DESTROY`: removes tray icon (`NIM_DELETE`), shuts down worker, `PostQuitMessage(0)`.
  - Uses `NOTIFYICONDATAW` (`NIF_ICON | NIF_MESSAGE | NIF_TIP`, `uVersion = NOTIFYICON_VERSION_4` or standard v3 callback).
- Wire `windows/src/win/mod.rs` (`pub fn run()`) and `windows/src/main.rs`.

- [ ] **Step 4: Run tests and checks**

Run: `cd windows && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add windows/src/lib.rs windows/src/worker.rs windows/src/win/ windows/src/main.rs
git commit -m "feat(windows): implement Win32 tray loop, dialogs, and polling worker"
```

---

### Task 10: Inno Setup Per-Machine Installer, CI/Release Workflows, Makefile & Docs

**Files:**
- Create: `windows/installer/vpn-director-tray.iss`
- Modify: `.github/workflows/test.yml`
- Modify: `.github/workflows/telegram-bot.yml`
- Modify: `Makefile`
- Modify: `.claude/rules/webui.md`
- Modify: `README.md`
- Modify: `README.ru.md`

**Interfaces:**
- Consumes: `windows/target/release/vpn-director-tray.exe`, `windows/assets/app.ico`, `%ProgramData%\VPN Director Tray\config.json` format from Task 5
- Produces:
  - `vpn-director-tray-setup.exe` built via `iscc /DAppVersion=<ver> windows/installer/vpn-director-tray.iss`
  - CI checks (`rust-linux`, `rust-windows`, `web` tests) and GitHub Release asset `vpn-director-tray-setup.exe`
  - Updated project documentation

- [ ] **Step 1: Create `windows/installer/vpn-director-tray.iss`**

Key exact settings from the spec:
- `#ifndef AppVersion` `#define AppVersion "0.0.0-dev"` `#endif`
- `[Setup]`:
  - `AppId={{B8F3A4C1-6E72-4F5A-9D1E-2C3B4A5D6E7F}}` (fixed GUID for clean in-place upgrades)
  - `AppName=VPN Director Tray`, `AppVersion={#AppVersion}`, `AppPublisher=VPN Director`
  - `DefaultDirName={autopf}\VPN Director Tray`, `DefaultGroupName=VPN Director Tray`
  - `PrivilegesRequired=admin`
  - `ArchitecturesAllowed=x64compatible`, `ArchitecturesInstallIn64BitMode=x64compatible`
  - `SetupIconFile=..\assets\app.ico`, `UninstallDisplayIcon={app}\vpn-director-tray.exe`
  - `OutputDir=..\dist`, `OutputBaseFilename=vpn-director-tray-setup`
  - `Compression=lzma2`, `SolidCompression=yes`, `WizardStyle=modern`
- `[Languages]`:
  - `Name: "english"; MessagesFile: "compiler:Default.isl"`
  - `Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"`
- `[CustomMessages]` (EN & RU) for the optional Router Address page title, subtitle, description, and input label.
- `[Files]`: `Source: "..\target\release\vpn-director-tray.exe"; DestDir: "{app}"; Flags: ignoreversion`
- `[Icons]`: `{commonprograms}\VPN Director Tray\VPN Director Tray.lnk`
- `[Registry]`: `Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "VPNDirectorTray"; ValueData: """{app}\vpn-director-tray.exe"""; Flags: uninsdeletevalue`
- `[Run]`: `Filename: "{app}\vpn-director-tray.exe"; Description: "{cm:LaunchProgram,VPN Director Tray}"; Flags: nowait postinstall skipifsilent runasoriginaluser`
- `[UninstallDelete]`: removes `{commonappdata}\VPN Director Tray\config.json` and `{commonappdata}\VPN Director Tray` dir.
- `[Code]`:
  - `InitializeWizard`: creates `CreateInputQueryPage(wpSelectDir, ...)` for optional Router Address; pre-fills from `/ROUTER=` CLI param if given, else reads existing `{commonappdata}\VPN Director Tray\config.json` `"router"` value if present.
  - `PrepareToInstall` and `InitializeUninstall`: runs `taskkill.exe /F /IM vpn-director-tray.exe` hidden (ignoring non-zero exit when no process is running) so running copies across ALL logged-in Windows user sessions release the `.exe` lock cleanly.
  - `CurStepChanged(ssPostInstall)`: preserves any existing `"cert_sha256"` read from `{commonappdata}\VPN Director Tray\config.json` on upgrade; if Router Address is non-empty (or `"cert_sha256"` is present), creates `{commonappdata}\VPN Director Tray` and writes valid UTF-8 JSON (`{"router":"<escaped>"}`, plus `"cert_sha256"` if preserved); if both are empty, removes `{commonappdata}\VPN Director Tray\config.json`.

- [ ] **Step 2: Update `.github/workflows/test.yml`, `.github/workflows/telegram-bot.yml`, and `Makefile`**

- In `.github/workflows/test.yml`:
  - In existing `web` job: add `npm test` step right before `npm run build`.
  - Add `rust-linux` job (`ubuntu-latest`): `actions/checkout@v4`, `dtolnay/rust-toolchain@stable` (`components: rustfmt, clippy`), `Swatinem/rust-cache@v2` (`workspaces: windows`), run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` in `windows/`.
  - Add `rust-windows` job (`windows-latest`): `actions/checkout@v4`, `dtolnay/rust-toolchain@stable` (`components: clippy`), `Swatinem/rust-cache@v2` (`workspaces: windows`), run `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release` in `windows/`, then compile installer via `iscc /DAppVersion=0.0.0-ci windows/installer/vpn-director-tray.iss` and verify `windows/dist/vpn-director-tray-setup.exe` exists.
- In `.github/workflows/telegram-bot.yml`:
  - Keep `build` job (`ubuntu-latest`) uploading the `binaries` artifact (removing inline `Upload to Release` from `build`).
  - Add `build-windows` job (`windows-latest`) computing `APP_VERSION` from tag/git, building `windows/target/release/vpn-director-tray.exe`, running `iscc /DAppVersion=$env:APP_VERSION windows/installer/vpn-director-tray.iss`, and uploading `windows-installer` artifact (`windows/dist/vpn-director-tray-setup.exe`).
  - Add `release` job (`runs-on: ubuntu-latest`, `needs: [build, build-windows]`, `if: startsWith(github.ref, 'refs/tags/')`) that downloads both artifacts and runs `softprops/action-gh-release@v2` once with all 9 router binaries plus `vpn-director-tray-setup.exe` (no concurrent release-creation race).
- In `Makefile`:
  - Add `.PHONY` target `test-windows`: `cd windows && cargo test`.

- [ ] **Step 3: Update documentation (`.claude/rules/webui.md`, `README.md`, `README.ru.md`)**

- `.claude/rules/webui.md`: document `POST /api/clients/self-control`, the passwordless `/api/self*` routes, caller IPv4/CSRF/stop-fence/rate-limit rules, `self_control_clients`, and the 20 s platform cache.
- `README.md` & `README.ru.md`: add a concise "Windows Tray Client" / «Приложение для трея Windows» section explaining: download & run `vpn-director-tray-setup.exe` as administrator (installs for all users), enable `Self-Control` for the PC's IP on the Web UI `Clients` tab, and toggle VPN / switch tunnels directly from the tray.

- [ ] **Step 4: Run all local verification suites**

Run:
- `cd server && go vet ./... && go test ./... -count=1`
- `cd web && npm test && npm run build`
- `cd windows && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
- Validate YAML syntax of `.github/workflows/test.yml` and `.github/workflows/telegram-bot.yml` (e.g., `python3 -c "import yaml, glob; [yaml.safe_load(open(f)) for f in glob.glob('.github/workflows/*.yml')]"`).
Expected: All pass with zero errors/warnings.

- [ ] **Step 5: Commit**

```bash
git add windows/installer/vpn-director-tray.iss .github/workflows/test.yml .github/workflows/telegram-bot.yml Makefile .claude/rules/webui.md README.md README.ru.md
git commit -m "feat(windows): add Inno Setup installer, CI/release jobs, and docs"
```
