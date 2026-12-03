# VPN-Only Services (Direct-WAN Block) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in direct-WAN IPv4 block for official Anthropic subnets (`153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22`) across Asuswrt-Merlin and KeeneticOS — enforced via `iptables filter` (`ipset` + `fwsnap`) plus guarded `ip route prohibit` in `table main` — managed via `vpn-director.json`, CLI, Web UI, and Telegram `/vpnonly`, with daily read-only drift alerts in `vpn-director-watchd`.

**Architecture:** A single curated static service catalog (`router/opt/vpn-director/lib/vpnonly-services.json`, parity-tested against Go `vpnconfig.KnownVPNOnlyServices()`) feeds a new router module `lib/vpnonly.sh` that enforces Layer 1 (`ipset VPD_VPN_ONLY` + `filter FORWARD/OUTPUT` pos 1 chain allowing only VPN interface patterns `wgc+`/`tun1+` or `ovpn_br+`/`nwg+` plus `tunnel_director.interfaces`) and Layer 2 (guarded `ip route add prohibit <cidr> proto 199 table main`). Rules survive `vpn-director.sh stop`, `S99vpn-director stop`, and firmware firewall rebuilds via `fwsnap-restore.sh filter` and `cmd_ensure_routes`; `vpn-director-watchd` runs a daily read-only check against ARIN RDAP (`AP-2440`) and RIPEstat (`AS399358`) and alerts in Telegram via `notifications.Store`.

**Tech Stack:** Bash (BusyBox-compatible POSIX awk, Entware `jq` without regex functions, `iptables`/`ipset`/`iproute2`), POSIX `sh` (`fwsnap-restore.sh`, hooks), Bats (unit & integration tests), Go 1.24 (`net/netip`, `encoding/json`, `net/http`, `telegram-bot-api/v5`), Vue 3 + TypeScript (Vite SPA).

**Spec:** `docs/superpowers/specs/2026-12-02-vpn-only-services-design.md`

## Global Constraints

- **Platforms:** Support both Asuswrt-Merlin (`VPD_PLATFORM=merlin`) and KeeneticOS (`VPD_PLATFORM=keenetic`) strictly behind `lib/platform.sh`; core shell modules never test `VPD_PLATFORM` directly.
- **Shell conventions:** Sourced libraries start with `#!/usr/bin/env bash` and `set -euo pipefail`. `lib/fwsnap-restore.sh` and firmware hooks stay POSIX `#!/bin/sh` (`umask 022` / `077`, no `jq`, no `common.sh`, no lock, `fwsnap-restore.sh` always exits `0`).
- **No `jq` regex functions:** Entware `jq` on KeeneticOS has no `test`/`match`/`sub`.
- **Fixed kernel identifiers:** `filter` chain `VPD_VPN_ONLY` (shadow `VPD_VPN_ONLY_NEW`), `ipset` `VPD_VPN_ONLY` (shadow `VPD_VPN_ONLY_NEW`), `ip route` protocol `199`, state file `/tmp/vpn-director/vpn_only.state` (overridable via `VPN_ONLY_STATE_FILE` for tests).
- **Exact Anthropic static CIDRs:** `153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22` (id `anthropic`, name `Anthropic`, asn `AS399358`, arin_org `AP-2440`).
- **Zero network calls in router shell:** `vpnonly_apply`, `vpnonly_stop`, `vpnonly_status`, `apply`, `update`, hooks, and `ensure-routes` make zero external HTTP calls for `vpn_only`.
- **Explicit-disable-only:** Missing `vpn_only` key in `vpn-director.json` while `VPN_ONLY_STATE_FILE` exists MUST NOT disarm the active block (log `WARN` and keep it). Only explicit `"vpn_only": {"services": []}` + apply or `vpn-director.sh stop vpn-only` tears it down.
- **Stop & boot persistence:** Full `vpn-director.sh stop`, `stop xray`, `stop tunnel`, and `S99vpn-director stop` preserve `vpn_only` (ipset, filter chain/jumps, `proto 199` routes, `filter.rules` snapshot, `vpn_only.state`, and `vpn_director_routes` cron). `apply vpn-only` skips `_ipset_boot_wait`, skips `_skip_when_stopped`, never escalates to `COMPONENT=all`, and does not remove `VPD_STOPPED_FILE`.
- **Manifest completeness:** Every new shipped router file is listed in `router/files.manifest`.
- **Notification ownership:** `vpn-director-watchd` is the sole writer of `<data_dir>/watchd-notifications.json`; `freshness.json` remains strictly for 2-letter country lists.
- **IPv6:** IPv4-only enforcement; when `platform_ipv6_enabled` is `1`, warn in logs, `status`, Web UI, and `/vpnonly`.

## Review Focus

1. **Older Go daemon drops `vpn_only` key on save:** `vpnonly_apply` receives `VPN_ONLY_CONFIG_PRESENT=0` while `VPN_ONLY_STATE_FILE` exists — must leave the active block untouched and log `WARN`, never call `vpnonly_stop` (pinned in Task 2).
2. **VPN set as primary default route in `table main` or foreign static route for a blocked prefix:** Layer 2 must skip when `table main` default route's `dev` matches an allowed VPN interface/pattern, and must skip installing `prohibit` on any prefix that already has a non-`proto 199` route in `main` without clobbering it (pinned in Task 2).
3. **`stop` / `S99 stop` followed by NDM `filter` rebuild or displaced rule / missing route:** `fwsnap-restore.sh filter` must restore even with `VPD_STOPPED_FILE` set; `cmd_cron remove` must keep `vpn_director_routes` while `VPN_ONLY_STATE_FILE` exists; `cmd_ensure_routes` must detect and repair both missing/displaced Layer 1 pos-1 jumps and missing Layer 2 routes while `VPD_STOPPED_FILE` exists without clearing `VPD_STOPPED_FILE` (pinned in Task 3).
4. **Malformed/bogon/over-broad (`< /12`) prefixes or all-source HTTP failure in `watchd` drift monitor:** `vpnonlydrift` must ignore invalid/bogon/`< /12` prefixes, keep prior drift state when all sources fail (no false clear, no spam), and deduplicate identical drift alerts across store reload (pinned in Task 5).
5. **Degraded kernel state, failed `status vpn-only --json`, or router IPv6 enabled in Web UI and Telegram bot:** `GET /api/vpn-only` and `/vpnonly` must show real kernel enforcement status (never green "Active" from config alone), show the IPv6 warning when `ipv6_enabled=true`, and toggles must call `ApplyVPNOnly()` rather than full `Apply()` (pinned in Tasks 6 & 7).

---

## File Structure

### Router Shell & Tests
- **Create:** `router/opt/vpn-director/lib/vpnonly-services.json` — single static catalog of VPN-only services (`anthropic`: `153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22`).
- **Create:** `router/opt/vpn-director/lib/vpnonly.sh` — Layer 1 (`ipset` + `filter FORWARD/OUTPUT`), Layer 2 (guarded `ip route add prohibit ... proto 199`), explicit-disable guard, config-independent teardown, human + `--json` status, `vpnonly_needs_repair`.
- **Modify:** `router/files.manifest` — add `lib/vpnonly.sh` and `lib/vpnonly-services.json`.
- **Modify:** `router/opt/vpn-director/lib/platform.sh`, `lib/platform/merlin.sh`, `lib/platform/keenetic.sh` — add `platform_vpn_iface_patterns` (`wgc+`/`tun1+` vs `ovpn_br+`/`nwg+`).
- **Modify:** `router/opt/vpn-director/lib/config.sh` — export `VPN_ONLY_CONFIG_PRESENT`, `VPN_ONLY_SERVICES`, `VPN_ONLY_ROUTE_MAX`.
- **Modify:** `router/opt/vpn-director/lib/fwsnap.sh`, `lib/fwsnap-restore.sh` — add `filter.rules` snapshot/restore (restores even when `VPD_STOPPED_FILE` exists; `fwsnap_remove` preserves `filter.rules`; `fwsnap_save_filter` / `fwsnap_remove_filter`).
- **Modify:** `router/opt/vpn-director/hooks/firewall-start`, `hooks/openvpn-event`, `hooks/wgclient-start` — restore `filter` before `mangle` in `firewall-start`; flush copied `proto 199` routes from `ovpncN`/`wgcN` on Merlin client start.
- **Modify:** `router/opt/vpn-director/vpn-director.sh` — integrate `vpn-only` across `_load_modules`, `status [vpn-only] [--json]`, `apply`, `restart`, `stop`, `update`, `ensure-routes`, `cron remove`.
- **Modify:** `router/test/mocks/ip`, `router/test/mocks/stateful-ipset/ipset`, `router/test/test_helper.bash` — support `prohibit`/`proto` routes, `show table main default`, `flush proto N table T`, `VPD_VPN_ONLY` stateful ipset, `VPN_ONLY_STATE_FILE`, `load_vpnonly_module`.
- **Create/Modify Tests:** `router/test/unit/vpnonly.bats` (new), `platform_merlin.bats`, `platform_keenetic.bats`, `config.bats`, `ip_mock.bats`, `configure.bats`, `fwsnap.bats`, `hooks.bats`, `integration/vpn_director.bats`.

### Go Server (`server/`)
- **Create:** `server/internal/vpnconfig/vpnonly.go`, `vpnonly_test.go` — `VPNOnlyConfig`, `VPNOnlyServiceSpec`, `VPNOnlyRuntimeStatus`, catalog + parity test with `vpnonly-services.json`, `SetVPNOnlyService` (always explicit `{"services": []}` on disable).
- **Modify:** `server/internal/vpnconfig/vpnconfig.go` — add `VPNOnly *VPNOnlyConfig` field.
- **Modify:** `server/internal/service/interfaces.go`, `vpndirector.go`, `vpndirector_test.go`, `devmode/executor.go` — add `ApplyVPNOnly()` and `VPNOnlyStatus()`.
- **Create:** `server/internal/vpnonlydrift/drift.go`, `drift_test.go` — ARIN RDAP (`AP-2440`) & RIPEstat (`AS399358`) read-only fetchers + `net/netip` containment check.
- **Create:** `server/internal/notifications/vpnonly_drift.go`, `vpnonly_drift_test.go` — `Store.ObserveVPNOnlyDrift` + durable persistence in `store.go` / `persist.go`.
- **Create/Modify:** `server/cmd/watchd/vpnonly.go`, `vpnonly_test.go`, `main.go`, `runtime.go` — daily 24h drift goroutine (disabled in `--dev`).
- **Modify/Create:** `server/internal/webapi/apply.go` (`updateAndApplyWith`), `handler_vpnonly.go`, `handler_vpnonly_test.go`, `router.go` — `GET /api/vpn-only`, `POST /api/vpn-only`.
- **Create/Modify:** `server/internal/handler/vpnonly.go`, `vpnonly_test.go`, `status.go`, `misc.go`, `bot/router.go`, `bot/bot.go` — `/vpnonly` command + callbacks + `/stop` notice + `/start` help + `RegisterCommands`.

### Web UI (`web/`) & Docs
- **Modify:** `web/src/types.ts`, `web/src/api.ts`, `web/src/components/SettingsTab.vue` — `VPN-Only Services (Block Direct WAN)` card.
- **Modify:** `CLAUDE.md`, `README.md`, `README.ru.md`, `.claude/rules/packet-flow.md`, `.claude/rules/webui.md`, `.claude/rules/telegram-bot.md`, `.claude/rules/watchd.md`.

---

### Task 1: Platform Contract, Static Catalog, Config Loader, and Bats Mocks

**Files:**
- Create: `router/opt/vpn-director/lib/vpnonly-services.json`
- Modify: `router/files.manifest`
- Modify: `router/opt/vpn-director/lib/platform.sh`
- Modify: `router/opt/vpn-director/lib/platform/merlin.sh`
- Modify: `router/opt/vpn-director/lib/platform/keenetic.sh`
- Modify: `router/opt/vpn-director/lib/config.sh`
- Modify: `router/test/mocks/ip`
- Modify: `router/test/mocks/stateful-ipset/ipset`
- Modify: `router/test/test_helper.bash`
- Test: `router/test/unit/platform_merlin.bats`, `router/test/unit/platform_keenetic.bats`, `router/test/config.bats`, `router/test/unit/ip_mock.bats`, `router/test/unit/configure.bats`

**Interfaces:**
- Consumes: existing `lib/platform.sh`, `lib/config.sh`, `router/test/test_helper.bash`.
- Produces:
  - `router/opt/vpn-director/lib/vpnonly-services.json` (`version: 1`, `services: [{id, name, description, asn, arin_org, cidrs}]`).
  - `platform_vpn_iface_patterns()` — prints iptables `-o` patterns one per line (`wgc+`, `tun1+` on Merlin; `ovpn_br+`, `nwg+` on Keenetic), returns `0`.
  - `config.sh` exports readonly:
    - `VPN_ONLY_CONFIG_PRESENT` (`1` when `.vpn_only` is an object with an array `.services`, else `0`)
    - `VPN_ONLY_SERVICES` (space-separated lowercased raw strings from `.vpn_only.services`, whitespace/control chars sanitized like `TUN_DIR_INTERFACES`)
    - `VPN_ONLY_ROUTE_MAX` (raw value of `.advanced.vpn_only.route_max`, empty when unset)
  - `test_helper.bash`: exports `VPN_ONLY_STATE_FILE="$BATS_TEST_TMPDIR/vpn_only.state"` and defines `load_vpnonly_module`.
  - `router/test/mocks/ip`: handles `ip [-4] route add|replace|del prohibit <cidr> [proto <N>] table <T>` (matching by route type+dst so multiple `prohibit` routes coexist), `ip [-4] route show table <T> [default] [proto <N>]`, and `ip [-4] route flush proto <N> table <T>`.
  - `router/test/mocks/stateful-ipset/ipset`: includes `VPD_VPN_ONLY` and `VPD_VPN_ONLY_NEW` in `remembered()`.

- [ ] **Step 1: Write failing tests for platform patterns, config loader, configure preservation, and ip mock**
  - In `router/test/unit/platform_merlin.bats`: test `platform_vpn_iface_patterns` outputs `wgc+` and `tun1+` (rc 0).
  - In `router/test/unit/platform_keenetic.bats`: test `platform_vpn_iface_patterns` outputs `ovpn_br+` and `nwg+` (rc 0) even with no RCI server.
  - In `router/test/config.bats`: test `VPN_ONLY_CONFIG_PRESENT=0` when key absent; `VPN_ONLY_CONFIG_PRESENT=1` and `VPN_ONLY_SERVICES=""` when `"vpn_only": {"services": []}`; `VPN_ONLY_CONFIG_PRESENT=1` and `VPN_ONLY_SERVICES="anthropic"` when enabled; `VPN_ONLY_ROUTE_MAX="0"` when `.advanced.vpn_only.route_max` is `0` (not lost to jq `// empty`!).
  - In `router/test/unit/ip_mock.bats`: test adding two `prohibit` routes (`prohibit 153.61.0.0/16 proto 199 table main` and `prohibit 160.79.104.0/21 proto 199 table main`), querying `ip -4 route show table main proto 199`, deleting one without affecting the other, `ip -4 route show table main default`, and `ip route flush proto 199 table ovpnc1` leaving non-199 routes intact.
  - In `router/test/unit/configure.bats`: test `step_generate_configs` preserves existing `"vpn_only": {"services": ["anthropic"]}` untouched.

- [ ] **Step 2: Run the new Bats tests to verify they fail**
  - Run: `bats router/test/unit/platform_merlin.bats router/test/unit/platform_keenetic.bats router/test/config.bats router/test/unit/ip_mock.bats router/test/unit/configure.bats`
  - Expected: FAIL on the new assertions.

- [ ] **Step 3: Create `router/opt/vpn-director/lib/vpnonly-services.json` and update `router/files.manifest`**
  - Write `vpnonly-services.json` with exact spec §5.1 content (`anthropic`, `AS399358`, `AP-2440`, `["153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"]`).
  - Add `common   router/opt/vpn-director/lib/vpnonly.sh` and `common   router/opt/vpn-director/lib/vpnonly-services.json` to `router/files.manifest` (note `.json` is installed non-executable per manifest header).

- [ ] **Step 4: Implement `platform_vpn_iface_patterns` in `lib/platform.sh`, `merlin.sh`, and `keenetic.sh`**
  - Document `platform_vpn_iface_patterns` in `lib/platform.sh` contract header.
  - Implement in `merlin.sh` (`printf 'wgc+\ntun1+\n'`) and `keenetic.sh` (`printf 'ovpn_br+\nnwg+\n'`).

- [ ] **Step 5: Extend `lib/config.sh` to load `VPN_ONLY_*` variables**
  - `VPN_ONLY_CONFIG_PRESENT`: `jq -r 'if (.vpn_only | type) == "object" and (.vpn_only.services | type) == "array" then "1" else "0" end' "$VPD_CONFIG_FILE"`.
  - `VPN_ONLY_SERVICES`: extract string entries from `.vpn_only.services` (same whitespace/control sanitization pattern as `TUN_DIR_INTERFACES`, lowercased via `tr 'A-Z' 'a-z'`, space-separated).
  - `VPN_ONLY_ROUTE_MAX`: handle explicit JSON `0` safely! Use `jq -r 'if (.advanced.vpn_only | type) == "object" and (.advanced.vpn_only | has("route_max")) then (.advanced.vpn_only.route_max | tostring) else "" end'` (because jq `// empty` would turn `false` or `null` empty and we want exact `"0"` preserved).
  - Add all three to the `readonly` block.

- [ ] **Step 6: Extend `router/test/mocks/ip`, `router/test/mocks/stateful-ipset/ipset`, and `router/test/test_helper.bash`**
  - In `mocks/ip`:
    - Update `_route_args` so when `_rt_spec` starts with `prohibit ` / `blackhole ` / `unreachable `, `_rt_dst` is the first two words (e.g. `prohibit 153.61.0.0/16`) rather than just `prohibit`; also allow `ip route add` to refuse duplicate exact `_rt_dst` (or match kernel semantics cleanly while `replace` replaces) — wait: keep existing `add`/`replace` compatibility with all existing tests, only ensuring `_rt_dst` includes the prefix after `prohibit`/`blackhole`/`unreachable`!
    - Support `ip [-4] route show table <T> default` (returns matching `default ...` line in `ROUTES_FILE` for `<T>`, falling back to `BATS_IP_DEFAULT_ROUTE4` when `<T> == main` and no explicit `default` route is stored in `ROUTES_FILE` for `main`).
    - Support `ip route flush proto <P> table <T>` (and `flush table <T> proto <P>`) removing only lines in table `<T>` containing `proto <P>`.
  - In `mocks/stateful-ipset/ipset`: add `VPD_VPN_ONLY|VPD_VPN_ONLY_NEW` to `remembered()`.
  - In `test_helper.bash`: export `VPN_ONLY_STATE_FILE="$BATS_TEST_TMPDIR/vpn_only.state"` in `setup()`, and add `load_vpnonly_module()`.

- [ ] **Step 7: Run tests and `shellcheck` to verify all pass**
  - Run: `bats router/test/unit/platform_merlin.bats router/test/unit/platform_keenetic.bats router/test/config.bats router/test/unit/ip_mock.bats router/test/unit/configure.bats`
  - Run: `bats router/test/unit/install.bats` (verifies `files.manifest` parsing)
  - Run: `shellcheck router/opt/vpn-director/lib/platform.sh router/opt/vpn-director/lib/platform/merlin.sh router/opt/vpn-director/lib/platform/keenetic.sh router/opt/vpn-director/lib/config.sh`
  - Expected: All PASS, 0 shellcheck warnings.

---

### Task 2: Router Enforcement Module (`lib/vpnonly.sh`)

**Files:**
- Create: `router/opt/vpn-director/lib/vpnonly.sh`
- Test: `router/test/unit/vpnonly.bats`

**Interfaces:**
- Consumes: `lib/common.sh` (`log`, `tmp_file`, `ensure_owned_dir`, `is_ipv4_net`, `platform_vpn_iface_patterns`, `platform_lan_ifaces`, `platform_ipv6_enabled`), `lib/firewall.sh` (`fw_chain_exists`, `delete_fw_chain`, `find_fw_rules`, `purge_fw_rules`), `lib/iftunnel.sh` (`iftunnel_init`, `vpd_tunnels`), `lib/config.sh` (`VPN_ONLY_CONFIG_PRESENT`, `VPN_ONLY_SERVICES`, `VPN_ONLY_ROUTE_MAX`, `TUN_DIR_INTERFACES`), `lib/vpnonly-services.json`, `fwsnap_remove_filter` (called if declared, so unit tests work standalone before Task 3).
- Produces (public API of `lib/vpnonly.sh`, supports `--source-only`):
  - Constants: `VPN_ONLY_CHAIN="VPD_VPN_ONLY"`, `VPN_ONLY_IPSET="VPD_VPN_ONLY"`, `VPN_ONLY_ROUTE_PROTO=199`, `VPN_ONLY_DEFAULT_ROUTE_MAX=64`, `VPN_ONLY_STATE_FILE="${VPN_ONLY_STATE_FILE:-/tmp/vpn-director/vpn_only.state}"`, `VPN_ONLY_CATALOG_FILE="${VPN_ONLY_CATALOG_FILE:-${BASH_SOURCE[0]%/*}/vpnonly-services.json}"`.
  - `vpnonly_apply()` — applies enabled services (Layer 1 ipset + `filter` chain swap + Layer 2 guarded `proto 199` routes + writes `VPN_ONLY_STATE_FILE`). Returns `0` when healthy or cleanly disabled; returns `1` on Layer 1 runtime failure (after still syncing Layer 2 and recording `last_error` in `VPN_ONLY_STATE_FILE`).
  - `vpnonly_stop()` — config-independent teardown using fixed names (`VPD_VPN_ONLY`, `proto 199`) and `VPN_ONLY_STATE_FILE` (calls `fwsnap_remove_filter` if defined, removes `FORWARD`/`OUTPUT` jumps, deletes `VPD_VPN_ONLY` & `VPD_VPN_ONLY_NEW` chains, deletes all `proto 199` `prohibit` routes from `table main`, destroys `VPD_VPN_ONLY` & `VPD_VPN_ONLY_NEW` ipsets, removes `VPN_ONLY_STATE_FILE`). Always returns `0`.
  - `vpnonly_active()` — returns `0` if `VPN_ONLY_STATE_FILE` exists and is non-empty, else `1`.
  - `vpnonly_needs_repair()` — fast check (no `jq`, no `config.sh`) used by `cmd_ensure_routes`: returns `0` (needs repair) if `VPN_ONLY_STATE_FILE` exists AND either (a) `filter FORWARD` rule 1 is not `-j VPD_VPN_ONLY`, `filter OUTPUT` rule 1 is not `-j VPD_VPN_ONLY`, or `VPD_VPN_ONLY` chain is missing/empty, OR (b) `LAYER2_ACTIVE=1` in state file and any CIDR listed in `LAYER2_CIDRS` is missing from `ip -4 route show table main proto 199`. Returns `1` when healthy or inactive.
  - `vpnonly_status()` — human-readable status; honors `VPN_ONLY_STATUS_BRIEF=1` for 1–2 compact lines (for full `vpn-director.sh status` / Telegram `/status` tail).
  - `vpnonly_status_json()` — single-line JSON document reporting live kernel state: `{"active":bool,"services":[...],"prefixes":[...],"layer1_ok":bool,"layer2_active":bool,"layer2_routes":int,"ipv6_enabled":bool,"last_error":"..."}`.

- [ ] **Step 1: Write comprehensive failing Bats unit tests in `router/test/unit/vpnonly.bats`**
  Cover all behaviors including Review Focus items 1 & 2:
  - `vpnonly_apply` with `VPN_ONLY_CONFIG_PRESENT=0` and no state file: no-op (no ipset, no filter chain, no routes, no state file).
  - `vpnonly_apply` with `anthropic` on Merlin (`VPD_PLATFORM=merlin`): creates `VPD_VPN_ONLY` ipset with exact 3 CIDRs (`153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22`), builds `VPD_VPN_ONLY` filter chain with `! --match-set VPD_VPN_ONLY dst -j RETURN`, `-o wgc+ -j RETURN`, `-o tun1+ -j RETURN`, `-j REJECT --reject-with icmp-admin-prohibited`, jumps at position 1 of `FORWARD` and `OUTPUT`, installs 3 `prohibit ... proto 199` routes in `table main`, writes `VPN_ONLY_STATE_FILE`, zero live flushes (`$BATS_IPT_DIR/live_flushes` absent).
  - `vpnonly_apply` on Keenetic (`VPD_PLATFORM=keenetic`) with `TUN_DIR_INTERFACES="awg1"`: allows `-o ovpn_br+`, `-o nwg+`, `-o awg1` (and excludes `br0`/`lo`/`main`).
  - Re-apply idempotency and atomic swap: live `VPD_VPN_ONLY` chain is never flushed in place; interrupted `VPD_VPN_ONLY_NEW` shadow is recovered cleanly; existing `VPD_VPN_ONLY` ipset is updated via `swap`.
  - `REJECT` fallback to `DROP` with `WARN` when iptables refuses `REJECT`.
  - Unknown service ID in `VPN_ONLY_SERVICES`: logs `WARN`, ignores unknown ID without failing; if no valid IDs remain and `VPN_ONLY_CONFIG_PRESENT=1`, tears down cleanly.
  - Invalid `VPN_ONLY_ROUTE_MAX` (e.g. `"abc"` or `"-1"`): logs `ERROR`, falls back to `64`, still enforces Layer 1 & Layer 2.
  - `VPN_ONLY_ROUTE_MAX=0`: skips Layer 2 (removes any existing `proto 199` routes), keeps Layer 1 active, `layer2_active: false`.
  - **Review Focus #1 (explicit-disable-only):** after enabling `anthropic`, call `vpnonly_apply` with `VPN_ONLY_CONFIG_PRESENT=0` -> MUST keep ipset, filter chain/jumps, `proto 199` routes, and state file intact and log `WARN`. Then call with `VPN_ONLY_CONFIG_PRESENT=1` and `VPN_ONLY_SERVICES=""` -> cleanly tears down everything.
  - **Review Focus #2a (VPN as default route in `main`):** set `BATS_IP_DEFAULT_ROUTE4="default dev nwg0"` on Keenetic -> Layer 2 MUST be skipped with `WARN` (zero `prohibit` routes installed), while Layer 1 remains active with `-o nwg+ -j RETURN`.
  - **Review Focus #2b (foreign static route no-clobber):** pre-install `160.79.104.0/21 via 10.8.0.1 dev tun11` in `table main` -> `vpnonly_apply` MUST skip `160.79.104.0/21` with `WARN` (leaving the foreign route intact) and install `prohibit` for the other 2 CIDRs only.
  - Stale `proto 199` route pruning: pre-install `prohibit 198.51.100.0/24 proto 199` in `table main` -> pruned on apply.
  - Layer 1 runtime failure: mock iptables failure -> `vpnonly_apply` still syncs Layer 2, records `last_error` in state file, returns `1`.
  - Config-independent `vpnonly_stop`: unset all `VPN_ONLY_*` config vars -> `vpnonly_stop` still removes jumps, chains, `proto 199` routes, ipset, and `VPN_ONLY_STATE_FILE`.
  - IPv6 warning: when `platform_ipv6_enabled` returns `1`, logs `WARN`, `vpnonly_status` includes IPv6 warning, and `vpnonly_status_json` has `"ipv6_enabled":true`.
  - `vpnonly_needs_repair`: returns `1` (healthy) when pos-1 jumps, non-empty chain, and Layer 2 routes are intact; returns `0` when `FORWARD` rule 1 is displaced by another rule inserted ahead of it, when `OUTPUT` jump is missing, when chain is empty, or when a `proto 199` route is missing.
  - `vpnonly_status` (brief = 1–2 lines, full = detailed) and `vpnonly_status_json` (valid JSON matching real kernel state, e.g. `"layer1_ok":false` when chain deleted out-of-band).

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `bats router/test/unit/vpnonly.bats`
  - Expected: FAIL (`vpnonly.sh: No such file or directory`).

- [ ] **Step 3: Implement `router/opt/vpn-director/lib/vpnonly.sh`**
  - State file format (`VPN_ONLY_STATE_FILE`, plain `KEY=VALUE` lines readable without `jq`):
    ```
    SERVICES=anthropic
    PREFIXES=153.61.0.0/16 160.79.104.0/21 216.73.216.0/22
    LAYER1_OK=1
    LAYER2_ACTIVE=1
    LAYER2_CIDRS=153.61.0.0/16 160.79.104.0/21 216.73.216.0/22
    LAST_ERROR=
    ```
    Written atomically (`mktemp` + `chmod 644` + `mv`) inside an `ensure_owned_dir`-vetted directory (refusing symlinks).
  - `_vpnonly_catalog_cidrs <service_id>`: reads `VPN_ONLY_CATALOG_FILE` via `jq -r --arg id "$1" '.services[]? | select(.id == $id) | .cidrs[]?'` (no jq regex!). Validates each CIDR with `is_ipv4_net`.
  - `_vpnonly_allowed_ifaces`: collects `platform_vpn_iface_patterns` + kept interfaces from `iftunnel_init` / `vpd_tunnels` (excluding `main`, `lo`, and `platform_lan_ifaces`, deduplicated).
  - `_vpnonly_match_pattern <dev> <pattern>`: pure bash match (`+` suffix in `<pattern>` means prefix match `[[ $dev == "${pattern%+}"* ]]`, otherwise exact match `[[ $dev == "$pattern" ]]`) — used by the Layer 2 VPN-default guard!
  - `_vpnonly_swap_chain`: make-before-break for `filter FORWARD` pos 1 and `filter OUTPUT` pos 1 (finishes interrupted `_NEW` shadow first, builds `VPD_VPN_ONLY_NEW`, inserts `-I FORWARD 1 -j VPD_VPN_ONLY_NEW` & `-I OUTPUT 1 -j VPD_VPN_ONLY_NEW`, purges old jumps to `VPD_VPN_ONLY`, deletes old chain, renames `-E VPD_VPN_ONLY_NEW VPD_VPN_ONLY`).
  - `_vpnonly_routes_sync`: implements all 4 Layer 2 guards (VPN-default check, no-clobber foreign route check, `ip route add prohibit <cidr> proto 199 table main`, stale `proto 199` pruning, `route_max` cap).
  - `vpnonly_status_json`: inspects live kernel state directly (`iptables -t filter -S FORWARD/OUTPUT/VPD_VPN_ONLY`, `ip -4 route show table main proto 199`, `platform_ipv6_enabled`, plus `VPN_ONLY_STATE_FILE` for `services` and `last_error`) and emits one compact JSON line with `jq -cn`.

- [ ] **Step 4: Run `vpnonly.bats` and `shellcheck` to verify all pass**
  - Run: `bats router/test/unit/vpnonly.bats`
  - Run: `shellcheck router/opt/vpn-director/lib/vpnonly.sh`
  - Expected: All PASS, 0 shellcheck warnings.

---

### Task 3: `fwsnap`, `fwsnap-restore.sh`, Firmware Hooks, and `vpn-director.sh` Integration

**Files:**
- Modify: `router/opt/vpn-director/lib/fwsnap.sh`
- Modify: `router/opt/vpn-director/lib/fwsnap-restore.sh`
- Modify: `router/opt/vpn-director/hooks/firewall-start`
- Modify: `router/opt/vpn-director/hooks/openvpn-event`
- Modify: `router/opt/vpn-director/hooks/wgclient-start`
- Modify: `router/opt/vpn-director/vpn-director.sh`
- Test: `router/test/unit/fwsnap.bats`, `router/test/unit/hooks.bats`, `router/test/integration/vpn_director.bats`

**Interfaces:**
- Consumes: Task 2 (`lib/vpnonly.sh` public API).
- Produces:
  - `fwsnap_save_filter()`, `fwsnap_remove_filter()`, `_fwsnap_filter()` in `lib/fwsnap.sh`; `fwsnap_save` snapshots `mangle`, `nat`, and `filter`; `fwsnap_remove` removes ONLY `mangle.rules` and `nat.rules` (leaving `filter.rules` intact!).
  - `fwsnap-restore.sh filter` — POSIX sh restore of `$FWSNAP_DIR/filter.rules` even when `$VPD_STOPPED_FILE` exists, enforcing `trusted "$snap"`, checking that `FORWARD` rule 1 and `OUTPUT` rule 1 are `-j VPD_VPN_ONLY` and `VPD_VPN_ONLY` has rules; if missing or displaced from position 1, purges any displaced `-j VPD_VPN_ONLY` jump and runs `iptables-restore --noflush` to restore chain and pos-1 jumps.
  - `hooks/firewall-start`: calls `"$VPD_RESTORE" filter` BEFORE `"$VPD_RESTORE" mangle`.
  - `hooks/openvpn-event` (`tun1[1-5]` on `route-up`) and `hooks/wgclient-start` (`<unit>`): flush any firmware-copied `proto 199` routes from `ovpncN` / `wgcN` (`ip route flush proto 199 table "ovpnc${1#tun1}"` / `table "wgc$1"` `2>/dev/null || true`).
  - `vpn-director.sh` CLI:
    - `status [tunnel|xray|ipset|vpn-only] [--json]` (`--json` valid with `status vpn-only`; refused with exit 1 otherwise).
    - `apply [tunnel|xray|vpn-only]` (`apply vpn-only`: exempt from `_skip_when_stopped`, `_ipset_boot_wait`, `COMPONENT=all` escalation; does not remove `VPD_STOPPED_FILE`; calls `vpnonly_apply`, `fwsnap_save_filter`, `_routes_cron_sync`; exits 1 if `vpnonly_apply` fails).
    - Full `apply`, `restart`, `update`: run `vpnonly_apply` + `fwsnap_save_filter` + `_routes_cron_sync` **before** `_ipset_boot_wait` and before country `_ensure_ipsets` / `IPSET_MISSING` check, soft-failing runtime `vpnonly_apply` error.
    - `apply tunnel` / `restart tunnel`: if `vpnonly_active` or `VPN_ONLY_SERVICES` non-empty, refresh `vpnonly_apply` (soft-fail) + `fwsnap_save_filter` after `tunnel_apply`.
    - `stop [tunnel|xray|vpn-only]`: full `stop` leaves `vpn_only` untouched (logs INFO if active); `stop vpn-only` skips `config.sh`, loads only `common.sh`, `firewall.sh`, `fwsnap.sh`, `vpnonly.sh`, runs `vpnonly_stop`, updates `_routes_cron_sync`.
    - `cron remove`: keeps `vpn_director_routes` (and `IFTUNNEL_CRON_MARKER`) while `VPN_ONLY_STATE_FILE` exists!
    - `ensure-routes`: checks `vpnonly_needs_repair` **before** returning on `VPD_STOPPED_FILE`; first tries `fwsnap-restore.sh filter`, and if still broken takes lock, re-checks, and runs `COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply` without removing `VPD_STOPPED_FILE`.

- [ ] **Step 1: Write failing tests in `fwsnap.bats`, `hooks.bats`, and `integration/vpn_director.bats`**
  Cover Review Focus #3 and every CLI/hook contract:
  - `fwsnap.bats`:
    - `fwsnap_save` writes `filter.rules` when `VPD_VPN_ONLY` exists; `fwsnap_remove` deletes `mangle.rules`/`nat.rules` and KEEPS `filter.rules`; `fwsnap_remove_filter` deletes `filter.rules`; `fwsnap_save_filter` updates only `filter.rules` without touching `mangle.rules`/`nat.rules`.
    - `fwsnap-restore.sh filter` restores `VPD_VPN_ONLY` and pos-1 `FORWARD`/`OUTPUT` jumps EVEN WHEN `$VPD_STOPPED_FILE` exists (while `mangle`/`nat` still skip when stopped).
    - `fwsnap-restore.sh filter` is a no-op when `FORWARD` rule 1 and `OUTPUT` rule 1 already equal `-j VPD_VPN_ONLY` and chain is non-empty; restores when a foreign rule is inserted at `FORWARD` pos 1 (displacing `-j VPD_VPN_ONLY` to pos 2) or when `VPD_VPN_ONLY` chain was emptied by Merlin `iptables -t filter -F`.
    - `fwsnap-restore.sh filter` refuses untrusted directory/symlink.
  - `hooks.bats`:
    - Merlin `firewall-start` calls `fwsnap-restore.sh filter` BEFORE `fwsnap-restore.sh mangle`.
    - Merlin `openvpn-event` (`tun11`, `route-up`) flushes `proto 199` from table `ovpnc1`; `wgclient-start` (`1`) flushes `proto 199` from table `wgc1`.
    - Keenetic `netfilter.d/50-vpn-director.sh` with `table=filter` invokes `fwsnap-restore.sh filter`.
  - `integration/vpn_director.bats`:
    - `apply vpn-only` installs Layer 1 + Layer 2 + `filter.rules` + schedules `vpn_director_routes` cron, does NOT sleep in `_ipset_boot_wait` (even with uptime=10, min_time=120, wait_delay=60), does NOT remove `VPD_STOPPED_FILE`, and does NOT escalate to `COMPONENT=all` when fuse is blown.
    - Full `stop` preserves `VPD_VPN_ONLY` chain/jumps, `proto 199` routes, `filter.rules`, and `VPN_ONLY_STATE_FILE`, and logs INFO.
    - `stop vpn-only` tears down everything even when `VPD_CONFIG_FILE` is missing or contains invalid JSON!
    - `cron remove` keeps `vpn_director_routes` when `VPN_ONLY_STATE_FILE` exists, and deletes it once `stop vpn-only` has run.
    - `ensure-routes` with `VPD_STOPPED_FILE` set repairs missing `proto 199` route and displaced `FORWARD` pos-1 jump, keeping `VPD_STOPPED_FILE` intact!
    - Full `apply` runs `vpnonly_apply` even if a required country ipset is missing (before `_ensure_ipsets` aborts); runtime Layer 1 error in full `apply` soft-fails so Xray/TD still apply, whereas `apply vpn-only` exits 1.
    - `status` prints compact 1–2 line `VPN-Only Direct Block` section; `status vpn-only --json` prints valid JSON on its last line.
    - `_load_modules` errors clearly if `lib/vpnonly.sh` is missing.

- [ ] **Step 2: Run the new Bats tests to verify they fail**
  - Run: `bats router/test/unit/fwsnap.bats router/test/unit/hooks.bats router/test/integration/vpn_director.bats`
  - Expected: FAIL on the new test cases.

- [ ] **Step 3: Implement changes in `fwsnap.sh`, `fwsnap-restore.sh`, hooks, and `vpn-director.sh`**
  - Implement `_fwsnap_filter`, `fwsnap_save_filter`, `fwsnap_remove_filter` in `lib/fwsnap.sh`; update `fwsnap_save` and `fwsnap_remove`.
  - Implement `restore_filter` in POSIX sh inside `lib/fwsnap-restore.sh`; move `[ ! -e "$VPD_STOPPED_FILE" ] || exit 0` inside `mangle)` and `nat)` cases only.
  - Update `hooks/firewall-start`, `hooks/openvpn-event`, `hooks/wgclient-start`.
  - Update `vpn-director.sh` (`--json` option, `_load_modules`, `cmd_status`, `cmd_apply`, `cmd_restart`, `cmd_stop`, `cmd_update`, `cmd_ensure_routes`, `_routes_cron_wanted`, `cmd_cron`).

- [ ] **Step 4: Run full router Bats test suite and `shellcheck`**
  - Run: `bats router/test/*.bats router/test/unit router/test/integration`
  - Run: `shellcheck router/opt/vpn-director/vpn-director.sh router/opt/vpn-director/lib/*.sh router/opt/vpn-director/lib/platform/*.sh router/opt/vpn-director/hooks/* router/opt/etc/ndm/*/50-vpn-director.sh`
  - Expected: 100% PASS, 0 shellcheck warnings.

---

### Task 4: Go `vpnconfig` Catalog/Parity, `service.VPNDirector`, and `devmode`

**Files:**
- Create: `server/internal/vpnconfig/vpnonly.go`
- Create: `server/internal/vpnconfig/vpnonly_test.go`
- Modify: `server/internal/vpnconfig/vpnconfig.go`
- Modify: `server/internal/service/interfaces.go`
- Modify: `server/internal/service/vpndirector.go`
- Modify: `server/internal/service/vpndirector_test.go`
- Modify: `server/internal/devmode/executor.go`
- Modify: any existing test mocks implementing `service.VPNDirector` (in `server/internal/webapi/`, `server/internal/handler/`, `server/internal/wizard/`, `server/internal/subwatch/`, etc.)

**Interfaces:**
- Consumes: `router/opt/vpn-director/lib/vpnonly-services.json` (for parity test), `vpn-director.sh --wait apply vpn-only`, `vpn-director.sh status vpn-only --json`.
- Produces:
  - `vpnconfig.VPNOnlyConfig { Services []string \`json:"services"\` }` on `VPNDirectorConfig` (`VPNOnly *VPNOnlyConfig \`json:"vpn_only,omitempty"\``).
  - `vpnconfig.VPNOnlyServiceSpec { ID, Name, Description, ASN, ARINOrg string; CIDRs []string }`.
  - `vpnconfig.VPNOnlyRuntimeStatus { Active bool; Services []string; Prefixes []string; Layer1OK bool; Layer2Active bool; Layer2Routes int; IPv6Enabled bool; LastError string }`.
  - `vpnconfig.KnownVPNOnlyServices() []VPNOnlyServiceSpec` (returns defensive copies).
  - `vpnconfig.FindVPNOnlyService(id string) (VPNOnlyServiceSpec, bool)`
  - `vpnconfig.IsKnownVPNOnlyService(id string) bool`
  - `vpnconfig.VPNOnlyEnabled(cfg *VPNDirectorConfig, id string) bool`
  - `vpnconfig.SetVPNOnlyService(cfg *VPNDirectorConfig, id string, enabled bool) error` — validates `id` against catalog; when disabling the last service, sets `cfg.VPNOnly = &VPNOnlyConfig{Services: []string{}}` (never `nil`, so JSON writes `"vpn_only":{"services":[]}` explicitly!).
  - `service.VPNDirector` methods: `ApplyVPNOnly() error`, `VPNOnlyStatus() (vpnconfig.VPNOnlyRuntimeStatus, error)`.

- [ ] **Step 1: Write failing tests in `vpnonly_test.go` and `vpndirector_test.go`**
  - `TestKnownVPNOnlyServices_ParityWithRouterCatalog`: reads `../../../router/opt/vpn-director/lib/vpnonly-services.json` and verifies every field (`id`, `name`, `description`, `asn`, `arin_org`, `cidrs`) matches `KnownVPNOnlyServices()` exactly.
  - `TestSetVPNOnlyService`: enable `anthropic` -> `VPNOnlyEnabled == true`, JSON contains `"vpn_only":{"services":["anthropic"]}`; enable twice -> idempotent (no duplicate); disable `anthropic` -> `cfg.VPNOnly != nil`, `len(cfg.VPNOnly.Services) == 0`, JSON marshals `"vpn_only":{"services":[]}` (NOT omitted!); unknown service returns error.
  - `TestVPNDirectorConfig_OmitEmptyWhenNeverConfigured`: fresh config with `VPNOnly == nil` marshals without `"vpn_only"` key.
  - `TestVPNDirectorService_ApplyVPNOnly`: asserts command invoked is `vpn-director.sh --wait apply vpn-only`, non-zero exit returns error carrying output.
  - `TestVPNDirectorService_VPNOnlyStatus`: asserts command invoked is `vpn-director.sh status vpn-only --json`, decodes JSON from last non-empty line (skipping leading `WARN` lines), errors on invalid JSON or non-zero exit.
  - Devmode test: `devmode.Executor` answers `status vpn-only --json` with valid JSON (`active: false`, `ipv6_enabled: false`) and `apply vpn-only` with exit 0.

- [ ] **Step 2: Run Go tests to verify they fail**
  - Run (from `server/`): `go test ./internal/vpnconfig/... ./internal/service/... ./internal/devmode/...`
  - Expected: FAIL (compile error / undefined symbols).

- [ ] **Step 3: Implement `vpnonly.go`, `vpnconfig.go`, `service`, `devmode`, and update test mocks**
  - Implement `server/internal/vpnconfig/vpnonly.go` and add `VPNOnly *VPNOnlyConfig` to `VPNDirectorConfig`.
  - Add `ApplyVPNOnly()` and `VPNOnlyStatus()` to `service.VPNDirector` and `VPNDirectorService`.
  - Update `devmode/executor.go` to recognize `status vpn-only --json`.
  - Add `ApplyVPNOnly()` / `VPNOnlyStatus()` stub methods to all mock implementations of `service.VPNDirector` across `server/internal/.../*_test.go`.

- [ ] **Step 4: Run full Go test suite to verify everything compiles and passes**
  - Run (from `server/`): `go test ./...`
  - Expected: All packages PASS.

---

### Task 5: `watchd` Daily Read-Only Drift Monitor & Telegram Notifications

**Files:**
- Create: `server/internal/vpnonlydrift/drift.go`
- Create: `server/internal/vpnonlydrift/drift_test.go`
- Create: `server/internal/notifications/vpnonly_drift.go`
- Create: `server/internal/notifications/vpnonly_drift_test.go`
- Modify: `server/internal/notifications/store.go`
- Modify: `server/internal/notifications/persist.go`
- Create: `server/cmd/watchd/vpnonly.go`
- Create: `server/cmd/watchd/vpnonly_test.go`
- Modify: `server/cmd/watchd/main.go`
- Modify: `server/cmd/watchd/runtime.go`

**Interfaces:**
- Consumes: Task 4 (`vpnconfig.KnownVPNOnlyServices`, `vpnconfig.VPNOnlyEnabled`, `service.ConfigStore`), `server/internal/ssrf`, `server/internal/netpath`, `server/internal/notifications.Store`.
- Produces:
  - `vpnonlydrift.CheckService(ctx context.Context, spec vpnconfig.VPNOnlyServiceSpec, fetch FetchFunc) (Result, error)`:
    - `FetchFunc func(ctx context.Context, url string) ([]byte, error)` (caps body at 1 MiB, 15s timeout; default production fetcher tries SSRF-safe WAN client first, then Xray SOCKS / Tunnel Director exit fallback like `subfetch`).
    - Queries ARIN RDAP (`https://rdap.arin.net/registry/entity/<arin_org>`) and RIPEstat (`https://stat.ripe.net/data/announced-prefixes/data.json?resource=<asn>`).
    - `Result { CheckedSources int; Uncovered []string }` (sorted, deduplicated, capped at 16; `CheckedSources == 0` means all sources failed -> returns error so caller preserves prior drift state!).
    - Parses ARIN `.networks[]` where `ipVersion == "v4"` (from `cidr0_cidrs` `v4prefix`/`length`, falling back to `startAddress`/`endAddress` CIDR decomposition) and RIPEstat `.data.prefixes[].prefix`.
    - Ignores malformed strings, IPv6, bogons/private/reserved (`0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `224/4`, `240/4`), and prefixes broader than `/12`.
    - Prefix `p` is covered iff any static CIDR `s` in `spec.CIDRs` satisfies `s.Contains(p.Addr()) && s.Bits() <= p.Bits()`.
  - `(*notifications.Store).ObserveVPNOnlyDrift(serviceID, serviceName string, uncovered []string) error`:
    - Persists `vpn_only_drift map[string]string` (optional field in `savedState` in `watchd-notifications.json`, backward-compatible when absent) mapping `serviceID -> joined sorted uncovered CIDRs`.
    - First drift or changed uncovered set -> publishes `"VPN-only (" + serviceName + "): new IPv4 prefixes detected outside the built-in list: " + joined + ". Update VPN Director when a new release adds them."`.
    - Empty `uncovered` after a previously recorded drift -> deletes key and publishes `"VPN-only (" + serviceName + "): prefix list is up to date again."`.
    - Same uncovered set again, or empty when no prior drift -> publishes nothing.
  - `watchd` goroutine (`runVPNOnlyDrift` in `server/cmd/watchd/vpnonly.go`, wired via `runtimeDeps.VPNOnlyDrift` in `runtime.go` / `main.go`):
    - Disabled when `--dev` is set (`runtimeDeps.VPNOnlyDrift == nil`).
    - Runs initial check after `initialDelay` (2 minutes) and then every `24 * time.Hour`, checking only services currently enabled in `vpn-director.json`.

- [ ] **Step 1: Write failing tests covering Review Focus #4**
  - `server/internal/vpnonlydrift/drift_test.go`:
    - Current Anthropic real-world payloads (`153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22` from ARIN + `160.79.104.0/23` from RIPEstat) -> `Uncovered == nil`, `CheckedSources == 2`.
    - New uncovered IPv4 prefix in ARIN (`198.51.100.0/24`) or RIPEstat (`203.0.113.0/24`) -> returned in `Uncovered`, sorted & deduplicated.
    - ARIN `startAddress`/`endAddress` fallback when `cidr0_cidrs` absent.
    - Bogons (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.0/8`), IPv6 (`2607:6bc0::/48`), malformed entries, and over-broad (`1.0.0.0/8` < `/12`) are ignored.
    - One source fails, other succeeds -> `CheckedSources == 1`, no error, uses successful source.
    - All sources fail -> returns non-nil error (`CheckedSources == 0`).
  - `server/internal/notifications/vpnonly_drift_test.go`:
    - First observation with empty uncovered -> no event.
    - Drift detected -> publishes exact message, persisted to disk; reloading store and observing same uncovered set publishes nothing.
    - Changed uncovered set -> publishes new event.
    - Cleared (empty after drift) -> publishes `"VPN-only (Anthropic): prefix list is up to date again."` and removes map entry.
    - Backward compatibility: existing `watchd-notifications.json` without `vpn_only_drift` loads cleanly.
  - `server/cmd/watchd/vpnonly_test.go`:
    - Disabled service -> fetcher never called.
    - Enabled service with drift -> calls `ObserveVPNOnlyDrift` and queues Telegram event.
    - Enabled service when all sources fail -> does NOT call `ObserveVPNOnlyDrift` (never clears prior alert!).

- [ ] **Step 2: Run Go tests to verify they fail**
  - Run (from `server/`): `go test ./internal/vpnonlydrift/... ./internal/notifications/... ./cmd/watchd/...`
  - Expected: FAIL.

- [ ] **Step 3: Implement `vpnonlydrift`, `notifications.ObserveVPNOnlyDrift`, and `watchd` drift runner**
  - Implement `server/internal/vpnonlydrift/drift.go`.
  - Implement `server/internal/notifications/vpnonly_drift.go` and wire `vpnOnlyDrift map[string]string` in `store.go` and `persist.go` (`savedState.VPNOnlyDrift`).
  - Implement `server/cmd/watchd/vpnonly.go` and wire into `main.go` and `runtime.go` (nil in `--dev`).

- [ ] **Step 4: Run Go tests to verify all pass**
  - Run (from `server/`): `go test ./internal/vpnonlydrift/... ./internal/notifications/... ./cmd/watchd/...`
  - Expected: All PASS.

---

### Task 6: Web API (`GET/POST /api/vpn-only`) and Vue 3 Web UI (`SettingsTab.vue`)

**Files:**
- Modify: `server/internal/webapi/apply.go`
- Create: `server/internal/webapi/handler_vpnonly.go`
- Create: `server/internal/webapi/handler_vpnonly_test.go`
- Modify: `server/internal/webapi/router.go`
- Modify: `web/src/types.ts`
- Modify: `web/src/api.ts`
- Modify: `web/src/components/SettingsTab.vue`

**Interfaces:**
- Consumes: Task 4 (`vpnconfig`, `service.VPNDirector.ApplyVPNOnly`, `VPNOnlyStatus`).
- Produces:
  - `updateAndApplyWith(deps *Deps, applyFn func() error, mutate func(*vpnconfig.VPNDirectorConfig) error) error` in `webapi/apply.go` (`updateAndApply` calls `updateAndApplyWith(deps, deps.VPN.Apply, mutate)`).
  - `GET /api/vpn-only` response JSON:
    ```json
    {
      "runtime_known": true,
      "runtime_error": "",
      "ipv6_enabled": false,
      "layer1_ok": true,
      "layer2_active": true,
      "layer2_routes": 3,
      "last_error": "",
      "services": [
        {
          "id": "anthropic",
          "name": "Anthropic",
          "description": "Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)",
          "asn": "AS399358",
          "cidrs": ["153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"],
          "configured": true,
          "active": true
        }
      ]
    }
    ```
  - `POST /api/vpn-only` request JSON: `{"service": "anthropic", "enabled": true}` (`enabled` as `*bool` so missing field returns `400`).
    - Validates `service` in catalog (`400` if empty/unknown) and `enabled != nil` (`400` if missing).
    - Holds `lockLongOp(w, r, deps, applyDeadline)`, calls `updateAndApplyWith(deps, deps.VPN.ApplyVPNOnly, ...)`, writes via `writeSaveApplyResult`.
  - Vue UI: `VPN-Only Services (Block Direct WAN)` card at top of `SettingsTab.vue` with toggle button, real status badge (`Active` / `Degraded` / `Off` / `Status unknown`), CIDRs list, IPv6 warning banner when `ipv6_enabled`, and reconnect hint after enabling.

- [ ] **Step 1: Write failing tests in `server/internal/webapi/handler_vpnonly_test.go`**
  Cover Review Focus #5:
  - `GET /api/vpn-only` when `anthropic` enabled and live kernel healthy (`layer1_ok: true, layer2_active: true, layer2_routes: 3`): returns `runtime_known: true`, `configured: true`, `active: true`, `ipv6_enabled: false`.
  - `GET /api/vpn-only` when `anthropic` configured, `ipv6_enabled: true`, and `layer1_ok: false` (degraded): returns `configured: true`, `active: false`, `layer1_ok: false`, `ipv6_enabled: true`, `last_error` preserved.
  - `GET /api/vpn-only` when `VPNOnlyStatus()` returns error: answers `200` with `runtime_known: false`, `runtime_error` non-empty, `active: false` (never pretends active!).
  - `POST /api/vpn-only` enable `anthropic`: calls `ApplyVPNOnly()` (NOT `Apply()`!), writes `"vpn_only":{"services":["anthropic"]}`, returns `200 {"ok":true}`.
  - `POST /api/vpn-only` disable `anthropic`: writes `"vpn_only":{"services":[]}`, calls `ApplyVPNOnly()`, returns `200 {"ok":true}`.
  - `POST /api/vpn-only` invalid service / missing `enabled`: returns `400`.
  - `POST /api/vpn-only` apply failure: returns `500` with `"saved": true`.
  - `POST /api/vpn-only` lock contention: returns `503`.

- [ ] **Step 2: Run webapi tests to verify they fail**
  - Run (from `server/`): `go test ./internal/webapi/...`
  - Expected: FAIL.

- [ ] **Step 3: Implement Go Web API handlers and router wiring**
  - Refactor `apply.go` to add `updateAndApplyWith`.
  - Implement `handler_vpnonly.go` and register `GET /api/vpn-only` and `POST /api/vpn-only` in `router.go`.

- [ ] **Step 4: Implement Vue 3 Web UI (`types.ts`, `api.ts`, `SettingsTab.vue`)**
  - Add `VPNOnlyServiceItem` and `VPNOnlyResponse` to `web/src/types.ts`.
  - Add `getVPNOnly()` and `setVPNOnly(service: string, enabled: boolean)` to `web/src/api.ts`.
  - Add the `VPN-Only Services (Block Direct WAN)` card to `web/src/components/SettingsTab.vue` (using existing `.card`, `.card-title`, `.badge`, `.btn`, `.error-msg` styles; displays real enforcement state badge, layer summary, CIDRs, IPv6 warning banner when `ipv6_enabled`, and reconnect hint after enabling).

- [ ] **Step 5: Verify Go tests and Web UI TypeScript + Vite build**
  - Run (from `server/`): `go test ./internal/webapi/...`
  - Ensure `web/node_modules` is present (symlink from parent repo's `web/node_modules` if absent in worktree) and run `npm run build` inside `web/` (plus `npx vue-tsc --noEmit` if `vue-tsc` is installed).
  - Expected: Go tests PASS, Web UI build exits 0 with 0 TS/Vue errors.

---

### Task 7: Telegram Bot `/vpnonly` Command and `/stop` Notice

**Files:**
- Create: `server/internal/handler/vpnonly.go`
- Create: `server/internal/handler/vpnonly_test.go`
- Modify: `server/internal/handler/status.go`
- Modify: `server/internal/handler/misc.go`
- Modify: `server/internal/bot/router.go`
- Modify: `server/internal/bot/bot.go`
- Modify: affected tests (`server/internal/handler/status_test.go`, `misc_test.go`, `server/internal/bot/router_test.go`, `bot_test.go`)

**Interfaces:**
- Consumes: Task 4 (`vpnconfig`, `service.VPNDirector.ApplyVPNOnly`, `VPNOnlyStatus`).
- Produces:
  - `handler.VPNOnlyHandler` (`NewVPNOnlyHandler(deps *Deps)`):
    - `HandleVPNOnly(msg *tgbotapi.Message)` — no args: renders live status (config + `VPNOnlyStatus()`) with inline buttons (`vpnonly:set:<id>:on` / `vpnonly:set:<id>:off`); args `<service> on|off`: validates, updates config via `SetVPNOnlyService`, calls `deps.VPN.ApplyVPNOnly()` (NOT `Apply()`), replies with refreshed status (+ reconnect hint on enable).
    - `HandleCallback(cb *tgbotapi.CallbackQuery)` — parses `vpnonly:set:<id>:<on|off>`, updates config, calls `ApplyVPNOnly()`, edits message with updated status + keyboard (or error text if save/apply fails).
  - `bot.VPNOnlyRouterHandler` wired in `bot.NewRouter` (`case "vpnonly":` clearing `wizard`/`clients`/`exclude` states, and `strings.HasPrefix(cb.Data, "vpnonly:")`).
  - `bot.RegisterCommands()` includes `{Command: "vpnonly", Description: "Block direct WAN to VPN-only services"}`.
  - `MiscHandler.HandleStart` lists `/vpnonly \- block direct WAN to VPN-only services`.
  - `StatusHandler.HandleStop`: after `Stop()` succeeds, checks `deps.Config.LoadVPNConfig()`; if any service is enabled in `cfg.VPNOnly`, appends `\nVPN-only direct block remains active; use /vpnonly to disable.` (properly escaped for MarkdownV2).

- [ ] **Step 1: Write failing tests in `vpnonly_test.go`, `status_test.go`, `router_test.go`**
  Cover Review Focus #5:
  - `/vpnonly` (no args): shows `Anthropic (AS399358)`, live enforcement status (`Active` / `Degraded` / `Off` / `Status unknown` when `VPNOnlyStatus()` fails), IPv6 warning when `ipv6_enabled: true`, and inline button `vpnonly:set:anthropic:on` (or `:off`).
  - `/vpnonly anthropic on` and `/vpnonly anthropic off`: updates config, calls `ApplyVPNOnly()` (NOT `Apply()`), includes reconnect hint on `on`; invalid usage replies with usage text.
  - Callback `vpnonly:set:anthropic:on` (including double-tap idempotency) and `vpnonly:set:anthropic:off`: calls `ApplyVPNOnly()`, updates message; apply failure reports saved-but-apply-failed error.
  - `/stop` when `anthropic` is enabled: reply includes notice that VPN-only direct block remains active and mentions `/vpnonly`. When no `vpn_only` service is enabled: standard `"⏹ VPN Director stopped"`.
  - `router.go`: `/vpnonly` routes to `VPNOnlyHandler` and clears `wizard`/`clients`/`exclude`/`subs` state; `vpnonly:` callback routes to `VPNOnlyHandler`.
  - `/start` help includes `/vpnonly`.

- [ ] **Step 2: Run handler & bot tests to verify they fail**
  - Run (from `server/`): `go test ./internal/handler/... ./internal/bot/...`
  - Expected: FAIL.

- [ ] **Step 3: Implement `handler/vpnonly.go`, update `status.go`, `misc.go`, `bot/router.go`, `bot/bot.go`**
  - Implement `VPNOnlyHandler` following `ExcludeHandler` / `ClientsHandler` patterns (plain/MarkdownV2 escaping via `telegram.EscapeMarkdownV2`, `configUpdateError`, `telegram.NewKeyboard()`).
  - Wire into `bot/router.go` and `bot/bot.go` (updating `NewRouter` callers in tests).
  - Update `HandleStop` in `handler/status.go` and `HandleStart` in `handler/misc.go`.

- [ ] **Step 4: Run full Go test suite to verify all pass**
  - Run (from `server/`): `go test ./...`
  - Expected: All PASS.

---

### Task 8: Documentation (`CLAUDE.md`, `README.md`, `README.ru.md`, `.claude/rules/`)

**Files:**
- Modify: `CLAUDE.md`
- Modify: `README.md`
- Modify: `README.ru.md`
- Modify: `.claude/rules/packet-flow.md`
- Modify: `.claude/rules/webui.md`
- Modify: `.claude/rules/telegram-bot.md`
- Modify: `.claude/rules/watchd.md`

**Interfaces:**
- Consumes: Tasks 1–7 (final implemented CLI commands, files, API endpoints, bot command, drift monitor, Left open items).
- Produces: Up-to-date project docs matching every new file, command, endpoint, and known limitation.

- [ ] **Step 1: Update `CLAUDE.md` and `.claude/rules/*.md`**
  - `CLAUDE.md`: add `apply/stop/status vpn-only`, `lib/vpnonly.sh`, `lib/vpnonly-services.json`, `server/internal/vpnonlydrift/`, and brief VPN-Only Services section.
  - `.claude/rules/packet-flow.md`: document `filter FORWARD/OUTPUT` `VPD_VPN_ONLY` chain, `proto 199` `table main` routes, `fwsnap` `filter.rules`, persistence across `stop`, and Left open items from spec §6.
  - `.claude/rules/webui.md`: document `GET /api/vpn-only` and `POST /api/vpn-only`, `SettingsTab.vue` card.
  - `.claude/rules/telegram-bot.md`: document `/vpnonly` command, callbacks, and `/stop` notice.
  - `.claude/rules/watchd.md`: document the 24h read-only `vpnonlydrift` monitor (ARIN RDAP + RIPEstat -> `ObserveVPNOnlyDrift` -> durable Telegram alert).

- [ ] **Step 2: Update `README.md` and `README.ru.md`**
  - Document the VPN-Only Services (Anthropic) feature, how to toggle it (Web UI Settings, Telegram `/vpnonly`, CLI/JSON), IPv4-only scope + Left open notes, and add `vpn-director.sh stop vpn-only` to the downgrade/uninstall instructions (matching spec §6 item 7).

- [ ] **Step 3: Verify docs references & run full verification across router, Go, and Web UI**
  - Verify every file path mentioned in `CLAUDE.md` and `.claude/rules/` exists in the worktree.
  - Run full router Bats suite + `shellcheck` + Go `go test ./...` + `go vet ./...` + Web UI `npm run build` + `make build-webui` / `make -C server build build-watchd`.
  - Expected: All PASS, 0 errors.
