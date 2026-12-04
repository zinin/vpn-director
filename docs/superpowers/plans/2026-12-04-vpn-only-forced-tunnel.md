# VPN-Only Services: Forced Tunnel Routing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend VPN-Only Services with per-service forced-tunnel IPv4 routing (`off` / `block` / `tunnel`) through any Tunnel Director tunnel (excluding `xray` and `main`) with strict fail-closed enforcement across CLI, Web UI, and Telegram bot.

**Architecture:** Forced-routed tunnels reuse Tunnel Director's slot/table/route lifecycle (`2000+idx`, even with zero regular clients) while destination `ip rule`s at `pref_base - 2`/`pref_base - 1` (`16382`/`16383`, 2-pref atomic swap) route matching traffic ahead of `TUN_DIR` (`16384+`), `direct` (`16894`), and guards (`16895-16898`). A dedicated fixed ipset `VPD_VPN_ONLY_FORCED` bypasses `XRAY_TPROXY` without touching `TPROXY_BYPASS` or running DNS, and strict per-CIDR rules inside `filter VPD_VPN_ONLY` plus Layer 2 `prohibit proto 199` guarantee fail-closed enforcement on tunnel down, `stop` (Option A), `stop tunnel`, and Merlin WAN flushes.

**Tech Stack:** Bash (`set -euo pipefail`, `jq` without regex builtins, `iptables v1.4.15` compatible, `iproute2` / BusyBox `tr` ASCII ranges), Bats (unit + integration), Go (`vpnconfig`, `webapi`, `handler`), Vue 3 + TypeScript + Node test harness (`web/test/*.cjs`).

**Spec:** [2026-12-04-vpn-only-forced-tunnel-design.md](file:///opt/github/zinin/vpn-director/.worktrees/vpn-only-forced-tunnel/docs/superpowers/specs/2026-12-04-vpn-only-forced-tunnel-design.md)

## Global Constraints

- Work strictly inside worktree `/opt/github/zinin/vpn-director/.worktrees/vpn-only-forced-tunnel` on branch `feat/vpn-only-forced-tunnel`.
- Core shell libraries NEVER call `platform_tunnels` or per-tunnel `platform_tunnel_*` directly; always go through `vpd_*` (`lib/iftunnel.sh`).
- No `jq` regex builtins (`test`, `match`, `sub`); no POSIX `tr` classes (`[:upper:]`/`[:lower:]` — always `tr 'A-Z' 'a-z'`); never `ip rule show pref N` or pipe `ip rule show` into `grep -q` under `pipefail`; never wrap `tunnel_apply` in `||` or `if !` (disables `errexit`).
- `VPD_VPN_ONLY_FORCED` is NEVER destroyed at runtime (only `ipset flush`), so `fwsnap/mangle.rules` stays restorable after firewall rebuilds.
- `svcroute` rules are deliberately EXCLUDED from Merlin's `_GUARD_FUSE_PARTS`.
- `advanced.vpn_only.route_max` controls ONLY Layer 2 `table main proto 199`; forced `ip rule`s use fixed cap `VPN_ONLY_FORCED_MAX_PREFIXES=128` (≤ 256 rules total; excess prefixes stay fail-closed via `VPD_VPN_ONLY_FORCED` + Layer 1 `REJECT`).
- `VPNOnlyConfig.Routes` omits `"routes"` in JSON only when `nil`, and emits explicit `"routes": {}` when non-nil empty so `v0.27.0` daemon saves (which omit `"routes"`) cannot downgrade forced tunnels to `block`.
- Legacy `SetVPNOnlyService(true)`, `POST /api/vpn-only {"enabled": true}`, and Telegram `vpnonly:set:<id>:on` MUST preserve an existing forced tunnel (never silently downgrade `tunnel -> block`).
- `vpn-director.sh stop` (Option A) and `stop tunnel` (via `TUN_DIR_STOPPED_FILE`) pause forced routing while keeping direct-WAN blocking and `VPD_VPN_ONLY_FORCED` intact; `ensure-routes` and `apply vpn-only` respect both stopped markers.
- No new files added to `router/files.manifest`; all changes live in existing router libraries and daemon packages.

## Review Focus

1. **Overlapping CIDRs across two forced-routed services targeting different tunnels:** catalog order wins deterministically with no duplicate `ip rule` or `filter VPD_VPN_ONLY` rules, and deduplication runs before the 128-prefix cap (pinned in Tasks 2 & 3).
2. **Live switch between two forced tunnels (`ovpnc1 -> ovpnc2`) where `ovpnc1` has zero regular clients:** `ovpnc2` slot/table/route and alternate-pref `svcroute` rules go in before `ovpnc1`'s old `svcroute` rules and route-only slot/table are released, with `VPD_VPN_ONLY_FORCED` untouched across the swap (pinned in Tasks 3 & 4).
3. **Firewall rebuild (`iptables -t mangle -F`) + `stop vpn-only` + `fwsnap-restore.sh mangle`:** `vpnonly_stop` flushes `VPD_VPN_ONLY_FORCED` without destroying it, so `fwsnap-restore.sh mangle` succeeds and restores `XRAY_TPROXY` (with Rule 4b) and `TUN_DIR` (pinned in Tasks 2 & 4).
4. **Dotted/hyphenated interface tunnel names (e.g. `wg0.5`, `my-awg_1`, `Wireguard10`):** survive `config.sh`, `vpnonly.sh`, `guard.sh`, `tunnel.sh`, `POST /api/vpn-only`, and Telegram `vpnonly:tun:`/`vpnonly:tunyes:` callbacks within Telegram's 64-byte limit without regex/quoting errors (pinned in Tasks 1, 2, 6, 7).
5. **Web UI `<select>` confirmation cancel and error recovery (`saved: false` vs `saved: true`):** cancelling `confirm(...)` for a `(down)`/`(unknown)` tunnel reverts `<select>` with zero POSTs; `saved: false` reverts `<select>` with error; `saved: true` reloads `/api/vpn-only` and displays `Degraded` + `Re-apply` (pinned in Task 8).

## File Structure

| File | Responsibility | Task |
|------|----------------|------|
| `router/opt/vpn-director/lib/config.sh` | Export `readonly` `VPN_ONLY_ROUTES_PRESENT` and sanitized/deduped `VPN_ONLY_ROUTES` | 1 |
| `router/opt/vpn-director/lib/guard.sh` | `svcroute` rule shape, `guard_svcroute_prefs`, `guard_layout_check` bounds, 2-pref swap `guard_sync_svcroute`, `guard_clear_svcroute`, `guard_list_svcroute`, `$GUARD_STATE_DIR/svcroute{,.lines,.tables}` | 1 |
| `router/test/mocks/stateful-ipset/ipset` | Remember `VPD_VPN_ONLY_FORCED` and `VPD_VPN_ONLY_FORCED_NEW` | 1 |
| `router/test/test_helper.bash` | Source `guard.sh` in `load_vpnonly_module` and `vpnonly.sh` in `load_tunnel_module` | 1 |
| `router/opt/vpn-director/lib/vpnonly.sh` | Unified `_vpnonly_resolve_config`, `VPD_VPN_ONLY_FORCED` atomic sync/flush, strict per-CIDR Layer 1 via `vpd_*`, state keys, `_vpnonly_has_state`, `vpnonly_routes_needs_repair`, `vpnonly_stop`, `vpnonly_status{,_json}` + preemption check | 2 |
| `router/opt/vpn-director/lib/tproxy.sh` | Ensure `VPD_VPN_ONLY_FORCED` exists and add Rule 4b in `_tproxy_build_chain`; leave untouched on `tproxy_stop` | 3 |
| `router/opt/vpn-director/lib/tunnel.sh` | Route-only slots from `vpnonly_route_tunnels`, 0-client `tunnel_apply`, `_tunnel_svcroute_sync` + `TUNNEL_SVCROUTE_OK` + `svcroute.tables`, `TUN_DIR_OFFLINE_APPLY=1` country-set guard, `tunnel_stop` clearing `svcroute`, `tunnel_status` | 3 |
| `router/opt/vpn-director/vpn-director.sh` | `TUN_DIR_STOPPED_FILE`, `_load_vpnonly_minimal` + `guard.sh`, `apply vpn-only` Step 0–3 (zero DNS, in-place Rule 4b, bare `tunnel_apply`), `apply tunnel` ordering, `stop`/`stop tunnel`/`stop vpn-only`, `ensure-routes` | 4 |
| `server/internal/vpnconfig/vpnonly.go` | `VPNOnlyConfig.Routes` + custom `MarshalJSON`, `VPNOnlyRouteRuntimeStatus`, `VPNOnlyPolicy`, `SetVPNOnlyPolicy`, non-downgrading `SetVPNOnlyService` | 5 |
| `server/internal/webapi/handler_vpnonly.go` | `GET /api/vpn-only` runtime/mismatch fields, `POST /api/vpn-only` mode/tunnel validation & legacy `enabled` preservation | 6 |
| `server/internal/handler/vpnonly.go` | `/vpnonly` commands, tunnel submenu, down/unknown confirmation, mismatch status, legacy `vpnonly:set:` preservation | 7 |
| `web/src/types.ts`, `web/src/api.ts`, `web/src/components/SettingsTab.vue` | Platform tunnel loader, policy `<select>`, down/unknown confirm, badges, `Re-apply` / `Disable` buttons | 8 |
| `CLAUDE.md`, `.claude/rules/{packet-flow,tunnel-director,xray-tproxy,webui,telegram-bot}.md` | Update architecture & API docs to match shipped behavior | 8 |

---

### Task 1: Config Loader (`VPN_ONLY_ROUTES*`), Test Seams, and `lib/guard.sh` `svcroute` Management

**Files:**
- Modify: `router/opt/vpn-director/lib/config.sh:155-186`
- Modify: `router/opt/vpn-director/lib/guard.sh:69-120,214-240,740-776` (and add public `guard_*_svcroute` functions)
- Modify: `router/test/mocks/stateful-ipset/ipset:21-26`
- Modify: `router/test/test_helper.bash:163-195`
- Test: `router/test/unit/guard.bats`, `router/test/unit/vpnonly.bats`

**Interfaces:**
- Consumes: `ensure_owned_dir`, `rt_table_label`, `log` (`lib/common.sh`); `GUARD_STATE_DIR`, `GUARD_ANCHOR_PREF`, `_guard_norm`, `_guard_listed`, `_guard_pref_clear`, `_guard_record*` (`lib/guard.sh`).
- Produces:
  - `config.sh` readonly vars: `VPN_ONLY_ROUTES_PRESENT` (`"1"` iff `.vpn_only` is object and `.vpn_only.routes` is object), `VPN_ONLY_ROUTES` (space-separated `<svc>=<tunnel>`, service ID ASCII-lowercased and sanitized, tunnel ID case-preserved and sanitized, empty values preserved as `<svc>=`, deterministic winner on case-variant duplicates: exact lowercase key first, else lexicographically first).
  - `guard.sh` functions:
    - `guard_svcroute_prefs()` — prints `"$((pref_base - 2)) $((pref_base - 1))"` (default `"16382 16383"`).
    - `_guard_is svcroute <selectors>` — matches `^from all to [^ ]+ (lookup [^ ]+|prohibit)$`.
    - `guard_layout_check()` — when `VPN_ONLY_ROUTES` is non-empty, also refuses `pref_base - 2 <= GUARD_ANCHOR_PREF` or `XRAY_RULE_PREF` equal to `pref_base - 2` or `pref_base - 1`.
    - `guard_sync_svcroute <lines>` — make-before-break 2-pref swap at `guard_svcroute_prefs`, records prefs in `$GUARD_STATE_DIR/svcroute` and exact `"<pref>: <norm>"` lines in `$GUARD_STATE_DIR/svcroute.lines` (atomic OwnedDir write), clears former prefs on `pref_base` move; does NOT add to `_GUARD_FUSE_PARTS`; returns `0` on full success, `1` on refusal (keeping live pref intact).
    - `guard_clear_svcroute()` — deletes all `svcroute` rules at current `p0`/`p1` and recorded prefs in `$GUARD_STATE_DIR/svcroute`, drops `$GUARD_STATE_DIR/svcroute`, `svcroute.lines`, `svcroute.tables`; works without `config.sh`.
    - `guard_list_svcroute()` — prints live `svcroute` rules at current `p0`/`p1`.

- [ ] **Step 1: Update test mocks & loader seams**

In `router/test/mocks/stateful-ipset/ipset`, add `VPD_VPN_ONLY_FORCED|VPD_VPN_ONLY_FORCED_NEW` to `remembered()`.
In `router/test/test_helper.bash`, source `$LIB_DIR/guard.sh` inside `load_vpnonly_module`, and source `$LIB_DIR/vpnonly.sh --source-only` inside `load_tunnel_module` (after `guard.sh` and `firewall.sh`).

- [ ] **Step 2: Write failing unit tests in `router/test/unit/guard.bats` and `router/test/unit/vpnonly.bats`**

In `router/test/unit/guard.bats`, add tests for:
- `guard_svcroute_prefs` defaults (`16382 16383`) and custom `TUN_DIR_PREF_BASE`.
- `guard_layout_check` accepts defaults when `VPN_ONLY_ROUTES="anthropic=ovpnc1"`, refuses `TUN_DIR_PREF_BASE=3` (`pref_base - 2 <= 1`), refuses `XRAY_RULE_PREF=16382` and `16383` when `VPN_ONLY_ROUTES` is set, and still accepts `TUN_DIR_PREF_BASE=3` when `VPN_ONLY_ROUTES=""`.
- `guard_sync_svcroute` installs ordered `lookup`/`prohibit` lines (including dotted interface names / table numbers), is idempotent on repeat calls, swaps to alternate pref make-before-break on changes, writes `$GUARD_STATE_DIR/svcroute` and `$GUARD_STATE_DIR/svcroute.lines`, cleans up former prefs after `TUN_DIR_PREF_BASE` change, keeps live rules intact on partial `ip rule add` failure (returning rc 1), and leaves `_GUARD_FUSE_PARTS` / fuse records untouched.
- `guard_clear_svcroute` removes rules at both current and former recorded prefs (including without `config.sh`), removes `svcroute`, `svcroute.lines`, `svcroute.tables`, and never touches `direct`/`guard`/`fwmark` rules.

In `router/test/unit/vpnonly.bats`, add config-loading tests for:
- `VPN_ONLY_ROUTES_PRESENT=0` when `.vpn_only.routes` absent vs `1` for `{}` and populated object.
- `VPN_ONLY_ROUTES` preserves tunnel case (`OpenVPN0`, `wg0.5`, `my-awg_1`), lowercases service ID, preserves empty value (`anthropic=`), sanitizes whitespace/control chars to `?`, resolves case-variant duplicate keys deterministically (`{"Anthropic":"ovpnc2","anthropic":"ovpnc1"}` -> `anthropic=ovpnc1`; `{"ANTHROPIC":"ovpnc2","Anthropic":"ovpnc1"}` -> `anthropic=ovpnc2` by byte order), and marks both variables `readonly`.

- [ ] **Step 3: Run tests to verify they fail**

Run: `bats router/test/unit/guard.bats router/test/unit/vpnonly.bats`
Expected: FAIL with missing `guard_svcroute_prefs`, `guard_sync_svcroute`, `VPN_ONLY_ROUTES_PRESENT`.

- [ ] **Step 4: Implement `config.sh` exports and `guard.sh` `svcroute` functions**

In `router/opt/vpn-director/lib/config.sh`:
- Compute `VPN_ONLY_ROUTES_PRESENT` via `jq` (`if (.vpn_only | type) == "object" and (.vpn_only.routes | type) == "object" then "1" else "0" end`).
- Compute `VPN_ONLY_ROUTES` via `jq` (no regex builtins): extract `to_entries`, select string value (non-string values become `"?"`), sanitize key and value with the same `explode`/`map(if . <= 32 or . == 127 then 63 else . end)`/`implode` logic, sort by raw key byte order (`sort_by(.key)`), group/dedup in bash so an exact lowercase key beats any mixed-case key and otherwise the lexicographically first key wins, then export `VPN_ONLY_ROUTES_PRESENT` and `VPN_ONLY_ROUTES` in the `readonly` block.

In `router/opt/vpn-director/lib/guard.sh`:
- Add `svcroute)` case to `_guard_is` matching `^from all to [^ ]+ (lookup [^ ]+|prohibit)$`.
- Add `guard_svcroute_prefs`, update `guard_layout_check` (gated on `[[ -n ${VPN_ONLY_ROUTES:-} ]]`), and implement `guard_sync_svcroute`, `guard_clear_svcroute`, `guard_list_svcroute`, and helper `_guard_svcroute_lines_write` (atomic OwnedDir write under `umask 077` -> `chmod 644` -> `mv`, matching `_guard_record_set` / `_vpnonly_state_write`). Do NOT touch `_GUARD_FUSE_PARTS`.

- [ ] **Step 5: Run tests and shellcheck to verify Task 1 passes**

Run: `bats router/test/unit/guard.bats router/test/unit/vpnonly.bats` and `shellcheck router/opt/vpn-director/lib/config.sh router/opt/vpn-director/lib/guard.sh`
Expected: ALL PASS, 0 shellcheck errors.

- [ ] **Step 6: Commit Task 1**

```bash
git add router/opt/vpn-director/lib/config.sh router/opt/vpn-director/lib/guard.sh router/test/mocks/stateful-ipset/ipset router/test/test_helper.bash router/test/unit/guard.bats router/test/unit/vpnonly.bats
git commit -m "feat(guard,config): add VPN-only routes config loader and svcroute ip rule manager"
```

---

### Task 2: `lib/vpnonly.sh` Unified Resolver, `VPD_VPN_ONLY_FORCED`, Strict Layer 1, Drift Check & Live Status JSON

**Files:**
- Modify: `router/opt/vpn-director/lib/vpnonly.sh`
- Test: `router/test/unit/vpnonly.bats`

**Interfaces:**
- Consumes: `VPN_ONLY_CONFIG_PRESENT`, `VPN_ONLY_SERVICES`, `VPN_ONLY_ROUTES_PRESENT`, `VPN_ONLY_ROUTES`, `VPN_ONLY_ROUTE_MAX` (`config.sh`); `guard_clear_svcroute`, `_guard_listing_norm`, `GUARD_STATE_DIR` (`guard.sh`); `iftunnel_init`, `iftunnel_list`, `vpd_tunnels`, `vpd_tunnel_iface`, `vpd_tunnel_unlisted_reason`, `vpd_tunnel_retired` (`iftunnel.sh`); `VPD_STOPPED_FILE`, `TUN_DIR_STOPPED_FILE` (default `/tmp/tunnel_director/stopped`).
- Produces:
  - Constants: `VPN_ONLY_FORCED_IPSET="VPD_VPN_ONLY_FORCED"`, `VPN_ONLY_FORCED_MAX_PREFIXES=128`.
  - `_vpnonly_resolve_config` — single shared resolver for the §5.1 4-case matrix (sets module arrays/vars for effective services, forced `<svc>=<tunnel>` routes, and any recovery warning for `LAST_ERROR`).
  - `vpnonly_route_tunnels()` — prints unique valid forced tunnel IDs (excluding `""`, `main`, `xray`, malformed names), one per line.
  - `vpnonly_forced_entries()` — prints `<service> <tunnel> <cidr>` lines in catalog order, deduplicated per CIDR (first service wins on overlap).
  - `vpnonly_forced_cidrs()` — prints unique IPv4 CIDRs of all forced-routed services (including invalid/unroutable routes, so Xray never carries them), one per line.
  - `vpnonly_apply()` — syncs `VPD_VPN_ONLY`, syncs or flushes (never destroys!) `VPD_VPN_ONLY_FORCED`, builds strict `filter VPD_VPN_ONLY` (`-d <cidr> -o <iface> -j RETURN` + `-d <cidr> -j REJECT/DROP` for forced CIDRs, general `-o <vpn>` only when block-only services exist, final catch-all `REJECT/DROP`), syncs Layer 2 `proto 199`, writes `vpn_only.state` with `SERVICES`, `ROUTES`, `ROUTE_IFACES`, `FORCED_CIDRS`, `PREFIXES`, `ROUTE_MAX`, `LAYER1_OK`, `LAYER2_ACTIVE`, `LAYER2_CIDRS`, `LAST_ERROR`.
  - `vpnonly_stop()` — config-independent teardown: removes `filter.rules`, `VPD_VPN_ONLY` jumps/chains, Layer 2 `proto 199`, `VPD_VPN_ONLY` ipset, **flushes** (never destroys!) `VPD_VPN_ONLY_FORCED`, calls `guard_clear_svcroute`, removes `vpn_only.state`.
  - `vpnonly_routes_needs_repair()` — config-independent fast check (returns `0` on drift when neither `VPD_STOPPED_FILE` nor `TUN_DIR_STOPPED_FILE` exists): verifies every `FORCED_CIDRS` entry is in `VPD_VPN_ONLY_FORCED`, and (only when `$GUARD_STATE_DIR/svcroute.lines` exists) verifies every recorded line is in live `ip rule show`.
  - `vpnonly_status_json()` — live kernel JSON with `stopped`, `routes.<svc>.{tunnel,iface,state,rules_ok,route_ok,bypass_ok,error}`, including `preempt_ok` detection for catch-all `from all lookup <T>` rules ahead of active `svcroute` pref whose table `<T>` actually holds a `default` route.
  - `vpnonly_status()` — human-readable output showing `any VPN` vs `forced -> <tunnel> (<iface>): <state>` (both full and `VPN_ONLY_STATUS_BRIEF=1`).

- [ ] **Step 1: Write failing unit tests in `router/test/unit/vpnonly.bats`**

Add tests covering:
- All 4 cases of §5.1 recovery matrix:
  - Case 1 (both absent, active state): recovers `SERVICES`, `ROUTES`, `ROUTE_MAX` with `WARN`.
  - Case 2 (`routes`-only without `services`): enables valid service; refuses to disarm when `routes` has only unknown service while active (returns rc 1).
  - Case 3 (`services` present, `routes` absent — `v0.27.0` `watchd` save): explicit `{"services":[]}` disarms cleanly; non-empty `services` preserves active `ROUTES` from `vpn_only.state` with `WARN` + `LAST_ERROR`.
  - Case 4 (both present, `"routes": {}`): explicitly clears forced route to `block` and flushes `VPD_VPN_ONLY_FORCED`.
- Strict Layer 1 chain on Merlin (`ovpnc1 -> tun11`, `wgc1 -> wgc1`, dotted `wg0.5 -> wg0.5`) and Keenetic (`OpenVPN0 -> ovpn_br0`, `Wireguard0 -> nwg0`): exact rule order (`! VPD_VPN_ONLY -> RETURN`, per-CIDR `-d <cidr> -o <iface> -j RETURN` + `-d <cidr> -j REJECT`, general `-o` omitted when only forced services exist and included when a block-only service also exists).
- Target iface resolution strictly via `vpd_*`: Merlin `ovpnc1` out of policy mode (`vpd_tunnel_unlisted_reason` returns 0) -> `REJECT`-only (no `-o tun11`); Keenetic RCI silence (`vpd_tunnels` returns only `main`, `vpd_tunnel_iface Wireguard0` returns `nwg0`) -> keeps `-o nwg0`; invalid target (`""`, `main`, `xray`, retired interface) -> `REJECT`-only + CIDR STILL added to `VPD_VPN_ONLY_FORCED` + `LAST_ERROR`.
- Overlapping CIDRs across two services in a test catalog (`svc_a -> ovpnc1`, `svc_b -> ovpnc2`): `svc_a` wins for overlapping CIDR with zero duplicate rules in `VPD_VPN_ONLY` and `vpnonly_forced_entries`.
- `VPD_VPN_ONLY_FORCED` flush-never-destroy invariant: switching `tunnel -> block` and calling `vpnonly_stop` call `ipset flush VPD_VPN_ONLY_FORCED` and NEVER `ipset destroy VPD_VPN_ONLY_FORCED`; `_vpnonly_has_state` detects non-empty `VPD_VPN_ONLY_FORCED` and `$GUARD_STATE_DIR/svcroute`.
- `vpnonly_routes_needs_repair`: returns `1` when healthy, `1` when `$GUARD_STATE_DIR/svcroute.lines` is absent (`stop tunnel`), `1` when `VPD_STOPPED_FILE` or `TUN_DIR_STOPPED_FILE` exists, `0` when a recorded `svcroute` line disappears (simulated Merlin WAN flush) or `VPD_VPN_ONLY_FORCED` loses a CIDR.
- `vpnonly_status_json`: verifies `active`, `stopped` (`VPD_STOPPED_FILE` and `TUN_DIR_STOPPED_FILE`), `tunnel_down` (empty table in `svcroute.tables`), `degraded` (missing `svcroute` line, missing `VPD_VPN_ONLY_FORCED` CIDR, live `XRAY_TPROXY` missing Rule 4b, invalid iface, AND pre-empting `from all lookup ovpnc2` at `pref 10002` with a `default` route — while an empty `ovpnc1` table at `pref 10001` does NOT trigger false degradation!).

- [ ] **Step 2: Run `vpnonly.bats` to verify new tests fail**

Run: `bats router/test/unit/vpnonly.bats`
Expected: FAIL on all new forced-route tests.

- [ ] **Step 3: Implement `lib/vpnonly.sh` forced-tunnel support**

Implement `_vpnonly_resolve_config`, `_vpnonly_resolve_target_iface` (using `vpd_*` only), `_vpnonly_forced_ipset_sync` (atomic swap via `VPD_VPN_ONLY_FORCED_NEW`, flush-only when empty), updated `_vpnonly_build_chain`, updated `_vpnonly_state_write` & `_vpnonly_has_state`, public helpers (`vpnonly_route_tunnels`, `vpnonly_forced_entries`, `vpnonly_forced_cidrs`, `vpnonly_routes_needs_repair`), updated `vpnonly_stop`, and updated `vpnonly_status` / `vpnonly_status_json` (including `_vpnonly_preempting_rule` helper checking catch-all `from all lookup <T>` rules ahead of active `svcroute` pref for a `default` route in `<T>`).

- [ ] **Step 4: Run `vpnonly.bats` and `shellcheck`**

Run: `bats router/test/unit/vpnonly.bats` and `shellcheck router/opt/vpn-director/lib/vpnonly.sh`
Expected: ALL PASS, 0 shellcheck errors.

- [ ] **Step 5: Commit Task 2**

```bash
git add router/opt/vpn-director/lib/vpnonly.sh router/test/unit/vpnonly.bats
git commit -m "feat(vpnonly): add forced-tunnel policy resolver, VPD_VPN_ONLY_FORCED, strict filter, and live status"
```

---

### Task 3: `lib/tproxy.sh` Rule 4b Bypass & `lib/tunnel.sh` Route-Only Slots + `_tunnel_svcroute_sync`

**Files:**
- Modify: `router/opt/vpn-director/lib/tproxy.sh:560-648,852-871`
- Modify: `router/opt/vpn-director/lib/tunnel.sh:90-120,470-591,665-692,1210-1275,1332-1602,1660-1893`
- Test: `router/test/unit/tproxy.bats`, `router/test/unit/tunnel.bats`

**Interfaces:**
- Consumes: `VPN_ONLY_FORCED_IPSET`, `VPN_ONLY_FORCED_MAX_PREFIXES`, `vpnonly_route_tunnels`, `vpnonly_forced_entries` (`lib/vpnonly.sh`); `guard_sync_svcroute`, `guard_clear_svcroute`, `guard_list_svcroute`, `GUARD_STATE_DIR` (`lib/guard.sh`); `_is_valid_country_code` (`lib/ipset.sh:272`).
- Produces:
  - `tproxy.sh`: `_tproxy_build_chain` creates `-exist VPD_VPN_ONLY_FORCED hash:net family inet` and emits `-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN` immediately after `TPROXY_BYPASS` (Rule 4b); `tproxy_stop` never flushes or destroys `VPD_VPN_ONLY_FORCED`.
  - `tunnel.sh`:
    - Module global `TUNNEL_SVCROUTE_OK` (`1` on success/clean clear, `0` on `guard_sync_svcroute` failure).
    - `TUN_DIR_OFFLINE_APPLY=1` env contract: when `_tunnel_emit_client` finds a valid 2-letter country code (`_is_valid_country_code`) whose ipset is missing, sets `incomplete=1` so `TUN_DIR_HASH` is not recorded.
    - `_tunnel_svcroute_sync <slots_file>` — builds ordered `from all to <cidr> lookup <table>` + `prohibit` lines (capped at `VPN_ONLY_FORCED_MAX_PREFIXES=128` unique prefixes; excess prefixes emit 0 `ip rule`s and log `ERROR`), writes `$GUARD_STATE_DIR/svcroute.tables` (`<svc> <tunnel> <table>` or `-`), and calls `guard_sync_svcroute`.
    - `tunnel_apply` handles route-only slots (including 0 regular TD clients without creating `TUN_DIR` mangle chain) and rebuilds on `vpn_only` route changes.
    - `tunnel_stop` calls `guard_clear_svcroute` before releasing slots/tables.

- [ ] **Step 1: Write failing unit tests in `router/test/unit/tproxy.bats` and `router/test/unit/tunnel.bats`**

In `router/test/unit/tproxy.bats`:
- Update exact `XRAY_TPROXY` rule-count assertions (`tproxy.bats:1051,1065` -> `16` with PPE and `15` without PPE) and assert `-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN` sits right after `TPROXY_BYPASS`.
- Add tests: `_tproxy_build_chain` preserves existing members of `VPD_VPN_ONLY_FORCED` (no flush/overwrite); `tproxy_stop` neither flushes nor destroys `VPD_VPN_ONLY_FORCED`; failure to add Rule 4b sets `narrow_rc=1` and withholds `XRAY_TPROXY_READY`.

In `router/test/unit/tunnel.bats`:
- Route-only slot on 0-client router (`tunnel_director.tunnels: {}`, `vpn_only.routes: {"anthropic":"ovpnc1"}`): allocates slot `0` in `TUN_DIR_TABLES`, installs route in table `2000`, writes `TUN_DIR_ROUTES`, installs 6 `svcroute` rules at `16382`, writes `$GUARD_STATE_DIR/svcroute.tables`, creates NO `TUN_DIR` mangle chain or PREROUTING jump, sets `TUNNEL_SVCROUTE_OK=1`.
- Existing `tunnel_director.tunnels.OpenVPN0` with `clients: []` and `gateway: "10.73.149.1"` as forced target: allocates route-only slot using configured `gateway` and suppresses `"has no clients; skipping"` `WARN`.
- Live switch `ovpnc1 -> ovpnc2` (both route-only): `ovpnc2` table/route + alternate-pref `16383` `svcroute` rules go in before `ovpnc1`'s `16382` rules and table `2000` are released.
- Unlisted / out-of-policy Merlin `ovpnc1` or invalid target `xray`: emits `prohibit`-only `svcroute` rules and `-` in `svcroute.tables`.
- Overlapping CIDRs across two forced services + 128-prefix total cap (129 prefixes -> exactly 256 `ip rule`s, `ERROR` logged, `TUNNEL_SVCROUTE_OK=0` / `incomplete=1`).
- `pref_base` shift by ±1/±2 with active `svcroute` rules: new `svcroute` rules land at new `pref_base - 2` and old prefs are cleaned cleanly.
- `TUN_DIR_OFFLINE_APPLY=1` with missing country ipset `ru` omits `TUN_DIR_HASH`, while typo `203.0.113.010` still records hash.
- `tunnel_stop` clears `svcroute` rules and `$GUARD_STATE_DIR/svcroute{,.lines,.tables}` and releases route-only slots.

- [ ] **Step 2: Run `tproxy.bats` and `tunnel.bats` to verify new tests fail**

Run: `bats router/test/unit/tproxy.bats router/test/unit/tunnel.bats`
Expected: FAIL on new Rule 4b and route-only/`svcroute` tests.

- [ ] **Step 3: Implement changes in `lib/tproxy.sh` and `lib/tunnel.sh`**

In `router/opt/vpn-director/lib/tproxy.sh`:
- In `_tproxy_build_chain`, right after Rule 4 (`TPROXY_BYPASS`), call `ipset create -exist "${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED}" hash:net family inet` and `ensure_fw_rule -q mangle "$chain" -m set --match-set "${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED}" dst -j RETURN || narrow_rc=1`.

In `router/opt/vpn-director/lib/tunnel.sh`:
- Reset `TUNNEL_SVCROUTE_OK=1` at start of `tunnel_apply`.
- Collect forced tunnels via `vpnonly_route_tunnels` (guarded with `declare -F vpnonly_route_tunnels >/dev/null 2>&1` for isolated tests); include them in early-exit check, `_tunnel_collect_applied` (suppressing `"has no clients"` WARN when forced target), and `hash_input`.
- Track `has_client_tunnels`: skip `TUN_DIR` mangle chain build/swap and tunnel guards when `0` (cleaning up any leftover `TUN_DIR` chain/jumps/tunnel guards + `guard_direct_release`); on up-to-date path verify `_tunnel_svcroute_present` when forced routes exist.
- Implement `_tunnel_svcroute_sync <slots_file>` enforcing 128-prefix cap, writing `$GUARD_STATE_DIR/svcroute.tables` atomically, calling `guard_sync_svcroute`, and updating `TUNNEL_SVCROUTE_OK`.
- In `_tunnel_emit_client`, when `${TUN_DIR_OFFLINE_APPLY:-0} == 1` and `_is_valid_country_code "$excl_set"`, set `incomplete=1` if `! _ipset_exists "$excl_set"`.
- Call `guard_clear_svcroute` in `tunnel_stop`, and display `guard_list_svcroute` in `tunnel_status`.

- [ ] **Step 4: Run `tproxy.bats`, `tunnel.bats`, `fwsnap.bats`, and `shellcheck`**

Run: `bats router/test/unit/tproxy.bats router/test/unit/tunnel.bats router/test/unit/fwsnap.bats` and `shellcheck router/opt/vpn-director/lib/tproxy.sh router/opt/vpn-director/lib/tunnel.sh`
Expected: ALL PASS, 0 shellcheck errors.

- [ ] **Step 5: Commit Task 3**

```bash
git add router/opt/vpn-director/lib/tproxy.sh router/opt/vpn-director/lib/tunnel.sh router/test/unit/tproxy.bats router/test/unit/tunnel.bats
git commit -m "feat(tproxy,tunnel): add VPD_VPN_ONLY_FORCED bypass and route-only forced tunnel slots"
```

---

### Task 4: `vpn-director.sh` Orchestration, `TUN_DIR_STOPPED_FILE`, Pre-Upgrade Rule 4b & Integration Tests

**Files:**
- Modify: `router/opt/vpn-director/vpn-director.sh:220-265,435-720,910-1020`
- Test: `router/test/integration/vpn_director.bats`

**Interfaces:**
- Consumes: all public APIs from `lib/vpnonly.sh`, `lib/guard.sh`, `lib/tunnel.sh`, `lib/tproxy.sh`, `lib/fwsnap.sh`.
- Produces:
  - `TUN_DIR_STOPPED_FILE="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"`.
  - `_load_vpnonly_minimal` sources `lib/guard.sh` alongside `common.sh`, `firewall.sh`, `fwsnap.sh`, `vpnonly.sh`.
  - `vpn-director.sh apply vpn-only` (and `restart vpn-only`): zero network calls; captures `had_forced_routes` before Step 1; updates Layer 1 + `VPD_VPN_ONLY_FORCED` + Layer 2 + `filter.rules`; when neither `VPD_STOPPED_FILE` nor `TUN_DIR_STOPPED_FILE` exists and forced routes are active or were active, ensures Rule 4b in live `XRAY_TPROXY` in-place (zero DNS), calls bare `TUN_DIR_OFFLINE_APPLY=1 tunnel_apply` (or escalates to `TUN_DIR_OFFLINE_APPLY=1 _apply_all_routing` on fuse/layout drift), settles fuse, saves `mangle`/`nat` snapshot, and returns rc `1` on soft `TUNNEL_SVCROUTE_OK != 1` or missing Rule 4b (rc `0` on `tunnel_down`).
  - `vpn-director.sh stop tunnel`: writes `TUN_DIR_STOPPED_FILE` and runs `tunnel_stop`; `apply` / `apply tunnel` / `restart` / `restart tunnel` / `update` clear `TUN_DIR_STOPPED_FILE`; full `stop` writes `VPD_STOPPED_FILE` and clears `TUN_DIR_STOPPED_FILE`.
  - `vpn-director.sh ensure-routes`: checks `vpnonly_routes_needs_repair` when neither `VPD_STOPPED_FILE` nor `TUN_DIR_STOPPED_FILE` exists, triggering `UNLESS_STOPPED=1 COMPONENT=tunnel cmd_apply` on drift.

- [ ] **Step 1: Write failing integration tests in `router/test/integration/vpn_director.bats`**

Add end-to-end CLI tests covering:
- `apply vpn-only` transitioning `off -> block -> ovpnc1 -> ovpnc2 -> block -> off` on both a 0-client router and an Xray+TD router (verifying `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, `svcroute` prefs, `TUN_DIR_TABLES` slot creation/release, `fwsnap`, and zero `resolve_ip`/network calls).
- Pre-upgrade `XRAY_TPROXY` (lacking Rule 4b): `apply vpn-only` inserts Rule 4b in-place immediately after `TPROXY_BYPASS` without calling `resolve_ip` / `tproxy_apply`, and updates `mangle.rules`.
- Option A full `stop`: clears `svcroute` and tunnel tables while keeping `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, `proto 199`, `filter.rules`; subsequent `apply vpn-only` updates block only and does NOT remove `VPD_STOPPED_FILE` or reinstall `svcroute`; subsequent `ensure-routes` does NOT reinstall `svcroute`.
- `stop tunnel`: writes `TUN_DIR_STOPPED_FILE`, clears `svcroute`, keeps `VPD_VPN_ONLY_FORCED` populated; subsequent `ensure-routes` AND `apply vpn-only` both respect `TUN_DIR_STOPPED_FILE` and do NOT restart Tunnel Director; `status vpn-only --json` reports `route_state: "stopped"`; `apply tunnel` clears `TUN_DIR_STOPPED_FILE` and restores `svcroute`.
- `stop vpn-only` with corrupt `vpn-director.json` after `iptables -t mangle -F`: tears down Layer 1/Layer 2/`svcroute`, flushes (does NOT destroy!) `VPD_VPN_ONLY_FORCED`, and `fwsnap-restore.sh mangle` succeeds with rc 0.
- Merlin WAN `ip rule flush` on a 0-client router with forced tunnel: `ensure-routes` detects `vpnonly_routes_needs_repair` and repairs `svcroute` + table route.
- `apply vpn-only` exit code `1` when `guard_sync_svcroute` fails, and exit code `0` when chosen tunnel is down (`route_state: "tunnel_down"`).

- [ ] **Step 2: Run `vpn_director.bats` to verify new tests fail**

Run: `bats router/test/integration/vpn_director.bats`
Expected: FAIL on all new forced-tunnel integration tests.

- [ ] **Step 3: Implement `vpn-director.sh` orchestration changes**

Implement `_ensure_xray_forced_bypass_rule` (in-place `iptables -t mangle -I` right after `TPROXY_BYPASS` rule, zero DNS), update `_load_vpnonly_minimal`, `cmd_apply` (`vpn-only`, `tunnel`, `all`), `cmd_stop` (`all`, `tunnel`, `vpn-only`), `cmd_restart`, `cmd_update`, and `cmd_ensure_routes` exactly per spec §5.3.5. Ensure `tunnel_apply` is always invoked as a bare command (never under `||` / `if !`).

- [ ] **Step 4: Run full Bats suite + `shellcheck` on all router scripts**

Run: `bats router/test/unit/vpnonly.bats router/test/unit/guard.bats router/test/unit/tproxy.bats router/test/unit/tunnel.bats router/test/unit/fwsnap.bats router/test/unit/hooks.bats router/test/integration/vpn_director.bats` and `shellcheck router/opt/vpn-director/vpn-director.sh router/opt/vpn-director/lib/*.sh`
Expected: ALL PASS, 0 shellcheck errors.

- [ ] **Step 5: Commit Task 4**

```bash
git add router/opt/vpn-director/vpn-director.sh router/test/integration/vpn_director.bats
git commit -m "feat(cli): orchestrate forced-tunnel vpn-only lifecycle, stop tunnel respect, and ensure-routes repair"
```

---

### Task 5: Go `vpnconfig` Forced-Tunnel Config, Custom `MarshalJSON` & Policy Helpers

**Files:**
- Modify: `server/internal/vpnconfig/vpnonly.go`
- Test: `server/internal/vpnconfig/vpnonly_test.go`

**Interfaces:**
- Consumes: `VPNDirectorConfig` (`server/internal/vpnconfig/vpnconfig.go`).
- Produces:
  - Constants: `VPNOnlyModeOff = "off"`, `VPNOnlyModeBlock = "block"`, `VPNOnlyModeTunnel = "tunnel"`.
  - Errors: `ErrInvalidVPNOnlyMode`, `ErrInvalidVPNOnlyTunnel`.
  - Structs: `VPNOnlyConfig` (with `Routes map[string]string` + custom `MarshalJSON` omitting `"routes"` only when `Routes == nil` and writing `"routes": {}` when non-nil empty), `VPNOnlyRouteRuntimeStatus`, extended `VPNOnlyRuntimeStatus` (`Stopped bool`, `Routes map[string]VPNOnlyRouteRuntimeStatus`).
  - Functions:
    - `ValidateVPNOnlyTunnel(tunnel string) error` — rejects `""`, `"xray"`, `"main"`, and any ASCII whitespace/control character (`<= 32 || == 127`).
    - `VPNOnlyPolicy(cfg *VPNDirectorConfig, id string) (mode string, tunnel string)` — deterministic case-variant match on `Routes` (exact canonical lowercase key wins, else lexicographically first); returns `("tunnel", val)` even when `val == ""`, else `("block", "")` if in `Services`, else `("off", "")`.
    - `SetVPNOnlyPolicy(cfg *VPNDirectorConfig, id, mode, tunnel string) error` — always leaves `cfg.VPNOnly` non-nil with non-nil `Services` and non-nil `Routes` (so JSON writes `"routes": {}` explicitly).
    - `SetVPNOnlyService(cfg *VPNDirectorConfig, id string, enabled bool) error` — `false` -> `off`; `true` -> preserves existing `tunnel` route if already in `tunnel` mode (ensuring `id` is in `Services`), else sets `block`.

- [ ] **Step 1: Write failing unit tests in `server/internal/vpnconfig/vpnonly_test.go`**

Test:
- Custom `MarshalJSON`: `Routes == nil` omits `"routes"` (preserving unmigrated `v0.27.0` configs across unrelated saves); `Routes: map[string]string{}` writes `"routes":{}`; populated `Routes` writes exact keys.
- `VPNOnlyPolicy`: `off`, `block`, `tunnel`, empty-value route (`"routes":{"anthropic":""}` -> `("tunnel", "")`), and deterministic tie-breaking on case-variant duplicates (`"Anthropic"` vs `"anthropic"`, `"ANTHROPIC"` vs `"Anthropic"`).
- `SetVPNOnlyPolicy`: all transitions (`off -> block -> tunnel -> tunnel2 -> block -> off`), rejecting unknown service, invalid mode, empty tunnel, `"xray"`, `"main"`, whitespace/control chars, and accepting dotted/hyphenated names (`wg0.5`, `my-awg_1`, `OpenVPN0`).
- `SetVPNOnlyService`: `enabled=true` on a `tunnel`-mode service preserves `Routes["anthropic"]` (regression test!); `enabled=true` on `off` sets `block` with `"routes":{}`; `enabled=false` clears both `Services` and `Routes` with `"services":[],"routes":{}`.
- `VPNOnlyRuntimeStatus` JSON unmarshaling with `stopped` and `routes`.

- [ ] **Step 2: Run `go test` to verify new tests fail**

Run: `cd server && go test -v ./internal/vpnconfig -run TestVPNOnly`
Expected: FAIL with undefined symbols (`VPNOnlyPolicy`, `SetVPNOnlyPolicy`, `Routes`).

- [ ] **Step 3: Implement `server/internal/vpnconfig/vpnonly.go`**

Implement the constants, errors, `MarshalJSON` on `VPNOnlyConfig`, `VPNOnlyRouteRuntimeStatus`, `ValidateVPNOnlyTunnel`, `VPNOnlyPolicy`, `SetVPNOnlyPolicy`, and updated `SetVPNOnlyService`.

- [ ] **Step 4: Run `go test` on `vpnconfig`**

Run: `cd server && go test -v ./internal/vpnconfig`
Expected: ALL PASS.

- [ ] **Step 5: Commit Task 5**

```bash
git add server/internal/vpnconfig/vpnonly.go server/internal/vpnconfig/vpnonly_test.go
git commit -m "feat(vpnconfig): add forced-tunnel VPN-only policy, custom Routes marshaling, and non-downgrading legacy toggle"
```

---

### Task 6: Go Web API (`GET /api/vpn-only` & `POST /api/vpn-only`)

**Files:**
- Modify: `server/internal/webapi/handler_vpnonly.go`
- Test: `server/internal/webapi/handler_vpnonly_test.go`

**Interfaces:**
- Consumes: `vpnconfig.VPNOnlyPolicy`, `SetVPNOnlyPolicy`, `SetVPNOnlyService`, `ValidateVPNOnlyTunnel`, `VPNOnlyRuntimeStatus` (Task 5); `deps.VPN.Platform()`, `deps.VPN.VPNOnlyStatus()`, `deps.VPN.ApplyVPNOnly()`.
- Produces:
  - `GET /api/vpn-only` response (`vpnOnlyResponse`): adds `stopped: bool`; each `vpnOnlyServiceItem` adds `mode`, `tunnel`, `runtime_mode`, `runtime_tunnel`, `route_state`, `route_iface`, `route_error` alongside `configured` (`mode != "off"`) and `active` (Layer 1 active in kernel). Any config-vs-runtime `(mode, tunnel)` mismatch overrides `route_state = "degraded"` with an actionable `route_error`.
  - `POST /api/vpn-only` request (`setVPNOnlyRequest`): accepts `{service, mode, tunnel?}` and/or legacy `{service, enabled}`. Enforces conflict rule (`enabled:true` compatible with `block`/`tunnel`, conflicts with `off`; `enabled:false` compatible only with `off`), legacy `enabled:true` preserves existing forced tunnel, and `mode:"tunnel"` validates tunnel against config (`TunnelDirector.Tunnels` excluding `main`, existing `VPNOnly.Routes`) or live `Platform()` (`503` if platform unavailable / `!HasFirmwareTunnels()`, `400` if unknown).

- [ ] **Step 1: Write failing tests in `server/internal/webapi/handler_vpnonly_test.go`**

Test:
- `GET /api/vpn-only` for `off`, `block`, `tunnel` (`active`, `stopped`, `tunnel_down`, `degraded` — confirming `active: true` when Layer 1 is up during `tunnel_down`/`stopped`).
- Config-vs-runtime mismatches: config `tunnel: ovpnc2` vs kernel `tunnel: ovpnc1`; config `tunnel: ovpnc1` vs kernel `block`; config `block` vs kernel `tunnel: ovpnc1`; config `off` vs kernel `tunnel: ovpnc1` (`runtime_mode: "tunnel"`).
- `POST /api/vpn-only`:
  - `mode: "tunnel"` with platform-listed tunnel (`ovpnc1`, `wg0.5`), configured-only tunnel, rejected `"xray"`/`"main"`/`""`/whitespace (`400`), unknown tunnel when platform answered (`400`), `503` when platform errors or `!HasFirmwareTunnels()`.
  - `mode: "block"` clears route; `mode: "off"` disables service.
  - Regression test: legacy `POST {"service":"anthropic","enabled":true}` when service is in `tunnel: ovpnc1` mode preserves `ovpnc1` and calls `ApplyVPNOnly`.
  - Conflict combinations: `{"enabled":true,"mode":"tunnel","tunnel":"ovpnc1"}` -> `200`; `{"enabled":true,"mode":"off"}` -> `400`; `{"enabled":false,"mode":"block"}` -> `400`.

- [ ] **Step 2: Run `go test` to verify new tests fail**

Run: `cd server && go test -v ./internal/webapi -run TestHandle.*VPNOnly`
Expected: FAIL on new fields, mismatch checks, and tunnel mode requests.

- [ ] **Step 3: Implement `server/internal/webapi/handler_vpnonly.go`**

Implement extended `vpnOnlyServiceItem`, `vpnOnlyResponse`, mismatch reconciliation helper, `checkVPNOnlyTunnel` (mirroring `checkClientRoute` in `handler_clients.go:119-151` minus RFC1918/xray), and updated `handleSetVPNOnly`.

- [ ] **Step 4: Run `go test` on `webapi`**

Run: `cd server && go test -v ./internal/webapi`
Expected: ALL PASS.

- [ ] **Step 5: Commit Task 6**

```bash
git add server/internal/webapi/handler_vpnonly.go server/internal/webapi/handler_vpnonly_test.go
git commit -m "feat(webapi): support forced-tunnel VPN-only modes, runtime mismatch detection, and legacy toggle preservation"
```

---

### Task 7: Go Telegram Bot (`/vpnonly` Tunnel Submenu, Confirmation & Legacy Preservation)

**Files:**
- Modify: `server/internal/handler/vpnonly.go`
- Test: `server/internal/handler/vpnonly_test.go`

**Interfaces:**
- Consumes: `vpnconfig.VPNOnlyPolicy`, `SetVPNOnlyPolicy`, `SetVPNOnlyService`, `ValidateVPNOnlyTunnel` (Task 5); `deps.VPN.Platform()`, `deps.VPN.VPNOnlyStatus()`, `deps.VPN.ApplyVPNOnly()`.
- Produces:
  - Text commands: `/vpnonly`, `/vpnonly <svc> off`, `/vpnonly <svc> on|block`, `/vpnonly <svc> <tunnel>`.
  - Callbacks (all ≤ 64 bytes):
    - `vpnonly:cfg:<id>` — opens per-service policy submenu (`Off`, `Block direct WAN (any VPN)`, one button per router tunnel from `Platform()` + configured unlisted tunnels, `« Back`).
    - `vpnonly:off:<id>`, `vpnonly:block:<id>`, `vpnonly:tun:<id>:<tunnel>`, `vpnonly:tunyes:<id>:<tunnel>`, `vpnonly:reapply:<id>`, `vpnonly:back`.
    - Legacy `vpnonly:set:<id>:<on|off>` — uses `SetVPNOnlyService` so `:on` preserves an existing forced tunnel!

- [ ] **Step 1: Write failing tests in `server/internal/handler/vpnonly_test.go`**

Test:
- `/vpnonly` main view badges for `off`, `block` active, `tunnel` active/stopped/`tunnel_down`/degraded/mismatched, and `Active (not in config)` (with `Disable` button); `🔄 Re-apply` button uses `vpnonly:reapply:<id>` (never downgrades!).
- `/vpnonly anthropic ovpnc1` (valid platform tunnel, dotted `wg0.5`), `/vpnonly anthropic block`, `/vpnonly anthropic off`, `/vpnonly anthropic xray` (rejected), `/vpnonly anthropic main` (rejected), `/vpnonly anthropic ovpnc9` (rejected when platform answered), `/vpnonly anthropic ovpnc2` when `ovpnc2` is down (saves, applies, informs user tunnel is down).
- Inline flow: `vpnonly:cfg:anthropic` lists `Off`, `Block direct WAN`, platform tunnels (`(down)` marked), configured unlisted tunnel (`(unknown)`), excludes `xray`/`main`; tapping connected tunnel `vpnonly:tun:anthropic:ovpnc1` saves+applies; tapping `(down)` or `(unknown)` tunnel shows confirm (`vpnonly:tunyes:anthropic:ovpnc2` / cancel `vpnonly:cfg:anthropic`); confirming applies.
- Regression test: legacy callback `vpnonly:set:anthropic:on` on a `tunnel: ovpnc1` service preserves `ovpnc1` and applies!

- [ ] **Step 2: Run `go test` to verify new tests fail**

Run: `cd server && go test -v ./internal/handler -run TestVPNOnly`
Expected: FAIL on new commands, callbacks, and submenu view.

- [ ] **Step 3: Implement `server/internal/handler/vpnonly.go`**

Implement tunnel validation helper (mirroring `ClientsHandler` in `clients.go:359-393` excluding `xray`/`main`), mismatch detection (matching `handler_vpnonly.go`), main view + `buildServiceMenu` + down/unknown confirmation view, and callback routing for `cfg:`, `off:`, `block:`, `tun:`, `tunyes:`, `reapply:`, `back`, and non-downgrading legacy `set:`.

- [ ] **Step 4: Run full Go test suite & `go vet`**

Run: `cd server && go vet ./... && go test ./...`
Expected: ALL PASS.

- [ ] **Step 5: Commit Task 7**

```bash
git add server/internal/handler/vpnonly.go server/internal/handler/vpnonly_test.go
git commit -m "feat(bot): add forced-tunnel selection, confirmations, and mismatch view to /vpnonly"
```

---

### Task 8: Vue Web UI (`SettingsTab.vue`, `types.ts`, `api.ts`), Tests, and Modular Docs

**Files:**
- Modify: `web/src/types.ts:237-258`
- Modify: `web/src/api.ts:147-152`
- Modify: `web/src/components/SettingsTab.vue:1-135,337-486` (plus minimal select/action CSS if needed)
- Modify: `web/test/settings-vpnonly.cjs`
- Modify: `CLAUDE.md`, `.claude/rules/packet-flow.md`, `.claude/rules/tunnel-director.md`, `.claude/rules/xray-tproxy.md`, `.claude/rules/webui.md`, `.claude/rules/telegram-bot.md`

**Interfaces:**
- Consumes: `GET /api/vpn-only`, `POST /api/vpn-only`, `GET /api/platform` (Task 6).
- Produces:
  - `web/src/types.ts`: `VPNOnlyMode = 'off' | 'block' | 'tunnel'`, `VPNOnlyRouteState = '' | 'active' | 'stopped' | 'tunnel_down' | 'degraded'`, updated `VPNOnlyServiceItem` & `VPNOnlyResponse`.
  - `web/src/api.ts`: `setVPNOnly(service: string, mode: VPNOnlyMode, tunnel?: string)` posting `{ service, mode, ...(mode === 'tunnel' ? { tunnel } : {}) }`.
  - `web/src/components/SettingsTab.vue`: loads `getVPNOnly()` + `getPlatform()` in parallel on mount and `Refresh`; renders policy `<select>` (`Off`, `Block direct WAN (any VPN)`, `Force via <id> [— <desc>] [(down)]`, plus fallback `(unknown)`/`(invalid)` option so `<select>` never goes blank); prompts `confirm(...)` on `(down)`/`(unknown)` selection (reverting `<select>` on cancel); displays all status badges (`Active · via <tunnel>`, `Active · Any VPN`, `Stopped · WAN blocked`, `<tunnel> down · Blocked`, `Degraded`, `Active (not in config)`, `Off`, `Status unknown`); renders `Re-apply` on degraded/mismatch and red `Disable` button when `mode === 'off'` yet kernel enforces; displays muted hint when no eligible tunnels exist (and Merlin policy-mode / firmware preemption note).

- [ ] **Step 1: Write failing tests in `web/test/settings-vpnonly.cjs`**

Add `/api/platform` to `makeHTTP()` and test:
- Initial mount fetches `/api/vpn-only` and `/api/platform`, builds `<select>` options (`Off`, `Block direct WAN (any VPN)`, platform tunnels excluding `xray`/`main`, plus `(unknown)` fallback for unlisted configured tunnel and `(invalid)` for empty hand-edited tunnel).
- All badge states: `Active · Any VPN`, `Active · via ovpnc1`, `Stopped · WAN blocked`, `ovpnc2 down · Blocked`, `Degraded` (including config-vs-runtime mismatch + `route_error` note + `Re-apply` button), `Active (not in config)` (with red `Disable` button posting `{service:'anthropic',mode:'off'}`), `Off`, `Status unknown`.
- Selecting a connected tunnel posts `{service:'anthropic',mode:'tunnel',tunnel:'ovpnc1'}` and shows reconnect hint.
- Selecting a `(down)` or `(unknown)` tunnel calls `confirm(...)`: Cancel reverts `<select>` with zero POSTs; OK sends POST.
- Error handling: POST failure with `saved: false` reverts `<select>` and shows error; POST failure with `saved: true` reloads `/api/vpn-only` (and `/api/config` if open) and clears busy state.
- Empty `platform.tunnels` shows the Merlin VPN Director policy-mode hint.

- [ ] **Step 2: Run Web tests to verify new tests fail**

Run: `npm --prefix web test`
Expected: FAIL on new `settings-vpnonly.cjs` assertions.

- [ ] **Step 3: Implement `web/src/types.ts`, `web/src/api.ts`, and `web/src/components/SettingsTab.vue`**

Update TypeScript types, `api.setVPNOnly`, and `SettingsTab.vue` template/script/styles to match spec §5.5 and pass every test.

- [ ] **Step 4: Run Web tests and production build (`vue-tsc -b && vite build`)**

Run: `npm --prefix web test` and `npm --prefix web run build`
Expected: ALL PASS, clean TypeScript + Vite build.

- [ ] **Step 5: Update modular documentation**

Update `CLAUDE.md`, `.claude/rules/packet-flow.md`, `.claude/rules/tunnel-director.md`, `.claude/rules/xray-tproxy.md`, `.claude/rules/webui.md`, and `.claude/rules/telegram-bot.md` with:
- `pref 16382/16383` `svcroute` rules, `VPD_VPN_ONLY_FORCED` ipset & Rule 4b in `XRAY_TPROXY`, strict per-CIDR `VPD_VPN_ONLY` filter rules, `TUN_DIR_STOPPED_FILE`, route-only Tunnel Director slots, `vpn_only.routes` config schema, `GET`/`POST /api/vpn-only` contract, and `/vpnonly` commands/callbacks.

- [ ] **Step 6: Run full cross-stack verification and commit Task 8**

Run:
- `bats router/test/unit/*.bats router/test/integration/vpn_director.bats`
- `shellcheck router/opt/vpn-director/vpn-director.sh router/opt/vpn-director/lib/*.sh`
- `cd server && go vet ./... && go test ./...`
- `npm --prefix web test && npm --prefix web run build`

Expected: ALL PASS.

```bash
git add web/src/types.ts web/src/api.ts web/src/components/SettingsTab.vue web/test/settings-vpnonly.cjs CLAUDE.md .claude/rules/packet-flow.md .claude/rules/tunnel-director.md .claude/rules/xray-tproxy.md .claude/rules/webui.md .claude/rules/telegram-bot.md
git commit -m "feat(web,docs): add forced-tunnel VPN-only policy selector in Settings UI and update docs"
```
