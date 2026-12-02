# VPN-Only Services (Direct-WAN Block) — Design

**Date:** 2026-12-02
**Branch:** `feat/vpn-only-services`
**Status:** Ready for approval (revised after independent builder check and Opus adversarial review)

---

## 1. Intent & Why

Prevent IPv4 traffic destined for Anthropic's official IPv4 address space (`AS399358` / ARIN organization `AP-2440`) from egressing directly through the router's ISP WAN IP address — neither from LAN clients (including unprotected, paused, `main`-routed, or exclusion-matched clients) nor from processes running on the router itself.

Today VPN Director only intercepts selected LAN clients in `mangle PREROUTING` (`XRAY_TPROXY` and `TUN_DIR`). Unlisted LAN devices, paused clients, clients assigned to `main`, protocols TPROXY skips (such as ICMP from Xray clients), router-originated traffic (`OUTPUT`), and all clients during a manual `vpn-director.sh stop` or `S99vpn-director restart` exit directly through the ISP WAN.

**Exact scope of the guarantee:** The feature blocks direct ISP WAN IPv4 egress to the configured service's official IPv4 subnets (`153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22` for Anthropic — encompassing all documented `docs.claude.com` inbound/outbound IPv4 ranges and ARIN `AP-2440` allocations). It does **not** cover IPv6, third-party cloud asset hosts outside Anthropic's IP ranges (such as `a-cdn.anthropic.com` / `downloads.claude.ai` on GCP), or Claude accessed via AWS Bedrock / GCP Vertex AI.

The design ships **Anthropic** first while structuring the catalog, configuration, enforcement, drift monitor, API, Web UI, and Telegram bot around named services so future providers (e.g. OpenAI, Gemini) can be added cleanly later.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Provide an opt-in per-service toggle (`anthropic` first) that blocks all direct ISP WAN IPv4 egress to the service's subnets — from every LAN device and from the router itself.
- Allow traffic from clients routed through VPN (Xray TPROXY or any VPN tunnel — firmware OpenVPN/WireGuard clients or `tunnel_director.interfaces`) and router processes explicitly bound to a VPN tunnel or Xray SOCKS to reach the service normally.
- Enforce a curated, version-controlled static IPv4 prefix list (zero network calls in `apply`/`update`/hooks, zero risk of self-bricking the router from a bad external feed), paired with a **read-only daily drift check in `vpn-director-watchd`** against ARIN `AP-2440` and RIPEstat `AS399358` that alerts in Telegram if Anthropic adds an uncovered IPv4 prefix.
- Keep the block active across firmware firewall rebuilds (Merlin `firewall-start`, Keenetic NDM `netfilter.d`), Merlin WAN `ip rule flush` events, `vpn-director.sh stop`, and `S99vpn-director restart`; remove it only on explicit disable (`"services": []` + apply) or `vpn-director.sh stop vpn-only`.
- Support both **Asuswrt-Merlin** and **KeeneticOS** behind `lib/platform.sh`.
- Surface real kernel enforcement state (including a prominent warning when router IPv6 is enabled) across CLI `status`, Web UI, and Telegram `/vpnonly`.

### Non-Goals
- **IPv6 blocking** — explicitly out of scope for v1; instead, when `platform_ipv6_enabled` is `1`, VPN Director logs a warning and clearly flags in `status`, Web UI, and `/vpnonly` that router IPv6 is enabled and not protected.
- **Closing the pre-Entware boot window** — documented honestly under **Left open** (all VPN Director scripts live on `/opt`).
- **Force-routing unprotected clients or router traffic into a VPN** — unprotected devices and the router itself are refused on direct WAN rather than redirected into a VPN.
- **Auto-applying untrusted external BGP/ARIN feeds** — external checks only alert via Telegram; enforced prefixes change only via explicit VPN Director releases.
- **Allowing inbound connections initiated by Anthropic** (e.g. MCP connectors calling into a home server) — Anthropic's outbound ranges are included in the blocked set.
- **OpenAI, Gemini, or custom user-defined CIDR/ASN entries** — deferred to future iterations.

### Anti-Goals
- **Silent disarmament by an older Go daemon** — an older `webui`/`bot`/`watchd` binary that does not know `vpn_only` must never silently remove an active block when saving `vpn-director.json`.
- **Breaking legitimate VPN routing** — Layer 2 (`prohibit` in `table main`) must never override a VPN default route or a user's static route in `main`.
- **Breaking existing users or Xray/Tunnel Director** — when disabled, zero rules, ipsets, routes, cron entries, or drift checks run; a `vpn_only` config/runtime error must never abort Xray or Tunnel Director.
- **Waking up a stopped VPN Director on toggle** — toggling a service in Web UI or Telegram bot runs only `apply vpn-only` and leaves `/tmp/vpn-director/stopped` intact.
- **Unrecoverable block on broken config** — `vpn-director.sh stop vpn-only` must work even if `vpn-director.json` is missing or corrupted.

---

## 3. Constraints

- **Platforms:** Asuswrt-Merlin (kernel 4.1+, BusyBox 1.25 awk/sh, `iptables 1.4.15` without `-w`, `cru`, `iproute2`, umask 0) and KeeneticOS (kernel 4.9-ndm-5, Entware `ip-full`/`iptables 1.4.21`/`jq` without regex functions, `cron.d`, NDM fast path `PPE`/`fastnat`, NDM firewall rebuilds on every DHCP renewal).
- **Shell conventions (`CLAUDE.md`):** Sourced libraries use `#!/usr/bin/env bash` and `set -euo pipefail`; `lib/fwsnap-restore.sh` stays fast POSIX `#!/bin/sh` with no `jq`, no `common.sh`, no lock, always exiting `0`, and strict root-only `trusted` checks.
- **Platform contract:** Core modules never inspect `VPD_PLATFORM`; firmware VPN interface patterns live behind `platform_vpn_iface_patterns` in `lib/platform.sh` (`merlin.sh` and `keenetic.sh`).
- **Self-update & installer:** Every shipped router file is listed in `router/files.manifest`.
- **Config locking:** All writers to `vpn-director.json` hold `.vpn-director.json.lock` (`ConfigService.UpdateVPNConfig` in Go, `substore_lock` in `configure.sh`).
- **Notification ownership (`watchd.md`):** `vpn-director-watchd` is the sole writer of `<data_dir>/watchd-notifications.json` and owns Telegram alerting via its durable queue; `freshness.json` remains strictly for 2-letter country lists.

---

## 4. Approaches Considered

All three approaches share the static catalog, `watchd` drift alerter, config, CLI, Web UI, and Telegram bot; they differ in how the router kernel blocks direct WAN egress.

### Approach 1: Routing-only (`ip route prohibit` in `table main`)
Install `prohibit` routes in `table main` for each prefix. Xray uses table `100` (`pref 200`) and Tunnel Director uses tables `2000+idx` (`pref 16384+`), bypassing `main`.
- **Pros:** Survives firewall rebuilds, Merlin `ip rule flush`, and `stop`; defeats Keenetic `fastnat` on `main`; no `iptables`/`fwsnap` changes.
- **Tradeoffs:** Misses alternate firmware WAN tables (Keenetic LTE backup `table 4096` / user policies `table 4097`, Merlin Dual-WAN); conflicts if `main`'s default route is a VPN or has user static routes; poor scaling for future providers with many prefixes.

### Approach 2: Firewall-only (`iptables filter` `FORWARD` + `OUTPUT` with `ipset` + `fwsnap`)
Store prefixes in a `hash:net` ipset; jump at position 1 of `filter FORWARD` and `filter OUTPUT` to a chain that `RETURN`s non-matching destinations and allowed VPN tunnel interfaces (`-o <vpn_pattern_or_iface>`) and `REJECT`s/`DROP`s everything else. Snapshot and restore `filter` via `fwsnap`.
- **Pros:** O(1) lookup for any number of prefixes; covers all WANs including Keenetic LTE backup and Dual-WAN; never touches `table main`.
- **Tradeoffs:** Brief leak window (milliseconds to ~1s) during firmware firewall rebuilds before `fwsnap-restore.sh` runs; on KeeneticOS, already-established direct flows in `fastnat` bypass `filter FORWARD`.

### Approach 3: Defense-in-depth — `iptables filter` (`ipset` + `fwsnap`) + guarded `ip route prohibit` in `table main` *(Selected)*
Combine Approach 2 as the primary wall with guarded Approach 1 routes in `table main` while the active prefix count is compact (`<= route_max`, default 64).
- **Why selected:** Matches VPN Director's existing pattern (`mangle` chains + `guard.sh` ip rules + `fwsnap`). Layer 1 (`ipset` + `filter` + `fwsnap`) handles Dual-WAN / Keenetic LTE backup and scales to future providers; Layer 2 (`prohibit` in `table main`, installed safely without clobbering VPN defaults or foreign static routes) closes the firewall-rebuild and Merlin `ip rule flush` window for `table main` traffic and stops Keenetic `fastnat` on `main`.
- **Tradeoffs accepted:** Two coordinated layers to maintain and report; Layer 2 is skipped automatically if `main`'s default route is a VPN or for any prefix already carrying a foreign route in `main`, and can be disabled via `advanced.vpn_only.route_max: 0`.

---

## 5. Detailed Design

### 5.1 Service Catalog (Single Source of Truth)

Shipped in `router/opt/vpn-director/lib/vpnonly-services.json` (registered in `router/files.manifest`):

```json
{
  "version": 1,
  "services": [
    {
      "id": "anthropic",
      "name": "Anthropic",
      "description": "Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)",
      "asn": "AS399358",
      "arin_org": "AP-2440",
      "cidrs": [
        "153.61.0.0/16",
        "160.79.104.0/21",
        "216.73.216.0/22"
      ]
    }
  ]
}
```

- **Why these 3 CIDRs for Anthropic:** All three blocks are registered directly to Anthropic, PBC (`AP-2440`) in ARIN. Together they cover every documented `docs.claude.com` inbound (`160.79.104.0/23`, `153.61.224.0/22`) and outbound (`160.79.104.0/21`, `153.61.208.0/20`) IPv4 range, as well as the blocks Anthropic announces via Google Cloud (`AS396982`) and AWS (`AS16509`), in just 3 CIDRs.
- **Go/shell parity:** `server/internal/vpnconfig/vpnonly.go` holds the matching catalog (used by `webui`, `telegram-bot`, and `watchd`), pinned by a Go unit test that parses `router/opt/vpn-director/lib/vpnonly-services.json` and asserts exact equality (same cross-language parity discipline as `testdata/subscription/` and `testdata/substore/`).

### 5.2 Configuration Schema & Old-Binary Safety

Omitted from `vpn-director.json.template` until enabled (so existing configs remain clean and `configure.sh` preserves it via `jq -s '.[0] * .[1]'`):

```json
{
  "vpn_only": {
    "services": ["anthropic"]
  },
  "advanced": {
    "vpn_only": {
      "route_max": 64
    }
  }
}
```

- **Fixed kernel identifiers (no user-configurable chain/ipset/proto):**
  - `filter` chain: `VPD_VPN_ONLY` (shadow `VPD_VPN_ONLY_NEW`)
  - `ipset` name: `VPD_VPN_ONLY` (shadow `VPD_VPN_ONLY_NEW`)
  - `ip route` protocol: `199` (outside Linux reserved `0..18` and FRR/BIRD `186..192`)
  - Keeping these fixed eliminates name collisions (e.g. with country sets or `XRAY_CLIENTS`), orphaned renamed rules, and config-dependent teardown failures.
- **`advanced.vpn_only.route_max`:** Optional decimal integer `0..1024`, default `64` (`0` disables Layer 2 routing guards while keeping Layer 1 active). Only validated when `vpn_only` is enabled; an invalid value logs `ERROR` and falls back to the default `64` (never aborting Xray or Tunnel Director).
- **Explicit-disable-only rule (protects against older Go daemons dropping `vpn_only`):**
  - Go `VPNDirectorConfig.VPNOnly` is `*VPNOnlyConfig` with `Services []string` (non-nil empty slice marshals as `{"services": []}` once configured — never stripped back to absent when disabling!).
  - `lib/config.sh` exports both `VPN_ONLY_CONFIG_PRESENT` (`1` if `.vpn_only` object exists with an array `.services`, else `0`) and `VPN_ONLY_SERVICES` (space-separated valid IDs; unknown IDs logged with `WARN` and ignored).
  - In `lib/vpnonly.sh`:
    - `VPN_ONLY_CONFIG_PRESENT == 1` and `VPN_ONLY_SERVICES` non-empty → apply enabled services.
    - `VPN_ONLY_CONFIG_PRESENT == 1` and `VPN_ONLY_SERVICES` empty → explicit disable → run `vpnonly_stop`.
    - `VPN_ONLY_CONFIG_PRESENT == 0` and no live state file (`/tmp/vpn-director/vpn_only.state`) → feature unused → no-op.
    - `VPN_ONLY_CONFIG_PRESENT == 0` and `/tmp/vpn-director/vpn_only.state` exists (active block in kernel!) → **do NOT disarm**; keep live block intact and log `WARN` explaining that `vpn_only` disappeared from config (e.g., an older daemon binary saved the config) and must be disabled explicitly via Web UI, `/vpnonly`, or `vpn-director.sh stop vpn-only`.

### 5.3 Platform Contract Extension (`lib/platform.sh`)

Add one pure contract function to `lib/platform.sh`:

- **`platform_vpn_iface_patterns`**: Prints kernel `iptables -o` interface patterns for firmware VPN **client** tunnels, one per line, returning `0`:
  - **Asuswrt-Merlin (`lib/platform/merlin.sh`):**
    - `wgc+` (WireGuard clients `wgc1..N`)
    - `tun1+` (OpenVPN clients `tun11..15`; never matches OpenVPN server interfaces `tun21..22`)
  - **KeeneticOS (`lib/platform/keenetic.sh`):**
    - `ovpn_br+` (OpenVPN clients)
    - `nwg+` (WireGuard clients)
- **Why patterns instead of enumerating live interfaces:** Zero RCI calls (never fails when Keenetic RCI is silent), automatically covers newly started/created firmware tunnels without rebuilding `VPD_VPN_ONLY`, and never collides with `platform_wan_if` even if a Keenetic user sets a VPN as their primary connection.
- In `lib/vpnonly.sh`, the full allowed `-o` list is:
  1. `platform_vpn_iface_patterns`
  2. Every kept interface in `tunnel_director.interfaces` (via `iftunnel_init`, e.g. `awg1`), filtered only to exclude `lo`, `main`, and `platform_lan_ifaces`.

### 5.4 Router Enforcement Module (`router/opt/vpn-director/lib/vpnonly.sh`)

State file: `/tmp/vpn-director/vpn_only.state` (directory vetted via `ensure_owned_dir`, file written atomically 0644, never through a symlink). Stores applied metadata (active service IDs, applied CIDRs, `layer1_ok`, `layer2_active`, `layer2_routes`, `last_error`) so `stop vpn-only`, `cmd_ensure_routes`, and `status vpn-only --json` work reliably without re-reading `config.sh` on teardown or healthy minute checks.

#### Layer 1: `ipset` + `iptables filter` (`FORWARD` + `OUTPUT`)
1. **IPSet (`VPD_VPN_ONLY`):**
   - `hash:net family inet` holding all deduplicated IPv4 CIDRs of enabled services from `vpnonly-services.json`.
   - Atomic update via `VPD_VPN_ONLY_NEW` → `ipset swap` → `ipset destroy` when `VPD_VPN_ONLY` already exists; direct create (destroying on partial failure) when absent.
2. **Filter chain (`VPD_VPN_ONLY`) — make-before-break swap (`_vpnonly_swap_chain`):**
   - Chain contents:
     ```
     -A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
     -A VPD_VPN_ONLY -o <vpn_pattern_or_iface_1> -j RETURN
     -A VPD_VPN_ONLY -o <vpn_pattern_or_iface_2> -j RETURN
     ...
     -A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
     ```
     (If `iptables` refuses `REJECT --reject-with icmp-admin-prohibited`, fall back to `-j DROP` with a `WARN`.)
   - Dedicated `_vpnonly_swap_chain` (since `swap_fw_chain` in `lib/firewall.sh` is `PREROUTING`-specific):
     1. Finish any interrupted `VPD_VPN_ONLY_NEW` cutover first (or delete an unreferenced shadow).
     2. Create and populate `VPD_VPN_ONLY_NEW` (`iptables -t filter -N`).
     3. Insert `-I FORWARD 1 -j VPD_VPN_ONLY_NEW` and `-I OUTPUT 1 -j VPD_VPN_ONLY_NEW` ahead of existing jumps.
     4. Remove all jumps to `VPD_VPN_ONLY` from `FORWARD` and `OUTPUT`, flush and delete old `VPD_VPN_ONLY`, and rename `VPD_VPN_ONLY_NEW` → `VPD_VPN_ONLY` (`iptables -t filter -E`).
   - Also check `platform_ipv6_enabled`: if `1`, log a `WARN` ("Router IPv6 is enabled; VPN-only direct block protects IPv4 only").

#### Layer 2: Guarded `ip route prohibit` in `table main`
Active when `1 <= N <= route_max` (default `64`) and all safety guards pass:
1. **VPN-as-default-WAN guard:** Inspect `ip -4 route show table main default`. If the default route's `dev` matches any allowed VPN pattern (`platform_vpn_iface_patterns`) or kept `tunnel_director.interfaces` (e.g., Keenetic with VPN as primary connection), **skip Layer 2** (removing any old `proto 199` routes) and log a `WARN`; Layer 1 remains active.
2. **No-clobber foreign routes guard:** List `ip -4 route show table main`. For each desired CIDR:
   - If already present as `prohibit <cidr> ... proto 199`, leave alone.
   - If a **foreign** (non-`proto 199`) route already exists for that exact CIDR (e.g., a user's static route to Anthropic via VPN), skip that CIDR with a `WARN` rather than replacing it.
   - Otherwise run `ip route add prohibit <cidr> proto 199 table main` (never `replace`).
3. **Prune stale routes:** Delete any `prohibit ... proto 199` route in `table main` whose CIDR is no longer in the desired list.
4. **Merlin `ovpncN`/`wgcN` cleanup:** On Merlin, when a firmware OpenVPN/WireGuard client starts (`hooks/openvpn-event` and `hooks/wgclient-start`), `platform_tunnel_route_ensure` or a one-liner cleans any copied `proto 199` routes out of the firmware's `ovpncN`/`wgcN` table (`ip route flush proto 199 table "$id"` — no-op when empty), preventing copied `prohibit` routes from blocking Anthropic inside non-Tunnel-Director firmware VPN clients.
5. **If `route_max == 0` or `N > route_max`:** Remove any `proto 199` routes from `table main` (logging `WARN` if capped by `route_max > 0`).

#### Config-Independent Teardown (`vpnonly_stop`)
Does **not** require `vpn-director.json` or `lib/config.sh`:
1. Remove `filter.rules` snapshot (`fwsnap_remove_filter`) first.
2. Remove all jumps to `VPD_VPN_ONLY` and `VPD_VPN_ONLY_NEW` from `filter FORWARD` and `filter OUTPUT`; flush and delete both chains.
3. Delete all `proto 199` `prohibit` routes from `table main`.
4. Destroy `VPD_VPN_ONLY` and `VPD_VPN_ONLY_NEW` ipsets.
5. Remove `/tmp/vpn-director/vpn_only.state`.

### 5.5 Persistence Across `stop`, Firewall Rebuilds, `ensure-routes`, and Cron

1. **`vpn-director.sh stop` & `S99vpn-director stop`:**
   - **Full `stop` (`vpn-director.sh stop`):** Stops Xray and Tunnel Director and writes `/tmp/vpn-director/stopped` as today, **leaves `vpn_only` completely intact** (ipset, `filter` chain/jumps, `proto 199` routes, `filter.rules` snapshot, `/tmp/vpn-director/vpn_only.state`), and logs INFO if active.
   - **`stop xray` / `stop tunnel`:** Leave `vpn_only` intact.
   - **`stop vpn-only`:** Loads only `common.sh`, `firewall.sh`, `fwsnap.sh`, `vpnonly.sh` (skipping `config.sh`!), calls `vpnonly_stop`, and drops the `vpn_only` cron check if nothing else needs `ensure-routes`.
   - **`cmd_cron remove` (called by `S99vpn-director stop`):** Removes `vpn_director_update` and `update_ipsets` as today, **keeps `vpn_director_routes`** (and its marker) whenever `/tmp/vpn-director/vpn_only.state` exists so self-healing stays active across `S99vpn-director stop` / `restart`. Only drops `vpn_director_routes` when no active `vpn_only.state` exists.

2. **Firewall snapshot & restore (`lib/fwsnap.sh`, `lib/fwsnap-restore.sh`, hooks):**
   - `fwsnap.sh`:
     - `_fwsnap_filter`: snapshots `:VPD_VPN_ONLY - [0:0]`, its rules from `iptables -t filter -S VPD_VPN_ONLY`, and `-I FORWARD 1 -j VPD_VPN_ONLY`, `-I OUTPUT 1 -j VPD_VPN_ONLY` when the chain exists.
     - `fwsnap_save`: saves `mangle.rules`, `nat.rules`, and `filter.rules`.
     - `fwsnap_save_filter`: saves/removes ONLY `filter.rules` (used by `apply vpn-only` so toggling while stopped never touches `mangle.rules`/`nat.rules`).
     - `fwsnap_remove`: removes ONLY `mangle.rules` and `nat.rules` (preserving `filter.rules` across full `stop`).
     - `fwsnap_remove_filter`: removes `filter.rules` (called by `vpnonly_stop`).
   - `fwsnap-restore.sh`:
     - Accepts `mangle|nat|filter`.
     - `mangle` and `nat` remain gated by `[ ! -e "$VPD_STOPPED_FILE" ] || exit 0`.
     - **`filter` runs EVEN WHEN `$VPD_STOPPED_FILE` exists** (because `filter.rules` exists only while `vpn_only` is active). Validates `trusted "$snap"`, checks that `FORWARD` rule 1 and `OUTPUT` rule 1 both equal `-j VPD_VPN_ONLY` and `VPD_VPN_ONLY` is non-empty; if missing or displaced from position 1, restores `VPD_VPN_ONLY` and inserts/restores the position-1 jump(s) via `iptables-restore --noflush` (skipping cleanly on busy xtables lock).
   - **Hooks:**
     - `router/opt/vpn-director/hooks/firewall-start` (Merlin): runs `"$VPD_RESTORE" filter` **before** `"$VPD_RESTORE" mangle` (closing `filter` first).
     - `router/opt/etc/ndm/netfilter.d/50-vpn-director.sh` (KeeneticOS): already passes `filter` to `"$VPD_RESTORE" "$table"`.

3. **Minute check (`cmd_ensure_routes` & `_routes_cron_wanted`):**
   - `_routes_cron_wanted` also returns true while `/tmp/vpn-director/vpn_only.state` exists.
   - `cmd_ensure_routes` checks `vpn_only` **before** returning on `VPD_STOPPED_FILE`:
     - If `/tmp/vpn-director/vpn_only.state` exists:
       1. Checks Layer 1 without lock/config/jq: `FORWARD` rule 1 is `-j VPD_VPN_ONLY`, `OUTPUT` rule 1 is `-j VPD_VPN_ONLY`, chain exists & non-empty. If broken, first tries `fwsnap-restore.sh filter`; if still broken, marks `vpnonly_broken=1`.
       2. Checks Layer 2 without lock/config/jq: every recorded CIDR in `vpn_only.state` (when `layer2_active=1`) is present in `ip -4 route show table main proto 199`. If any is missing, marks `vpnonly_broken=1`.
       3. If `vpnonly_broken=1`: acquires lock, re-checks, and runs `COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply` (which does NOT clear `VPD_STOPPED_FILE` and is exempt from `--unless-stopped`!).
     - Then, only if `VPD_STOPPED_FILE` does NOT exist, proceeds to existing fuse and tunnel route checks.

4. **CLI ordering & component rules (`vpn-director.sh`):**
   - `_load_modules` verifies `[[ -f "$SCRIPT_DIR/lib/vpnonly.sh" ]]` (matching `guard.sh` and `fwsnap.sh`).
   - **`apply vpn-only` and `restart vpn-only`:**
     - Exempt from `_skip_when_stopped`, `_ipset_boot_wait` (no 60s boot sleep), and `COMPONENT=all` escalation (`guard_fuse_blown` / `guard_layout_moved` / `guard_direct_mark_moved`).
     - Leaves `VPD_STOPPED_FILE` untouched.
     - Runs `vpnonly_apply`, `fwsnap_save_filter`, `_routes_cron_sync`.
     - Propagates `rc 1` on runtime Layer 1 error so Web UI (`500 {"saved": true}`) and Telegram `/vpnonly` report failure honestly.
   - **Full `apply` (`""|all`), `restart`, and `update`:**
     - Run `vpnonly_apply` + `fwsnap_save_filter` + `_routes_cron_sync` **before** `_ipset_boot_wait` and **before** country `_ensure_ipsets` / `IPSET_MISSING` abort (zero network needed since static!), so neither boot wait nor broken country lists ever delay or prevent direct-WAN blocking.
     - Runtime `vpnonly_apply` error inside full `apply`/`update`/`restart` logs `ERROR`, still syncs Layer 2, and **soft-fails** (does not abort Xray, Tunnel Director, `fwsnap_save`, or `S99vpn-director start`'s `cron install`).
   - **`apply tunnel` / `restart tunnel`:**
     - When `/tmp/vpn-director/vpn_only.state` or enabled `vpn_only.services` exists, calls `vpnonly_apply` (soft-fail) after `tunnel_apply` so changes to `tunnel_director.interfaces` immediately update `-o <iface> -j RETURN` rules.
   - **`status [tunnel|xray|ipset|vpn-only]` and `status vpn-only --json`:**
     - Full `status`: compact 1–2 lines (so Telegram `/status` tail stays uncluttered), e.g.:
       ```
       === VPN-Only Direct Block ===
       Active: anthropic (3 prefixes; filter: ok, routes: 3)
       ```
       plus a one-line `WARN: router IPv6 is enabled (IPv6 traffic is not blocked)` when `platform_ipv6_enabled=1`.
     - `status vpn-only`: detailed breakdown (services, CIDRs, `filter` chain/jumps, `proto 199` routes, IPv6 state, last error if any).
     - `status vpn-only --json`: single-line JSON document (matching `cmd_platform` convention: callers decode last non-empty line) reporting **actual live kernel state**:
       ```json
       {"active":true,"services":["anthropic"],"prefixes":["153.61.0.0/16","160.79.104.0/21","216.73.216.0/22"],"layer1_ok":true,"layer2_active":true,"layer2_routes":3,"ipv6_enabled":false,"last_error":""}
       ```

### 5.6 Daily Drift Monitor in `vpn-director-watchd` (Read-Only -> Telegram Alert)

Lives in Go (`server/internal/vpnonlydrift/` + goroutine in `server/cmd/watchd/runtime.go` + `Store.ObserveVPNOnlyDrift` in `server/internal/notifications/`), disabled in `--dev` mode:

- **When it runs:** Once every 24 hours (with an initial check after a short startup delay, e.g. 2 minutes, if no check ran recently) **only while at least one known `vpn_only` service is enabled** in `vpn-director.json`. Never acquires the `vpn-director` shell lock.
- **What it queries (read-only, 15s timeout per source, 1 MiB body limit, SSRF-safe client with WAN-first and Xray SOCKS / Tunnel Director fallback like `subfetch`):**
  1. **ARIN RDAP:** `https://rdap.arin.net/registry/entity/AP-2440` — extracts IPv4 prefixes from `.networks[]` where `ipVersion == "v4"` (via `cidr0_cidrs`, falling back to `startAddress`/`endAddress` range conversion).
  2. **RIPEstat:** `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS399358` — extracts IPv4 prefixes from `.data.prefixes[].prefix`.
- **Containment check (`net/netip`):**
  - Parses each returned IPv4 prefix, ignores malformed entries, bogons/private ranges, and implausibly broad prefixes (`< /12`).
  - A prefix `p` is **covered** if any static CIDR `s` of the service satisfies `s.Contains(p.Addr()) && s.Bits() <= p.Bits()`.
  - Collects sorted, deduplicated **uncovered** prefixes (capped at 16 for message size).
- **Notifications (`notifications.Store.ObserveVPNOnlyDrift`):**
  - Persists last alerted drift fingerprint per service in `<data_dir>/watchd-notifications.json` (durable across restarts, exact twin of `ObserveCountryLists`).
  - When uncovered prefixes appear (or change to a new set): publishes ONE durable Telegram notification:
    `VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: <cidrs>. Update VPN Director when a new release adds them.`
  - When a later release covers all prefixes (uncovered becomes empty after an alerted drift): clears drift state and publishes:
    `VPN-only (Anthropic): prefix list is up to date again.`
  - When all external queries fail: logs `WARN`, keeps prior drift state unchanged (no false clear, no alert spam).
  - **Never mutates `vpn-director.json`, ipsets, firewall rules, or routes.**

### 5.7 Go Backend (`server/`), Web UI (`web/`), and Telegram Bot

#### `server/internal/vpnconfig/`
- Add `VPNOnly *VPNOnlyConfig` (`json:"vpn_only,omitempty"`) to `VPNDirectorConfig`, where `VPNOnlyConfig` has `Services []string` (`json:"services"`).
- `vpnonly.go`:
  - `VPNOnlyServiceSpec` (`ID`, `Name`, `Description`, `ASN`, `ARINOrg`, `CIDRs`) and `KnownVPNOnlyServices()`.
  - `IsKnownVPNOnlyService(id)`, `VPNOnlyEnabled(cfg, id)`, `SetVPNOnlyService(cfg, id, enabled)` (always keeps `cfg.VPNOnly = &VPNOnlyConfig{Services: []string{}}` when disabling the last service so `"services": []` is written explicitly — never `nil`!).
  - `VPNOnlyRuntimeStatus` struct decoding `vpn-director.sh status vpn-only --json`.

#### `server/internal/service/`
- Extend `VPNDirector` interface with:
  - `ApplyVPNOnly() error` (`vpn-director.sh --wait apply vpn-only`, `ApplyTimeout`).
  - `VPNOnlyStatus() (vpnconfig.VPNOnlyRuntimeStatus, error)` (`vpn-director.sh status vpn-only --json`, `StatusTimeout`, parsing last non-empty line like `Platform()`).
- Update `devmode/executor.go` to answer `status vpn-only --json` with a clean mock JSON response.

#### Web API (`server/internal/webapi/`)
- Extract `updateAndApplyWith(deps, applyFn, mutate)` in `webapi/apply.go` so `updateAndApply` delegates to it and `POST /api/vpn-only` passes `deps.VPN.ApplyVPNOnly`.
- `GET /api/vpn-only`:
  - Loads config + calls `deps.VPN.VPNOnlyStatus()` (if shell status fails, sets `runtime_error` / `runtime_known: false` instead of falsely claiming healthy enforcement).
  - Returns catalog entries with both `configured` (from `vpn-director.json`) and live runtime enforcement status (`active`, `layer1_ok`, `layer2_active`, `layer2_routes`, `ipv6_enabled`, `prefixes`, `last_error`).
- `POST /api/vpn-only`:
  - Body: `{"service": "anthropic", "enabled": true|false}`.
  - Validates `service` against catalog (`400` on unknown/empty).
  - Holds `OpMutex` (`lockLongOp` with `applyDeadline`), mutates via `SetVPNOnlyService`, applies via `ApplyVPNOnly()`, answers with `writeSaveApplyResult` (`200 {"ok": true}`, `500 {"error": ..., "saved": true}` on apply error, `503` on lock busy).

#### Web UI (`web/src/components/SettingsTab.vue`)
- Add **"VPN-Only Services (Block Direct WAN)"** card above Version/Configuration:
  ```
  ┌────────────────────────────────────────────────────────────────┐
  │ VPN-Only Services (Block Direct WAN)                           │
  │                                                                │
  │  Anthropic (AS399358)                      [ Active ] [Toggle] │
  │  Filter: ok · Main routes: 3 · IPv4 only                       │
  │  153.61.0.0/16, 160.79.104.0/21, 216.73.216.0/22               │
  │  ⚠ Router IPv6 is enabled and is not blocked                   │
  │  ℹ Existing direct connections persist until apps reconnect    │
  └────────────────────────────────────────────────────────────────┘
  ```
- Displays real enforcement state badge (`Active` / `Degraded` / `Off` / `Config only — apply failed`), shows the IPv6 warning banner whenever `ipv6_enabled` is true, and displays a concise note after enabling that existing direct flows persist until applications reconnect.

#### Telegram Bot (`server/internal/handler/`, `server/internal/bot/`)
- New command **`/vpnonly`** (`VPNOnlyHandler`, registered in `RegisterCommands()` as `"Block direct WAN to VPN-only services"`, added to `/start` help in `misc.go`, routed in `router.go` clearing active stateful prompts in `wizard`/`clients`/`exclude`/`subs`).
- `/vpnonly` (no args): queries config + `VPNOnlyStatus()` and displays real enforcement status per service (`✅ Active` / `⚠️ Degraded` / `⬜ Off`), IPv6 warning if enabled, active prefix count, and explicit-target inline buttons (`vpnonly:set:<id>:on` / `vpnonly:set:<id>:off` — idempotent on double-tap).
- `/vpnonly <service> on|off`: direct shortcut.
- On toggle: updates config under lock (`SetVPNOnlyService`), calls `deps.VPN.ApplyVPNOnly()`, refreshes live status, and updates the message (including the reconnect hint on enable, or clear save/apply error).
- `/stop` (`handler/status.go`): when `vpn_only` has enabled services, appends a line noting that the VPN-only direct-WAN block remains active and can be turned off via `/vpnonly`.

---

## 6. Left Open (Known Limitations)

Documented explicitly here and in `.claude/rules/` / `README`:

1. **IPv6:** Not routed or blocked by VPN Director. On routers with IPv6 enabled (`platform_ipv6_enabled=1`), hosts with AAAA records (such as `claude.ai` → `2607:6bc0::10`) can still connect over ISP IPv6. VPN Director surfaces a persistent warning in `status`, Web UI, and `/vpnonly` whenever router IPv6 is enabled.
2. **Pre-Entware reboot window:** Between WAN coming up after a router reboot and Entware (`/opt`) mounting + `S99vpn-director start` running, neither `filter` rules nor `proto 199` routes exist yet.
3. **Firewall-rebuild window outside `table main`:** On Keenetic LTE backup (`table 4096`), Keenetic user connection policies (`table 4097`), and Merlin Dual-WAN tables, packets bypass `table main` (Layer 2), leaving the brief milliseconds-to-second window during firmware firewall rebuilds before `fwsnap-restore.sh filter` restores Layer 1. On Asuswrt-Merlin, `iptables 1.4.15` has no xtables lock, so concurrent firmware writes to `filter` during `firewall-start` are mitigated by the queued `apply` and minute check.
4. **Already-established direct connections at enable time:** Long-lived TCP/HTTP2 connections already bound to hardware/software fast path (`fcache` on Merlin, `fastnat` on Keenetic) before enabling `vpn_only` can continue until they close or conntrack expires. Web UI and `/vpnonly` advise reconnecting apps after enabling.
5. **Domains outside Anthropic's IP ranges:** Static asset / updater hosts on shared clouds (`a-cdn.anthropic.com`, `downloads.claude.ai` on GCP) and Bedrock/Vertex endpoints are outside `153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22`.
6. **Disable micro-race:** A firmware firewall rebuild whose `fwsnap-restore.sh filter` reads `filter.rules` in the instant before `vpnonly_stop` removes it can briefly restore `VPD_VPN_ONLY`; running `apply` or `stop vpn-only` again removes it cleanly.
7. **Uninstall / downgrade:** `README.md` and `README.ru.md` must instruct running `vpn-director.sh stop vpn-only` before downgrading or uninstalling so `proto 199` routes and `VPD_VPN_ONLY` do not outlive removal.

---

## 7. Testing Strategy

- **Router Bats tests (`router/test/`):**
  - Static catalog loading (`vpnonly-services.json`), unknown service `WARN` & ignore, `route_max` validation fallback (never aborting Xray/TD).
  - Explicit-disable-only behavior (missing `vpn_only` key with active `vpn_only.state` preserves live block + `WARN`; explicit `{"services": []}` tears down cleanly).
  - Layer 1 & Layer 2 on both `VPD_PLATFORM=merlin` and `VPD_PLATFORM=keenetic`: atomic ipset swap, atomic `filter FORWARD`/`OUTPUT` pos 1 swap, wildcard `-o` patterns (`wgc+`/`tun1+` vs `ovpn_br+`/`nwg+`) + `tunnel_director.interfaces`, `REJECT` → `DROP` fallback, IPv6 warning.
  - Layer 2 safety guards: skips Layer 2 when `main` default route is a VPN interface; skips prefix with foreign static route (no `replace` clobber); prunes stale `proto 199` routes; respects `route_max: 0`; Merlin `ovpncN`/`wgcN` `proto 199` cleanup.
  - Config-independent `stop vpn-only` (works with missing/corrupt `vpn-director.json`).
  - Persistence across full `stop`, `S99 stop` (`cron remove`), `fwsnap-restore.sh filter` (with `VPD_STOPPED_FILE` set, verifying pos 1 check and `trusted` check), and `cmd_ensure_routes` (both Layer 1 and Layer 2 self-healing with `VPD_STOPPED_FILE` set, not blocked by `UNLESS_STOPPED`).
  - `apply vpn-only` skips `_ipset_boot_wait` and does not escalate to `COMPONENT=all`; full `apply`/`update` runs `vpnonly_apply` before boot wait and before country ipsets, soft-failing runtime Layer 1 errors.
  - `status`, `status vpn-only`, and `status vpn-only --json` outputs.
  - `configure.sh` preserves `vpn_only`.
- **Go unit tests (`server/`):**
  - `vpnconfig`: catalog parity with `router/opt/vpn-director/lib/vpnonly-services.json`, JSON round-trip, `SetVPNOnlyService` explicit `{"services": []}` (never omitting once disabled), old-struct round-trip compatibility note.
  - `vpnonlydrift`: ARIN RDAP (`cidr0_cidrs` + start/end fallback) and RIPEstat parsers, `net/netip` supernet containment, bogon/`< /12` filtering, source failure preservation.
  - `notifications`: `ObserveVPNOnlyDrift` state transitions, deduplication, persistence across reload, clear message.
  - `watchd`: drift runner only active when services enabled, disabled in `--dev`.
  - `service`: `ApplyVPNOnly` and `VPNOnlyStatus` invocations + `devmode` mocks.
  - `webapi`: `GET /api/vpn-only` (live status + fallback on shell error), `POST /api/vpn-only` (200, 400 invalid service, 500 `saved: true`, 503 busy), `updateAndApplyWith`.
  - `handler` & `bot`: `/vpnonly` command, `on`/`off` args, `vpnonly:set:...` callbacks, idempotent double-tap, `/stop` notice, `/start` help, `RegisterCommands`.
- **Web UI build verification:** `make build-webui`.

---

## 8. What's Left to the Builder

- Exact `/tmp/vpn-director/vpn_only.state` line/key format (simple `KEY=VALUE` or JSON — must be readable by `cmd_ensure_routes` without `jq`).
- Exact helper factoring for `_vpnonly_swap_chain` (either inside `lib/vpnonly.sh` or generalized in `lib/firewall.sh`).
- Exact CSS/markup of the `VPN-Only Services` card in `SettingsTab.vue` matching existing `.card`, `.kv`, `.badge`, `.btn` classes in `web/src/style.css`.
- Exact ARIN RDAP `startAddress`/`endAddress` to CIDR fallback helper in `server/internal/vpnonlydrift/`.
- Updating `CLAUDE.md`, `README.md`, `README.ru.md`, and `.claude/rules/` (`packet-flow.md`, `webui.md`, `telegram-bot.md`, `watchd.md`) to document the new module, API, bot command, drift monitor, and downgrade/uninstall note.
