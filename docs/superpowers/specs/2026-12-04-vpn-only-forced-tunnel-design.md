# VPN-Only Services: Forced Tunnel Routing — Design Document

**Date:** 2026-12-04
**Branch:** `feat/vpn-only-forced-tunnel` (based on `v0.27.0` / `dc5c199`)
**Status:** Ready for user approval (builder check addressed)

---

## 1. Intent and Why

In `v0.27.0`, VPN-Only Services (`lib/vpnonly.sh`) added an opt-in direct-WAN IPv4 block for cataloged services (shipping with Anthropic / `AS399358`). That prevents traffic from leaking through the ISP WAN, while leaving actual routing to each client's own rule (Xray, a Tunnel Director tunnel, or blocked if direct/paused).

That is not enough when a user wants a sensitive service (such as Anthropic) to **always egress through one specific VPN tunnel** — for example, a dedicated OpenVPN/WireGuard tunnel with a stable, clean IP — regardless of how each LAN device is configured:
- Devices on Xray (whose exit server may rotate or share a datacenter IP) must send Anthropic through the chosen tunnel instead of Xray.
- Devices on another Tunnel Director tunnel must send Anthropic through the chosen tunnel instead of their own tunnel.
- Devices that are paused, on `main`, unlisted on LAN, on a guest network, or the router itself (`OUTPUT`) must also send Anthropic through the chosen tunnel instead of being blocked or leaking to WAN.

At the same time, the existing **"Block direct WAN (any VPN)"** mode must remain available as a separate per-service option so the user can choose per service between:
1. **Off** — no restriction, no forced route.
2. **Block direct WAN (any VPN)** — existing `v0.27.0` behavior.
3. **Force via `<tunnel>`** — strict destination-based routing through a single chosen Tunnel Director tunnel, with fail-closed blocking if that tunnel is unavailable.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Support **three configurable modes per cataloged service**: `off`, `block` (block direct WAN, allow any VPN), and `tunnel` (force strictly through a chosen Tunnel Director tunnel).
- Cover **all IPv4 traffic** to the service's cataloged CIDRs:
  - Xray clients (bypassing Xray TPROXY so traffic exits via the chosen tunnel instead of Xray).
  - Tunnel Director clients on other tunnels (and even if those tunnels have country/IP exclusions covering the service).
  - Unlisted, paused, and `main` LAN clients, including secondary/guest LAN bridges (e.g. `br2` on Merlin).
  - Router-originated traffic (`OUTPUT`).
- Allow selecting **any Tunnel Director tunnel** (`platform_tunnels` excluding `main` — OpenVPN, WireGuard, and `tunnel_director.interfaces` such as AmneziaWG `awg1`), **even if that tunnel currently has zero regular clients** assigned in `tunnel_director.tunnels`.
- Maintain **strict fail-closed semantics**: if the chosen tunnel is down, unlisted, switched out of Merlin's VPN Director policy mode, or lacks a route, traffic to the service is **refused** — never falling back to WAN, Xray, or any other VPN tunnel.
- Follow **Option A on `vpn-director.sh stop`**: full `stop` tears down forced-tunnel routing (along with Tunnel Director and Xray), while keeping the direct-WAN block (`filter VPD_VPN_ONLY` + Layer 2 `prohibit proto 199`) active so zero traffic leaks to WAN while stopped.
- Manage all three modes from **Web UI (`Settings` tab)**, **Telegram bot (`/vpnonly`)**, and **CLI (`vpn-director.sh`)**, reporting live kernel state (active, stopped, tunnel down, degraded).
- Keep full backward compatibility with `v0.27.0` configs, APIs, Telegram callback buttons, and downgrade fail-safety.

### Non-Goals
- **Xray as a forced target** (explicitly excluded by the user for simplicity; only Tunnel Director tunnels are valid forced targets).
- **IPv6 routing or blocking** (VPN Director remains IPv4-only; existing IPv6 warning stays).
- **DNS-based / SNI-based domain routing** (continues to operate strictly on static IPv4 CIDRs from `lib/vpnonly-services.json`, zero network calls during apply/hooks).
- **Automatic failover between tunnels** for a forced-tunnel service (strict means strict: if the chosen tunnel goes down, block until it comes back).
- **Closing pre-existing direct connections** already bound to hardware/software fast path before enabling the setting (keep reconnect hint in UI/bot).

### Anti-Goals (Failure Modes to Prevent)
- **Silent downgrade to "any VPN" or WAN** on misconfiguration, tunnel down, `stop`, firewall rebuild, WAN `ip rule flush`, or older daemon config save.
- **Leaking through Xray** when a client is in `xray.clients` and the service is forced to a tunnel (including after `stop tunnel`).
- **Disrupting unrelated traffic** (hardware/software offload for non-VPN-only traffic, existing `XRAY_TPROXY` / `TUN_DIR` PREROUTING order, or other tunnels' clients).
- **Accidental start of a stopped VPN Director** when editing a VPN-only setting while `VPD_STOPPED_FILE` exists.

---

## 3. Platform & Architectural Constraints

- **Asuswrt-Merlin (`RT-AX86U`, Linux 4.1.52, `iptables v1.4.15`):**
  - OpenVPN clients (`ovpnc1`–`ovpnc5`) are routable by Tunnel Director **only** when `"Redirect Internet traffic through tunnel"` is set to `"VPN Director (policy rules)"` (`vpn_clientN_rgw = 2`). Clients in `"No"` or `"Yes (all)"` are excluded from `platform_tunnels` and refused by `platform_tunnel_route_ensure`.
  - WAN events run `ip rule flush`, deleting every rule above `pref 0` (leaving `pref 0` local + fuse pairs).
  - Firewall starts run `iptables -t mangle -F` and `iptables -t filter -F`. `iptables v1.4.15` has no xtables lock.
  - `iproute2` / Entware `ip-full` 4.4 rejects `ip rule show pref N` and appends a trailing space; always read `ip rule show` whole without piping into `grep -q` under `pipefail`.
- **KeeneticOS (NDM 5.x):**
  - Established forwarded flows enter `fastnat`/`fastroute` before `mangle`, routing strictly by `ip rule` (`src`, `dst`, `iif`), never by `fwmark`.
  - NDM deletes custom `mangle` chains on interface/DHCP rebuilds; `ip rule`s survive NDM rebuilds.
  - RCI (`http://localhost:79/rci/...`) can be temporarily silent, causing `platform_tunnels` to print only `main` while `WireguardN` can still route via its convention table `2000+idx`.
  - `jq` on Entware/Keenetic lacks regex builtins (`test`, `match`, `sub`).
  - BusyBox `tr` corrupts characters on POSIX classes (`[:upper:]`/`[:lower:]`); always use explicit ASCII ranges `A-Z` / `a-z`.
- **Explicit-disable-only contract:** An older daemon that writes `vpn-director.json` without `.vpn_only` must never disarm active VPN-only protection or downgrade forced-tunnel enforcement.

---

## 4. Approaches Considered

### Approach 1 (Picked): Destination `ip rule` (`to <cidr>`) + Tunnel Director Slot Reuse + Dedicated `VPD_VPN_ONLY_FORCED` Xray Bypass + Strict `filter VPD_VPN_ONLY`

- **Mechanism:**
  - Tunnels referenced by `vpn_only.routes` are included in Tunnel Director's slot allocator (`TUN_DIR_TABLES`, table `2000+idx`, route via `vpd_tunnel_route_ensure`, NAT/MSS for interface tunnels, `ensure-routes` and firmware hook recovery), even when they have zero regular clients.
  - Forced routing is performed by `ip rule`s placed immediately ahead of Tunnel Director's fwmark lookup range (`pref_base - 2` and `pref_base - 1`, default `16382`/`16383`, swapped make-before-break):
    ```
    16382: from all to <cidr> lookup <table_T>
    16382: from all to <cidr> prohibit
    ```
  - Forced-tunnel CIDRs are kept in a dedicated fixed ipset `VPD_VPN_ONLY_FORCED` (`hash:net family inet`) owned by `lib/vpnonly.sh` and matched by a fixed rule in `XRAY_TPROXY` (`-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN`) right beside `TPROXY_BYPASS`. `XRAY_TPROXY` returns matching packets with direct mark `0x200` and no `0x100` TPROXY mark, after which `pref 16382` routes them into `<table_T>` ahead of `TUN_DIR` (`16384`), the direct rule (`16894`), and guards (`16895–16898`). Updating or flushing `VPD_VPN_ONLY_FORCED` requires zero `resolve_ip` DNS calls, zero `TPROXY_BYPASS` rebuilds, and zero `config.sh` dependency during `stop vpn-only`.
  - `filter VPD_VPN_ONLY` enforces strict per-CIDR egress (`-d <cidr> -o <target_iface> -j RETURN` followed by `-d <cidr> -j REJECT --reject-with icmp-admin-prohibited`) behind its existing O(1) `! --match-set VPD_VPN_ONLY dst -j RETURN` fast path.
  - Layer 2 `prohibit proto 199` in `table main` remains installed as defense-in-depth during `stop` and Merlin WAN `ip rule flush`.
- **Trade-offs:**
  - **Pros:** Leaves `mangle PREROUTING` chain order (`XRAY_TPROXY` / `TUN_DIR`) and `fwsnap` untouched; survives firmware firewall rebuilds without breaking live flows; natively covers all LAN bridges (including guest Wi-Fi), router `OUTPUT`, and Keenetic fast path without disabling acceleration for other devices; cleanly honors Option A on `stop` because `tunnel_stop` tears down `16382` + tables while `VPD_VPN_ONLY` + `proto 199` survive.
  - **Cons:** Uses 2 `ip rule` entries per forced CIDR (6 rules for Anthropic — negligible, though capped for very large hypothetical prefix lists).

### Approach 2 (Not Picked): Dedicated `mangle PREROUTING` + `OUTPUT` Chain with `ipset` + Tunnel Director `fwmark`

- **Mechanism:** Insert a new chain at position 1 of `mangle PREROUTING` (ahead of `XRAY_TPROXY` and `TUN_DIR`) and `mangle OUTPUT` that matches service `ipset`s, applies `PPE` on Keenetic, and stamps the chosen tunnel's TD fwmark so existing `16384+idx` / `16639+idx` rules route it.
- **Trade-offs:**
  - **Pros:** O(1) scaling to hundreds/thousands of CIDRs without adding `ip rule`s.
  - **Cons:** Wiped on every firmware firewall rebuild (`iptables -t mangle -F` / NDM rebuild), breaking live forced-tunnel connections during the restore window (clients on other tunnels hit their own TD guard and get rejected by strict `filter`); touches fragile `PREROUTING` position math in `tproxy.sh`, `tunnel.sh`, `fwsnap.sh`, and `fwsnap-restore.sh`; adds a new `mangle OUTPUT` hook and complicates guest-bridge interface matching.

**Decision:** The user selected **Approach 1** for its reliability across firewall rebuilds, simplicity, and native coverage of all LAN bridges, `OUTPUT`, and Keenetic fast path.

---

## 5. Detailed Design

### 5.1 Configuration Format (`vpn-director.json`)

Extend `.vpn_only` with a `routes` map:

```json
{
  "vpn_only": {
    "services": ["anthropic"],
    "routes": {
      "anthropic": "ovpnc1"
    }
  }
}
```

- **Semantics:**
  - `services` (`string[]`): all enabled service IDs (both `block` and `tunnel` modes). Always contains every key present in `routes` when written by Go/Web UI/bot.
  - `routes` (`object`): maps `<service_id> -> <tunnel_id>` for services in forced-tunnel mode. When `v0.28.0+` daemons write `cfg.VPNOnly` (non-nil), they **always write `"routes": {}`** even when empty (not `omitempty`!) so the shell can distinguish an explicit `tunnel -> block` change (`{"services":["anthropic"],"routes":{}}`) from a `v0.27.0` daemon (e.g. `watchd` during a partial upgrade) whose `VPNOnlyConfig` struct lacks `Routes` and saves `{"services":["anthropic"]}` without `"routes"`. When `cfg.VPNOnly == nil` (never configured), `"vpn_only"` is omitted as before.
- **Backward compatibility & mixed-version protection:**
  - **Downgrade to `v0.27.0`:** a `v0.27.0` router ignores unknown key `routes` and reads `services: ["anthropic"]`, keeping direct-WAN block active rather than disarming protection.
  - **Pre-`v0.27.0` daemon omitting `.vpn_only`:** preserved verbatim — missing `.vpn_only` never disarms active enforcement.
  - **`v0.27.0` daemon stripping `.vpn_only.routes`:** `lib/config.sh` exports two separate presence flags:
    - `VPN_ONLY_CONFIG_PRESENT`: `"1"` iff `.vpn_only` is an object and `.vpn_only.services` is an array.
    - `VPN_ONLY_ROUTES_PRESENT`: `"1"` iff `.vpn_only` is an object and `.vpn_only.routes` is an object (including `{}`).
    - `VPN_ONLY_ROUTES`: space-separated `<service>=<tunnel>` tokens (service ID ASCII-lowercased and sanitized; tunnel ID case-preserved and sanitized, preserving empty values as `<svc>=` so empty hand-edits remain visible!).
  - **Exact recovery/disable matrix in `vpnonly_apply`:**
    1. `VPN_ONLY_CONFIG_PRESENT != 1` and `VPN_ONLY_ROUTES_PRESENT != 1`: `.vpn_only` missing/malformed -> if `vpnonly_active`, log `WARN` and recover `SERVICES`, `ROUTES`, `ROUTE_MAX` from `vpn_only.state` (never disarm; return `1` if unrecoverable).
    2. `VPN_ONLY_CONFIG_PRESENT != 1` and `VPN_ONLY_ROUTES_PRESENT == 1`: hand-edited `routes`-only object without `services` -> if `VPN_ONLY_ROUTES` resolves at least one valid catalog service, enable and force-route those services; if `VPN_ONLY_ROUTES` resolves **zero** valid services while `vpnonly_active`, do **not** disarm — log `ERROR`, preserve live enforcement, and return `1`.
    3. `VPN_ONLY_CONFIG_PRESENT == 1` and `VPN_ONLY_ROUTES_PRESENT != 1`:
       - If `VPN_ONLY_SERVICES` is empty (`{"services":[]}`): explicit disable (compatible with both `v0.27.0` and `v0.28.0`) -> tear down cleanly.
       - If `VPN_ONLY_SERVICES` is non-empty and `vpn_only.state` records active `ROUTES` for any service still listed in `VPN_ONLY_SERVICES`: log `WARN` (likely a `v0.27.0` daemon save that stripped `.vpn_only.routes`) and **preserve those active `ROUTES` from `vpn_only.state`** instead of silently downgrading to `block`!
    4. `VPN_ONLY_CONFIG_PRESENT == 1` and `VPN_ONLY_ROUTES_PRESENT == 1`: authoritative config — apply exact `services` union valid keys of `routes`, and exact `routes` (an empty `routes: {}` explicitly clears forced routes to `block` mode).
- **Hand-edited config resilience:**
  - Service IDs are ASCII-lowercased (`tr 'A-Z' 'a-z'`) and sanitized for whitespace/control chars just like `VPN_ONLY_SERVICES`.
  - Tunnel IDs in `routes` are sanitized for whitespace/control chars (same `explode`/`implode` helper as `TUN_DIR_INTERFACES`).
  - If a service's route target in `routes` is invalid (`""`, `"main"`, `"xray"`, or contains whitespace/control chars): log `ERROR`, **do not downgrade to `block` (any VPN)** — treat the service as an unroutable forced-tunnel (strict fail-closed: `prohibit` in `ip rule`, CIDR still added to `VPD_VPN_ONLY_FORCED` so Xray cannot carry it, and `REJECT`-only in `filter VPD_VPN_ONLY`, recording `LAST_ERROR`).

*(Author call: explicit `"routes": {}` + `VPN_ONLY_ROUTES_PRESENT` closes the mixed-version `v0.27.0` `watchd` route-stripping hole while preserving fail-safe downgrade to `v0.27.0` and explicit `{"services":[]}` disable.)*

---

### 5.2 Forced-Route Prefix Safety Cap

- `advanced.vpn_only.route_max` (default `64`, `0..1024`) continues to control **only** Layer 2 `prohibit proto 199` routes in `table main`. Setting `route_max: 0` disables Layer 2 main-table routes without disabling forced-tunnel routing.
- Forced-tunnel `ip rule`s have an internal safety cap `VPN_ONLY_FORCED_MAX_PREFIXES=128` (256 `ip rule`s max; Anthropic uses 3 prefixes = 6 rules). If total unique prefixes across all forced-routed services ever exceeds this cap, log `ERROR`, skip installing lookup rules for the excess (keeping `prohibit` / Layer 1 strict `REJECT`), and mark the route `degraded`. *(Author call: decouples forced routing from `route_max: 0` while preventing runaway `ip rule` tables on future large catalogs.)*

---

### 5.3 Router Packet Flow & Module Responsibilities

#### 5.3.1 Preference Layout (`lib/guard.sh`)

```
pref 0:          local table; Merlin fuse pairs (from <client> iif br0 goto 1 / prohibit)
pref 1:          from all nop (Merlin fuse anchor)
pref 100-105:    Keenetic NDM policies
pref 200:        fwmark 0x100/0x100 lookup 100              (Xray TPROXY)
pref 10000+N:    Merlin firmware OpenVPN (non-policy mode)
pref 16382/16383: from all to <cidr> lookup <table>         (NEW: forced service routes, 2-pref swap)
                  from all to <cidr> prohibit               (NEW: fail-closed when tunnel down/unlisted)
pref 16384-16638: fwmark <slot> lookup <2000+idx>           (Tunnel Director lookup)
pref 16639-16893: fwmark <slot> prohibit                    (Tunnel Director block)
pref 16894:       fwmark 0x200/0x200 lookup main            (Direct rule)
pref 16895-16896: Tunnel Director per-client guards
pref 16897-16898: Xray per-client guards
pref 32766:       from all lookup main                      (contains Layer 2 prohibit proto 199)
```

Changes in `lib/guard.sh`:
- Add `guard_svcroute_prefs()`: prints `$((TUN_DIR_PREF_BASE - 2)) $((TUN_DIR_PREF_BASE - 1))` (default `16382 16383`).
- Extend `_guard_is`: add shape `svcroute`:
  ```bash
  ^from all to [^ ]+ (lookup [^ ]+|prohibit)$
  ```
  Disjoint from `direct`, `guard`, `fuse`, TD fwmark rules, and kernel built-ins (`local`/`main`/`default` carry no `to`).
- Extend `guard_layout_check`:
  - When forced routes are configured (`[[ -n ${VPN_ONLY_ROUTES:-} ]]`), additionally verify:
    - `TUN_DIR_PREF_BASE - 2 > GUARD_ANCHOR_PREF` (i.e. `pref_base >= 4`), and
    - `XRAY_RULE_PREF` (if set) is neither `pref_base - 2` nor `pref_base - 1`.
  - Refuse with `ERROR` and rc `1` before touching any rules if violated. (When no forced routes are configured, existing `pref_base`/`rule_pref` bounds stay untouched.)
- Add `guard_sync_svcroute <lines>` and `guard_clear_svcroute`:
  - Uses the exact same make-before-break 2-pref swap algorithm as `guard_sync`:
    - Writes the full ordered rule list to the alternate pref (`p0` or `p1`) while the live pref keeps routing, then clears the other pref and any former prefs recorded in `$GUARD_STATE_DIR/svcroute`.
    - Deduplicates lines after `_guard_norm` (preserving first occurrence order).
    - Records held rules under `guard_held_add svcroute <pref> <line>` (resetting `svcroute` at entry).
    - On partial `ip rule add` failure: logs `ERROR`, keeps the previous pref's rules intact (not dropping protection), returns rc `1`.
  - `guard_clear_svcroute`: deletes all `svcroute` rules at current `p0`/`p1` and recorded former prefs in `$GUARD_STATE_DIR/svcroute`, drops the record file and fuse record `svcroute`. Does **not** require `config.sh` (uses `TUN_DIR_PREF_BASE` default `16384` + recorded prefs in `$GUARD_STATE_DIR/svcroute`), so config-independent `stop vpn-only` can safely call it!
- **Merlin Fuse integration (`_GUARD_FUSE_PARTS`):**
  - Add `svcroute` to `_GUARD_FUSE_PARTS`:
    `"direct tunnel.slots tunnel.guards xray.rule xray.guards svcroute pairs"`
  - `guard_fuse_commit` checks `svcroute` among `held` rules before committing `pref 1` anchor.
  - `guard_fuse_settle tunnel` includes `svcroute` in its checked/recorded parts.
  - `guard_fuse_clear` (full stop or `tunnel` owner stop) drops fuse record `svcroute`.
  - Note: `svcroute` rules do **not** add `pref 0` fuse pairs (there is no per-client `from <ip> iif br0` selector; during a Merlin WAN flush, Layer 2 `prohibit proto 199` + Layer 1 `filter VPD_VPN_ONLY` protect unlisted/paused clients, while existing `pref 0` pairs protect Xray/TD clients).

#### 5.3.2 Tunnel Slot & Route Management (`lib/tunnel.sh`)

- **Shared slot allocation (`_tunnel_collect_applied`):**
  - Helper `_tunnel_vpnonly_tunnels` (from `lib/vpnonly.sh` or shared helper using `VPN_ONLY_ROUTES`) returns unique valid tunnel IDs referenced by forced-routed services (excluding `main`, `xray`, and malformed names).
  - `_tunnel_collect_applied` allocates slots for:
    1. Every tunnel in `TUN_DIR_TUNNELS_JSON` with active clients (preserving existing JSON order and behavior), plus
    2. Any tunnel from `_tunnel_vpnonly_tunnels` not already allocated in (1) (a "route-only" slot).
  - If a forced-route tunnel is not in `vpd_tunnels`:
    - It **still gets a slot** (with `skipped_unknown=1` so `TUN_DIR_HASH` is not recorded and the next apply retries, matching client-carrying tunnels!).
    - On KeeneticOS while RCI is silent, `WireguardN` still gets its table `2000+idx` and route ensured.
    - On Merlin for `ovpncN` outside VPN Director mode, `platform_tunnel_route_ensure` refuses the route and logs the mode warning.
  - If `tunnel_director.tunnels.<T>.gateway` is configured even with `clients: []`, `_tunnel_gateway "$T"` reads it automatically for `vpd_tunnel_route_ensure`.
- **Zero-regular-client routers (`tunnel_apply`):**
  - Replace the early exit `if [[ -z $TUN_DIR_TUNNELS_JSON || $TUN_DIR_TUNNELS_JSON == "{}" ]]` with checking whether **both** regular client-carrying tunnels AND forced-route tunnels are absent.
  - Track `has_client_tunnels` (whether any allocated slot has non-empty `_tunnel_clients_of`):
    - When `has_client_tunnels == 1`: normal `TUN_DIR` chain build/swap + `guard_sync tunnel` + `guard_direct_ensure`.
    - When `has_client_tunnels == 0` (only route-only slots for `vpn_only.routes`): skip building/jumping `TUN_DIR` mangle chain (and clean up any leftover `TUN_DIR` chain/jumps/tunnel guards + `guard_direct_release` if previously present), while still ensuring slots, tables `2000+idx`, default routes, interface NAT/MSS, `TUN_DIR_ROUTES`, `IFTUNNEL_STATE_FILE`, and `svcroute` `ip rule`s!
    - On the up-to-date path (`rebuild == 0`): check `fw_chain_exists mangle "$TUN_DIR_CHAIN"` and `_tunnel_marks_present` only when `has_client_tunnels == 1`. Also check `_tunnel_svcroute_present` (fast check that expected `svcroute` rules are in place) so flushed `svcroute` rules trigger repair on the up-to-date path too!
- **Hash input (`tunnel_apply`):**
  - Append `vpn_only_routes: <resolved service=tunnel list>` to `hash_input` whenever forced routes are configured, so changing/adding/removing any forced route always triggers a clean in-place rebuild.
- **Syncing `svcroute` rules (`_tunnel_svcroute_sync <slots>`):**
  - Runs during `tunnel_apply` on BOTH rebuild path (Step 1.5, right after slots' tables and routes are ensured, BEFORE dropping old slots!) and up-to-date path (right after `_tunnel_ensure_routes`).
  - For each forced-routed service (in catalog order) and each validated CIDR of that service (deduplicated across services, up to `VPN_ONLY_FORCED_MAX_PREFIXES`):
    - Look up target tunnel `<T>` in `<slots>`.
    - If `<T>` is valid, has a slot `idx`, has a routable table `table=$(vpd_tunnel_table "$T" "$idx")`, and is NOT routeless (`! _tunnel_routeless "$T" "$idx"`):
      - Emit:
        ```
        from all to <cidr> lookup <table>
        from all to <cidr> prohibit
        ```
      - Note: even if `<T>` is currently disconnected (empty `table`), `lookup <table>` falls through to `prohibit` immediately, and the moment `<T>` reconnects and its route enters `table`, traffic resumes with zero `ip rule` churn.
    - Otherwise (invalid target like `main`/`xray`, unknown/unlisted routeless tunnel, slot overflow, or Merlin `ovpncN` not in VPN Director mode):
      - Emit ONLY:
        ```
        from all to <cidr> prohibit
        ```
  - Calls `guard_sync_svcroute "$lines"`. Track result in a module-global `TUNNEL_SVCROUTE_OK` (`1` on success or when cleared cleanly; `0` if `guard_sync_svcroute` fails, which also sets `incomplete=1` so `TUN_DIR_HASH` is not recorded and next apply retries).
  - When no forced routes are configured: calls `guard_clear_svcroute` (no-op if none exist).
- **Offline apply guard (`TUN_DIR_OFFLINE_APPLY=1`):**
  - When `tunnel_apply` runs under `TUN_DIR_OFFLINE_APPLY=1` (from `apply vpn-only` Step 3, which makes zero network calls and skips `_ensure_ipsets`), if `_tunnel_emit_client` encounters a valid country code (`_is_valid_country_code "$excl_set"`) whose ipset is not yet loaded in kernel, set `incomplete=1` in addition to the existing `WARN`. That ensures `TUN_DIR_HASH` is not recorded over a temporarily missing country exclusion, so the next full `apply`/`update` rebuilds with the exclusion restored (while leaving typos like `203.0.113.010` and normal `apply` behavior unchanged).
- **Teardown (`tunnel_stop`):**
  - Calls `guard_clear_svcroute` before releasing slots and flushing tables `2000+idx` (honoring Option A: forced routing stops cleanly while `VPD_VPN_ONLY` filter and Layer 2 `prohibit proto 199` remain active!).
- **Status (`tunnel_status`):**
  - Displays a `--- Service Routes (vpn-only) ---` section listing live `svcroute` rules when present.

#### 5.3.3 Dedicated Xray Bypass IPSet (`VPD_VPN_ONLY_FORCED`, `lib/tproxy.sh` & `lib/vpnonly.sh`)

Instead of mixing forced-tunnel CIDRs into `TPROXY_BYPASS` (which collides with `xray.exclude_ips`, requires `resolve_ip` live DNS on rebuild, and cannot be safely cleaned during config-independent `stop vpn-only`), forced-tunnel bypass uses a **dedicated fixed ipset**: `VPN_ONLY_FORCED_IPSET="VPD_VPN_ONLY_FORCED"` (`hash:net family inet`).

- **Ownership & lifecycle:**
  - `lib/vpnonly.sh` owns the **contents** of `VPD_VPN_ONLY_FORCED`:
    - When forced-routed services are active: `vpnonly_apply` populates `VPD_VPN_ONLY_FORCED_NEW` with all forced-routed CIDRs (including CIDRs of unroutable/invalid forced routes so Xray can never carry them!) and atomically swaps via `ipset swap VPD_VPN_ONLY_FORCED_NEW VPD_VPN_ONLY_FORCED` (creating `VPD_VPN_ONLY_FORCED` directly if absent).
    - When no forced routes are active (`block` or `off`), or during `vpnonly_stop` (config-independent, no `jq`/`config.sh`!): `ipset flush VPD_VPN_ONLY_FORCED` clears all entries atomically in one syscall (even while `XRAY_TPROXY` holds a kernel reference to it!), followed by best-effort `ipset destroy VPD_VPN_ONLY_FORCED 2>/dev/null || true` (succeeds when `XRAY_TPROXY` is not loaded).
  - `lib/tproxy.sh` (`_tproxy_build_chain`) ensures `VPD_VPN_ONLY_FORCED` exists without altering its entries (`ipset create -exist "$VPN_ONLY_FORCED_IPSET" hash:net family inet`) and emits **Rule 4b** right after `TPROXY_BYPASS`:
    ```
    -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    ```
    (On failure, sets `narrow_rc=1` and logs a `WARN`, withholding `XRAY_TPROXY_READY` just like `TPROXY_BYPASS`.)
  - `tproxy_stop` removes `XRAY_TPROXY` (releasing its reference) and does **not** flush `VPD_VPN_ONLY_FORCED` (only destroys it if empty and `vpn_only` is inactive).
  - `fwsnap.sh` / `fwsnap-restore.sh mangle`: `VPD_VPN_ONLY_FORCED` is a kernel ipset and survives firmware firewall rebuilds, so the snapshotted `XRAY_TPROXY` rule restores cleanly with zero changes to `fwsnap-restore.sh`.
- **Consequences (all zero-leak and zero-DNS):**
  - When a service is in `block` mode: `VPD_VPN_ONLY_FORCED` does not contain its CIDRs -> Xray clients continue proxying through Xray normally.
  - When a service is in `tunnel` mode: `XRAY_TPROXY` hits Rule 4b, leaves with direct mark `0x200` (no `0x100`), and `ip rule pref 16382` routes it strictly into `<table_T>` (or `prohibit` if down).
  - On `stop tunnel` (while Xray keeps running): `VPD_VPN_ONLY_FORCED` retains the forced CIDRs -> Xray clients still bypass Xray and are blocked by Layer 1/Layer 2 (strict fail-closed — cannot sneak through Xray or leak to WAN).
  - On `stop vpn-only` (even with corrupt/missing `vpn-director.json`): `vpnonly_stop` flushes `VPD_VPN_ONLY_FORCED` -> Xray clients **immediately resume proxying through Xray** with zero WAN leak!
  - On `apply vpn-only`: `vpnonly_apply` updates `VPD_VPN_ONLY_FORCED` directly with **zero DNS calls** and without touching `TPROXY_BYPASS`. (If `XRAY_TPROXY` is already live from a pre-upgrade `v0.27.0` run and lacks Rule 4b, `apply vpn-only` detects `-C "$XRAY_CHAIN" -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN` missing and reports failure / `bypass_ok=false` until a full `apply` or `tproxy_apply` rebuilds `XRAY_TPROXY`.)

#### 5.3.4 Strict Layer 1 Filter & Layer 2 Main Routes (`lib/vpnonly.sh`)

- **IPSet (`VPD_VPN_ONLY`):** Unchanged! Remains a single `hash:net family inet` set containing the deduplicated union of ALL enabled services' CIDRs (both `block` and forced-tunnel modes).
- **Filter chain (`VPD_VPN_ONLY`, pos 1 of `FORWARD` and `OUTPUT`, atomic swap via `VPD_VPN_ONLY_NEW`):**
  ```
  1. -m set ! --match-set VPD_VPN_ONLY dst -j RETURN          # O(1) fast path for all other traffic
  # For each forced-routed CIDR (deduplicated, in catalog order):
  2. -d <cidr> -o <target_iface> -j RETURN                    # ONLY when target tunnel is valid & routable!
  3. -d <cidr> -j REJECT --reject-with icmp-admin-prohibited  # (or DROP fallback) blocks WAN & all other VPNs
  # When at least one block-direct-only service is enabled:
  4. -o <vpn_pattern_or_iface> -j RETURN                      # one rule per _vpnonly_allowed_ifaces
  # Final catch-all:
  5. -j REJECT --reject-with icmp-admin-prohibited            # (or DROP fallback)
  ```
  - **Resolving `<target_iface>` for forced-tunnel services:**
    - Reject `"main"`, `"xray"`, malformed names, and retired interfaces (`vpd_tunnel_retired`) -> empty `<target_iface>` -> emit Rule 3 (`REJECT`) ONLY (no `-o` allow rule).
    - Check `vpd_tunnels`:
      - If tunnel is listed in `vpd_tunnels` and `vpd_tunnel_iface "$tunnel"` returns a valid non-LAN, non-WAN, non-`lo` interface name -> allow `-o <iface>`.
      - If `vpd_tunnels` failed (e.g. Merlin unreadable `rt_tables`) or on Keenetic RCI returned no firmware tunnels (`! platform_tunnels` listed any non-`main`) while `vpd_tunnel_iface` succeeds and `platform_tunnel_unlisted_reason` returns 1 -> keep the interface (matching Tunnel Director's Keenetic RCI-silence tolerance).
      - Otherwise (e.g. Merlin OpenVPN not in VPN Director mode, or unknown tunnel ID) -> empty `<target_iface>` -> emit `REJECT` only!
  - **Zero changes to `fwsnap.sh` and `fwsnap-restore.sh`:** `_fwsnap_filter` already snapshots every rule of `VPD_VPN_ONLY` verbatim and `fwsnap-restore.sh filter` restores it atomically via `iptables-restore --noflush`.
- **Layer 2 (`table main proto 199`):**
  - Unchanged! Installs `prohibit <cidr> proto 199 table main` for ALL enabled services (both modes), preserving all 4 safety guards (`route_max`, VPN-as-default-WAN, no-clobber foreign routes, covering VPN route check).
- **State file (`/tmp/vpn-director/vpn_only.state`):**
  - Add single-line `KEY=VALUE` fields (preserving all existing keys):
    - `ROUTES=` — space-separated `<svc>=<tunnel>` (all configured forced routes, valid or invalid, for explicit-disable-only recovery and `status`).
    - `ROUTE_IFACES=` — space-separated `<svc>=<iface>` (empty value `<svc>=` when unroutable).
    - `FORCED_CIDRS=` — space-separated CIDRs of all forced-routed services (for fast drift checks and `status`).
- **Explicit-disable-only recovery (`vpnonly_apply` when `VPN_ONLY_CONFIG_PRESENT != 1`):**
  - Recover `SERVICES`, `ROUTES`, and `ROUTE_MAX` from `vpn_only.state` so an older daemon save preserves forced-tunnel enforcement identically.
- **Public helper functions in `lib/vpnonly.sh`:**
  - `vpnonly_route_tunnels()` — prints unique valid forced tunnel IDs (one per line) from config (honoring the §5.1 recovery rules from `vpn_only.state` when `VPN_ONLY_CONFIG_PRESENT != 1` or `VPN_ONLY_ROUTES_PRESENT != 1`).
  - `vpnonly_forced_entries()` — prints `<service> <tunnel> <cidr>` lines (in catalog order, deduplicated per CIDR) for `tunnel.sh` (`_tunnel_svcroute_sync`).
  - `vpnonly_forced_cidrs()` — prints unique IPv4 CIDRs of forced-routed services (one per line).
  - `vpnonly_routes_needs_repair()` — fast drift check (no `jq`, no `config.sh`) for `cmd_ensure_routes` when NOT stopped: if `vpn_only.state` has non-empty `FORCED_CIDRS`, checks that every CIDR is present in `VPD_VPN_ONLY_FORCED` AND has a matching `svcroute` rule at the recorded preference in `$GUARD_STATE_DIR/svcroute` (and if `ROUTES` has a valid tunnel in `TUN_DIR_TABLES`, checks `lookup <table>` is listed when routable). Returns `0` (needs repair) on drift, `1` otherwise.
- **`vpnonly_stop`:**
  - Remains config-independent (`_load_vpnonly_minimal` + `guard.sh` for `guard_clear_svcroute` only, no `config.sh`/`jq`).
  - Removes `filter.rules`, `VPD_VPN_ONLY` chain/jumps, Layer 2 `proto 199` routes, `VPD_VPN_ONLY` ipset, flushes (and destroys if unreferenced) `VPD_VPN_ONLY_FORCED`, removes `svcroute` `ip rule`s (`guard_clear_svcroute`), and removes `vpn_only.state`.
- **Live Status (`vpnonly_status` and `vpnonly_status_json`):**
  - `vpnonly_status_json` reads live kernel state (no `config.sh` / no `vpn-director.json`):
    - Checks `VPD_STOPPED_FILE` (`stopped: true|false`).
    - For each `<svc>=<tunnel>` in `vpn_only.state` `ROUTES`:
      - Looks up resolved `<iface>` from `ROUTE_IFACES`.
      - Checks `svcroute` `ip rule`s at `$GUARD_STATE_DIR/svcroute` for all CIDRs of `<svc>` (`rules_ok`).
      - Looks up `<tunnel>` in `TUN_DIR_TABLES` -> table `2000+idx` -> checks `ip -4 route show table <table>` has a `default` route (`route_ok`).
      - Checks Xray bypass (`bypass_ok`): every CIDR of `<svc>` must be in `VPD_VPN_ONLY_FORCED`, AND if `XRAY_TPROXY` (or `${XRAY_CHAIN:-XRAY_TPROXY}`) exists in `mangle`, it must contain `-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN`. (`true` when `VPD_VPN_ONLY_FORCED` holds all CIDRs and either `XRAY_TPROXY` is absent or holds the rule.)
      - Checks `VPD_VPN_ONLY` filter chain has strict `-d <cidr> -o <iface> -j RETURN` + `REJECT`/`DROP` rules (`filter_route_ok`).
      - Computes `state`:
        - `stopped` if `VPD_STOPPED_FILE` exists (and `layer1_ok` is true; otherwise `degraded`).
        - `degraded` if `!layer1_ok` or `iface == ""` or `!rules_ok` or `!bypass_ok` or `!filter_route_ok`.
        - `tunnel_down` if `rules_ok && bypass_ok && filter_route_ok && !route_ok`.
        - `active` if all checks pass.
      - Emits `routes: { "<svc>": { "tunnel", "iface", "state", "rules_ok", "route_ok", "bypass_ok", "error" } }`.
  - Human-readable `vpnonly_status` (both brief and full) shows each service's mode (`any VPN` vs `forced -> ovpnc1 (tun11): active|tunnel_down|stopped|degraded`).

#### 5.3.5 CLI Lifecycle (`vpn-director.sh`)

- **Full `apply` / `update` / `restart`:**
  - `_apply_vpnonly_soft` runs first (zero network calls) -> installs Layer 1 strict filter + `VPD_VPN_ONLY` + `VPD_VPN_ONLY_FORCED` + Layer 2 `prohibit` + state file.
  - `_apply_all_routing` runs `tproxy_apply` (ensures `VPD_VPN_ONLY_FORCED` Rule 4b in `XRAY_TPROXY`) -> `tunnel_apply` (allocates route-only slots, installs tunnel routes, syncs `svcroute` `ip rule`s) -> `_prune_keeping` -> `guard_fuse_commit` (verifies `svcroute` too) -> `fwsnap_save`.
- **`apply vpn-only` / `restart vpn-only` (strictly zero network calls):**
  1. Always runs `vpnonly_apply` (updates Layer 1 `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, Layer 2 `proto 199`, and `vpn_only.state`); if rc 0, runs `fwsnap_save_filter`.
  2. Always runs `_routes_cron_sync`.
  3. If `vpnonly_rc == 0` AND `! -e $VPD_STOPPED_FILE` AND forced routes are either configured/recovered now (`[[ -n $(vpnonly_forced_cidrs) ]]`) OR previously applied (`[[ -f $GUARD_STATE_DIR/svcroute ]]` or `FORCED_CIDRS` was non-empty before this apply):
     - Check layout/fuse escalation (`guard_fuse_blown`, `guard_layout_moved`, `guard_direct_mark_moved`) -> if triggered, log `WARN` and run `TUN_DIR_OFFLINE_APPLY=1 _apply_all_routing` (zero country-list downloads).
     - Otherwise:
       - If `XRAY_TPROXY` exists in `mangle` (`fw_chain_exists mangle "${XRAY_CHAIN:-XRAY_TPROXY}"`) and lacks the `VPD_VPN_ONLY_FORCED` bypass rule (e.g. a router running a pre-upgrade `v0.27.0` `XRAY_TPROXY` chain): log `WARN` and rebuild `XRAY_TPROXY` via `tproxy_apply` (or fail if `XRAY_TPROXY` still lacks Rule 4b afterwards). Under normal `v0.28.0+` operation Rule 4b is already present, so `tproxy.sh` is **not called at all** (zero DNS calls)!
       - Run `TUN_DIR_OFFLINE_APPLY=1 tunnel_apply` (updates slots, tunnel routes, and `svcroute` `ip rule`s make-before-break; `TUN_DIR_OFFLINE_APPLY=1` prevents recording `TUN_DIR_HASH` if a regular tunnel's country ipset is not yet loaded).
       - Run `guard_fuse_settle tunnel`.
       - Run `_routes_cron_sync` and `FWSNAP_SKIP_FILTER=1 fwsnap_save`.
     - **Exit-code contract for `apply vpn-only`:**
       - Return **`1`** if `vpnonly_apply` returned non-zero (Layer 1 or `VPD_VPN_ONLY_FORCED` failure), OR `tunnel_apply` returned non-zero (layout error), OR `TUNNEL_SVCROUTE_OK != 1` (kernel refused `svcroute` `ip rule`), OR forced routes are active while live `XRAY_TPROXY` still lacks the `VPD_VPN_ONLY_FORCED` bypass rule. (Web UI then returns `500 saved: true` and `/vpnonly` reports apply failure alongside live `Degraded` status.)
       - Return **`0`** when the chosen forced tunnel is merely **down/disconnected** (`vpd_tunnel_route_ensure` warned, `svcroute` `lookup` + `prohibit` went in cleanly — operational fail-closed state reported as `route_state: "tunnel_down"`).
     - Notice: if `VPD_STOPPED_FILE` exists, Step 3 is skipped completely (Option A — never starts a stopped VPN Director; only updates Layer 1 + `VPD_VPN_ONLY_FORCED` + Layer 2 direct-WAN block!).
- **`apply tunnel` / `restart tunnel`:**
  - Already runs `tunnel_apply` + `_apply_vpnonly_soft` when `vpnonly_active` or configured; add `[[ -n ${VPN_ONLY_ROUTES:-} ]]` to that trigger condition.
- **`stop` (full stop):**
  - `tunnel_stop` calls `guard_clear_svcroute` and releases all tunnel tables/slots.
  - `VPD_VPN_ONLY` filter + `VPD_VPN_ONLY_FORCED` + `filter.rules` + Layer 2 `prohibit proto 199` + `vpn_only.state` remain active (Option A!).
  - Log message notes direct-WAN block stays active (and forced routing is paused until `apply`/`start`).
- **`stop vpn-only`:**
  - Loads `_load_vpnonly_minimal` + `guard.sh`, calls `vpnonly_stop` (which clears Layer 1, Layer 2, `svcroute` rules, flushes `VPD_VPN_ONLY_FORCED`, removes `filter.rules` and `vpn_only.state`), and `_routes_cron_sync`.
  - Because `VPD_VPN_ONLY_FORCED` is flushed atomically, Xray clients immediately resume proxying through Xray with zero WAN leak — even when `vpn-director.json` is missing or corrupt! (Any route-only Tunnel Director slot's empty table is released on the next `apply` or `stop tunnel`.)
- **`ensure-routes`:**
  - While `VPD_STOPPED_FILE` exists: checks only `vpnonly_needs_repair` (Layer 1 + Layer 2). Never reinstalls `svcroute` rules while stopped!
  - While NOT stopped: checks `vpnonly_needs_repair`, `guard_fuse_check --look`, `vpd_routes_missing`, AND `vpnonly_routes_needs_repair`. If `vpnonly_routes_needs_repair` triggers (e.g. Merlin WAN `ip rule flush` on a 0-client router or Keenetic manual rule deletion), acquires lock, re-checks, and runs `UNLESS_STOPPED=1 COMPONENT=tunnel cmd_apply` (which repairs `svcroute` + tunnel routes + `vpnonly`).

---

### 5.4 Go Backend (`server/internal/`)

#### `server/internal/vpnconfig/vpnonly.go`
- Extend `VPNOnlyConfig`:
  ```go
  type VPNOnlyConfig struct {
      Services []string          `json:"services"`
      Routes   map[string]string `json:"routes"`
  }
  ```
  Note: no `omitempty` on `Routes` — when `cfg.VPNOnly` is non-nil and written by `SetVPNOnlyPolicy`/`SetVPNOnlyService` (initializing `Routes: map[string]string{}` when empty, and normalizing `nil` to `{}` or using a custom `MarshalJSON` / ensuring non-nil empty map on save), JSON explicitly emits `"routes": {}` when empty so `lib/config.sh` can distinguish an explicit `tunnel -> block` switch from a `v0.27.0` daemon stripping `"routes"`. (When a `v0.27.0` config is loaded and re-saved by another unrelated `v0.28.0` writer like `watchd`, if `cfg.VPNOnly.Routes == nil`, `MarshalJSON` omits `"routes"` unless `Routes != nil` so `watchd` never accidentally writes `"routes": {}` over an unmigrated config — only explicit `SetVPNOnlyPolicy`/`SetVPNOnlyService` writes non-nil `map[string]string{}`!)
- Extend `VPNOnlyRuntimeStatus`:
  ```go
  type VPNOnlyRouteRuntimeStatus struct {
      Tunnel   string `json:"tunnel"`
      Iface    string `json:"iface"`
      State    string `json:"state"` // active, stopped, tunnel_down, degraded
      RulesOK  bool   `json:"rules_ok"`
      RouteOK  bool   `json:"route_ok"`
      BypassOK bool   `json:"bypass_ok"`
      Error    string `json:"error"`
  }

  type VPNOnlyRuntimeStatus struct {
      Active       bool                                 `json:"active"`
      Stopped      bool                                 `json:"stopped"`
      Services     []string                             `json:"services"`
      Routes       map[string]VPNOnlyRouteRuntimeStatus `json:"routes,omitempty"`
      Prefixes     []string                             `json:"prefixes"`
      Layer1OK     bool                                 `json:"layer1_ok"`
      Layer2Active bool                                 `json:"layer2_active"`
      Layer2Routes int                                  `json:"layer2_routes"`
      IPv6Enabled  bool                                 `json:"ipv6_enabled"`
      LastError    string                               `json:"last_error"`
  }
  ```
- Policy constants & helpers:
  - `VPNOnlyModeOff = "off"`, `VPNOnlyModeBlock = "block"`, `VPNOnlyModeTunnel = "tunnel"`.
  - `ErrInvalidVPNOnlyMode`, `ErrInvalidVPNOnlyTunnel`.
  - `VPNOnlyPolicy(cfg, id) (mode string, tunnel string)`:
    - Matches keys in `cfg.VPNOnly.Routes` case-insensitively (`asciiLower`).
    - If `id` is present as a key in `Routes` (**even if its value is empty `""` or invalid**, matching shell's fail-closed rule in §5.1!): returns `("tunnel", value)`.
    - Else if `id` is in `Services`: returns `("block", "")`.
    - Else: returns `("off", "")`.
  - `SetVPNOnlyPolicy(cfg, id, mode, tunnel) error`:
    - Validates catalog service ID.
    - `"off"`: removes from `Services` and deletes matching key(s) from `Routes`; keeps `cfg.VPNOnly = &VPNOnlyConfig{Services: []string{}, Routes: map[string]string{}}` (both non-nil!).
    - `"block"`: ensures in `Services`, deletes matching key(s) from `Routes`, keeping `Routes` as a non-nil `map[string]string{}` so JSON writes `"routes": {}` explicitly.
    - `"tunnel"`: validates `tunnel` (non-empty, no whitespace or ASCII control chars `<= 32 || == 127`, not `"xray"`, not `"main"`); ensures in `Services`, sets `Routes[spec.ID] = tunnel`.
  - Keep `SetVPNOnlyService(cfg, id, enabled)` delegating to `SetVPNOnlyPolicy` (`false -> "off"`, `true -> "block"`).

#### `server/internal/webapi/handler_vpnonly.go`
- `GET /api/vpn-only`:
  - `vpnOnlyResponse` adds `stopped: bool`.
  - `vpnOnlyServiceItem` adds:
    - `mode: string` (`"off" | "block" | "tunnel"` — configured)
    - `tunnel: string` (configured tunnel ID, `""` unless `mode == "tunnel"`)
    - `runtime_mode: string` (`"" | "off" | "block" | "tunnel"` — live kernel mode; `""` when `!runtime_known`)
    - `runtime_tunnel: string` (live kernel forced tunnel ID if `runtime_mode == "tunnel"`)
    - `route_state: string` (`"" | "active" | "stopped" | "tunnel_down" | "degraded"`)
    - `route_iface: string`
    - `route_error: string`
  - **Compatibility & mismatch contract:**
    - `configured: bool` = `mode != "off"`.
    - `active: bool` = Layer 1 direct-WAN enforcement is live in kernel for this service (`runtimeKnown && status.Active && status.Layer1OK && runtimeServices[spec.ID]`). Thus `active` stays `true` when Layer 1 is blocking WAN even if a forced tunnel is `tunnel_down` or `stopped`, while `route_state` reports the forced-routing status separately.
    - **Config-vs-runtime mismatch detection:** whenever `runtimeKnown` is `true`:
      - If `mode == "tunnel"` and (`runtime_mode != "tunnel"` OR `runtime_tunnel != tunnel`): override `route_state = "degraded"` and set `route_error` describing the drift (e.g., `"config specifies tunnel ovpnc2, but kernel enforces ovpnc1"` or `"config specifies tunnel ovpnc2, but kernel enforces block-only"`).
      - If `mode == "block"` and `runtime_mode == "tunnel"`: set `route_state = "degraded"` and `route_error` (`"config specifies block-only, but kernel still enforces tunnel ovpnc1"`).
      - If `mode == "off"` and `runtime_mode != "off"`: keep `active` / `runtime_mode` populated so UI/bot shows `Active (not in config)` with an explicit `Disable` action.
      - Result: UI/bot **never** displays a green `Active` badge when config and kernel disagree!
- `POST /api/vpn-only`:
  - Request body:
    ```go
    type setVPNOnlyRequest struct {
        Service string `json:"service"`
        Mode    string `json:"mode"`             // "off" | "block" | "tunnel"
        Tunnel  string `json:"tunnel,omitempty"` // required when mode == "tunnel"
        Enabled *bool  `json:"enabled"`          // legacy fallback when mode == ""
    }
    ```
  - If `mode == ""` and `enabled != nil`: map `true -> "block"`, `false -> "off"`. If both `mode` and `enabled` are provided and conflict -> `400 Bad Request`.
  - If `mode == "tunnel"`:
    - Validate syntax and reject `"xray"` / `"main"` (`400 Bad Request`).
    - Validate tunnel availability (matching `checkClientRoute` in `handler_clients.go`): accept if already in `cfg.TunnelDirector.Tunnels` (excluding `"main"`), already in `cfg.VPNOnly.Routes`, or listed by `deps.VPN.Platform()` (`info.HasTunnel(tunnel)`). Return `503` if platform unavailable / `!info.HasFirmwareTunnels()` and not already configured; return `400` if platform answered and does not list the tunnel.
  - Under `lockLongOp`, save config via `SetVPNOnlyPolicy` and apply via `deps.VPN.ApplyVPNOnly`.

#### `server/internal/handler/vpnonly.go` (Telegram Bot)
- Commands:
  - `/vpnonly` — show status and inline keyboard.
  - `/vpnonly <service> off` — disable.
  - `/vpnonly <service> on` or `/vpnonly <service> block` — block direct WAN (any VPN).
  - `/vpnonly <service> <tunnel>` — force strictly via `<tunnel>` (validates tunnel against config + `deps.VPN.Platform()`, rejects `xray`/`main`, informs if tunnel is currently down!).
- Inline keyboard & mismatch handling:
  - Applies the exact same config-vs-runtime mismatch rule as `GET /api/vpn-only` (never shows green `✅ Active` if config and live kernel disagree; shows `⚠️ Degraded` + reason + `🔄 Re-apply`).
  - Main view shows per-service status line, e.g.:
    - `Anthropic (AS399358): ⬜ Off`
    - `Anthropic (AS399358): ✅ Active (any VPN)`
    - `Anthropic (AS399358): ✅ Active (via ovpnc1)`
    - `Anthropic (AS399358): ⏸ Stopped — WAN blocked`
    - `Anthropic (AS399358): ⚠️ Tunnel down (ovpnc1) — blocked`
    - `Anthropic (AS399358): ⚠️ Degraded`
    - `Anthropic (AS399358): ⚠️ Active (not in config)`
  - Main view buttons per service:
    - `⚙️ <Name>` (`vpnonly:cfg:<id>`), plus `🔄 Re-apply <Name>` if degraded/mismatched (or `Disable <Name>` when `Active (not in config)`).
  - Service config view (`vpnonly:cfg:<id>`):
    - Lists current mode + all choices:
      - `⬜ Off` (`vpnonly:off:<id>`)
      - `🛡 Block direct WAN (any VPN)` (`vpnonly:block:<id>`)
      - One row per tunnel from `deps.VPN.Platform()` (plus any currently configured unlisted tunnel marked `(unknown)`), excluding `xray` and `main`: `🔀 <id> <desc>` (with `(down)` if `!t.Connected`, callback `vpnonly:tun:<id>:<tunnel>`).
      - `« Back` (`vpnonly:back`)
    - Selecting a `(down)` or `(unknown)` tunnel asks for confirmation (`vpnonly:tunyes:<id>:<tunnel>` / `vpnonly:cfg:<id>`), mirroring `ClientsHandler`.
  - Legacy callback `vpnonly:set:<id>:<on|off>` continues to work for older messages in chat history.

---

### 5.5 Web UI (`web/src/components/SettingsTab.vue`)

Text sketch of the `VPN-Only Services` card in `SettingsTab.vue`:

```
┌──────────────────────────────────────────────────────────────────────┐
│ VPN-Only Services                                        [⟳ Refresh] │
│                                                                      │
│ [⚠ IPv6 banner / Runtime unavailable / Enforcement error if any]     │
│ [ℹ Existing connections may persist until apps reconnect.]           │
│                                                                      │
│ Anthropic (AS399358)  [Active · via ovpnc1]                          │
│ Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)            │
│ 153.61.0.0/16, 160.79.104.0/21, 216.73.216.0/22                      │
│ Policy: [ Force via ovpnc1 — Netherlands          ▾ ]   [Re-apply*]  │
│                                                                      │
│   Dropdown options:                                                  │
│   • Off                                                              │
│   • Block direct WAN (any VPN)                                       │
│   • Force via ovpnc1 — Netherlands                                   │
│   • Force via ovpnc2 — Germany (down)                                │
│   • Force via wgc1 — WireGuard                                       │
│   • Force via awg1                                                   │
│                                                                      │
│ Filter: ok · Main routes: 3 · IPv4 only                              │
└──────────────────────────────────────────────────────────────────────┘
  (* Re-apply shown when degraded/mismatched; red Disable button shown
     when mode === 'off' yet kernel still enforces the service)
```

- Loads `api.getVPNOnly()` and `api.getPlatform()` in parallel on mount and on `Refresh`.
- Populates tunnel options from `platform.tunnels` (excluding `xray` and `main`), appending any currently configured tunnel missing from platform with `(unknown)` (or `(invalid)` for hand-edited empty tunnel `""`) so the `<select>` never renders blank.
- Changing `<select>` to a `(down)` or `(unknown)` tunnel prompts `confirm(...)` (matching `ClientsTab.vue`); cancelling reverts the `<select>` value.
- Status badges & action buttons per service:
  - `!runtime_known`: `Status unknown` (warn)
  - `mode === 'tunnel'`:
    - `route_state === 'active'`: `Active · via <tunnel>` (green)
    - `route_state === 'stopped'`: `Stopped · WAN blocked` (warn)
    - `route_state === 'tunnel_down'`: `<tunnel> down · Blocked` (red)
    - otherwise (`degraded`, including config-vs-runtime mismatch): `Degraded` (red) + `route_error` note + yellow **`Re-apply`** button.
  - `mode === 'block'`:
    - `active && route_state !== 'degraded'`: `Active · Any VPN` (green)
    - otherwise (Layer 1 broken or kernel still enforcing an old forced tunnel): `Degraded` (red) + `route_error` note + yellow **`Re-apply`** button.
  - `mode === 'off'`:
    - `active || (runtime_mode && runtime_mode !== 'off')`: `Active (not in config)` (warn) + explicit red **`Disable`** button (posts `{service: svc.id, mode: "off"}` to disarm kernel, since `<select>` already shows `Off`).
    - otherwise: `Off` (grey).
- If `platform.tunnels` is empty (and platform succeeded), displays a muted hint below the selector explaining how tunnels appear (e.g., on Merlin, OpenVPN clients need "VPN Director (policy rules)" mode).

---

## 6. Left to the Builder

The builder may decide the following implementation details without coming back:
- Exact internal helper decomposition and naming inside `vpnonly.sh`, `tunnel.sh`, `tproxy.sh`, `guard.sh`, and Go packages (while honoring all public contracts, config keys, JSON fields, and kernel identifiers above).
- Exact CSS class names and spacing in `SettingsTab.vue` (matching existing card/select/badge styles).
- Exact test file organization across Bats unit/integration tests (`vpnonly.bats`, `tunnel.bats`, `tproxy.bats`, `guard.bats`, `vpn_director.bats`), Go tests (`vpnconfig`, `webapi`, `handler`), and Vitest (`SettingsTab.test.ts`), as long as every requirement, transition, failure mode, and platform nuance (Merlin + Keenetic) is covered.
- Updating modular docs (`CLAUDE.md`, `.claude/rules/packet-flow.md`, `.claude/rules/tunnel-director.md`, `.claude/rules/xray-tproxy.md`, `.claude/rules/webui.md`, `.claude/rules/telegram-bot.md`).

---

## 7. Summary of Decisions & Author Calls

- **User decisions:**
  - Two active modes per service (`block` direct WAN as today, plus `tunnel` forced routing), both configurable.
  - No Xray as a forced target; Tunnel Director tunnels (OpenVPN, WireGuard, interface tunnels) are selectable.
  - Strict fail-closed when the chosen tunnel is down; covers all LAN clients (including guest Wi-Fi) and router `OUTPUT`.
  - Option A on `vpn-director.sh stop`: forced routing stops while direct-WAN block stays active.
  - Approach 1 (`ip rule to <cidr>` + Tunnel Director slot reuse + `VPD_VPN_ONLY_FORCED` Xray bypass + strict `filter VPD_VPN_ONLY`).
- **Author calls (for user review):**
  - **Config schema & mixed-version protection:** keep `vpn_only.services` as the superset of enabled services and write explicit `"routes": {}` when switching to `block`/`off` (with `VPN_ONLY_ROUTES_PRESENT` in `config.sh`), so both downgrades to `v0.27.0` and partial-upgrade saves by `v0.27.0` `watchd` never disarm or downgrade forced-tunnel enforcement.
  - **Dedicated `VPD_VPN_ONLY_FORCED` ipset for Xray bypass:** isolates forced-tunnel CIDRs from `TPROXY_BYPASS`, keeping `apply vpn-only` strictly zero-DNS and ensuring config-independent `stop vpn-only` flushes the bypass atomically so Xray clients immediately resume proxying without any WAN leak.
  - **Forced-route prefix safety cap (`128` prefixes):** decoupled from `advanced.vpn_only.route_max`.
  - **Single ipset `VPD_VPN_ONLY` + per-CIDR strict `-d <cidr> -o <iface>` rules** inside `VPD_VPN_ONLY` (zero dynamic ipsets, zero `fwsnap-restore.sh` changes).
  - **Zero-regular-client routers:** skip `TUN_DIR` mangle chain while still managing route-only slots, tables, routes, and `svcroute` `ip rule`s.
  - **`apply vpn-only` exit codes & offline safety:** strictly zero-network (`TUN_DIR_OFFLINE_APPLY=1` protects `TUN_DIR_HASH` when a country ipset isn't loaded yet), returns `1` on `svcroute`/bypass/Layer 1 errors, returns `0` when the chosen tunnel is merely disconnected (`route_state: "tunnel_down"`), and stays block-only when `VPD_STOPPED_FILE` exists.
  - **Runtime mismatch & UI parity:** downgrade any config-vs-runtime `(mode, tunnel)` mismatch to `Degraded` with `Re-apply`, define `active: bool` as Layer 1 direct-WAN active, provide an explicit `Disable` button when `"Active (not in config)"`, treat hand-edited empty `routes[id]` as fail-closed `"tunnel"` in both Go and shell, and keep legacy `POST /api/vpn-only` (`enabled`) + Telegram `vpnonly:set:` callbacks working.
