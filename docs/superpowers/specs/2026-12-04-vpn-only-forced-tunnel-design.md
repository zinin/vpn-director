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
  - Unlisted, paused, and `main` LAN clients on primary LAN bridges (`br0`) and router-originated traffic (`OUTPUT`). *(Routing rules carry no `iif` restriction so guest/secondary bridges such as `br2` / `Bridge1` match by design, subject to firmware guest-isolation/NAT — see §3.1 "Left Open & Hardware Verification".)*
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

### 3.1 Left Open & Hardware Verification
- **Firmware / NDM rules ahead of `pref_base - 2` (`16382`):** Merlin's non-policy OpenVPN rules (`from all lookup ovpncN` at `10000+N`), native Merlin VPN Director UI rules (`10000+`), and Keenetic NDM connection policies / LTE backup (`100–105`) sit below `16382`. Any packet matched by such a rule before `16382` will be routed to another interface (or WAN) and then **rejected** by strict Layer 1 `filter VPD_VPN_ONLY` (fail-closed, zero leak, but blocked rather than routed through the forced tunnel). To avoid silent blackholing, `vpnonly_status` / `vpnonly_status_json` inspects `ip rule show` ahead of the active `svcroute` pref for catch-all `from all lookup <T>` rules (`pref > 1`, no `fwmark`, no `to`) whose table `<T>` actually holds a `default` route (skipping empty tables like a Merlin `"No"`-mode `ovpncN` that fall through harmlessly) and reports a warning / `degraded` reason; UI hints also note this limitation.
- **Mixed-version `v0.27.0` daemon + reboot:** Recovery Matrix Case 3 protects against a `v0.27.0` daemon (e.g. `watchd`) stripping `.vpn_only.routes` while `/tmp/vpn-director/vpn_only.state` is alive, logging a loud `WARN` and recording it in `last_error` so the user notices immediately. If the router reboots before the daemon is upgraded, `/tmp` clears and the service falls back to `block` (direct-WAN block stays active, zero WAN leak, until the forced route is re-saved). Keeping a single persistent config source (`vpn-director.json`) avoids flash split-brain with manual edits and keeps `stop vpn-only` config-independent.
- **Guest / secondary LAN bridges (`br2` on Merlin, `Bridge1` on Keenetic):** Destination `ip rule`s (`from all to <cidr>`) carry no `iif` restriction, so guest traffic hits them by design. However, Tunnel Director has previously only been verified on primary LAN (`br0`); whether firmware NAT (`MASQUERADE`) and guest-isolation `FORWARD` rules permit guest segments to egress via `tun1N`/`wgcN`/`nwgN` is unverified until tested on RT-AX86U and Keenetic hardware (if blocked by firmware isolation/NAT, guest traffic fails closed rather than leaking to WAN).
- **IPv6, pre-Entware boot window, pre-existing fast-path flows, third-party CDN domains:** Inherited unchanged from `v0.27.0` (`packet-flow.md`, "Left open (VPN-Only Direct Block)").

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
  - **`v0.27.0` daemon stripping `.vpn_only.routes`:** `lib/config.sh` exports two separate presence flags (both added to `config.sh`'s `readonly` list alongside `VPN_ONLY_ROUTES`):
    - `VPN_ONLY_CONFIG_PRESENT`: `"1"` iff `.vpn_only` is an object and `.vpn_only.services` is an array.
    - `VPN_ONLY_ROUTES_PRESENT`: `"1"` iff `.vpn_only` is an object and `.vpn_only.routes` is an object (including `{}`).
    - `VPN_ONLY_ROUTES`: space-separated `<service>=<tunnel>` tokens (service ID ASCII-lowercased and sanitized; tunnel ID case-preserved and sanitized, preserving empty values as `<svc>=` so empty hand-edits remain visible!). If hand-edited JSON contains case-variant duplicate keys (e.g. `"Anthropic"` and `"anthropic"`), both Go and shell use the same deterministic winner: exact canonical lowercase key wins if present, else the first matching key in lexicographic (byte) order.
  - **Exact recovery/disable matrix in `vpnonly_apply`:**
    1. `VPN_ONLY_CONFIG_PRESENT != 1` and `VPN_ONLY_ROUTES_PRESENT != 1`: `.vpn_only` missing/malformed -> if `vpnonly_active`, log `WARN` and recover `SERVICES`, `ROUTES`, `ROUTE_MAX` from `vpn_only.state` (never disarm; return `1` if unrecoverable).
    2. `VPN_ONLY_CONFIG_PRESENT != 1` and `VPN_ONLY_ROUTES_PRESENT == 1`: hand-edited `routes`-only object without `services` -> if `VPN_ONLY_ROUTES` resolves at least one valid catalog service, enable and force-route those services; if `VPN_ONLY_ROUTES` resolves **zero** valid services while `vpnonly_active`, do **not** disarm — log `ERROR`, preserve live enforcement, and return `1`.
    3. `VPN_ONLY_CONFIG_PRESENT == 1` and `VPN_ONLY_ROUTES_PRESENT != 1`:
       - If `VPN_ONLY_SERVICES` is empty (`{"services":[]}`): explicit disable (compatible with both `v0.27.0` and `v0.28.0`) -> tear down cleanly.
       - If `VPN_ONLY_SERVICES` is non-empty and `vpn_only.state` records active `ROUTES` for any service still listed in `VPN_ONLY_SERVICES`: log a loud `WARN` (and record a warning in `LAST_ERROR` so Web UI / `/vpnonly` surface the version mismatch — likely a `v0.27.0` daemon save that stripped `.vpn_only.routes`) and **preserve those active `ROUTES` from `vpn_only.state`** instead of silently downgrading to `block`! (See §3.1 for reboot behavior in a mixed-version state.)
    4. `VPN_ONLY_CONFIG_PRESENT == 1` and `VPN_ONLY_ROUTES_PRESENT == 1`: authoritative config — apply exact `services` union valid keys of `routes`, and exact `routes` (an empty `routes: {}` explicitly clears forced routes to `block` mode).
- **Hand-edited config resilience:**
  - Service IDs are ASCII-lowercased (`tr 'A-Z' 'a-z'`) and sanitized for whitespace/control chars just like `VPN_ONLY_SERVICES`.
  - Tunnel IDs in `routes` are sanitized for whitespace/control chars (same `explode`/`implode` helper as `TUN_DIR_INTERFACES`).
  - If a service's route target in `routes` is invalid (`""`, `"main"`, `"xray"`, or contains whitespace/control chars): log `ERROR`, **do not downgrade to `block` (any VPN)** — treat the service as an unroutable forced-tunnel (strict fail-closed: `prohibit` in `ip rule`, CIDR still added to `VPD_VPN_ONLY_FORCED` so Xray cannot carry it, and `REJECT`-only in `filter VPD_VPN_ONLY`, recording `LAST_ERROR`).

*(Author call: explicit `"routes": {}` + `VPN_ONLY_ROUTES_PRESENT` closes the mixed-version `v0.27.0` `watchd` route-stripping hole while preserving fail-safe downgrade to `v0.27.0` and explicit `{"services":[]}` disable.)*

---

### 5.2 Forced-Route Prefix Safety Cap

- `advanced.vpn_only.route_max` (default `64`, `0..1024`) continues to control **only** Layer 2 `prohibit proto 199` routes in `table main`. Setting `route_max: 0` disables Layer 2 main-table routes without disabling forced-tunnel routing.
- Forced-tunnel `ip rule`s have an internal safety cap `VPN_ONLY_FORCED_MAX_PREFIXES=128` (**256 `ip rule`s total max**; Anthropic uses 3 prefixes = 6 rules). If total unique prefixes across all forced-routed services ever exceeds 128, log `ERROR`, emit **no** `ip rule`s for prefixes beyond the 128th (keeping total `svcroute` rules strictly bounded at ≤ 256) — those excess prefixes are already in `VPD_VPN_ONLY_FORCED` (bypassing Xray) and receive strict Layer 1 `REJECT` (plus Layer 2 `prohibit` if within `route_max`), so they remain fail-closed — and mark affected routes `degraded`. *(Author call: decouples forced routing from `route_max: 0` while strictly bounding `ip rule` count.)*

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
    - Persists the exact normalized installed rule lines (prefixed with active pref) in `$GUARD_STATE_DIR/svcroute.lines` (same OwnedDir atomic-write mechanism as fuse records) so config-independent `ensure-routes` and `status vpn-only --json` compare live `ip rule show` directly against recorded lines without needing `config.sh`, `ipset.sh`, or `iftunnel_is`.
    - On partial `ip rule add` failure: logs `ERROR`, keeps the previous pref's rules intact (not dropping protection), returns rc `1`.
  - `guard_clear_svcroute`: deletes all `svcroute` rules at current `p0`/`p1` and recorded former prefs in `$GUARD_STATE_DIR/svcroute`, and removes `$GUARD_STATE_DIR/svcroute`, `$GUARD_STATE_DIR/svcroute.lines`, and `$GUARD_STATE_DIR/svcroute.tables`. Does **not** require `config.sh` (uses `TUN_DIR_PREF_BASE` default `16384` + recorded prefs in `$GUARD_STATE_DIR/svcroute`), so config-independent `stop vpn-only` can safely call it!
- **Merlin Fuse interaction (deliberately excluded from `_GUARD_FUSE_PARTS`):**
  - `svcroute` is **NOT** added to `_GUARD_FUSE_PARTS` (nor `guard_fuse_clear` / `guard_fuse_commit` / `guard_fuse_settle`), avoiding unnecessary blast radius: losing a `svcroute` rule cannot leak traffic to WAN (Layer 1 strict `VPD_VPN_ONLY` + Layer 2 `prohibit proto 199` still block WAN and other VPNs), whereas making `svcroute` a fuse part would cause a single missing `svcroute` rule to pull the `pref 1` anchor and cut off **all** unrelated internet traffic for every protected Xray/TD client.
  - On a real Merlin WAN `ip rule flush`, `pref 1` anchor / `tunnel.slots` / `xray.rule` are flushed too (triggering fuse recovery + `wan-event` full apply), and on 0-client routers or isolated `svcroute` rule deletion, `vpnonly_routes_needs_repair` in `ensure-routes` repairs `svcroute` within 60 s.

#### 5.3.2 Tunnel Slot & Route Management (`lib/tunnel.sh`)

- **Shared slot allocation (`_tunnel_collect_applied`):**
  - Calls `vpnonly_route_tunnels` (backed by the single shared resolver `_vpnonly_resolve_config` in `lib/vpnonly.sh`) to obtain unique valid tunnel IDs referenced by forced-routed services (excluding `main`, `xray`, and malformed names).
  - `_tunnel_collect_applied` allocates slots for:
    1. Every tunnel in `TUN_DIR_TUNNELS_JSON` with active clients (preserving existing JSON order and behavior), plus
    2. Any tunnel from `vpnonly_route_tunnels` not already allocated in (1) (a "route-only" slot). When a `tunnel_director.tunnels.<T>` entry exists with `clients: []` (for instance kept solely for its Keenetic `gateway`) and `<T>` is in `vpnonly_route_tunnels`, allocate its route-only slot cleanly and suppress the `"has no clients; skipping"` `WARN`.
  - If a forced-route tunnel is not in `vpd_tunnels`:
    - It **still gets a slot** (with `skipped_unknown=1` so `TUN_DIR_HASH` is not recorded and the next apply retries, matching client-carrying tunnels!).
    - On KeeneticOS while RCI is silent, `WireguardN` still gets its table `2000+idx` and route ensured.
    - On Merlin for `ovpncN` outside VPN Director mode, `platform_tunnel_route_ensure` refuses the route and logs the mode warning.
  - If `tunnel_director.tunnels.<T>.gateway` is configured even with `clients: []`, `_tunnel_gateway "$T"` reads it automatically for `vpd_tunnel_route_ensure`.
  - Note on `pref_base` shifts by ±1 or ±2: during a rebuild after `pref_base` changes by ±1/±2, `_tunnel_pref_make_way` deletes non-slot rules on the new TD preference before Step 1.5 installs `svcroute` at the new preferences; during that brief sub-second window, Layer 1 `VPD_VPN_ONLY` + Layer 2 `proto 199` keep forced-service traffic fail-closed (no leak). Cover this in unit tests.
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
  - Calls `guard_sync_svcroute "$lines"`. Track result in a module-global `TUNNEL_SVCROUTE_OK` (`1` on success or when cleared cleanly; `0` if `guard_sync_svcroute` fails, which also sets `incomplete=1` so `TUN_DIR_HASH` is not recorded and next apply retries). Also writes `$GUARD_STATE_DIR/svcroute.tables` (`<service> <tunnel> <table>` per line, atomic OwnedDir write; `<table>` is `-` when routeless/unlisted) so config-independent `status vpn-only --json` checks `ip -4 route show table <table>` directly without sourcing `ipset.sh` or `config.sh`.
  - When no forced routes are configured: calls `guard_clear_svcroute` (no-op if none exist).
- **Offline apply guard (`TUN_DIR_OFFLINE_APPLY=1`):**
  - When `tunnel_apply` runs under `TUN_DIR_OFFLINE_APPLY=1` (from `apply vpn-only` Step 3, which makes zero network calls and skips `_ensure_ipsets`), if `_tunnel_emit_client` encounters a valid 2-letter country code (`_is_valid_country_code "$excl_set"`, already defined in `lib/ipset.sh:272`) whose ipset is not yet loaded in kernel, set `incomplete=1` in addition to the existing `WARN`. That ensures `TUN_DIR_HASH` is not recorded over a temporarily missing country exclusion, so the next full `apply`/`update` rebuilds with the exclusion restored (while leaving typos like `203.0.113.010` and normal `apply` behavior unchanged).
- **Teardown (`tunnel_stop`) & `stop tunnel` marker:**
  - `tunnel_stop` calls `guard_clear_svcroute` before releasing slots and flushing tables `2000+idx` (honoring Option A: forced routing stops cleanly while `VPD_VPN_ONLY` filter and Layer 2 `prohibit proto 199` remain active!).
  - `cmd_stop tunnel` writes a marker `TUN_DIR_STOPPED_FILE="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"` (inside OwnedDir `/tmp/tunnel_director`, alongside `TUN_DIR_TABLES`, removed by full `apply`, `apply tunnel`, `restart`, `restart tunnel`, and `update`, and cleared by `cmd_stop` full stop which writes `VPD_STOPPED_FILE`). This distinguishes an intentional `stop tunnel` from a fresh 0-client router that has never applied forced routes yet, preventing `ensure-routes` and `apply vpn-only` from undoing `stop tunnel`!
- **Status (`tunnel_status`):**
  - Displays a `--- Service Routes (vpn-only) ---` section listing live `svcroute` rules when present.

#### 5.3.3 Dedicated Xray Bypass IPSet (`VPD_VPN_ONLY_FORCED`, `lib/tproxy.sh` & `lib/vpnonly.sh`)

Instead of mixing forced-tunnel CIDRs into `TPROXY_BYPASS` (which collides with `xray.exclude_ips`, requires `resolve_ip` live DNS on rebuild, and cannot be safely cleaned during config-independent `stop vpn-only`), forced-tunnel bypass uses a **dedicated fixed ipset**: `VPN_ONLY_FORCED_IPSET="VPD_VPN_ONLY_FORCED"` (`hash:net family inet`).

- **Ownership & lifecycle:**
  - `lib/vpnonly.sh` owns the **contents** of `VPD_VPN_ONLY_FORCED`:
    - When forced-routed services are active: `vpnonly_apply` populates `VPD_VPN_ONLY_FORCED_NEW` with all forced-routed CIDRs (including CIDRs of unroutable/invalid forced routes so Xray can never carry them!) and atomically swaps via `ipset swap VPD_VPN_ONLY_FORCED_NEW VPD_VPN_ONLY_FORCED` (creating `VPD_VPN_ONLY_FORCED` directly if absent).
    - When no forced routes are active (`block` or `off`), or during `vpnonly_stop` (config-independent, no `jq`/`config.sh`!): **`ipset flush VPD_VPN_ONLY_FORCED`** clears all entries atomically in one syscall (even while `XRAY_TPROXY` holds a kernel reference to it!). **Never call `ipset destroy VPD_VPN_ONLY_FORCED` at runtime**: if a firmware firewall rebuild temporarily flushed/deleted `XRAY_TPROXY`, the set would appear unreferenced, and destroying it would cause `fwsnap-restore.sh mangle` (`iptables-restore --noflush` referencing Rule 4b) to fail the entire `mangle` restore! Keeping an empty set costs negligible memory and keeps `mangle.rules` always restorable.
  - `lib/tproxy.sh` (`_tproxy_build_chain`) ensures `VPD_VPN_ONLY_FORCED` exists without altering its entries (`ipset create -exist "$VPN_ONLY_FORCED_IPSET" hash:net family inet`) and emits **Rule 4b** right after `TPROXY_BYPASS`:
    ```
    -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    ```
    (On failure, sets `narrow_rc=1` and logs a `WARN`, withholding `XRAY_TPROXY_READY` just like `TPROXY_BYPASS`.)
  - `tproxy_stop` removes `XRAY_TPROXY` (releasing its reference) and leaves `VPD_VPN_ONLY_FORCED` untouched (neither flushed nor destroyed, since `vpnonly` owns its contents).
  - `fwsnap.sh` / `fwsnap-restore.sh mangle`: `VPD_VPN_ONLY_FORCED` is a kernel ipset and survives firmware firewall rebuilds, so the snapshotted `XRAY_TPROXY` rule restores cleanly with zero changes to `fwsnap-restore.sh`.
- **Consequences (all zero-leak and zero-DNS):**
  - When a service is in `block` mode: `VPD_VPN_ONLY_FORCED` does not contain its CIDRs -> Xray clients continue proxying through Xray normally.
  - When a service is in `tunnel` mode: `XRAY_TPROXY` hits Rule 4b, leaves with direct mark `0x200` (no `0x100`), and `ip rule pref 16382` routes it strictly into `<table_T>` (or `prohibit` if down).
  - On `stop tunnel` (while Xray keeps running): `VPD_VPN_ONLY_FORCED` retains the forced CIDRs -> Xray clients still bypass Xray and are blocked by Layer 1/Layer 2 (strict fail-closed — cannot sneak through Xray or leak to WAN).
  - On `stop vpn-only` (even with corrupt/missing `vpn-director.json`): `vpnonly_stop` flushes `VPD_VPN_ONLY_FORCED` -> Xray clients **immediately resume proxying through Xray** with zero WAN leak!
  - On `apply vpn-only`: `vpnonly_apply` updates `VPD_VPN_ONLY_FORCED` directly with **zero DNS calls** and without touching `TPROXY_BYPASS`. If `XRAY_TPROXY` is already live from a pre-upgrade `v0.27.0` run and lacks Rule 4b, `apply vpn-only` inserts Rule 4b in-place right after the `TPROXY_BYPASS` rule (no `tproxy_apply`, no DNS!) and refreshes `mangle.rules`; if insertion fails, `apply vpn-only` exits `1` and `status` reports `bypass_ok: false` / `degraded`.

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
  - **Resolving `<target_iface>` for forced-tunnel services (strictly through `vpd_*` layer, never `platform_tunnels`/`platform_tunnel_*` directly!):**
    - Reject `"main"`, `"xray"`, malformed names, and retired interfaces (`vpd_tunnel_retired`) -> empty `<target_iface>` -> emit Rule 3 (`REJECT`) ONLY (no `-o` allow rule).
    - Query `vpd_tunnels` once per apply (keeping `iftunnel_init` in sync) and check whether any non-`main`, non-interface firmware tunnel was listed (`has_fw_tunnels`):
      - If tunnel is listed in `vpd_tunnels` and `vpd_tunnel_iface "$tunnel"` returns a valid non-LAN, non-WAN, non-`lo` interface name -> allow `-o <iface>`.
      - If `has_fw_tunnels == 0` (e.g. KeeneticOS while RCI is silent — where `platform_tunnels` prints only `main` and exits `0` — or Merlin unreadable `rt_tables`) AND `vpd_tunnel_unlisted_reason "$tunnel"` returns `1` AND `! vpd_tunnel_retired "$tunnel"` AND `vpd_tunnel_iface "$tunnel"` returns a valid non-LAN/non-WAN/non-`lo` interface -> allow `-o <iface>` (matching Tunnel Director's Keenetic RCI-silence tolerance).
      - Otherwise (e.g. Merlin OpenVPN not in VPN Director mode where `vpd_tunnel_unlisted_reason` returns `0`, or unknown tunnel ID) -> empty `<target_iface>` -> emit `REJECT` only!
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
- **Single shared effective-policy resolver (`_vpnonly_resolve_config`) & public helpers in `lib/vpnonly.sh`:**
  - `_vpnonly_resolve_config`: the **sole** implementation of the §5.1 4-case config/state recovery matrix (handling `VPN_ONLY_CONFIG_PRESENT`, `VPN_ONLY_ROUTES_PRESENT`, `VPN_ONLY_SERVICES`, `VPN_ONLY_ROUTES`, deterministic case-variant dedup, and `vpn_only.state` recovery). `vpnonly_apply`, `vpnonly_route_tunnels`, `vpnonly_forced_entries`, and `vpnonly_forced_cidrs` ALL call this single resolver so Layer 1, `VPD_VPN_ONLY_FORCED`, and `tunnel.sh` can never drift!
  - `vpnonly_route_tunnels()` — prints unique valid forced tunnel IDs (one per line) via `_vpnonly_resolve_config`.
  - `vpnonly_forced_entries()` — prints `<service> <tunnel> <cidr>` lines (in catalog order, deduplicated per CIDR) via `_vpnonly_resolve_config` for `tunnel.sh` (`_tunnel_svcroute_sync`).
  - `vpnonly_forced_cidrs()` — prints unique IPv4 CIDRs of forced-routed services (one per line) via `_vpnonly_resolve_config`.
  - `_vpnonly_has_state()` — updated to ALSO return `0` when `VPD_VPN_ONLY_FORCED` holds any members or `$GUARD_STATE_DIR/svcroute` / `svcroute.lines` / `svcroute.tables` exists, so an explicit disable cleans up forced-only leftover state as well.
  - `vpnonly_routes_needs_repair()` — fast config-independent drift check (no `jq`, no `config.sh`, no `ipset.sh`) for `cmd_ensure_routes` when neither `VPD_STOPPED_FILE` nor `TUN_DIR_STOPPED_FILE` exists:
    - If `vpn_only.state` has non-empty `FORCED_CIDRS`:
      1. Verify every CIDR in `FORCED_CIDRS` is present in `VPD_VPN_ONLY_FORCED` (`ipset list`).
      2. Only when `$GUARD_STATE_DIR/svcroute.lines` exists (a missing record means `tunnel_stop` intentionally tore down `svcroute`!): compare every recorded line in `$GUARD_STATE_DIR/svcroute.lines` against live `ip rule show` (normalized via `_guard_listing_norm`).
    - Returns `0` (needs repair) on drift, `1` otherwise.
- **`vpnonly_stop`:**
  - Remains config-independent (`_load_vpnonly_minimal`, which now also sources `lib/guard.sh` — zero `config.sh`/`jq`/`ipset.sh` dependency).
  - Removes `filter.rules`, `VPD_VPN_ONLY` chain/jumps, Layer 2 `proto 199` routes, `VPD_VPN_ONLY` ipset, **flushes** (never destroys!) `VPD_VPN_ONLY_FORCED`, removes `svcroute` `ip rule`s and records (`guard_clear_svcroute`), and removes `vpn_only.state`.
- **Live Status (`vpnonly_status` and `vpnonly_status_json`):**
  - `vpnonly_status_json` reads live kernel state purely from kernel + `vpn_only.state` + `$GUARD_STATE_DIR/svcroute.{lines,tables}` + `VPD_STOPPED_FILE` + `TUN_DIR_STOPPED_FILE` (zero `config.sh`, zero `ipset.sh`!):
    - Checks `VPD_STOPPED_FILE` (`stopped: true|false`) and `TUN_DIR_STOPPED_FILE` (tunnel routing stopped).
    - For each `<svc>=<tunnel>` in `vpn_only.state` `ROUTES`:
      - Looks up resolved `<iface>` from `ROUTE_IFACES`.
      - Reads `<svc>`'s recorded table from `$GUARD_STATE_DIR/svcroute.tables` (`<table>`, or `-` if routeless/absent).
      - Checks `svcroute` `ip rule`s (`rules_ok`): `$GUARD_STATE_DIR/svcroute.lines` exists, contains rule(s) for all CIDRs of `<svc>`, and every such recorded line is present in live `ip rule show`.
      - Checks tunnel default route (`route_ok`): `<table>` is not `-` and `ip -4 route show table <table>` has a `default` route.
      - Checks Xray bypass (`bypass_ok`): every CIDR of `<svc>` is in `VPD_VPN_ONLY_FORCED`, AND if `XRAY_TPROXY` (or `${XRAY_CHAIN:-XRAY_TPROXY}`) exists in `mangle`, it contains `-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN`.
      - Checks `VPD_VPN_ONLY` filter chain has strict `-d <cidr> -o <iface> -j RETURN` + `REJECT`/`DROP` rules (`filter_route_ok`).
      - Checks for pre-empting catch-all firmware rules (`preempt_ok`): scans `ip rule show` for any `from all lookup <T>` rule (no `fwmark`, no `to`, `pref > 1` and `pref < active_svcroute_pref`) whose table `<T>` differs from `<svc>`'s table and actually holds a `default` route (so empty tables such as a Merlin `"No"`-mode `ovpncN` do not cause false positives). If found, sets `state="degraded"` with an error naming the pre-empting rule/table.
      - Computes `state`:
        - `stopped` if (`VPD_STOPPED_FILE` OR `TUN_DIR_STOPPED_FILE`) exists and `layer1_ok` is true (otherwise `degraded`).
        - `degraded` if `!layer1_ok` or `iface == ""` or `!rules_ok` or `!bypass_ok` or `!filter_route_ok` or `!preempt_ok`.
        - `tunnel_down` if `rules_ok && bypass_ok && filter_route_ok && preempt_ok && !route_ok`.
        - `active` if all checks pass.
      - Emits `routes: { "<svc>": { "tunnel", "iface", "state", "rules_ok", "route_ok", "bypass_ok", "error" } }`.
  - Human-readable `vpnonly_status` (both brief and full) shows each service's mode (`any VPN` vs `forced -> ovpnc1 (tun11): active|tunnel_down|stopped|degraded`).

#### 5.3.5 CLI Lifecycle (`vpn-director.sh`)

- **Loader (`_load_vpnonly_minimal`):** Sources `lib/common.sh`, `lib/firewall.sh`, `lib/guard.sh` (config-independent), `lib/fwsnap.sh`, and `lib/vpnonly.sh` (still skipping `config.sh`, `ipset.sh`, `jq` config reads).
- **Full `apply` / `update` / `restart`:**
  - Removes `VPD_STOPPED_FILE` and `TUN_DIR_STOPPED_FILE`.
  - `_apply_vpnonly_soft` runs first (zero network calls) -> installs Layer 1 strict filter + `VPD_VPN_ONLY` + `VPD_VPN_ONLY_FORCED` + Layer 2 `prohibit` + state file.
  - `_apply_all_routing` runs `tproxy_apply` (ensures `VPD_VPN_ONLY_FORCED` Rule 4b in `XRAY_TPROXY`) -> `tunnel_apply` (allocates route-only slots, installs tunnel routes, syncs `svcroute` `ip rule`s) -> `_prune_keeping` -> `guard_fuse_commit` -> `fwsnap_save`.
- **`apply vpn-only` / `restart vpn-only` (strictly zero network calls):**
  0. **Before Step 1**, capture `had_forced_routes=0` (set to `1` if `[[ -f ${GUARD_STATE_DIR:-/tmp/vpn-director/guards}/svcroute ]]` or `_vpnonly_state_get FORCED_CIDRS` is non-empty — MUST be captured before `vpnonly_apply`, because an explicit disable calls `vpnonly_stop` and deletes both!).
  1. Always run `vpnonly_apply` (updates Layer 1 `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, Layer 2 `proto 199`, and `vpn_only.state`); if rc 0, run `fwsnap_save_filter`.
  2. Always run `_routes_cron_sync`.
  3. If `vpnonly_rc == 0` AND `! -e $VPD_STOPPED_FILE` AND `! -e $TUN_DIR_STOPPED_FILE` AND (`had_forced_routes == 1` OR `[[ -n $(vpnonly_forced_cidrs) ]]`):
     - Check layout/fuse escalation (`guard_fuse_blown`, `guard_layout_moved`, `guard_direct_mark_moved`) -> if triggered, log `WARN` and run `TUN_DIR_OFFLINE_APPLY=1 _apply_all_routing` (zero country-list downloads).
     - Otherwise:
       - **Pre-upgrade `XRAY_TPROXY` Rule 4b check (zero DNS!):** If `XRAY_TPROXY` exists in `mangle` (`fw_chain_exists mangle "${XRAY_CHAIN:-XRAY_TPROXY}"`) and lacks `-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN`, insert that single rule in-place right after the `TPROXY_BYPASS` rule (no `tproxy_apply`, no `resolve_ip` DNS calls!). Record `bypass_ok=0` if insertion fails.
       - Run `TUN_DIR_OFFLINE_APPLY=1 tunnel_apply` as a **bare command** (never wrapped in `||` or `if !`, preserving `set -e` per `vpn-director.sh:553-554` so hard layout failures abort cleanly via `errexit` and skip `fwsnap_save`). Note: like `apply tunnel`, moving regular clients between Xray and TD still requires a full `apply`.
       - Run `guard_fuse_settle tunnel`, `_routes_cron_sync`, and `FWSNAP_SKIP_FILTER=1 fwsnap_save`.
     - **Exit-code contract for `apply vpn-only`:**
       - Hard failures inside `tunnel_apply` (e.g. `guard_layout_check` failure) exit `1` via `errexit` (skipping `fwsnap_save`).
       - Soft failures return `1`: `vpnonly_rc != 0`, OR `TUNNEL_SVCROUTE_OK != 1` (kernel refused `svcroute` `ip rule`), OR `bypass_ok != 1` (live `XRAY_TPROXY` still lacks Rule 4b while forced routes are active). (Web UI returns `500 saved: true` and `/vpnonly` reports apply failure alongside live `Degraded` status.)
       - Return `0` when the chosen forced tunnel is merely **down/disconnected** (`vpd_tunnel_route_ensure` warned, `svcroute` `lookup` + `prohibit` went in cleanly — operational fail-closed state reported as `route_state: "tunnel_down"`).
     - Notice: if `VPD_STOPPED_FILE` OR `TUN_DIR_STOPPED_FILE` exists, Step 3 is skipped completely (Option A / respecting `stop tunnel` — never unexpectedly starts a stopped VPN Director or stopped Tunnel Director; only updates Layer 1 + `VPD_VPN_ONLY_FORCED` + Layer 2!).
- **`apply tunnel` / `restart tunnel`:**
  - Removes `TUN_DIR_STOPPED_FILE`.
  - Runs `_apply_vpnonly_soft` **before** `tunnel_apply` when `vpnonly_active`, `VPN_ONLY_SERVICES`, or `VPN_ONLY_ROUTES` is non-empty (ensuring strict Layer 1 filter + `VPD_VPN_ONLY_FORCED` are in place before `tunnel_apply` updates slots/`svcroute`, matching full `apply` order).
- **`stop` (full stop) & `stop tunnel`:**
  - Full `stop`: writes `VPD_STOPPED_FILE`, clears `TUN_DIR_STOPPED_FILE`, calls `tunnel_stop` (clears `svcroute` and releases all tunnel tables/slots). `VPD_VPN_ONLY` filter + `VPD_VPN_ONLY_FORCED` + `filter.rules` + Layer 2 `prohibit proto 199` + `vpn_only.state` remain active (Option A!).
  - `stop tunnel`: writes `TUN_DIR_STOPPED_FILE`, calls `tunnel_stop` (clears `svcroute` and releases tunnel tables/slots). `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, and Layer 2 `proto 199` stay active (so Xray clients still bypass Xray and are fail-closed blocked), and `ensure-routes` / `apply vpn-only` respect `TUN_DIR_STOPPED_FILE` instead of restarting Tunnel Director!
- **`stop vpn-only`:**
  - Loads `_load_vpnonly_minimal` (includes `guard.sh`), calls `vpnonly_stop` (clears Layer 1, Layer 2, `svcroute` rules/records, flushes `VPD_VPN_ONLY_FORCED`, removes `filter.rules` and `vpn_only.state`), and `_routes_cron_sync`.
  - Because `VPD_VPN_ONLY_FORCED` is flushed atomically (and never destroyed), Xray clients immediately resume proxying through Xray with zero WAN leak — even when `vpn-director.json` is missing or corrupt — and `fwsnap/mangle.rules` remains restorable!
- **`ensure-routes`:**
  - While `VPD_STOPPED_FILE` exists: checks only `vpnonly_needs_repair` (Layer 1 + Layer 2). Never reinstalls `svcroute` rules while stopped!
  - While `VPD_STOPPED_FILE` does NOT exist: checks `vpnonly_needs_repair`, `guard_fuse_check --look`, `vpd_routes_missing`, AND (only when `! -e $TUN_DIR_STOPPED_FILE`) `vpnonly_routes_needs_repair`. If `vpnonly_routes_needs_repair` triggers (e.g. Merlin WAN `ip rule flush` on a 0-client router or manual `ip rule` deletion), acquires lock, re-checks (including `! -e $TUN_DIR_STOPPED_FILE`), and runs `UNLESS_STOPPED=1 COMPONENT=tunnel cmd_apply`!

---

### 5.4 Go Backend (`server/internal/`)

#### `server/internal/vpnconfig/vpnonly.go`
- Extend `VPNOnlyConfig` with a custom `MarshalJSON` (matching `MonitorConfig.MarshalJSON` in `vpnconfig.go:117-127`):
  ```go
  type VPNOnlyConfig struct {
      Services []string          `json:"services"`
      Routes   map[string]string `json:"routes,omitempty"`
  }
  ```
  `MarshalJSON` omits `"routes"` ONLY when `c.Routes == nil` (a `v0.27.0` config loaded and untouched by an unrelated writer such as `watchd`), and explicitly marshals `"routes": {}` when `c.Routes != nil && len(c.Routes) == 0` (explicitly written by `SetVPNOnlyPolicy`/`SetVPNOnlyService` via a pointer `*map[string]string` or `json.RawMessage` wrapper). That avoids writing `"routes": null` while guaranteeing `"routes": {}` is always emitted on explicit `tunnel -> block` or `off` writes!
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
    - Matches keys in `cfg.VPNOnly.Routes` case-insensitively (`asciiLower`) with deterministic tie-breaking: exact canonical lowercase key wins if present, else the first matching key in lexicographic byte order.
    - If `id` is present as a key in `Routes` (**even if its value is empty `""` or invalid**, matching shell's fail-closed rule in §5.1!): returns `("tunnel", value)`.
    - Else if `id` is in `Services`: returns `("block", "")`.
    - Else: returns `("off", "")`.
  - `SetVPNOnlyPolicy(cfg, id, mode, tunnel) error`:
    - Validates catalog service ID.
    - `"off"`: removes from `Services` and deletes matching key(s) from `Routes`; keeps `cfg.VPNOnly = &VPNOnlyConfig{Services: []string{}, Routes: map[string]string{}}` (both non-nil!).
    - `"block"`: ensures in `Services`, deletes matching key(s) from `Routes`, keeping `Routes` as a non-nil `map[string]string{}` so JSON writes `"routes": {}` explicitly.
    - `"tunnel"`: validates `tunnel` (non-empty, no whitespace or ASCII control chars `<= 32 || == 127`, not `"xray"`, not `"main"`); ensures in `Services`, sets `Routes[spec.ID] = tunnel`.
  - **Legacy `SetVPNOnlyService(cfg, id, enabled)` (no silent downgrade!):**
    - `enabled == false`: calls `SetVPNOnlyPolicy(cfg, id, VPNOnlyModeOff, "")`.
    - `enabled == true`: if `id` is already in `tunnel` mode (`VPNOnlyPolicy` returns `("tunnel", existing)`), **preserve `existing` route** (just ensure `id` is in `Services` and keep `Routes[spec.ID]`); only set `block` when currently `off` (or already `block`). Only an explicit `mode: "block"` clears a route!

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
  - **Legacy `enabled` & conflict rules (no silent downgrade!):**
    - If `mode == ""` and `enabled != nil`:
      - `enabled == false` -> sets `mode = "off"`.
      - `enabled == true` -> calls `SetVPNOnlyService(cfg, id, true)` which **preserves an existing forced tunnel** if the service is already in `tunnel` mode (so a stale `v0.27.0` SPA tab's `Re-apply` button cannot downgrade `tunnel -> block`!) and sets `block` only if currently `off`.
    - If both `mode` and `enabled` are provided: `enabled: true` is valid with `mode: "block"` or `mode: "tunnel"` and conflicts only with `mode: "off"` (`400`); `enabled: false` is valid only with `mode: "off"` and conflicts with `"block"` / `"tunnel"` (`400`).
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
  - Legacy callback `vpnonly:set:<id>:<on|off>` continues to work for older messages in chat history, using `SetVPNOnlyService` so `vpnonly:set:<id>:on` **preserves an existing forced tunnel** instead of downgrading it to `block` (covered by regression test!).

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
- Exact test file organization across Bats unit/integration tests (`vpnonly.bats`, `tunnel.bats`, `tproxy.bats`, `guard.bats`, `vpn_director.bats`), Go tests (`vpnconfig`, `webapi`, `handler`), and Vitest (`SettingsTab.test.ts`), as long as every requirement, transition, failure mode, and platform nuance (Merlin + Keenetic) is covered — including updating `router/test/mocks/stateful-ipset/ipset` to remember `VPD_VPN_ONLY_FORCED` and `VPD_VPN_ONLY_FORCED_NEW`, plus regression tests for legacy `POST {enabled:true}`, legacy callback `vpnonly:set:anthropic:on`, `stop tunnel` vs `ensure-routes`, and `pref_base` shifts by ±1/±2.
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
  - **Fuse isolation & preemption detection:** `svcroute` stays outside Merlin's `_GUARD_FUSE_PARTS` (so a missing `svcroute` rule never pulls the `pref 1` anchor and cuts off unrelated internet for all clients; `vpnonly_routes_needs_repair` + `wan-event` restore it while Layer 1/Layer 2 hold fail-closed); `vpnonly_status_json` flags pre-empting catch-all `from all lookup <T>` rules ahead of `svcroute` only when table `<T>` actually holds a `default` route.
  - **Runtime mismatch & UI parity:** downgrade any config-vs-runtime `(mode, tunnel)` mismatch to `Degraded` with `Re-apply`, define `active: bool` as Layer 1 direct-WAN active, provide an explicit `Disable` button when `"Active (not in config)"`, treat hand-edited empty `routes[id]` as fail-closed `"tunnel"` in both Go and shell, preserve forced tunnels on legacy `POST {enabled:true}` / Telegram `vpnonly:set:<id>:on`, and keep `stop tunnel` respected via `TUN_DIR_STOPPED_FILE`.
