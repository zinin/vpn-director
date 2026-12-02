# VPN-Only Services (Direct-WAN Block) — Design

**Date:** 2026-12-02
**Branch:** `feat/vpn-only-services`
**Status:** Ready for review (builder check completed)

---

## 1. Intent & Why

Prevent any IPv4 traffic destined for official Anthropic subnets (`AS399358`) from ever egressing through the router's ISP WAN IP address — neither from LAN clients (including unprotected, paused, `main`-routed, or exclusion-matched clients) nor from processes running on the router itself.

Today VPN Director only intercepts selected LAN clients in `mangle PREROUTING` (`XRAY_TPROXY` and `TUN_DIR`). Unlisted LAN devices, paused clients, clients assigned to `main`, protocols TPROXY skips (such as ICMP from Xray clients), router-originated traffic (`OUTPUT`), and all clients during a manual `vpn-director.sh stop` or `S99vpn-director restart` exit directly through the ISP WAN. If even one request to Anthropic leaks from the ISP's IP address, the risk this feature exists to close has already materialized.

The design starts with **Anthropic (`AS399358`)** only, while structuring configuration, registry, storage, API, Web UI, and Telegram bot around a named-services model so future providers (e.g. OpenAI, Gemini) can be added cleanly later.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Provide an opt-in per-service toggle (`anthropic` first) that blocks all direct ISP WAN egress (IPv4) to the service's subnets — from every LAN device and from the router itself.
- Allow traffic from clients already routed through VPN (Xray TPROXY or any VPN tunnel — firmware OpenVPN/WireGuard clients or `tunnel_director.interfaces`) and router processes explicitly bound to a VPN tunnel or Xray SOCKS to reach the service normally.
- Automatically fetch and update IPv4 prefixes for `AS399358` during `vpn-director.sh update` (daily cron and manual update), cache them in `data_dir`, and back them up with a curated built-in baseline so protection works immediately even offline.
- Keep the block active across firmware firewall rebuilds (Merlin `firewall-start`, Keenetic NDM `netfilter.d`), Merlin WAN `ip rule flush` events, `vpn-director.sh stop`, and `S99vpn-director restart`; remove it only when disabled in configuration or via explicit `vpn-director.sh stop vpn-only`.
- Support both **Asuswrt-Merlin** and **KeeneticOS** behind the `lib/platform.sh` contract.
- Provide full management through `vpn-director.json`, `vpn-director.sh` CLI, Web UI, and a Telegram bot command.

### Non-Goals
- **IPv6** — explicitly out of scope; VPN Director remains IPv4-only.
- **Force-routing unprotected clients or router traffic into a VPN** — devices not assigned to a VPN and the router itself are blocked from direct WAN, not automatically redirected into a VPN.
- **OpenAI, Gemini, or arbitrary user-defined ASN/CIDR lists** — deferred to future iterations (though the schema and catalog structure accommodate adding services later).
- **Modifying Xray or Tunnel Director client routing/exclusion rules** — if a VPN client happens to exclude an Anthropic IP (e.g., via `exclude_ips` or an excluded country), the packet hits the direct-WAN block and is refused rather than leaking.

### Anti-Goals (what would make this a failure even if it technically works)
- **Leaking during `vpn-director.sh stop`, `S99vpn-director restart`, firewall rebuilds, or Merlin WAN events** — a temporary hole while debugging VPN or renewing DHCP defeats the entire purpose.
- **Bricking the router or LAN via a bad external ASN response** — a malformed, hijacked, or over-broad external feed (e.g. `/0`, `/8`, RFC1918, loopback) must never reach `ipset` or `ip route`.
- **Breaking existing users who do not enable the feature** — when `vpn_only.services` is absent or empty, zero rules, zero ipsets, zero routes, zero external downloads, and zero extra cron jobs are created.
- **Waking up a stopped VPN Director when toggling a service** — toggling `anthropic` in Web UI or Telegram bot while VPN Director is stopped must apply only `vpn-only`, leaving Xray and Tunnel Director stopped.
- **Polluting `freshness.json`** — `watchd` and `listasks` treat `freshness.json` as strictly 2-letter country codes; service prefix metadata must live separately.

---

## 3. Constraints

- **Platforms:** Asuswrt-Merlin (kernel 4.1+, BusyBox 1.25 awk/sh, `iptables 1.4.15` without `-w`, `cru`, `iproute2`, umask 0) and KeeneticOS (kernel 4.9-ndm-5, Entware `ip-full`/`iptables 1.4.21`/`jq` without regex functions, `cron.d`, NDM fast path `PPE`/`fastnat`, NDM firewall rebuilds on every DHCP lease renewal).
- **Shell conventions (`CLAUDE.md`):** `lib/vpnonly.sh` sourced with `#!/usr/bin/env bash` and `set -euo pipefail`; `lib/fwsnap-restore.sh` must remain fast POSIX `#!/bin/sh` with no `jq`, no `common.sh`, no lock, always exiting `0`, and strict root-only directory/file trust checks (`ensure_owned_dir` / `trusted`).
- **Platform contract:** Core modules never check the platform name directly; firmware-specific VPN interface discovery goes behind a `platform_*` function in `lib/platform.sh`, implemented in `merlin.sh` and `keenetic.sh`.
- **Self-update & installer:** Every shipped router script must be registered in `router/files.manifest`.
- **Config locking:** All writers to `vpn-director.json` (Web UI, Telegram bot, watchd, `configure.sh`) use the shared `.vpn-director.json.lock` (`ConfigService.UpdateVPNConfig` in Go, `substore_lock` in shell). `configure.sh` must preserve `vpn_only`.
- **No `jq` regex functions:** Entware `jq` on KeeneticOS lacks `test`/`match`/`sub`.
- **BusyBox awk compatibility:** Reuse `_zone_parse` / `_zone_count` patterns (no `^` power operator, no leading-zero octal traps).

---

## 4. Approaches Considered

All three approaches share the same ASN prefix fetcher/cache, config schema, CLI, Web UI, and Telegram bot; they differ in how the router kernel blocks direct WAN egress.

### Approach 1: Routing-only (`ip route prohibit` in `table main`)
Install `ip route replace prohibit <cidr> proto <N> table main` for each prefix. Xray uses table `100` (`pref 200`) and all Tunnel Director tunnels on both platforms use tables `2000+idx` (`pref 16384+`), bypassing `main`; everything else hits `prohibit` in `main`.
- **Pros:** Zero leak window across firewall rebuilds, Merlin `ip rule flush`, and `stop`; defeats Keenetic `fastnat`; no `iptables` or `fwsnap` changes.
- **Tradeoffs:** Misses traffic routed via alternate firmware WAN tables (Keenetic LTE backup `table 4096` / user policies `table 4097`, Merlin Dual-WAN); on Merlin, a non-TD firmware VPN client copies `main` into `ovpncN`/`wgcN`; scales poorly if a future provider has hundreds of prefixes.

### Approach 2: Firewall-only (`iptables filter` `FORWARD` + `OUTPUT` with `ipset` + `fwsnap`)
Store prefixes in a `hash:net` ipset; jump at position 1 of `filter FORWARD` and `filter OUTPUT` to a chain that `RETURN`s non-matching destinations and allowed VPN tunnel interfaces (`-o <vpn_iface>`) and `REJECT`s/`DROP`s everything else. Snapshot and restore `filter` via `fwsnap`.
- **Pros:** O(1) lookup for any number of prefixes; covers all WANs including Keenetic LTE backup and Dual-WAN; leaves `table main` untouched.
- **Tradeoffs:** Leaves a brief leak window (milliseconds to ~1s) during firmware firewall rebuilds before `fwsnap-restore.sh` runs; on KeeneticOS, an already-established direct flow bound to `fastnat` can bypass `filter FORWARD` until conntrack expires.

### Approach 3: Defense-in-depth — `iptables filter` (`ipset` + `fwsnap`) + routing-layer `ip route prohibit` in `table main` *(Selected)*
Combine Approach 2 as the primary wall with Approach 1 as a routing-layer guard when the active prefix count is compact (`<= route_max`, default 64).
- **Why selected:** Mirrors VPN Director's existing architecture (`mangle` chains + `guard.sh` ip rules + `fwsnap`). `iptables filter` + `ipset` handles Dual-WAN / Keenetic LTE backup and scales to future providers with many prefixes, while `ip route prohibit` in `table main` closes the firewall-rebuild window to zero, survives Merlin's `ip rule flush` and `stop` automatically, and stops Keenetic `fastnat` on `main`.
- **Tradeoffs accepted:** Two coordinated layers to maintain and tear down cleanly; rare edge case where a Merlin user runs a firmware OpenVPN/WireGuard client *outside* Tunnel Director whose table copies `main` (documented, and controllable via `advanced.vpn_only.route_max: 0`).

---

## 5. Detailed Design

### 5.1 Configuration Schema (`vpn-director.json`)

Both sections are optional and omitted from `vpn-director.json.template` (like `paused_clients` and `tunnel_director.interfaces`), so existing configurations remain clean and `configure.sh` automatically preserves user-configured `vpn_only` settings across wizard runs.

```json
{
  "vpn_only": {
    "services": ["anthropic"]
  },
  "advanced": {
    "vpn_only": {
      "chain": "VPD_VPN_ONLY",
      "ipset": "VPD_VPN_ONLY",
      "route_proto": 199,
      "route_max": 64
    }
  }
}
```

- `vpn_only.services`: Array of lowercase service IDs (currently only `"anthropic"`). Absent or empty disables the feature completely.
  - On the router (`lib/vpnonly.sh`), unknown or non-string entries are logged with `WARN` and ignored (never aborting apply).
  - In Go API / Telegram bot, toggling validates the service ID against the known catalog (`vpnconfig.KnownVPNOnlyServices()`).
- `advanced.vpn_only` defaults (loaded in `lib/config.sh`, with fallbacks in `lib/vpnonly.sh`):
  - `chain`: `"VPD_VPN_ONLY"` (validated: 1–24 chars `[A-Za-z0-9_-]`, leaving room for `_NEW`).
  - `ipset`: `"VPD_VPN_ONLY"` (validated: 1–27 chars `[A-Za-z0-9_-]`, leaving room for `_NEW`).
  - `route_proto`: `199` (validated: decimal integer `100..253`, outside kernel reserved `0..18` and common daemon protocols).
  - `route_max`: `64` (validated: decimal integer `0..1024`; `0` disables Layer 2 routing guards while keeping Layer 1 active).
- Invalid `advanced.vpn_only` values are logged with `ERROR` and cause `vpnonly_apply` to fail before touching live rules (same fail-early discipline as `guard_layout_check`).

### 5.2 Service Catalog & ASN Prefix Lifecycle

#### Service Definition: `anthropic`
- **ID:** `anthropic`
- **Display name:** `Anthropic`
- **ASN:** `AS399358`
- **Curated built-in baseline (IPv4):**
  - `160.79.104.0/21` (encompasses inbound `160.79.104.0/23` and outbound `160.79.104.0/21`)
  - `153.61.208.0/20` (outbound)
  - `153.61.224.0/22` (inbound)
- **Effective prefix set (our design call):** Union of the curated built-in baseline and the latest validated dynamic ASN list (fetched or cached), deduplicated with redundant sub-prefixes covered by a broader prefix in the union collapsed (e.g. `160.79.104.0/23` is covered by `160.79.104.0/21`).
  - *Rationale:* Guarantees documented Anthropic ranges are never lost if a BGP collector transiently drops a prefix, while automatically picking up any new IPv4 prefixes Anthropic announces under `AS399358`.

#### External Sources for `AS399358` (tried in order; first valid wins)
1. **RIPEstat** (`RIPEstat`):
   `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS399358`
   Extracted via `jq -r '.data.prefixes[]?.prefix // empty'` (no jq regex; pipes directly into IPv4 validator).
2. **`ipverse/as-ip-blocks` via GitHub** (`ipverse`):
   `https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/399358/ipv4-aggregated.txt`
3. **`ipverse/as-ip-blocks` via jsDelivr** (`ipverse`):
   `https://cdn.jsdelivr.net/gh/ipverse/as-ip-blocks@master/as/399358/ipv4-aggregated.txt`

Download timeout: `8s` per URL via `download_file` (because `lib/common.sh`'s `download_file` runs `wget -T $t -t 3` then `curl --max-time $t` — up to `4 × t` per host on Merlin, so `8s` caps a 3-host blackhole at `96s`, safely inside `--wait`'s 120s lock timeout); down-host skipping within a run follows the same pattern as `_IPSET_DOWN_HOSTS` in `lib/ipset.sh`.

#### Strict Feed Validation (Anti-Brick Guard)
Every downloaded list (and every cached `.cidrs` file before use) MUST pass all checks, or the entire file is refused:
1. `_zone_parse` validation (valid IPv4 CIDR `a.b.c.d/len`, no leading zeros, no host bits set past prefix, IPv6 lines skipped, zero malformed lines, at least 1 IPv4 network).
2. **Prefix length floor:** Every prefix length must be `>= 16` (and `<= 32`).
3. **Total address cap:** Merged unique IPv4 address count (via `_zone_count`) must be `<= 262144` (`/14` equivalent) per service.
4. **No private/reserved/bogon overlap:** Reject any prefix that overlaps `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, or `240.0.0.0/4`.

#### Storage & Cache Layout
Stored under `<data_dir>/vpn-only/` (mode `0755`, files `0644`, written atomically via `mktemp` + `chmod 644` + `mv`, refusing symlinks):
- `<service>.cidrs` — canonical sorted effective merged IPv4 CIDR list (one per line) written on every normal fetch or offline fallback (never by `--offline`). Go daemons (`LoadVPNOnlyStatus`) and `status` read active prefixes from this single file without duplicating the built-in baseline in Go.
- `<service>.meta.json` — version 1 metadata for `status`, Web UI, and Telegram bot:
  ```json
  {
    "version": 1,
    "service": "anthropic",
    "asn": "AS399358",
    "source": "RIPEstat",
    "updated_at": "2026-12-02T03:00:12Z",
    "prefixes": 3,
    "addresses": 7168
  }
  ```
  (`source` is `"RIPEstat"`, `"ipverse"`, or `"builtin"` if no external fetch has succeeded yet; `updated_at` omitted or empty if clock `< IPSET_CLOCK_FLOOR` as in `ipset.sh`).

#### Resolution Order on `apply` vs `update` *(cache fallback semantics: designer's call)*
- **`vpnonly_apply --offline` (boot pre-wait and `apply tunnel` interface refresh):**
  - If `<data_dir>/vpn-only/<service>.cidrs` exists and passes strict validation -> use it (unioned with built-in baseline).
  - Else -> use the in-memory built-in baseline **without** writing `<service>.cidrs` or `<service>.meta.json`. This guarantees that on first boot, the post-boot-wait `vpnonly_apply` still sees no cache and performs one live ASN fetch once WAN is up.
- **Normal `apply` / `apply vpn-only`:**
  1. If `<data_dir>/vpn-only/<service>.cidrs` exists and passes strict validation (and `--force` / `IPSET_FORCE_UPDATE=1` is not set) -> use it (unioned with built-in baseline). **Zero network calls**, so routine firmware hooks (`firewall-start`, Keenetic 30-minute DHCP `netfilter.d`, `wan-event`) never block on external hosts.
  2. Else (no valid `.cidrs`, or `--force`): attempt one fetch across external sources (`RIPEstat` -> `ipverse` GitHub -> `ipverse` jsDelivr).
     - On valid fetch: write merged effective list to `<service>.cidrs` and metadata (`source: "RIPEstat"|"ipverse"`) to `<service>.meta.json`.
     - On failure of all sources: log `WARN`; if a previously valid `.cidrs` existed (during `--force`), keep it; otherwise write the built-in baseline to `<service>.cidrs` and metadata (`source: "builtin"`) to `<service>.meta.json`. **Never fails or leaves protection unapplied due to offline sources.** A router that first enabled the service offline stays on `"builtin"` across routine applies until the next daily `vpn-director.sh update` (03:00 cron), manual `update` / Web UI "Update IPsets", or `apply --force`.
- **`apply` at boot (`_ipset_boot_wait`):**
  - If `vpn_only.services` is non-empty and boot wait will sleep, run `vpnonly_apply --offline` + `fwsnap_save_filter` + `_routes_cron_sync` **before** `_ipset_boot_wait`, so direct-WAN blocking is active immediately instead of waiting 60s; after `_ipset_boot_wait`, normal `vpnonly_apply` runs (fetching once if no cache existed yet).
- **`update` (`vpn-director.sh update`):**
  - `vpnonly_update` fetches live ASN prefixes for every enabled service from external sources.
  - On valid fetch: writes merged effective `.cidrs` + `.meta.json`.
  - On failure of all sources: logs `WARN`, keeps existing valid `.cidrs` (or writes/uses `"builtin"` if none existed yet), and does not abort the rest of `update` (and does not touch country `freshness.json`).
  - Followed by `vpnonly_apply --offline` to install the updated/retained list.

### 5.3 Platform Contract Extension (`lib/platform.sh`)

Add one contract function to `lib/platform.sh`, implemented in both `merlin.sh` and `keenetic.sh`:

- **`platform_vpn_ifaces`**: Prints Linux interface names of all firmware VPN **client** tunnels on stdout (one per line, sorted/unique), returning `0` (empty output is valid when no firmware VPN clients exist).
  - **Asuswrt-Merlin (`merlin.sh`):** All `wgcN` and `ovpncN` -> `tun1N` present in `rt_tables` (regardless of `vpn_clientN_rgw` mode, because any `wgcN`/`tun1N` is a VPN client interface, never an ISP WAN; `tun2N` OpenVPN server interfaces are never listed).
  - **KeeneticOS (`keenetic.sh`):** All `OpenVPNN` -> `ovpn_brN` and `WireguardN` -> `nwgN` reported by RCI `show/interface` (even while disconnected, so iptables `-o <iface>` already allows the interface the instant it reconnects).
- In `lib/vpnonly.sh`, the full allowed VPN egress interface list is the deduplicated union of:
  1. `platform_vpn_ifaces`
  2. Kept interface tunnels from `tunnel_director.interfaces` (`iftunnel_init`)
  3. Mapped interface names of configured keys in `tunnel_director.tunnels` (except `main`, via `vpd_tunnel_iface`) — resilience fallback if Keenetic RCI is momentarily silent during an apply.
  - Safety filter: explicitly exclude `main`, `lo`, `platform_wan_if`, and `platform_lan_ifaces` so a misconfiguration can never whitelist WAN or LAN.

### 5.4 Router Enforcement Module (`router/opt/vpn-director/lib/vpnonly.sh`)

#### Layer 1: `ipset` + `iptables filter` (`FORWARD` + `OUTPUT`)
1. **IPSet (`VPD_VPN_ONLY`):**
   - Built as `${VPN_ONLY_IPSET}_NEW` (`hash:net family inet`) and swapped atomically (`ipset swap` + `ipset destroy`) when the live set already exists, or created directly when absent (destroying on partial failure).
2. **Filter chain (`VPD_VPN_ONLY`):**
   - Built into `${VPN_ONLY_CHAIN}_NEW` and swapped atomically (make-before-break) into position 1 of both `filter FORWARD` and `filter OUTPUT`:
     ```
     -A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
     -A VPD_VPN_ONLY -o <vpn_iface_1> -j RETURN
     -A VPD_VPN_ONLY -o <vpn_iface_2> -j RETURN
     ...
     -A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
     ```
   - If the kernel/iptables refuses `-j REJECT --reject-with icmp-admin-prohibited` (e.g., missing `xt_REJECT`), fall back to `-j DROP` with a `WARN`.
   - Cutover sequence:
     1. Finish any interrupted `_NEW` swap first (same principle as `swap_fw_chain`).
     2. Create and populate `${VPN_ONLY_CHAIN}_NEW`.
     3. Insert `-I FORWARD 1 -j ${VPN_ONLY_CHAIN}_NEW` and `-I OUTPUT 1 -j ${VPN_ONLY_CHAIN}_NEW` ahead of any existing jumps.
     4. Remove all jumps to `${VPN_ONLY_CHAIN}` from `FORWARD` and `OUTPUT`.
     5. Delete old `${VPN_ONLY_CHAIN}` and rename `${VPN_ONLY_CHAIN}_NEW` -> `${VPN_ONLY_CHAIN}` (`iptables -t filter -E`).
   - Why Xray works seamlessly: Xray TPROXY intercepts LAN TCP/UDP in `mangle PREROUTING` and delivers locally to `lo` (`INPUT`), never entering `filter FORWARD`; Xray's upstream connection targets the proxy server IP, never an Anthropic prefix. Meanwhile, protocols TPROXY skips (like ICMP from an Xray client) hit `FORWARD` + `table main` and are cleanly blocked instead of leaking over WAN.

#### Layer 2: Routing-Layer Guard (`ip route prohibit` in `table main`)
- Active when enabled prefixes count `N` satisfies `1 <= N <= VPN_ONLY_ROUTE_MAX` (default 64):
  - For each CIDR: `ip route replace prohibit <cidr> proto $VPN_ONLY_ROUTE_PROTO table main`.
  - Prune stale routes: inspect `ip -4 route show table main proto $VPN_ONLY_ROUTE_PROTO` and delete any `prohibit` route whose prefix is no longer in the desired list (`ip route del prohibit <cidr> proto $VPN_ONLY_ROUTE_PROTO table main`).
  - Record applied CIDRs atomically in `/tmp/vpn-director/vpn_only_routes` (one `<cidr>` per line; directory held to `ensure_owned_dir`).
- When `N > VPN_ONLY_ROUTE_MAX` or `VPN_ONLY_ROUTE_MAX == 0`:
  - Remove any existing `proto $VPN_ONLY_ROUTE_PROTO` routes from `table main` and remove `/tmp/vpn-director/vpn_only_routes` (logging a `WARN` if capped by `route_max > 0`).
- If `ip route replace` fails for a prefix: log `WARN`, do not abort Layer 1.

#### Teardown (`vpnonly_stop` / when `vpn_only.services` is empty)
1. Remove `filter.rules` snapshot (`fwsnap_remove_filter`).
2. Remove `FORWARD` and `OUTPUT` jumps to `VPD_VPN_ONLY` (and any interrupted `_NEW`), flush and delete chain(s).
3. Delete all `proto $VPN_ONLY_ROUTE_PROTO` `prohibit` routes from `table main` and remove `/tmp/vpn-director/vpn_only_routes`.
4. Destroy `VPD_VPN_ONLY` (and `_NEW`) ipset.

### 5.5 Persistence Across `stop`, Firewall Rebuilds, WAN Events, and Cron

This is critical to the anti-leak guarantee:

1. **`vpn-director.sh stop` behavior:**
   - **Full `stop` (`vpn-director.sh stop`):** Stops Xray and Tunnel Director and writes `/tmp/vpn-director/stopped` as today, **leaves `vpn_only` completely intact** (ipset, `filter` chain/jumps, `table main` `prohibit` routes, `filter.rules` snapshot, `/tmp/vpn-director/vpn_only_routes`). Logs an INFO note when `vpn_only` remains active.
   - **Component stops (`stop xray`, `stop tunnel`):** Leave `vpn_only` intact.
   - **Explicit `stop vpn-only`:** Runs `vpnonly_stop`, cleanly tearing down all `vpn_only` state and `filter.rules`.
   - **Disabling in config + `apply` / `apply vpn-only`:** `vpnonly_apply` sees empty `vpn_only.services` and runs `vpnonly_stop`.

2. **Firewall snapshot & restore (`lib/fwsnap.sh`, `lib/fwsnap-restore.sh`, hooks):**
   - `fwsnap.sh` gains `filter.rules` handling:
     - `_fwsnap_filter` snapshots `VPD_VPN_ONLY` chain (`:VPD_VPN_ONLY - [0:0]`, its rules, and `-I FORWARD 1 -j VPD_VPN_ONLY`, `-I OUTPUT 1 -j VPD_VPN_ONLY`) when the chain exists in `iptables -t filter -S`.
     - `fwsnap_save` writes `mangle.rules`, `nat.rules`, and `filter.rules`.
     - `fwsnap_save_filter` writes/removes ONLY `filter.rules` (used by `apply vpn-only` so toggling while stopped never touches `mangle.rules`/`nat.rules`).
     - `fwsnap_remove` removes `mangle.rules` and `nat.rules` ONLY (preserving `filter.rules` across full `stop`!).
     - `fwsnap_remove_filter` removes `filter.rules` (used by `stop vpn-only` and `vpnonly_stop`).
   - `fwsnap-restore.sh`:
     - Accepts `mangle|nat|filter`.
     - `mangle` and `nat` remain gated by `[ ! -e "$VPD_STOPPED_FILE" ] || exit 0`.
     - **`filter` runs EVEN WHEN `$VPD_STOPPED_FILE` exists** (because `filter.rules` only exists while `vpn_only` is active!). Checks `trusted "$snap"`, checks whether `FORWARD` and `OUTPUT` both already have `-j <chain>` and `<chain>` is non-empty; if either jump or chain body is missing, feeds a filtered copy to `iptables-restore --noflush` inserting only missing jumps at position 1.
   - **Hooks:**
     - `router/opt/vpn-director/hooks/firewall-start` (Asuswrt-Merlin): invoke `"$VPD_RESTORE" filter` alongside `"$VPD_RESTORE" mangle`.
     - `router/opt/etc/ndm/netfilter.d/50-vpn-director.sh` (KeeneticOS): already dispatches `filter` to `"$VPD_RESTORE" "$table"`; verify it works unchanged.

3. **Minute check (`cmd_ensure_routes` & `_routes_cron_wanted`):**
   - `_routes_cron_wanted` also returns true when `/tmp/vpn-director/vpn_only_routes` is non-empty.
   - `cmd_ensure_routes` checks `vpn_only` **even when `VPD_STOPPED_FILE` exists**:
     - If `/tmp/vpn-director/vpn_only_routes` is non-empty, verify all recorded CIDRs exist in `ip -4 route show table main proto $VPN_ONLY_ROUTE_PROTO` (fast check, no config/jq on a healthy minute — state file stores proto header or uses a tiny helper). If any route is missing, take lock and run `COMPONENT=vpn-only cmd_apply` (which preserves `VPD_STOPPED_FILE`).
   - When `VPD_STOPPED_FILE` is absent, existing fuse and tunnel route checks run as before.

4. **Tunnel changes refresh allowed VPN interfaces:**
   - When `apply tunnel` or `restart tunnel` runs and `vpn_only.services` is non-empty, call `vpnonly_apply --offline` after `tunnel_apply` so any newly added/removed `tunnel_director.interfaces` immediately updates the `-o <iface> -j RETURN` rules in `VPD_VPN_ONLY`.

### 5.6 CLI Integration, Ordering, and Failure Semantics (`vpn-director.sh`)

#### Execution Order & Failure Semantics *(designer's call)*
`vpnonly_validate_config` is separated from `vpnonly_apply`:
- **Config validation (`vpnonly_validate_config`):** Validates `advanced.vpn_only` (`chain`, `ipset`, `route_proto`, `route_max`) before touching any live rule. Invalid config logs `ERROR` and **hard-fails (`rc 1`)** across all commands (`apply`, `apply vpn-only`, `restart`, `update`), matching `guard_layout_check`.
- **Independence from country ipsets:** `vpn_only` has no dependency on country lists, Xray, or Tunnel Director.
  - In **full `apply` (`""|all`)**:
    1. `vpnonly_validate_config` (fail early on bad config).
    2. Pre-boot-wait: if `vpn_only.services` is non-empty and boot wait will sleep, run `vpnonly_apply --offline` + `fwsnap_save_filter` + `_routes_cron_sync` (soft-failing runtime errors).
    3. `_ipset_boot_wait`.
    4. Run `vpnonly_apply` + `fwsnap_save_filter` + `_routes_cron_sync` **before** `_ensure_ipsets` so broken/missing country lists cannot block `vpn_only` enforcement.
    5. Existing `_ensure_ipsets` -> `_apply_all_routing` -> `VPD_FUSE_RECHECK` -> `_routes_cron_sync` -> `fwsnap_save`.
  - In **`update`**:
    1. `vpnonly_validate_config`.
    2. After `_ipset_boot_wait`: run `vpnonly_update` + `vpnonly_apply --offline` + `fwsnap_save_filter` + `_routes_cron_sync` **before** country `IPSET_MISSING` abort, so `vpn_only` prefixes are refreshed and enforced even when a country list is missing.
    3. Existing country `ipset_update_all` -> `ipset_facts_prune` -> `ipset_verdict_write` -> `IPSET_MISSING` check -> `_apply_all_routing` -> `_routes_cron_sync` -> `fwsnap_save`.
- **Runtime Layer 1 (`ipset`/`iptables`) error handling:**
  - Inside `vpnonly_apply`, even if Layer 1 (`ipset` or `filter` chain/jumps) fails at runtime (e.g., busy xtables lock), Layer 2 (`ip route prohibit` in `table main`) is still synced so direct `main` egress remains blocked, an `ERROR` is logged, and `vpnonly_apply` returns `1`.
  - **`apply vpn-only` and `restart vpn-only`:** propagate `rc 1` (hard fail) so `POST /api/vpn-only` returns `500 {"saved": true}` and Telegram `/vpnonly` reports the apply error.
  - **Full `apply`, `update`, and `restart`:** soft-fail a runtime `vpnonly_apply` error (already logged at `ERROR`, continuing without aborting under `set -e`), matching `tproxy_apply` and `tunnel_apply` so Xray, Tunnel Director, `fwsnap_save`, and `S99vpn-director start`'s `vpn-director.sh cron install` still execute.

#### CLI Commands
- `vpn-director.sh status [tunnel|xray|ipset|vpn-only]`
  - Full `status` appends `=== VPN-Only Direct Block ===` (compact: enabled services, prefix count + CIDR list when `<= 10`, source & last update date, filter chain/jumps check, route guard count; or `disabled` when none enabled).
  - `status vpn-only` prints full details including all active prefixes and exact `filter` / `ip route` rules.
- `vpn-director.sh apply [tunnel|xray|vpn-only]` (including `--dry-run`).
- `vpn-director.sh restart [tunnel|xray|vpn-only]`.
- `vpn-director.sh stop [tunnel|xray|vpn-only]`.
- `vpn-director.sh update` — refreshes enabled `vpn_only` ASN lists + country sets + applies all.
- `router/files.manifest` — add `common   router/opt/vpn-director/lib/vpnonly.sh`.

### 5.7 Go Backend (`server/`), Web UI (`web/`), and Telegram Bot

#### `server/internal/vpnconfig/`
- `VPNOnlyConfig { Services []string }` on `VPNDirectorConfig` (`json:"vpn_only,omitempty"`).
- `vpnonly.go`:
  - Service catalog (`KnownVPNOnlyServices()`) containing `anthropic` (`AS399358`).
  - Helpers: `IsKnownVPNOnlyService`, `VPNOnlyEnabled`, `SetVPNOnlyService` (omits `VPNOnly` when slice becomes empty), and read-only loader `LoadVPNOnlyStatus(dataDir, cfg)` reading `<data_dir>/vpn-only/<id>.cidrs` and `<id>.meta.json` if present (ignoring unreadable/missing files gracefully).

#### `server/internal/service/`
- Add `ApplyVPNOnly() error` to `VPNDirector` interface (`vpn-director.sh --wait apply vpn-only`, bounded by `ApplyTimeout`).
- `devmode/executor.go`: `apply` already accepts any component argument; update mock `status` output if helpful.

#### Web API (`server/internal/webapi/`)
- `GET /api/vpn-only`:
  Returns list of known services with their enabled state and cached metadata (prefixes, source, updated_at).
- `POST /api/vpn-only`:
  Request body: `{"service": "anthropic", "enabled": true}` (atomic per-service toggle so concurrent toggles of future services never race).
  - Validates `service` against known catalog (`400` on unknown/empty).
  - Takes `OpMutex` (`lockLongOp` with `applyDeadline`).
  - Updates `vpn-director.json` via `Config.UpdateVPNConfig`, then runs `deps.VPN.ApplyVPNOnly()`.
  - Uses `writeSaveApplyResult` (`200 {"ok": true}`, or `500 {"error": ..., "saved": true}` if only apply failed).

#### Web UI (`web/src/`)
- New card **"VPN-Only Services (Block Direct WAN)"** in `SettingsTab.vue` (placed above Version/Configuration, matching "settings" mental model; kept clean so adding OpenAI/Gemini later is just another row from `GET /api/vpn-only`):
  ```
  ┌──────────────────────────────────────────────────────────┐
  │ VPN-Only Services (Block Direct WAN)                     │
  │                                                          │
  │  Anthropic (AS399358)                        [ Enabled ] │
  │  3 IPv4 prefixes · RIPEstat · updated 2026-12-02 03:00   │
  │  153.61.208.0/20, 153.61.224.0/22, 160.79.104.0/21       │
  └──────────────────────────────────────────────────────────┘
  ```
- Clicking the toggle calls `POST /api/vpn-only`, shows a loading indicator while applying, reloads `GET /api/vpn-only`, and shows an error alert if save/apply fails (refreshing state if `saved: true`, matching `ExclusionsTab.vue`).

#### Telegram Bot (`server/internal/handler/`, `server/internal/bot/`)
- New command **`/vpnonly`** (registered in `RegisterCommands()` as `"Block direct WAN to VPN-only services"`, added to `/start` help text in `misc.go`, wired in `bot.go` and `router.go`).
- Handler `VPNOnlyHandler` (`server/internal/handler/vpnonly.go`):
  - `/vpnonly` (no args): displays each known service with status (`✅` / `⬜`), ASN, cached prefix count & source (if enabled/cached), and inline toggle buttons using explicit target callbacks `vpnonly:set:<id>:on` / `vpnonly:set:<id>:off` (idempotent on double-tap).
  - `/vpnonly <service> on|off`: direct CLI-style shortcut that applies immediately and replies with updated status.
  - On toggle: updates `vpn-director.json` under config lock (`UpdateVPNConfig`), runs `deps.VPN.ApplyVPNOnly()`, and updates the message (or shows save/apply error clearly).
  - Calling `/vpnonly` clears active stateful prompts (`wizard`, `clients`, `exclude`, `subs`), matching `/clients` and `/exclude`.

---

## 6. Testing Strategy

- **Router Bats unit & integration tests (`router/test/`):**
  - ASN prefix parser & anti-brick validator (valid RIPEstat JSON, valid ipverse text, IPv6 skipped, malformed lines, `/0` and `/15` refused, RFC1918/loopback/bogon overlap refused, total address cap refused, sub-prefix collapsing with built-in baseline).
  - Source fallback order (RIPEstat -> ipverse GitHub -> ipverse jsDelivr -> cache -> built-in baseline; down-host skip).
  - `vpnonly_apply` / `vpnonly_stop` on both `VPD_PLATFORM=merlin` and `VPD_PLATFORM=keenetic`: atomic ipset swap, atomic `filter` chain swap, `FORWARD`/`OUTPUT` pos 1 jumps, `-o <vpn_iface>` allowlist (excluding WAN/LAN/`main`), `REJECT` fallback to `DROP`, Layer 2 `ip route prohibit` + `route_max` cap + stale route pruning.
  - `stop` persistence: full `vpn-director.sh stop` preserves `vpn_only` rules, routes, and `filter.rules`; `stop vpn-only` removes them.
  - `fwsnap.sh` + `fwsnap-restore.sh filter`: restores even when `VPD_STOPPED_FILE` exists, skips when jumps+chain already intact, rejects untrusted directory/symlink.
  - `cmd_ensure_routes`: self-heals missing `vpn_only` routes even when `VPD_STOPPED_FILE` exists, without clearing `VPD_STOPPED_FILE`.
  - `configure.sh`: preserves `vpn_only` section across wizard regeneration.
- **Go unit tests (`server/`):**
  - `vpnconfig`: catalog, JSON round-trip/omitempty, toggle idempotency, metadata/cidrs loading.
  - `service`: `ApplyVPNOnly` command invocation.
  - `webapi`: `GET /api/vpn-only` and `POST /api/vpn-only` (success, invalid service 400, apply failure 500 with `saved: true`, lock busy 503).
  - `handler` & `bot`: `/vpnonly` command, args, inline callback `vpnonly:set:...`, idempotent double-tap, routing, `/start` help & `RegisterCommands`.
- **Web UI build verification:** `make build-webui` (TypeScript + Vite build).

---

## 7. What's Left to the Builder

- Exact awk implementation for bogon/overlap detection and supernet sub-prefix collapsing (must stay POSIX BusyBox 1.25 compatible, no `^` operator, no leading-zero octal issues).
- Exact format of `/tmp/vpn-director/vpn_only_routes` (e.g., whether to record `route_proto` in a header or separate file so `cmd_ensure_routes` needs no `jq`).
- Exact helper factoring between `lib/ipset.sh` and `lib/vpnonly.sh` (e.g., sourcing `_zone_parse` / `_zone_count` from `ipset.sh` vs shared helper).
- Exact CSS/markup styling of the `VPN-Only Services` card in `SettingsTab.vue` matching existing `.card`, `.kv`, `.badge`, `.btn` classes in `web/src/style.css`.
- Updating `.claude/rules/` documentation (`packet-flow.md`, `webui.md`, `telegram-bot.md`, `CLAUDE.md`) to reflect the new module, API endpoints, and bot command.
