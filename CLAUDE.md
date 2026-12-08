# VPN Director

Traffic routing system for home routers: Xray TPROXY, Tunnel Director, IPSet Builder.

Firmware-specific facts belong behind the platform contract in `lib/platform.sh`, implemented
per platform under `lib/platform/`: Asuswrt-Merlin (`merlin.sh`) and KeeneticOS (`keenetic.sh`).

## Commands

```bash
# Install
curl -fsSL https://raw.githubusercontent.com/zinin/vpn-director/master/install.sh | bash

# VPN Director CLI
/opt/vpn-director/vpn-director.sh status              # Show all status
/opt/vpn-director/vpn-director.sh apply               # Apply configuration
/opt/vpn-director/vpn-director.sh stop                # Stop Xray/routing (incl. forced vpn-only routes); fence automation, leave daemons & vpn-only direct-WAN block running
/opt/vpn-director/vpn-director.sh stop xray|tunnel    # One component, until the next full apply (hooks, the 03:00 update, a blown fuse's repair); its clients go direct meanwhile
/opt/vpn-director/vpn-director.sh restart             # Restart Xray, rebuild all in place without a stop
/opt/vpn-director/vpn-director.sh update              # Update ipsets + reapply; --force also accepts a list that shrank
/opt/vpn-director/vpn-director.sh update --accept CC=FP  # Take the refused file of CC the bot asked about (its button runs this; FP: pending[].fingerprint in freshness.json)
/opt/vpn-director/vpn-director.sh platform            # Platform facts as JSON (tunnels, WAN, password file)
/opt/vpn-director/vpn-director.sh cron install        # Schedule the daily update (S99 does this)
/opt/vpn-director/vpn-director.sh ensure-routes       # Put back a route a tunnel lost, the fuse a WAN event blew, or drifted vpn-only rules (cron, every minute)
/opt/vpn-director/vpn-director.sh hooks               # Merlin: our line into each of the five /jffs/scripts hooks, the rest kept (install and update run it)
/opt/vpn-director/vpn-director.sh --wait apply        # Queue for a running instance (120 s) instead of skipping
/opt/vpn-director/vpn-director.sh --unless-stopped apply  # Skip once "stop" has run (watchd's subscription watch)

# Component-specific commands
/opt/vpn-director/vpn-director.sh status tunnel       # Tunnel Director status only
/opt/vpn-director/vpn-director.sh status vpn-only     # VPN-only services status: direct-WAN block + forced-tunnel routes (--json for live kernel JSON)
/opt/vpn-director/vpn-director.sh apply vpn-only      # Apply VPN-only policy alone (zero DNS/network; updates forced routes if running; leaves stopped markers intact)
/opt/vpn-director/vpn-director.sh stop vpn-only       # Config-independent teardown of VPN-only block, forced ipset flush, and svcroute rules
/opt/vpn-director/vpn-director.sh restart xray        # Restart the Xray process, TPROXY applied again in place
/opt/vpn-director/vpn-director.sh restart xray-process  # Restart the Xray process, TPROXY rules kept

# Independent watchd lifecycle (does not stop main Xray or remove routes)
/opt/etc/init.d/S98vpn-director-watchd check          # Process check, not automation readiness
/opt/etc/init.d/S98vpn-director-watchd restart        # Restart monitoring and subscription automation
/opt/vpn-director/telegram-bot --watchd-capabilities   # Read-only ownership contract; no token/config needed

# Subscriptions: add, refresh, rename, delete (a menu)
/opt/vpn-director/import_server_list.sh
```

```bash
# Build (from the repository root)
make build-webui         # Vue SPA -> go:embed -> webui binary
make build-all           # all three daemons for arm64, arm and mipsle
make -C server test      # Go tests
make test-windows        # Windows tray cross-platform Rust tests (cd windows && cargo test)

# Web UI in development: plain HTTP, testdata/dev paths, mock shell, admin/admin
cd server && go run ./cmd/webui --dev

# Watchd in development: testdata/dev paths, fake prober and mock shell; not router acceptance
cd server && go run ./cmd/watchd --dev
```

## Architecture

| Path | Purpose |
|------|---------|
| `router/opt/vpn-director/vpn-director.sh` | Unified CLI entry point |
| `router/opt/vpn-director/lib/common.sh` | Core utilities: log, tmp_file, download_file, resolve_ip |
| `router/opt/vpn-director/lib/platform.sh` | Platform detection (`VPD_PLATFORM`) and loader of the platform contract |
| `router/opt/vpn-director/lib/platform/merlin.sh` | Asuswrt-Merlin implementation: nvram, rt_tables, cru; the tunnels' own tables 2000+idx |
| `router/opt/vpn-director/lib/platform/keenetic.sh` | KeeneticOS implementation: RCI, ip-full, insmod, cron.d |
| `router/opt/vpn-director/lib/iftunnel.sh` | Interface tunnels (`tunnel_director.interfaces`): table 2000+idx, route, NAT/MSS; the `vpd_*` layer the core calls for any tunnel |
| `router/opt/etc/ndm/*/50-vpn-director.sh` | KeeneticOS hooks: firewall rebuilds, WAN, tunnel interfaces |
| `server/internal/platform/` | Platform name and password file for the daemons |
| `router/files.manifest` | Shipped files with platform tags; read by `install.sh` and the updater |
| `router/opt/vpn-director/lib/firewall.sh` | Firewall helpers: chain, rule, block/allow host |
| `router/opt/vpn-director/lib/config.sh` | JSON config loader (vpn-director.json → shell vars) |
| `router/opt/vpn-director/lib/ipset.sh` | IPSet module: ensure, update, status |
| `router/opt/vpn-director/lib/tunnel.sh` | Tunnel Director module: apply, stop, status |
| `router/opt/vpn-director/lib/tproxy.sh` | Xray TPROXY module: apply, stop, status |
| `router/opt/vpn-director/lib/vpnonly.sh` | VPN-Only Services (`block` direct-WAN IPv4 + `tunnel` forced routing): strict `filter` `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED` Xray bypass, guarded `proto 199` `table main` routes, config/state recovery, drift checks, live JSON status |
| `router/opt/vpn-director/lib/vpnonly-services.json` | Static VPN-only service catalog (single source of truth; Go parity tested in `server/internal/vpnconfig/vpnonly.go`) |
| `router/opt/vpn-director/lib/guard.sh` | Forced service `svcroute` rules (`pref_base - 2`/`- 1`, 16382–16383, excluded from fuse), ip rule guards by source and LAN interface (16895–16898), direct rule (`fwmark 0x200/0x200 lookup main`, 16894), and Merlin's pref 0 fuse + pref 1 anchor |
| `router/opt/vpn-director/lib/fwsnap.sh` | Snapshot of our mangle, nat, and filter (`VPD_VPN_ONLY`) rules after every apply (`/tmp/vpn-director/fwsnap/`); full `stop` removes `mangle.rules` and `nat.rules` while keeping `filter.rules` until `stop vpn-only` |
| `router/opt/vpn-director/lib/fwsnap-restore.sh` | POSIX sh the firmware hooks run before their apply: puts the snapshot back (`iptables-restore --noflush`) unless the table still holds our rules; `filter` restores even while stopped |
| `router/opt/vpn-director/lib/xrayconf.sh` | Xray config.json from a server's stored outbound (legacy VLESS records built), `xray run -test` before it replaces the live one |
| `router/opt/vpn-director/lib/subscription.sh` | Subscription decoder: share links (vless, vmess, trojan, ss, hysteria2), base64 or plain, and Xray JSON, into servers with a ready outbound |
| `testdata/subscription/` | Cases both subscription decoders (shell and Go) must decode alike |
| `router/opt/vpn-director/lib/substore.sh` | Subscription files (`<data_dir>/subscriptions/<id>.json`): order, ids, names, the write under the config lock; the twin of `vpnconfig/substore.go` |
| `testdata/substore/` | Synthetic subscription files both stores (shell and Go) must list alike |
| `router/opt/etc/init.d/S99vpn-director` | Entware init.d script for startup |
| `router/opt/vpn-director/hooks/firewall-start` | Asuswrt-Merlin hook for firewall reload, called from the shared `/jffs/scripts/firewall-start` by one line |
| `router/opt/vpn-director/hooks/wan-event` | Asuswrt-Merlin hook for WAN events, called from the shared `/jffs/scripts/wan-event` by one line |
| `router/opt/vpn-director/hooks/nat-start` | Asuswrt-Merlin hook after a rebuild of nat, called from the shared `/jffs/scripts/nat-start` by one line |
| `router/opt/vpn-director/hooks/openvpn-event` | Asuswrt-Merlin hook on an OpenVPN client's route-up (`tun11`-`tun15`), called from the shared `/jffs/scripts/openvpn-event` by one line |
| `router/opt/vpn-director/hooks/wgclient-start` | Asuswrt-Merlin hook after a WireGuard client starts, called from the shared `/jffs/scripts/wgclient-start` by one line |
| `router/test/` | Bats tests (unit/, integration/) |
| `router/opt/vpn-director/vpn-director.json.template` | Unified config template |
| `router/opt/etc/xray/config.json.template` | Xray server config template |
| `install.sh` | Interactive installer |
| `server/cmd/bot/main.go` | Telegram management and watchd notification delivery; no subscription watcher |
| `server/cmd/webui/main.go` | Web UI daemon: HTTPS server, DI, dev mode |
| `server/cmd/watchd/` | `vpn-director-watchd`: monitoring, subscription automation and queue, one socket-owned runtime |
| `server/internal/monitor/` | Endpoint checks, `vpn-director-probe`, schedule, WAN guard and fresh failover evidence |
| `server/internal/subwatch/` | Watchd's SOCKS probe, subscription walk, failover, preferred return, pending restore, periodic subscription refresh, and the keeper that holds Xray on a working server |
| `server/internal/watchcompat/` | Read-only capability gate for installed and running bot executables |
| `server/internal/notifications/` | Watchd's durable events, per-chat delivery progress, subscription-health, country-list and VPN-only drift transitions |
| `server/internal/vpnonlydrift/` | Read-only daily IPv4 prefix drift checker for enabled VPN-only services (`watchd`): every source of a service's catalog `drift` (ARIN RDAP organizations, RIPEstat ASNs, published plain-text lists), `ignore` prefixes count as covered, a service without sources is skipped quietly |
| `server/internal/countrylists/` | The country lists' verdict (`<data_dir>/ipsets/freshness.json`, written by `update`): its contract, and watchd's rule that a week without one means the daily update is not running; `pending`, the refused files waiting for the owner, which the bot reads |
| `server/internal/listasks/` | The bot's question about a country list the size check refused, once per file and chat; its button (`handler/lists.go`) runs `update --accept` |
| `server/internal/watchdapi/` | Unix IPC: independent monitor/watch status, recipient sync, pending events and ack |
| `server/internal/endpoint/` | One address of one server as the walk dials it: `PerAddress`, `ServerForDial`, `DialKey`, the monitor's `Key` |
| `server/internal/netpath/` | Path dialing (`DialPath`, SO_BINDTODEVICE/SO_MARK control), readiness markers and TCP reach |
| `router/opt/etc/init.d/S98vpn-director-watchd` | Entware init.d script of the server monitor |
| `server/internal/webapi/` | HTTP API: router, JWT middleware, handlers, response deadlines |
| `server/internal/webapi/handler_self.go` | Passwordless `/api/self` self-control API for opted-in LAN IPv4 clients |
| `server/internal/webapi/platform_cache.go` | 20 s singleflight cache of `vpn-director.sh platform` |
| `server/internal/subscription/` | Go subscription decoder, the twin of `lib/subscription.sh`; resolution and import summaries |
| `server/internal/auth/` | Password check against the platform password file, JWT issue and validation |
| `web/` | Vue 3 SPA, embedded into the webui binary with `go:embed` |
| `windows/` | Rust Windows tray client: cross-platform core in `src/*.rs`, Win32 shell in `src/win/` |
| `windows/installer/vpn-director-tray.iss` | Per-machine Inno Setup installer for the Windows tray client (writes machine defaults to `HKLM\SOFTWARE\VPN Director Tray`) |
| `router/opt/vpn-director/setup_telegram_bot.sh` | Bot configuration script |

## Key Concepts

**Automation ownership**: `vpn-director-watchd` owns monitoring and automatic failover;
Telegram is a management/delivery client, not a prerequisite. Monitor and watch states are
independent (`GET /api/monitor`, `GET /api/watch`, bot `/status`). Old installed or running bot
bytes keep automation `incompatible` without disabling monitoring. Disabling `monitor.enabled`
stops endpoint monitoring/prober, not watchd's legacy failover. See `watchd.md` for upgrade,
shutdown, durable notification and recovery contracts.

**Tunnel Director**: Routes LAN client traffic through VPN tunnels with exclusion-based logic.
```json
{
  "tunnel_director": {
    "tunnels": {
      "wgc1": { "clients": ["192.168.50.0/24"], "exclude": ["<country_code>"] },
      "OpenVPN0": { "clients": ["192.168.1.5"], "exclude": ["<country_code>"], "gateway": "10.73.149.1" }
    }
  }
}
```
- All traffic from `clients` goes through tunnel
- Traffic to destinations in `exclude` bypasses VPN (direct)
- A tunnel key is any id `platform_tunnels` lists (Merlin: `wgcN` from
  `/etc/iproute2/rt_tables`, and `ovpncN` while that OpenVPN client is in "VPN Director
  (policy rules)" mode, plus `main`; Keenetic: `OpenVPNN` and `WireguardN` from RCI, plus
  `main`); a key the platform does not list gets a warning, which on Merlin names the
  OpenVPN client's mode
- A tunnel key may also be an interface listed in `tunnel_director.interfaces` (an AmneziaWG
  `awg1` an Entware script brings up): Tunnel Director gives it table 2000+idx, its route, NAT
  and MSS (`lib/iftunnel.sh`); `ensure-routes` puts a route its re-creation took back
- A tunnel whose table holds no route refuses its clients' traffic (a `prohibit` rule per slot
  after the lookup range); one the platform does not list keeps a slot whose block rule refuses
  its clients while its table has no route (KeeneticOS keeps routing `WireguardN` while RCI is
  silent). While a firmware rebuild of the firewall has taken `TUN_DIR` away, each client's guards
  (`lib/guard.sh`: ip rules by source and LAN interface) keep it in its tunnel or refused, its
  address and CIDR exclusions direct
- A WAN coming up on Merlin flushes the ip rule list, guards and all. The fuse outlives it: per
  protected client (Tunnel Director's and Xray's) `from <client> iif br0 goto 1`, then `...
  prohibit`, at pref 0, which the flush leaves; and the anchor `1: from all nop`, which it takes.
  With the anchor the gotos lead on as before; without it the prohibit refuses the client until a
  full apply commits the anchor again, over a layout it checked whole (`guard_fuse_commit`). Off
  on KeeneticOS (`platform_rule_fuse`; issue #77)
- `exclude` takes IPv4 addresses and CIDRs beside country codes
- Optional `gateway` is the OpenVPN next hop; ignored on WireGuard. On Merlin it
  fills the tunnel's own table (2000+idx, never the firmware's `ovpncN`/`wgcN`); without it the
  peer of a point-to-point address, else the subnet's first host.

**VPN-Only Services**: Opt-in per-service IPv4 policy backed by the static catalog `lib/vpnonly-services.json` (version 2: `anthropic`, `telegram`, `meta` = Facebook/Instagram/WhatsApp/Messenger/Threads, `google` = Gemini/Antigravity/YouTube/the rest without Google Public DNS, `cloudflare` = OpenAI/Grok/every site behind it; 171 prefixes; nothing is downloaded: the only network use is DNS for the carve-out list in a full apply or update, and `apply vpn-only`, hooks, `ensure-routes` and `status` make no network calls; daily read-only drift alerts in `watchd` from each service's `drift` sources: RIPEstat ASNs, ARIN organizations, published lists, minus `ignore`). Configured via `vpn_only.services` (superset of enabled IDs, e.g. `["anthropic"]`) and `vpn_only.routes` (`{"anthropic": "ovpnc1"}`; daemons always write explicit `"routes": {}` when clearing routes so a `v0.27.0` daemon stripping `routes` never downgrades live forced routing). Three modes per service: `off`, `block` (block direct ISP WAN IPv4 egress while allowing any VPN), and `tunnel` (force strictly through one Tunnel Director tunnel — OpenVPN, WireGuard, or `tunnel_director.interfaces`, never `xray`/`main` — even if that tunnel has zero regular clients, failing closed if down/unlisted). Enforced by: (1) dedicated `VPD_VPN_ONLY_FORCED` ipset matched by Rule 4b in `XRAY_TPROXY` (flushed on disable/`stop vpn-only`, never destroyed at runtime so `fwsnap/mangle.rules` stays restorable); (2) destination `ip rule`s at `pref_base - 2`/`- 1` (`16382`/`16383`, `from all to <cidr> lookup <table>` + `prohibit`, capped at `VPN_ONLY_FORCED_MAX_PREFIXES=256` prefixes, excluded from Merlin's fuse parts) routing into Tunnel Director's `2000+idx` slots; (3) strict Layer 1 `filter FORWARD`/`OUTPUT` pos 1 `VPD_VPN_ONLY` (`-d <cidr> -o <iface> -j RETURN` + `-d <cidr> -j REJECT` for forced CIDRs, any-VPN `-o` rules for block-only services, snapshotted in `fwsnap/filter.rules`); and (4) Layer 2 guarded `prohibit proto 199` in `table main` (`advanced.vpn_only.route_max`, default `256`, `0` disables Layer 2 only). Full `vpn-director.sh stop` (Option A) and `stop tunnel` (which writes `/tmp/tunnel_director/stopped`) tear down `svcroute` and tunnel tables while leaving `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, and Layer 2 active; only an explicit disable or config-independent `stop vpn-only` disarms everything. Every layer works from each service's effective prefixes (`_vpnonly_service_cidrs`): its catalog CIDRs minus the router's dedicated plumbing a full apply or update found inside them and wrote to `/tmp/vpn-director/vpn_only.exempt`, whether VPN-only is on or not, sorted and kept to addresses inside the catalog (`vpnonly_exempt_refresh`, a `--no-dns` pass before the early VPN-only apply; firmware VPN clients' servers incl. Merlin's `wgcN_ep_addr`, interface tunnels' WireGuard/AmneziaWG peers, `platform_ntp_servers`); `apply vpn-only`, `ensure-routes` and `status` only read that file. Xray servers are never carved out (shared CDN addresses, many, changing): an apply warns about each one inside a service and records it as `XRAY_INSIDE`; `status vpn-only --json` carries `exempt` and `xray_inside`. IPv4 only; warns when router IPv6 is enabled. See `packet-flow.md`, `tunnel-director.md`, `xray-tproxy.md`, `webui.md`, `telegram-bot.md`, and `watchd.md`.

**IPSet Types**: Country sets — 2-letter ISO codes from multi-source download

**IPSet Sources** (priority order; `ipset-builder.md` has the checks and the verdict):
1. Loyalsoldier (MaxMind GeoLite2) via raw.githubusercontent.com
2. The same via jsDelivr
3. ipverse (registry records)
4. Manual fallback (interactive)

## Config Files (after install)

| Path | Purpose |
|------|---------|
| `/opt/vpn-director/vpn-director.json` | Unified config (Xray + Tunnel Director + VPN-Only Services) |
| `/opt/etc/xray/config.json` | Xray server configuration |
| `/opt/vpn-director/telegram-bot.json` | Telegram bot config (token, allowed users) |
| `/opt/vpn-director/certs/server.{crt,key}` | Self-signed TLS certificate for the Web UI |

**Data storage**: `data_dir` in vpn-director.json (default: `/opt/vpn-director/data`) — `subscriptions/<id>.json`, `ipsets/` (the dumps, `<cc>.facts.json` and the verdict `freshness.json`) and `watchd-notifications.json` (watchd is its sole writer; bot uses IPC).

**Web UI settings**: the `webui` section of `vpn-director.json` — `port` (8444), `cert_file`, `key_file`, `jwt_secret` (auto-generated when empty), `log_level` (`debug|info|warn|error`).

**Server monitor settings**: the `monitor` section of `vpn-director.json` — `enabled` (true), `interval` (`1m`, a live server's check), `dead_interval_max` (`30m`, the longest pause of a dead one), `concurrency` (8), `log_level`, `subscription_refresh` (`5m`, how often watchd downloads every subscription with a link and writes what changed; `"0"` off, whatever `enabled` says; a new value applies once the current wait ends). The daemon rereads it every minute.

## Shell Conventions

- Shebang: sourced libraries keep `#!/usr/bin/env bash`; a script a router executes
  (`vpn-director.sh`, `configure.sh`, `import_server_list.sh`, `setup_telegram_bot.sh`,
  `lib/send-email.sh`, `install.sh`) starts `#!/bin/sh` and hands over to bash by absolute path — KeeneticOS
  has no `/usr/bin/env`. Both forms then `set -euo pipefail`. `lib/fwsnap-restore.sh`, which the
  firmware hooks run, stays POSIX sh (no hand-over, no errexit) and always exits 0
- Umask: Asuswrt-Merlin runs everything under umask 0. So every script a router executes starts
  with `umask 022`: those six, the init scripts, the Merlin and NDM hooks, and the update script the
  updater generates. In those six the line comes ahead of the hand-over, since `bash script` skips
  the block. A secret needs more than that, because umask 022 still lets everyone read it: write it
  with `mktemp` beside it, then `chmod 600`, then `mv`
- Debug: `DEBUG=1 ./script.sh` enables tracing with informative PS4
- Conditionals: Use `[[ ]]` instead of `[ ]`
- Logging: `log -l ERROR|WARN|INFO|DEBUG|TRACE "message"`
- Platform facts (WAN, tunnels, cron, kernel modules) belong behind the `platform_*` functions;
  core modules never test the platform name. The core reaches tunnels only through the `vpd_*`
  layer of `lib/iftunnel.sh`, which hands the firmware's tunnels to `platform_*`: a call of
  `platform_tunnels` or of a per-tunnel `platform_tunnel_*` from the core would bypass interface
  tunnels. Tests set `VPD_PLATFORM=merlin` through `test_helper.bash`; Keenetic tests export
  `VPD_PLATFORM=keenetic`

## Modular Docs

See `.claude/rules/` for detailed docs:
- `packet-flow.md` — packet processing order, Xray vs TD priority, fwmark bit layout
- `keenetic.md` — KeeneticOS facts: NDM, RCI, hooks, marks, fast path, cron
- `tunnel-director.md` — rule format, chain architecture, fwmark layout
- `ipset-builder.md` — sources, validation, freshness, dump/restore
- `xray-tproxy.md` — TPROXY chain, exclusions, fail-safe
- `shell-conventions.md` — utilities from lib/common.sh, lib/firewall.sh, **known pitfalls**
- `testing.md` — Bats framework, mocks, fixtures
- `telegram-bot.md` — management, notification receiver/ack, commands, wizard and self-update
- `webui.md` — HTTP API, separate monitoring/automation status, authentication, dev and update flow
- `watchd.md` — automation ownership, compatibility, upgrades, failover/restore, durable queue and monitor/prober
- `entware-init.md` — Entware init system (rc.unslung, rc.func, S* scripts)
