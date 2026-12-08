🇬🇧 English | [🇷🇺 Русский](README.ru.md)

# VPN Director for Asuswrt-Merlin and KeeneticOS

Selective traffic routing through Xray TPROXY and OpenVPN/WireGuard tunnels.

## Features

- **Xray TPROXY**: Transparent proxy for selected LAN clients via VLESS, VMess, Trojan, Shadowsocks or Hysteria2
- **Tunnel Director**: Route traffic through OpenVPN/WireGuard by destination
- **Country-based routing**: Route traffic directly or through VPN based on destination geography
- **VPN-Only Services**: Block direct ISP WAN IPv4 egress to selected services (e.g. Anthropic) from all LAN devices and the router itself
- **Web UI**: HTTPS web interface for managing VPN Director from the browser
- **Windows Tray Client**: Optional per-PC system tray app to toggle VPN and switch routes without router credentials
- **Telegram Bot**: Remote management via Telegram (status, config, restart)
- **Easy installation**: One-command setup with interactive configuration

## Quick Install

```bash
curl -fsSL \
  -H "Cache-Control: no-cache" \
  -H "Pragma: no-cache" \
  -H "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT" \
  "https://raw.githubusercontent.com/zinin/vpn-director/master/install.sh?v=$(date +%s)" \
| /opt/bin/bash
```

After installation:

1. Add the servers of your subscriptions (optional). The script is a menu: add, refresh, rename and delete subscriptions — up to ten, each a link or a file:
   ```bash
   /opt/vpn-director/import_server_list.sh
   ```
   A new subscription is named after the link's host, or after the file's name without its extension, unless you give it a name. A file or a plain-http link is kept as a static list, which nothing refreshes.

2. Run the configuration wizard:
   ```bash
   /opt/vpn-director/configure.sh
   ```

3. Access Web UI (installed automatically):
   ```
   https://<router-ip>:8444
   ```
   Merlin: the router admin password. KeeneticOS: user `root` with the Entware password.

4. Setup Telegram bot (optional):
   ```bash
   /opt/vpn-director/setup_telegram_bot.sh
   ```

## Requirements

### Asuswrt-Merlin

- Asuswrt-Merlin firmware
- Entware installed
- Required packages:
  ```bash
  opkg install curl coreutils-base64 coreutils-sha256sum gawk jq xray-core procps-ng-pgrep procps-ng-pkill procps-ng-ps
  ```
- OpenVPN client configured in router UI, with "Redirect Internet traffic through tunnel" set to "VPN Director (policy rules)" (for Tunnel Director)

### KeeneticOS

- KeeneticOS 5.x (verified on 5.1.5) with Entware installed on USB storage
- Firmware component "Kernel modules for Netfilter" (the router reboots once when it is added)
- Packages `install.sh` installs on request (bash itself must be installed first: `opkg install bash`):
  ```bash
  opkg install bash curl jq iptables ipset ip-full flock coreutils-nohup coreutils-base64 coreutils-sha256sum gawk procps-ng-pgrep procps-ng-pkill procps-ng-ps openssl-util cron xray
  ```
- An OpenVPN or WireGuard client interface configured in the router UI (for Tunnel Director)

MIPS (`mipsle`) builds ship untested.

Known limitation: the tunnel list is built from every OpenVPN and WireGuard interface the
router has, an OpenVPN or WireGuard **server** included. Do not assign clients to a server
interface: Tunnel Director would route them into the router's own server tunnel, where their
traffic is dropped. Telling servers apart needs a router that has one to check the RCI fields
against; that check is still open.

On KeeneticOS no connection of a client on Xray or Tunnel Director is accelerated by the
firmware, in software or in hardware - not even one to a destination the client excludes: an
accelerated connection is routed by the router's routing rules alone, the rules that keep such a
client off the WAN while the firmware rebuilds its firewall among them, and an accelerated
connection to an excluded country would follow those rules into the tunnel, or be refused. Every
other device keeps its acceleration. Traffic such a client sends to its excluded destinations no
longer follows KeeneticOS's domain-based routes either.

### Optional

- `opkg install wget-ssl` — faster and more reliable downloads for country zone files (recommended)
- `opkg install openssl-util` — for email notifications
- `opkg install monit` — for automatic Xray restart on crash (see [Process Monitoring](#process-monitoring))
- `opkg install coreutils-tr` — fixes buggy `tr` command (stock busybox `tr` corrupts characters with certain locales)

## Manual Configuration

After installation, configs are located at:

- `/opt/vpn-director/vpn-director.json` - Unified config (Xray + Tunnel Director)
- `/opt/etc/xray/config.json` - Xray server configuration

## Commands

```bash
# VPN Director CLI
/opt/vpn-director/vpn-director.sh status              # Show all status
/opt/vpn-director/vpn-director.sh apply               # Apply configuration
/opt/vpn-director/vpn-director.sh stop                # Stop Xray and Tunnel Director (preserves active VPN-only direct-WAN block)
/opt/vpn-director/vpn-director.sh restart             # Restart Xray, rebuild all in place without a stop
/opt/vpn-director/vpn-director.sh update              # Download fresh country lists + reapply (--force: accept a list that shrank)
/opt/vpn-director/vpn-director.sh update --accept CC=FP  # Take the refused list of CC the Telegram bot asked about (FP: pending[].fingerprint in data/ipsets/freshness.json)
/opt/vpn-director/vpn-director.sh ensure-routes       # Put back a route a tunnel lost, the fuse a WAN event blew, or drifted vpn-only rules (cron, every minute)
/opt/vpn-director/vpn-director.sh hooks               # Merlin: put the VPN Director line back into the /jffs/scripts hooks (install and update do it)

# Component-specific
/opt/vpn-director/vpn-director.sh status tunnel       # Tunnel Director status only
/opt/vpn-director/vpn-director.sh status ipset        # IPSet status only
/opt/vpn-director/vpn-director.sh status vpn-only     # VPN-only direct-WAN block status (--json for JSON)
/opt/vpn-director/vpn-director.sh apply vpn-only      # Apply VPN-only direct-WAN block alone
/opt/vpn-director/vpn-director.sh stop vpn-only       # Disable and tear down VPN-only direct-WAN block
/opt/vpn-director/vpn-director.sh restart xray        # Restart Xray, TPROXY applied again in place

# Options (can be used with any command)
/opt/vpn-director/vpn-director.sh -v status           # Verbose output
/opt/vpn-director/vpn-director.sh -f apply            # Force reapply; downloads every country list again (the size check stays)
/opt/vpn-director/vpn-director.sh --dry-run apply     # Show what would be done
/opt/vpn-director/vpn-director.sh --wait apply        # Wait up to 120 s for a running instance instead of skipping
/opt/vpn-director/vpn-director.sh --unless-stopped apply  # Skip if "stop" has run since (the bot's subscription watch)

# Subscriptions: add, refresh, rename, delete
/opt/vpn-director/import_server_list.sh
```

## Web UI

HTTPS web interface for managing VPN Director from the browser.

### Access

Open `https://<router-ip>:8444`.

- **Asuswrt-Merlin**: log in with the router admin password (authenticated via `/etc/shadow`).
- **KeeneticOS**: log in as user `root` with the Entware password (`/opt/etc/passwd`, set with `passwd` over SSH).

A self-signed TLS certificate is generated automatically during installation. Your browser will show a security warning — this is expected.

### Features

| Tab | Description |
|-----|-------------|
| **Status** | VPN Director operational overview |
| **Servers** | Subscriptions (add, refresh, rename, delete) and their Xray servers, switch active server |
| **Clients** | LAN client routing: add, change the route in place, pause/resume, self-control opt-in, delete |
| **Exclusions** | Country and IP/CIDR exclusion lists |
| **Logs** | Log viewer (bot, vpn, xray, webui, watchd) |
| **Settings** | VPN-Only Services, version, self-update, configuration |

### Configuration

Web UI settings are in `/opt/vpn-director/vpn-director.json` under the `webui` section:

```json
{
  "webui": {
    "port": 8444,
    "cert_file": "/opt/vpn-director/certs/server.crt",
    "key_file": "/opt/vpn-director/certs/server.key",
    "jwt_secret": "",
    "log_level": "info"
  }
}
```

`jwt_secret` is auto-generated on first start if left empty. `log_level` accepts `debug`, `info`, `warn`, `error` (default `info`). The Web UI logs to `/tmp/vpn-director-webui.log`; all logs are truncated at 200 KB.

### Service Management

```bash
/opt/etc/init.d/S98vpn-director-webui start
/opt/etc/init.d/S98vpn-director-webui stop
/opt/etc/init.d/S98vpn-director-webui restart
```

### Updates

The **Settings** tab shows the running version, the latest GitHub release and its changelog. «Update to vX» downloads the release and updates every daemon — the Web UI, the Telegram bot and the server monitor — restarting the ones that were running and starting one the release adds; the page polls for the new version and reloads itself when it comes up. The login session survives the update.

An update started from the Web UI is announced in Telegram to every active chat. `/update` in the bot does the same thing from the other side — both paths update every daemon.

Updates are authenticated by TLS to github.com and nothing else — there is no signature and no checksum on the binaries or the scripts, and they are installed and run as root. This is the same trust model as the `curl … | bash` install command above; anyone who can publish a release to this repository can run code on your router.

> Upgrading **to** the first release with the unified updater is still done by the old bot-only updater, which does not know about the Web UI. Re-run the [Quick Install](#quick-install) command once after that upgrade; every later update handles every daemon.

> **Upgrading from v0.11.x or earlier.** The updater built into those releases downloads a fixed file list without `lib/platform.sh`, so pressing «Update» installs this release incompletely: the shell CLI, the firewall hooks and the daily update stop working (the Xray TPROXY and Tunnel Director rules are no longer re-applied after a firewall restart) until you re-run the [Quick Install](#quick-install) command once. The Web UI and the bot themselves keep running. Every later update reads the release manifest and needs no such step.

> **Downgrading or removing VPN Director with VPN-Only Services enabled.** Full `vpn-director.sh stop` intentionally keeps VPN-only direct-WAN blocking active. Before downgrading to a release without VPN-Only Services or uninstalling VPN Director by hand, run both `/opt/vpn-director/vpn-director.sh stop` and `/opt/vpn-director/vpn-director.sh stop vpn-only` so the `VPD_VPN_ONLY` filter rules and `proto 199` `table main` routes do not remain active until reboot.

> **Upgrading from v0.24.0 or earlier on Asuswrt-Merlin.** The firmware flushes its ip rule list when a WAN comes up - the cable plugged back in, the backup WAN taking over or handing back, an Apply on the WAN page - and the routing rules of every earlier release went with it: devices on a tunnel or on Xray left through the WAN until an apply put the rules back. This release keeps them off the WAN through it ([What remains](#changing-a-clients-route)), and the update applies the configuration as it ends.
>
> - OpenVPN and WireGuard tunnels route through tables of Tunnel Director's own (2000 and up), no longer through the firmware's `ovpnc1`-`ovpnc5` and `wgc1`-`wgc5`, which the firmware refills with a route to the WAN whenever a client starts. A device on a tunnel reaches the networks behind the WAN - the upstream router, the modem - only through its tunnel's `exclude`, as on KeeneticOS already, and so do guest networks, the clients of the router's own VPN server and static routes: add such networks to `exclude` if your devices need them directly.
> - The update adds our line to `/jffs/scripts/openvpn-event` and `/jffs/scripts/wgclient-start`: a tunnel that comes back gets its route back at once ([Startup Scripts](#startup-scripts)).
> - Going back to v0.24.0 or earlier: run `vpn-director.sh stop` (and `vpn-director.sh stop vpn-only` if VPN-Only Services are enabled) with this release first. It removes the rules at preferences 0 and 1; an older release knows neither, and after the next WAN event they would refuse its devices on a tunnel or on Xray for good. A reboot clears them too. The same goes for removing VPN Director by hand: `stop` and `stop vpn-only` first.

> **Upgrading from v0.23.0 or earlier on Asuswrt-Merlin.** The firmware runs everything under umask 0, and earlier releases left `/opt/vpn-director` writable by every process on the router, `telegram-bot.json` with the bot token included. The update:
>
> - takes that write away from the whole `/opt/vpn-director` tree, your own files there included;
> - does the same for the files it installs elsewhere (the init scripts, the Xray config template), for `/jffs/scripts` and its shared `firewall-start`, `wan-event` and `nat-start`, and for `/tmp/tunnel_director`, `/tmp/xray_tproxy`, `/tmp/vpn-director.log` and `/var/lock/vpn-director.lock`;
> - makes `telegram-bot.json` readable by root alone (0600).
>
> A symlink at one of those paths, or a directory of ours in `/tmp` that another user owns, is left as it is, with a warning in the system log. A file another user owns is named with a warning too: its owner keeps write access whatever its mode, so replace it from a trusted copy. `/opt/vpn-director` itself is repaired wherever it points. A `data_dir` moved outside `/opt/vpn-director` is not repaired: the update names it in a warning while group or others can write to something there.
>
> The 0600 mode does not take back a token read while the file was 0666: if a process you do not trust could have run on the router, revoke the token with @BotFather (`/revoke`) and run `setup_telegram_bot.sh` with the new one.

> **Upgrading from v0.22.0 or earlier.** This release adds routing rules per client that keep clients on Xray or Tunnel Director off the WAN while the firmware rebuilds its firewall (ip rule preferences 16894-16898 with the default `pref_base`), and its firewall hooks put the chains back from a snapshot of the last apply.
>
> - Going back to v0.22.0 or earlier: run `vpn-director.sh stop` with this release first. It removes the rules at 16894-16898, the snapshot and the records of where the rules went in. An older release knows none of them, and they would send its tunnel clients' traffic to excluded countries into the tunnel, and refuse what its Xray clients send direct, except to private networks and the addresses of `xray.exclude_ips`. A reboot clears them too.
> - A configuration whose Xray `fwmark_mask` or Tunnel Director `mark_mask` holds bit `0x200` takes another bit for its direct mark, the bit the chains set on what they let go direct; a WARN in the log names it, and `advanced.tunnel_director.direct_mark` pins it. Masks that leave no such bit free, such as an Xray `fwmark_mask` of `0xffffffff`, are refused: every apply ends with an error until you narrow them. `advanced.xray.rule_pref` must be a decimal number without a leading zero and stay below the direct rule's preference, 16894 with the default `pref_base` and `mark_mask`: an apply refuses a value at or above it, or written otherwise (such as `0x4200`).
> - On KeeneticOS the first apply after the upgrade resets, once, the connections the firmware had already accelerated: those of a client on Xray or Tunnel Director to the destinations it reaches directly. New connections are not affected.
> - On Asuswrt-Merlin the update no longer overwrites `/jffs/scripts/firewall-start`, `wan-event` and `nat-start`: it cuts out the hook an earlier release wrote, puts in one line of ours and keeps the rest, your own lines included ([Startup Scripts](#startup-scripts)).

## Windows Tray Client

A lightweight native Windows system tray app (`vpn-director-tray-setup.exe`, attached to GitHub Releases) lets users on a home PC see whether VPN is active on their computer, toggle VPN on/off, and switch between configured routes (`xray` and router tunnels) without needing the router password or administrator rights.

### Setup

1. Download `vpn-director-tray-setup.exe` from the latest GitHub Release and run it as Administrator (installs per-machine into `Program Files` and registers autostart for all Windows users; optionally set a default router address during setup or leave blank to auto-detect the IPv4 gateway on port `8444`). The optional default router address is stored in `HKLM\SOFTWARE\VPN Director Tray` (value `Router`), which only administrators can change, and is removed on uninstall. A router address that cannot be parsed (in the registry value or in a user's override) is ignored with a warning in `tray.log`, and the tray falls back to the next source (machine default, then the IPv4 default gateway).
2. Open the router Web UI (`https://<router-ip>:8444`), go to the **Clients** tab, ensure the PC is listed by its individual static IPv4 address on a VPN route (and is not also covered by a subnet entry, such as the whole LAN on `xray`), and enable the **Self-Control** toggle for that client.
3. Click the tray icon to pause/resume VPN or switch tunnels for this PC. The interface language follows Windows automatically (Russian/English) and can be changed from the tray menu.

> **Note:** Self-Control identifies the PC solely by its IPv4 address (any user or program on that PC, or another device later assigned the same address, can control its VPN without a password) — give the PC a DHCP reservation before enabling Self-Control and turn it off when that address goes to another device. During an upgrade, the installer closes running tray instances in every signed-in session and starts it again only for the user who ran the installer (for no one with a silent install); other signed-in users stay without the tray until their next sign-in.

## Telegram Bot

Remote management via Telegram with username-based authorization.

### Setup

1. Create a bot via [@BotFather](https://t.me/BotFather) and get the token
2. Run setup script:
   ```bash
   /opt/vpn-director/setup_telegram_bot.sh
   ```
3. Enter bot token and allowed usernames (without @)

### Bot Commands

| Command | Description |
|---------|-------------|
| `/status` | VPN Director status |
| `/xray` | Switch Xray server |
| `/servers` | Server list |
| `/import <url> [name]` | Add a subscription, or refresh the one saved with that link; /import alone refreshes them all |
| `/subs` | Subscriptions: refresh, rename, delete |
| `/exclude` | Manage excluded IPs/CIDRs |
| `/clients` | Manage VPN clients: move between routes, pause, remove |
| `/vpnonly [<service> on\|off]` | Block direct WAN to VPN-only services (status, inline buttons, or direct toggle) |
| `/configure` | Configuration wizard |
| `/restart` | Restart VPN Director |
| `/stop` | Stop VPN Director (leaves active VPN-only direct-WAN block intact) |
| `/logs [bot\|vpn\|xray\|webui\|watchd\|all] [N]` | Recent logs (default: all, 20 lines) |
| `/ip` | External IP |
| `/update` | Update to latest release |
| `/version` | Bot version |

### Configuration Wizard

The `/configure` command starts a 4-step wizard:
1. Select Xray server
2. Exclude from proxy (country codes, IPs/CIDRs)
3. Configure LAN clients with routing (Xray/OpenVPN/WireGuard)
4. Review and apply

## Server Monitor

`vpn-director-watchd` checks every server of every subscription, once a minute, through a second Xray process of its own — the live Xray and its clients never notice. A check fetches `http://www.gstatic.com/generate_204` through the server; 204 within 10 s is alive. A dead server is checked less and less often: after 2 minutes, then 4, 8, 16, and every 30 minutes at most. When every server fails at once, the monitor asks `1.1.1.1` and `8.8.8.8` whether the WAN is up, and keeps the statuses while it is down.

The Web UI's **Servers** tab shows each server's status and latency, how many of each subscription are alive, and a `↻` to check a server now; the bot marks `/servers` and `/xray` with 🟢 🔴 ⚪ ⛔.

Estimated cost: about 5 KB of traffic per check, so 100 live servers checked every minute take about 0.7 GB a day, 21 GB a month, spread over the subscriptions they belong to. The daemon is estimated to take 10–15 MB of memory, its Xray about 35 MB. On a router with little memory, or subscriptions with a traffic cap, raise `interval` or set `enabled` to false:

```json
{
  "monitor": {
    "enabled": true,
    "interval": "1m",
    "dead_interval_max": "30m",
    "concurrency": 8,
    "subscription_refresh": "5m",
    "log_level": "info"
  }
}
```

The daemon rereads the section every minute (a new `subscription_refresh` applies once the current wait ends); it logs to `/tmp/vpn-director-watchd.log`.

Every `subscription_refresh` (5 minutes by default; `"0"`, a string in quotes like every duration here, turns it off) the daemon downloads every subscription with a link and writes only what changed, so the monitor checks the addresses a provider serves now. It does so whatever `enabled` says: the failover walk wants current lists too. A server that did not change keeps its status, and so does one that differs only in the REALITY `sni`, `sid` or `spx` a panel picks at random for each download, or, under the same name, in the WebSocket/HTTPUpgrade host and path some panels generate anew for each download; a renamed server keeps its Active mark. With LAN clients on Xray, the refresh waits while the Xray watch handles a failure, since the failover refreshes the lists itself; without them it keeps going, so a replacement server is picked from current lists. The Changed column of the subscription list shows when a list was last written: a change, a manual refresh or a cleared error.

When Xray stops working, the daemon acts: it follows the selected server if it moved or changed — to the same server as its subscription now lists it — or else switches Xray to the best working server: of the servers the monitor finds alive, the same kind (protocol and security) first, its own subscription first, the fastest first. While Xray works, the daemon leaves it alone, even if the selected server moved or left its subscription; while the WAN is down, it does not look for another server. Once the monitor has seen your choice alive for 5 minutes (with monitoring off or not working, once it accepts connections again), Xray goes back to it; until then, a server of its kind alive as long takes over from a server of another kind. The daemon does this with or without clients on Xray, and says so in Telegram.

```bash
/opt/etc/init.d/S98vpn-director-watchd start
/opt/etc/init.d/S98vpn-director-watchd stop
/opt/etc/init.d/S98vpn-director-watchd restart
```

These are estimates, not router measurements; traffic depends on the protocol and retries. Names sharing the same address and outbound share one check, so the example assumes 100 distinct live endpoints. `vpn-director-watchd` owns monitoring and automatic failover; the Telegram bot provides management and notification delivery. Stopping the bot leaves watchd automation running; `monitor.enabled=false` disables endpoint monitoring and the prober while legacy failover continues.

Router validation is still pending on the RT-AX86U (Merlin, BusyBox 1.25) and Keenetic: memory/CPU with real subscriptions, SOCKS user routing, the long daemon name with `pidof`/`killall` and init start/stop/check, live-Xray isolation through `S24xray` and monit, bytes per check, and the first update that introduces the daemon. If a target cannot route SOCKS users, release compatibility requires the per-endpoint-inbound fallback and fresh validation.

## How It Works

### Xray TPROXY

Traffic from specified LAN clients is transparently redirected through Xray using TPROXY. Xray reaches the server you select with the protocol your subscription gives it.

Subscriptions it reads: share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://` / `hy2://`), base64-encoded or plain, and Xray JSON - the array of Xray configs panels such as Remnawave and Marzban give Xray clients. An entry Xray cannot run - TUIC, SSR, a balancer, a chained config - is skipped, and the import says why.

Up to ten subscriptions live side by side; you pick the running server from any of them. When it fails, watchd first tries a direct server switch based on fresh active-dead/candidate-alive monitor evidence and a working WAN, keeping client assignments and TPROXY routing in place. Without that proof or when the direct attempt fails, its legacy path confirms the failure, moves eligible LAN clients onto a Tunnel Director tunnel, refreshes every linked subscription at once and walks their servers — the chosen one and two more of its subscription, then one server of each subscription in turn, servers of the chosen one's kind first; with valid monitor evidence, the endpoints the monitor last saw alive go first, the same kind and subscription first and the fastest first, and those Xray rejected in the current generation are skipped — until one answers, and restores the moved clients once Xray TPROXY is ready.

### Tunnel Director

Routes traffic from specified LAN clients through OpenVPN/WireGuard tunnels based on destination. Configurable exclusions allow direct access to specified countries for optimal performance. A tunnel key is an id the platform lists (`wgc1` / `ovpnc1` on Merlin, `OpenVPN0` / `Wireguard1` on KeeneticOS). On Merlin an OpenVPN client is listed only in "VPN Director (policy rules)" mode: in "No" and "Yes (all)" the firmware sends all of the router's traffic through the client's routing table, so a route Tunnel Director put there would take every device into the tunnel. An apply puts no Tunnel Director route there and logs a warning that names the client's mode; in "No" mode the traffic of the LAN clients on that tunnel is refused. If Tunnel Director still has the tunnel on record, an apply also takes out a default route an earlier version left in its table in "No" mode. Each tunnel routes through a table of Tunnel Director's own (2000 and up), never through the firmware's `ovpncN` or `wgcN`, which the firmware refills with a route to the WAN whenever a client starts. An OpenVPN tunnel may set optional `gateway` (the next hop; otherwise the peer of a point-to-point address, or the subnet's first host). WireGuard ignores it.

```json
{
  "tunnel_director": {
    "tunnels": {
      "wgc1": { "clients": ["192.168.50.0/24"], "exclude": ["<country_code>"] },
      "OpenVPN0": {
        "clients": ["192.168.1.5"],
        "exclude": ["<country_code>"],
        "gateway": "10.73.149.1"
      }
    }
  }
}
```

Tunnel Director also routes through a Linux interface no firmware manages - an AmneziaWG or WireGuard interface an Entware script brings up. List it in `tunnel_director.interfaces` and use its name as a tunnel key: the Web UI, the bot and the failover watch offer it like `wgc1`, and Tunnel Director gives it its own routing table, a default route through the interface, `MASQUERADE` and MSS clamping. When the interface is re-created, the cron job `vpn_director_routes` (`vpn-director.sh ensure-routes`, every minute) puts its route back; the script that brings the interface up can run `vpn-director.sh --unless-stopped --wait apply tunnel` to do it at once. A tunnel's `exclude` takes IPv4 addresses and CIDRs beside country codes.

```json
{
  "tunnel_director": {
    "interfaces": ["awg1"],
    "tunnels": {
      "awg1": { "clients": ["192.168.1.30"], "exclude": ["<country_code>", "203.0.113.7"] }
    }
  }
}
```

A tunnel with no route in its table - down, or its interface re-created - refuses its clients' traffic instead of sending it out through the WAN; excluded destinations still go direct. A tunnel the platform does not list - a typo in its name, say - refuses its clients the same way, unless the platform still routes it: KeeneticOS keeps routing a `WireguardN` while RCI is silent. Every Tunnel Director table - an Asuswrt-Merlin tunnel's, a KeeneticOS tunnel's, an interface tunnel's - holds the route into its tunnel and nothing behind the WAN (an Asuswrt-Merlin OpenVPN or WireGuard client's table holds the LAN's own network beside it), so traffic to private networks beyond the LAN that only the router's main routing table knows - a guest network, the upstream router and the modem on the WAN side, the clients of the router's own VPN server - goes into the tunnel while it is up and is refused while it is down; put those networks in the tunnel's `exclude`. A connection the router redirects to a LAN host after the tunnel was chosen - a port forward reached through the router's WAN address (NAT loopback), or DNS that DNS Director sends to a resolver on the LAN - reaches that host through an Asuswrt-Merlin OpenVPN or WireGuard client, whose table knows the LAN. Through a KeeneticOS tunnel or an interface tunnel it goes into the tunnel: the tunnel is chosen by the address the device asked for, so `exclude` helps only where that address is fixed, such as a static WAN address. A wizard run (`configure.sh`, the bot's `/configure`) keeps the addresses and CIDRs of every tunnel it gives clients and sets only its country codes.

### Changing a client's route

Pick another route for a client in the Web UI (the Route column) or in the bot (`/clients`, 🔀). It is one change and one apply, and the apply moves the client make-before-break: the client stays on its old route until the new one carries it, so none of its traffic leaves through the WAN in between. Every apply works that way — chains and sets are built beside the live ones and swapped in — and so does a server switch, which restarts Xray with its rules in place.

What remains:

- The firmware's own firewall rebuilds (a firewall restart on Merlin; an NDM rebuild on KeeneticOS, which on a KN-4521 with a DHCP WAN every renewal of the lease brought) take the chains away. The hook puts them back at once from a snapshot of the last apply, then applies again. Until the chains are back, routing rules per client, which the rebuild leaves alone, keep a tunnel client in its tunnel, where its connections carry on, and refuse an Xray client's new connections. Meanwhile a tunnel client's traffic to an excluded country goes through the tunnel (on KeeneticOS a connection opened then can stay there until it closes), and an Xray client's is refused; excluded addresses and CIDRs, and an Xray client's traffic to private networks and the addresses of `xray.exclude_ips`, still go direct. A client on both Xray and a tunnel is not kept in its tunnel for a moment, though: when no snapshot brought the chains back (none was there, or the hook could not restore it), the apply that follows puts Xray's chain back first, and until the same apply puts Tunnel Director's back, what Xray does not proxy for that client (ICMP such as ping, and the destinations Xray excludes or bypasses) goes out through the WAN.
- On Asuswrt-Merlin a WAN coming up - the cable plugged back in, the backup WAN taking over or handing back, an Apply on the WAN page - flushes the router's ip rule list, and every routing rule of VPN Director with it. Rules at preference 0, which the flush leaves, then refuse every device on Xray or a tunnel - its excluded destinations included; the router itself still answers it - until the apply that follows puts the rules back: seconds after the hooks run, a minute at most through the route check (`ensure-routes`). `vpn-director.sh status` says `Fuse: blown` meanwhile. On KeeneticOS these rules stay off until a WAN cable pulled out and a switch to the LTE backup are checked on a router ([issue #77](https://github.com/zinin/vpn-director/issues/77)); its firmware has kept the rule list through every rebuild measured.
- A tunnel that is down refuses its clients' traffic until it is up (excluded destinations still go direct). When the firmware starts a VPN client again, the hook it runs puts the tunnel's route back at once (`openvpn-event` and `wgclient-start` on Asuswrt-Merlin, `iflayerchanged.d` on KeeneticOS), and the route check does within a minute otherwise. The Web UI and the bot ask before they move a client to a tunnel that is down or that the router does not list.
- A move changes the route of new connections. An open connection may break (reconnect it) or, on KeeneticOS, keep its old route until its conntrack entry expires. A UDP flow moved from Xray to a tunnel can stall until its conntrack entry expires.
- Only a full `apply`, `restart` or `update` moves a client between Xray and a tunnel. The Web UI and the bot move clients with a full apply (a server switch, which changes no client's route, runs `restart xray`). After moving a client by hand in `vpn-director.json`, run a full `vpn-director.sh apply`: `apply xray` and `restart xray` keep a client moved from Xray to a tunnel proxied until then, but `apply tunnel` and `restart tunnel`, which move a client between tunnels in place, add nothing to Xray, so a client moved from a tunnel to Xray goes out through the WAN until the full apply.
- `/opt/etc/init.d/S99vpn-director restart` stops the service and starts it again, and the clients go out through the WAN in between; `vpn-director.sh restart` rebuilds in place.
- IPv6 is routed by neither module: where the LAN has IPv6, a client's IPv6 traffic bypasses Xray and Tunnel Director.

### VPN-Only Services

Opt-in direct-WAN IPv4 block for selected services from a built-in catalog of five, 171 IPv4 prefixes in all: **Anthropic** (`AS399358` / ARIN `AP-2440`: `153.61.0.0/16`, `160.79.104.0/21`, `216.73.216.0/22`), **Telegram**, **Meta** (Facebook, Instagram, WhatsApp, Messenger, Threads), **Google** (Gemini, YouTube and every other Google service) and **Cloudflare** (OpenAI, Grok and every site behind Cloudflare). When enabled, direct ISP WAN IPv4 traffic to those subnets is rejected from every LAN device (including unlisted, paused, `main`-routed, or excluded clients) and from processes running on the router itself, while clients routed through Xray TPROXY or a VPN tunnel (`wgc+`/`tun1+` on Merlin, `ovpn_br+`/`nwg+` on KeeneticOS, plus `tunnel_director.interfaces`) continue reaching the service normally.

How to toggle it:

- **Web UI**: open **Settings** → **VPN-Only Services (Block Direct WAN)** and click **Enable** / **Disable**.
- **Telegram bot**: run `/vpnonly` for live status and inline toggle buttons, or `/vpnonly anthropic on` / `/vpnonly anthropic off`.
- **CLI / `vpn-director.json`**:
  ```json
  {
    "vpn_only": {
      "services": ["anthropic"]
    }
  }
  ```
  Then run `/opt/vpn-director/vpn-director.sh apply vpn-only`. To disable via config, set `"services": []` and run `apply vpn-only`, or run `/opt/vpn-director/vpn-director.sh stop vpn-only` directly (config-independent). Optional `advanced.vpn_only.route_max` (default `256`, `0` disables Layer 2 `prohibit` routes in `table main` while keeping firewall blocking).

Enforcement uses the built-in static IPv4 list (zero network calls during `apply` or firewall hooks) and combines a `filter` chain (`VPD_VPN_ONLY` at position 1 of `FORWARD` and `OUTPUT`, restored from snapshot across firmware firewall rebuilds) with guarded `prohibit` routes (`proto 199`) in `table main`. It stays active across `vpn-director.sh stop`, `S99vpn-director restart`, and firewall rebuilds, and is turned off only by an explicit disable or `stop vpn-only`. While a service is enabled, `vpn-director-watchd` runs a read-only daily check against that service's sources (ARIN RDAP, RIPEstat announced prefixes, Cloudflare's published list) and alerts in Telegram if new IPv4 prefixes appear outside the built-in list.

Known limitations:

- **IPv4 only**: VPN Director neither routes nor blocks IPv6. If IPv6 is enabled on your router, hosts with AAAA records (such as `claude.ai`) can still connect over ISP IPv6; `status`, Web UI, and `/vpnonly` display a warning whenever router IPv6 is enabled.
- **Already-established connections**: existing direct connections opened before enabling (including flows on hardware/software fast path: `fcache` on Merlin, `fastnat` on KeeneticOS) can persist until apps reconnect or conntrack expires. Reconnect or restart apps after enabling.
- **Inbound connections from a service's networks**: enforcement looks at the destination only, so hosts of an enabled service cannot open connections to the router or to a port forward: the replies are refused (`block`) or sent into the forced tunnel, where they die (`tunnel`). A site of yours that Cloudflare proxies to this router and a Telegram bot on webhooks stop working while that service is enabled.
- **Domains outside Anthropic's IP ranges**: third-party cloud asset/updater hosts (such as `a-cdn.anthropic.com` and `downloads.claude.ai` on GCP) and AWS Bedrock / GCP Vertex AI endpoints are outside Anthropic's official IPv4 subnets.
- **Pre-Entware boot window**: after a router reboot, rules are installed once Entware mounts and `S99vpn-director start` runs.
- **Firewall rebuilds outside `table main`**: on routing tables that bypass `table main` (Keenetic LTE backup / user policies, Merlin Dual-WAN), there is a brief window during a firmware firewall rebuild before the hook restores the `filter` snapshot.
- **Downgrade or manual uninstall**: run `/opt/vpn-director/vpn-director.sh stop vpn-only` (in addition to `vpn-director.sh stop`) before downgrading to a release without VPN-Only Services or removing VPN Director by hand, so `VPD_VPN_ONLY` rules and `proto 199` routes do not remain active until reboot.

### Country IPSets

The country lists behind `exclude` and `xray.exclude_sets` are downloaded by `apply` (a country without a saved list) and by `update` (every day at 03:00, and the Web UI's «Update IPsets»), from the first of these sources that gives an acceptable file:

1. [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) — MaxMind GeoLite2 by geolocation, built weekly. CC BY-SA 4.0; includes GeoLite2 data created by MaxMind, available from [maxmind.com](https://www.maxmind.com).
2. The same file through jsDelivr, for a network that cannot reach raw.githubusercontent.com.
3. [ipverse/geo-ip-blocks](https://github.com/ipverse/geo-ip-blocks) — registry records, built daily, CC0. It shows where a block is registered rather than where it is used, so it is only the fallback.
4. Manual — an interactive prompt for `/tmp/<cc>.zone` when every source fails.

Every line of a file is checked: one that is no IPv4 network refuses the whole file (an error page, a cut download), and IPv6 lines are skipped. A file covering less than 80% of the addresses of the last list from the same source is refused too; `vpn-director.sh update --force` accepts it once you have checked that the country really shrank. A country that gets no acceptable file keeps the list it had, and `update` still applies everything else.

The lists count as **out of date** when a required country has no list at all, has had no file from Loyalsoldier for more than 7 days (it may sit on the ipverse fallback meanwhile), or when every required country's list has gone more than 14 days without a change — the sign of a source that stopped updating. `vpn-director.sh status` shows each country's source, when its list was accepted and last changed, and the verdict; `update` logs the reasons as errors and ends with an error, which «Update IPsets» shows. The server monitor (`vpn-director-watchd`) sends «Country lists are out of date: …» to Telegram when they go out of date, «Country lists are up to date again» when they recover, and «… not checked since …» when the daily update has not run for a week.

What to do about a reason:

- **refused: N% of its previous list** — check the source; if the country really shrank, run `vpn-director.sh update --force`. The Telegram bot asks about such a list the same day, with a button that accepts exactly the file it names, for that country alone (`vpn-director.sh update --accept`); `update --force` accepts every country's.
- **refused: line N: …** — the source serves something that is not a list (an error page, a new format); check the URL from the log in a browser.
- **not downloaded** — the router cannot reach raw.githubusercontent.com or cdn.jsdelivr.net.
- **unchanged … since** — the source has stopped publishing new builds; check its repository.
- **not checked since** — the daily `update` does not run: `vpn-director.sh cron install`.

## Startup Scripts

This project uses Entware init.d for automatic startup:

| Script | When Called | Purpose |
|--------|-------------|---------|
| `/opt/etc/init.d/S99vpn-director` | After Entware initialized | Runs `vpn-director.sh apply` to initialize all components |
| `/jffs/scripts/firewall-start` | After firewall rules applied (Merlin) | One line of ours, marked `# vpn-director`, calls `/opt/vpn-director/hooks/firewall-start`: it puts the chains back from the last apply's snapshot, then reapplies the configuration in the background, once the commands after our line are done |
| `/jffs/scripts/wan-event` | On WAN connected (Merlin) | One line of ours calls `/opt/vpn-director/hooks/wan-event`: `vpn-director.sh apply` in the background when the WAN connects, once the commands after our line are done |
| `/jffs/scripts/nat-start` | After the nat table is rebuilt (Merlin) | One line of ours calls `/opt/vpn-director/hooks/nat-start`: it puts the interface tunnels' `MASQUERADE` back from the last apply's snapshot, then runs `vpn-director.sh --wait apply` in the background, once the commands after our line are done |
| `/jffs/scripts/openvpn-event` | On OpenVPN events (Merlin) | One line of ours calls `/opt/vpn-director/hooks/openvpn-event`: for a client's `route-up`, `vpn-director.sh --unless-stopped --wait apply` in the background, so the tunnel's route comes back at once; OpenVPN does not wait for it |
| `/jffs/scripts/wgclient-start` | After a WireGuard client starts (Merlin) | One line of ours calls `/opt/vpn-director/hooks/wgclient-start`: `vpn-director.sh --unless-stopped --wait apply` in the background |
| `/opt/etc/ndm/netfilter.d`, `wan.d`, `iflayerchanged.d` (`50-vpn-director.sh`) | NDM firewall rebuild / WAN start / VPN client IPv4 layer (KeeneticOS) | Detached `vpn-director.sh --wait apply`; `netfilter.d` first puts the rebuilt table's rules back from the last apply's snapshot |

**Note:** The init.d script ensures Entware bash is available before running vpn-director scripts.

On Merlin, to enable user scripts: Administration -> System -> Enable JFFS custom scripts and configs -> Yes

These five `/jffs/scripts` files are shared with you and with other add-ons. The installer and every update put one line of ours into each, marked `# vpn-director`, right after the `#!` line, and leave the rest of the file as it is; an update from a release that wrote a whole hook into `firewall-start`, `wan-event` or `nat-start` also cuts that hook out and keeps the lines you added. An earlier hook you edited stays, with a warning in the update log and in `vpn-director.sh status`: remove its call of `vpn-director.sh` by hand. A file without a `#!` line and a symlinked one are left alone, and a hook that is not executable but holds someone else's commands keeps its mode - the firmware skips it until you `chmod +x` it - each with a warning. `vpn-director.sh hooks` puts a lost line back, and `vpn-director.sh status` shows whether each line is in place. Deleting the line takes VPN Director out of that hook; an apply never puts it back.

## Process Monitoring

Xray, Telegram bot, Web UI, and the server monitor may occasionally crash. Use monit for automatic restart.

### Setup

1. Install monit:
   ```bash
   opkg install monit
   ```

2. Create configs in `/opt/etc/monit.d/`:

   **xray:**
   ```
   check process xray matching "xray"
       start program = "/opt/etc/init.d/S24xray start"
       stop program = "/opt/etc/init.d/S24xray stop"
       if does not exist then restart
   ```

   **telegram-bot:**
   ```
   check process telegram-bot matching "telegram-bot"
       start program = "/opt/etc/init.d/S98telegram-bot start"
       stop program = "/opt/etc/init.d/S98telegram-bot stop"
       if does not exist then restart
   ```

   **webui:**
   ```
   check process webui matching "webui"
       start program = "/opt/etc/init.d/S98vpn-director-webui start"
       stop program = "/opt/etc/init.d/S98vpn-director-webui stop"
       if does not exist then restart
   ```

   **vpn-director-watchd:**
   ```
   check process vpn-director-watchd matching "vpn-director-watchd"
       start program = "/opt/etc/init.d/S98vpn-director-watchd start"
       stop program = "/opt/etc/init.d/S98vpn-director-watchd stop" with timeout 330 seconds
       if does not exist then restart
   ```

   The monitor's prober runs as `vpn-director-probe`, so the `xray` rule above never takes it for Xray.

3. Enable config directory in `/opt/etc/monitrc`:
   ```
   include /opt/etc/monit.d/*
   ```

4. Edit `/opt/etc/monitrc`, set check interval:
   ```
   set daemon 30    # check every 30 seconds
   ```

5. Restart monit:
   ```bash
   /opt/etc/init.d/S99monit restart
   ```

6. Verify:
   ```bash
   monit status
   ```

## License

Copyright (C) 2026 Alexander Zinin <mail@zinin.ru>

Licensed under the GNU Affero General Public License v3.0 or later
(AGPL-3.0-or-later). See `LICENSE`.
