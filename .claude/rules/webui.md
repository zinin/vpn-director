---
paths: "server/internal/webapi/**/*, server/internal/auth/**/*, server/cmd/webui/**/*, web/**/*"
---

# Web UI

HTTPS interface for VPN Director, served by the `webui` daemon. It shares the
`internal/service` layer with the Telegram bot and watchd; all three write
`vpn-director.json` through `ConfigService.UpdateVPNConfig`, which holds a `flock`.
Watchd owns subscription automation; the Web UI manages it through shared configuration and
reads monitor/watch status over unix IPC. Bot availability is not an automation prerequisite.
`configure.sh` and `import_server_list.sh` write that file too and take the
same lock (`.vpn-director.json.lock`, through `substore_lock` of
`lib/substore.sh`) around their read-modify-writes. `configure.sh` rebuilds the
config from the existing one merged under the template, so the fields the
daemons own — `jwt_secret`, `exclude_ips`, `paused_clients`, `self_control_clients` — survive a wizard
run, and takes `xray.servers` from the subscription files it reads under that
lock. The daemons drop any `self_control_clients` entry whose address no longer has a single-host entry on a non-`main` route at their next config write (before and after its change), so a client a wizard removed and someone re-adds starts without self-control.

## Architecture

```
server/cmd/webui/main.go     # Entry point: config, logging, DI, dev mode, TLS
server/internal/
├── webapi/
│   ├── server.go            # http.Server: TLS 1.2+, WriteTimeout 30s
│   ├── router.go            # Deps, route table, SPA fallback with cache headers
│   ├── middleware.go        # JWT + password-fingerprint check, login rate limit, request log
│   ├── deadline.go          # Per-handler write-deadline extensions
│   ├── apply.go             # Config write + apply, shared by the mutating handlers
│   ├── response.go          # jsonOK / jsonError / decodeJSON
│   ├── platform_cache.go    # 20s TTL + singleflight cache for platform tunnel status (max 1 in flight, 1 start / 5s)
│   ├── errline.go           # Last error line of a shell failure, for the client
│   └── handler_*.go         # status, servers, subscriptions, clients, self, excludes, vpnonly, logs, auth, update
└── auth/
    ├── shadow.go            # /etc/shadow verification, Fingerprint
    └── jwt.go               # HS256 issue and validation
web/                         # Vue 3 SPA (Vite), embedded via go:embed
```

## API

Every route below `/api/` except `POST /api/login` and `/api/self*` requires a valid token.

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/login` | Password check against `/etc/shadow`, sets the cookie |
| POST | `/api/logout` | Clears the cookie |
| GET | `/api/status` | `vpn-director.sh status` |
| POST | `/api/apply` / `/api/restart` / `/api/stop` | VPN Director control |
| POST | `/api/ipsets/update` | `vpn-director.sh update`: every country list downloaded, the verdict written, all applied; a 500 with its last line when a list was not updated or the lists are out of date, the rules applied all the same (`ipset-builder.md`) |
| GET | `/api/ip` | External IP |
| GET | `/api/version` | Build version and commit |
| GET | `/api/platform` | `vpn-director.sh platform`: firmware, password file, LAN/WAN interfaces, tunnels; 503 when the script cannot answer |
| GET | `/api/servers` | The servers grouped by subscription — `subscriptions`, each with `id`, `name` and its `servers`: name, address, port, IPs, the protocol label (`vless·reality`, `ss`, `hysteria2`) and the `fingerprint` that matches the server with its row of `/api/monitor`, no credentials — plus `active`, the recorded server with its `subscription` |
| POST | `/api/servers/active` | Select the active server: `subscription`, the `index` within it, and the `name`, `address` and `port` the page showed there; 409 "server list changed" when the subscription is gone or has another server at that index |
| GET | `/api/subscriptions` | Every subscription: `id`, `name`, `host`, `static`, `servers` (the count), `added`, `refreshed` (when its list was last written: the Servers tab's Changed column), `error`. No link |
| POST | `/api/subscriptions` | Add `{url, name?}`; a saved link is refreshed instead, and renamed when a free name is given. A body over 1 MiB is refused; the answer carries `count`, `total`, `skipped` by reason, `dns_errors` and the `summary` the page shows, plus `id`, `name` and `existed` |
| POST | `/api/subscriptions/refresh` | `?id=` refreshes one subscription (404 when it is gone, 400 for a static list), no id every one with a link, in parallel; `results`, one per subscription, each with its `summary` and the counts or its `error` |
| POST | `/api/subscriptions/rename` | `?id=` and `{name}`; 400 for a name the rules refuse or another subscription has |
| DELETE | `/api/subscriptions` | `?id=`; `active_removed` says the running server came from it |
| GET/POST/DELETE | `/api/clients` | LAN clients; a POST route must be xray, a tunnel already in the config, or a tunnel `/api/platform` lists; 503 when the platform cannot answer for a route outside the config; 400 for a Tunnel Director route (any but xray) and an address Tunnel Director cannot carry - anything but a private IPv4 address or network (`vpnconfig.TDCarries`) - which can go on xray |
| POST | `/api/clients/pause`, `/api/clients/resume` | Pause and resume a client |
| POST | `/api/clients/route` | Move a client: `{ip, route}`, the route checked as for an add (the 400 for an address Tunnel Director cannot carry included); one config update (`vpnconfig.MoveClient`) and one apply; 404 when no route holds the address, 200 with no write and no apply when the route already holds it alone |
| POST | `/api/clients/self-control` | Enable or disable per-device self-control (`{ip, enabled}`); requires an explicitly listed single-host RFC1918 IPv4 client on a non-`main` route; writes `self_control_clients` without running `Apply()` |
| GET | `/api/self` | Unauthenticated per-device status for the caller's own `r.RemoteAddr` IPv4 when opted into `self_control_clients`; `?refresh=1` bypasses the 20 s `platformCache` |
| POST | `/api/self/pause`, `/api/self/resume`, `/api/self/route` | Unauthenticated self-control mutations for the caller's own IPv4 (`X-VPN-Director-Self: 1` required, browser `Origin`/`Sec-Fetch-Site` rejected, 10/min per-IP rate limit, 409 while stopped) |
| GET/POST | `/api/excludes/sets` | Country exclusion sets |
| GET/POST/DELETE | `/api/excludes/ips` | Excluded IPs and CIDRs |
| GET | `/api/vpn-only` | VPN-only service catalog + config (`configured`, `mode`, `tunnel`, sorted valid `configured_tunnels` from `tunnel_director.tunnels`, `tunnel_director.interfaces` and `vpn_only.routes`) + live kernel status from `vpn-director.sh status vpn-only --json` (`runtime_known`, `runtime_error`, `stopped`, `ipv6_enabled`, `layer1_ok`, `layer2_active`, `layer2_routes`, `last_error`, per-service `active`, `runtime_mode`, `runtime_tunnel`, `confirmed_tunnel` (the forced tunnel live svcroute rules confirm), `route_state`, `route_iface`, `route_error`); runs `vpnconfig.ReconcileVPNOnlyService` so any config-vs-runtime `(mode, tunnel)` mismatch downgrades `route_state` to `"degraded"` with `route_error`; answers 200 with `runtime_known: false` and `active: false` if querying live state fails (never fabricates enforcement from config) |
| POST | `/api/vpn-only` | Set a cataloged VPN-only service policy (`{"service": "<id>", "mode": "off"\|"block"\|"tunnel", "tunnel"?: "<id>"}`) or legacy boolean toggle (`{"service": "<id>", "enabled": true\|false}`, where `enabled: true` preserves an existing forced tunnel via `SetVPNOnlyService` rather than downgrading to `block`); 400 on unknown service, invalid mode/tunnel (`xray`/`main`/whitespace), conflicting `mode`+`enabled`, or unlisted tunnel when platform answered; 503 when platform unavailable for an unconfigured tunnel or on lock contention; writes explicit `"routes": {}` when clearing routes and runs `vpn-director.sh --wait apply vpn-only` via `updateAndApplyWith` (zero DNS, leaves stopped markers intact); 500 with `saved: true` on apply failure |
| POST | `/api/vpn-only/reapply` | Apply-only `vpn-director.sh --wait apply vpn-only` without writing `vpn-director.json` (acquires `lockLongOp`, 503 on lock contention, 500 on apply failure); used by Web UI `Re-apply` so stale browser state never overwrites config or downgrades Case 3 routes |
| POST | `/api/vpn-only/restore` | Restore a service's live forced tunnel (`{"service": "<id>", "tunnel"?: "<id>"}`) back into `vpn-director.json` (Case 3 recovery): confirms the target against a fresh `VPNOnlyStatus()` query under `lockLongOp` (503 on status error, 409 if no matching valid active forced tunnel, 400 on invalid service/tunnel) without depending on `Platform()` inventory, then saves + runs `apply vpn-only` via `updateAndApplyWith` |
| GET | `/api/monitor` | The server monitor (`watchd.md`): `state` (`not_running` when `vpn-director-watchd` does not answer), `message`, `interval_seconds`, `lag_seconds`, and per subscription `id`, `alive`, `total` and its servers in list order: `index`, `fingerprint`, `status`, `latency_ms`, `checked_at`, `since`, `next_at`, `error` |
| POST | `/api/monitor/check` | Check one server now - `{subscription, index, fingerprint}`, every address of it - or `{}` for every server; 409 "server list changed" when the fingerprint at that index is another server's, 409 while the monitor is stopped or disabled, 503 when the daemon does not answer |
| GET | `/api/watch` | Independent subscription automation: `state`, `updated_at`, `message`, `action`, `committed_failover`, `pending_restore`, `notifications.pending` and `notifications.storage_error`; `not_running` when watch IPC is missing/unavailable |
| GET | `/api/logs` | One source (`?source=`: `bot`, `vpn`, `xray`, `webui`, `watchd`) or every source at once |
| GET | `/api/config` | `vpn-director.json` with `jwt_secret` blanked — subscription links live in their own files |
| GET | `/api/update/check` | Latest release; `?force=1` pierces the 30-minute cache |
| POST | `/api/update` | Starts the unified update, answers 202 |
| GET | `/api/update/status` | Whether an update is running |

## Self-control API

The `/api/self` endpoints let opted-in LAN devices (such as the Windows tray client) view and control only their own VPN state without a router password:

- **Caller identity**: derived strictly from `r.RemoteAddr` (never `X-Forwarded-For`), unmapping IPv4-mapped IPv6 (`::ffff:192.168.x.y`). Non-IPv4 callers get `403` with `error: "ipv4_required"`.
- **Explicit opt-in**: allowed only for single-host RFC1918 IPv4 clients explicitly listed on a non-`main` route and present in `self_control_clients` (managed via `POST /api/clients/self-control` from the Web UI `Clients` tab). Moving a client to `main` or deleting it removes it from `self_control_clients`, and every daemon config write drops an entry whose client is gone, after a wizard run included. Subnet entries are never split or auto-added. An address that a network entry covers (a CIDR on `xray` or on any tunnel, `main` included) is not eligible, because pausing or moving its own entry would not change its routing (subnets are never split). Every `/api/self` response (both `200` and `403 not_allowed`) includes `"service": "vpn-director"` so clients can gate TOFU certificate pinning.
- **CSRF & rate limits**: `POST /api/self/{pause,resume,route}` require `X-VPN-Director-Self: 1`, reject requests with an `Origin` header or `Sec-Fetch-Site` other than `"none"` (`403`), require `Content-Type: application/json` on `/api/self/route` (`415`), and enforce a 10 requests/minute per-IP sliding-window rate limit (`429`).
- **Stopped fence & failover**: mutations check `StoppedMarker` and return `409` (`vpn_stopped`) while VPN Director is stopped, preventing a LAN client from restarting a stopped router. Mutations apply with `--unless-stopped`, so a stop that lands between the config write and the apply stays in force and the request answers `409` (`vpn_stopped`) while the config change stays saved. A repeated request whose change is already in the config writes nothing but still runs the apply (`--unless-stopped`), so repeating an action after a failed apply brings the router in line with the config. During committed Xray failover (`xray.failover` in `vpn-director.json`), `GET /api/self` reports `route: "xray"`, `effective_route: "<fallback>"`, `failover: true`; selecting `xray` writes nothing while still applying, whereas selecting the fallback tunnel detaches the client from failover without running an apply when the client is exclusively on the fallback tunnel (during staged restore, where the client is also still on `xray`, `MoveClient` + `ApplyUnlessStopped()` runs).
- **Platform cache**: `platformCache` caches `vpn-director.sh platform` tunnel connectivity for 20 s with singleflight deduplication and a 5 s minimum fetch interval: at most one `vpn-director.sh platform` runs at a time and at most one starts per 5 s (including across concurrent callers and failed fetches). `?refresh=1` forces a fetch only when none started in the last 5 s; otherwise it joins any in-flight fetch or returns the last completed result. `GET /api/self` waits at most 2 s for `vpn-director.sh platform`; a slower call keeps running in the background and fills the cache, while the answer uses the last known tunnel list or, with none, the degraded one.

## Independent monitoring and automation status

`GET /api/monitor` reports endpoint checks; `GET /api/watch` reports watch availability and
recovery intent. Both are authenticated read-only routes. Watch states are `starting`, `active`,
`stopped`, `incompatible`, `error`, `not_running`; they are not aliases for monitor states.
Disabling `monitor.enabled` disables the monitor/prober, not watchd's legacy failover. Old
installed/running/deleted bot executables keep watch `incompatible` without suppressing monitor
marks. Missing watch IPC, including an older daemon that serves only monitoring, is
`not_running` for automation; do not infer watch health from a successful monitor response.

`ServersTab.vue` polls watch state independently of the server list and monitor marks, and
re-reads `/api/subscriptions` on every poll: watchd's periodic refresh records and clears a
subscription's `error` and moves its `refreshed` without changing a server, and the table's
Status and Changed would otherwise stay stale until a reload. `WatchStatus.vue` shows action,
committed failover, pending restore and queue pending/storage error. Unavailable or failed watch reads clear stale status rather than implying healthy
failover. `active` describes an available worker, not proof that it is armed or that every
notification is durable. Committed failover and pending restore are separate booleans; a restore
can remain pending across watchd restart until readiness/apply succeeds. Logs use source `watchd`
(`/tmp/vpn-director-watchd.log`) independently of bot/webui logs.

Watchd alone owns the durable 20-per-chat/12-hour notification queue (`watchd.md`); the Web UI
reads its health, not pending messages or ack progress. Telegram recipient sync, delivery and
ack are bot-to-watchd IPC, not browser endpoints. `storage_error` indicates persistence is
degraded while monitoring/failover can continue; it must not be hidden behind an `active` label.

Manual selection increments `active_server.seq`, even for the same server, fencing a stale
walk/return. `/api/stop` writes the stopped marker before teardown, and watch guards recheck it
after waits and under the config lock. Automatic apply/restart uses `--unless-stopped`; a daemon
shutdown alone leaves main Xray/routes intact. See `watchd.md` for pending restore and
make-before-break rules, rather than clearing those records from the UI to force recovery.

## Active server and configuration writes

`xray.active_server` is the recorded selection used by the UI, not proof of process or route
health. `config.json` carries just the outbound, and a subscription routinely puts many
names behind one `address:port` - the router this was written on has 62 servers
across 9 endpoints and one UUID - so the name cannot be recovered from it
afterwards. Every path that generates `config.json` writes the record, and
writes it **under the same config lock as the generation**: the three Go paths
for manual selection — the Web UI, the bot's `/xray`, the wizard — through
`service.GenerateAndRecordActiveServer`; watchd uses
`service.GenerateAndRecordGuardedWalkedServer`, and `configure.sh` holds its
`flock` across both steps. Without one lock a switch from the other daemon can
land between this one's `config.json` and its record, and the two then name
different servers with both switches reporting success.

Inside that lock the record follows only a generation that succeeded — an
error from the closure skips the save — so a server whose parameters Xray
rejects is never named as the running one. Callers branch on the returned
`generated`, never on the error: false means `config.json` is untouched and the
switch did not happen (the server was rejected, or the config could not even be
loaded to reach the generation), so the caller reports the failure and stops
short of restarting Xray; true with an error means the opposite — `config.json`
was written and only the record was not — so the caller logs and carries on
rather than sending the user back to redo a switch that worked.

The record holds the name, address and port, and `subscription`, the id of the
server's subscription: two subscriptions can name a server alike, and only the
one in the chosen subscription is the running one. A record from before
subscriptions has no `subscription` and matches no server. No credential goes
in: `/api/config` hands this file to the browser, so the UUID and the REALITY
material stay out. The record also carries `identity` (a hash of the server's
outbound without the picks a panel makes at random, which names no credential)
and `group` (its protocol and security): watchd tells by them a server that
changed in place from one that is current, and tries a replacement of the
user's group first (`watchd.md`). It is absent, and `active` is `null`, until
something selects a server.

`xray.preferred_server`, in the same fields, is the server the user chose
while watchd - its subscription walk, the fast path or the keeper - has
`active_server` on another one (see `telegram-bot.md` and `watchd.md`).
A selection is a new choice, so all three Go paths clear it
and `configure.sh` deletes it; the delete of its subscription clears it too,
from the daemons and from `import_server_list.sh` alike.

Client and exclusion mutations go through `updateAndApply`, which delegates to
`updateAndApplyWith(deps, applyFn, mutate)` (`webapi/apply.go`): the change is
written under the config lock and `vpn-director.sh apply` runs immediately
after, as the bot does. `POST /api/vpn-only` (`webapi/handler_vpnonly.go`) calls
`updateAndApplyWith` directly with `deps.VPN.ApplyVPNOnly` so changing a
VPN-only service runs only `vpn-director.sh --wait apply vpn-only` without
restarting Xray or clearing `/tmp/vpn-director/stopped` / `/tmp/tunnel_director/stopped`
(updating forced-tunnel slots and `svcroute` rules offline when running).
`SettingsTab.vue` renders a **VPN-Only Services** card above Version and Configuration, one row per catalog service (five: Anthropic, Telegram, Meta, Google, Cloudflare; `asn` is display only):
it loads `GET /api/vpn-only` and `GET /api/platform` in parallel on mount and Refresh,
builds a per-service policy `<select>` (`Off`, `Block direct WAN (any VPN)`, and
`Force via <id> [— <desc>] [(down)]` from platform tunnels excluding `xray`/`main`, plus
unlisted `configured_tunnels` and `(unknown)`/`(invalid)` fallbacks so configured tunnels remain selectable during platform silence and `<select>` never renders blank), prompts `confirm(...)`
before selecting a `(down)` or `(unknown)` tunnel (reverting `<select>` on cancel or on
`saved: false` error; reloading `/api/vpn-only` and open `/api/config` on `saved: true`),
displays live badges (`Active · via <tunnel>`, `Active · Any VPN`, `Stopped · WAN blocked`,
`<tunnel> down · Blocked`, `Degraded`, `Active (not in config)`, `Off`, `Status unknown`),
renders yellow `Re-apply` (calling apply-only `POST /api/vpn-only/reapply`) on ordinary degraded/mismatch states, explicit `Restore via <confirmed_tunnel>` (`POST /api/vpn-only/restore`, server-verified against fresh `VPNOnlyStatus()` without platform inventory) + `Switch to block` (`POST /api/vpn-only` with `mode: 'block'`) when config is `block` yet kernel enforces `runtime_mode === 'tunnel'` (e.g. Case 3 mixed-version state), and red `Disable` when `mode === 'off'`
yet kernel still enforces, shows static CIDRs, layer summary (`Filter: ok|error|off · Main routes: N · IPv4 only`),
warning/error banners (IPv6, unavailable runtime, enforcement error, reconnect hint),
an empty-tunnels hint (Merlin `"VPN Director (policy rules)"` mode / WireGuard /
`tunnel_director.interfaces`), and a note on firmware preemption ahead of priority `16382`/`16383`. A move is one such change: its apply takes the
client off its old route only once the new one carries it
(`packet-flow.md`), where a delete and an add left it on the WAN in between.
The server and subscription routes are the exception.
`/api/servers/active` regenerates `config.json`, rewrites `xray.servers` under
the lock and restarts Xray instead of applying. The subscription routes apply
nothing: every change to a subscription file happens inside a config-lock
update, and an add, a refresh and a delete recompute `xray.servers` in it (a
rename and a recorded error change no address and recompute nothing), through
`service.AddSubscription`, `RefreshSubscription`, `RefreshAllSubscriptions`,
`RenameSubscription` and `DeleteSubscription` — the functions the bot's
`/import` and `/subs` call too — because a subscription file takes no lock of
its own and `Deps.OpMutex` does not reach the bot or the subscription watch.
Every reader of the files — all three daemons, the watch, `configure.sh` and
`import_server_list.sh` — skips with a warning a file that is broken or whose
id is not its name, and ignores a file not named `<id>.json`, a temp or backup
file among them, so that no reader fails because of one. A refresh publishes
only while its subscription still
exists with the link it downloaded (`vpnconfig.ErrSubscriptionGone` otherwise,
and nothing is written): it may have been deleted meanwhile, or deleted and its
link added again under another id, and the list would bring it back. A refresh
whose download failed is a result (200) that says why, and the subscription
records it in its `error`, unless a refresh that succeeded meanwhile has moved
its `refreshed`. A refresh, and an add of a saved link, carry `active_server`,
`preferred_server` and `pending_restore.active` over a server the fresh list
renamed - the same server by `vpnconfig.ServerIdentity`, its outbound without
the REALITY picks - without moving `seq`
(`vpnconfig.RefreshSubscriptionFollowingRenames`, `vpnconfig.AddSubscription`):
a panel that puts the traffic left into every name would otherwise lose the
Active mark at each refresh. watchd's periodic refresh writes a list only when
it changed (`watchd.md`), so `refreshed` is when the list was last written: a
change, a manual refresh or a cleared error. Every write of a
subscription also deletes the `servers.json`
of earlier releases (`vpnconfig.RemoveLegacyServers`), and the next config
write of a daemon drops `xray.subscription_url`, whose Go field is gone. All of
them serialize on `Deps.OpMutex`, and the subscription routes extend the write
deadline to `importDeadline`: `subscriptionTimeout` (90 s) for the downloads,
`service.ConfigLockTimeout` (30 s) for the lock the publication then waits for,
and `deadlineSlack` (60 s) — 180 s.

An add says the subscription is saved only when its file was written; a
failure after that point carries `vpnconfig.ErrServersSaved` — the config write
beside the file failed — and answers "subscription saved, but xray.servers sync
failed: …". Every other failure saved nothing: the config lock ("config is
busy; nothing was saved"), a config that is missing or does not load (it names
the data directory the subscriptions belong in), a refusal, the write of the
file itself. A refresh in that state reads "<name>: list saved, but
xray.servers sync failed: <cause>" (`service.SubscriptionResult.ErrorText`; the
bot says the same), and a delete answers "subscription deleted, but
xray.servers sync failed: <cause>", with a sentence more when the running
server came from it. An add checks the limit of ten, and whether another
subscription has its name, only under the lock, after its download: a refused
add costs the download. A subscription body over 1 MiB is refused before it is
decoded, as the bot's `/import` and the subscription watch refuse it: cut at
the cap, base64 decodes to a shorter list, which would be published as the
subscription. A download whose deadline ends while its hosts resolve is refused
too — a `*service.DownloadError`, "download failed: resolving the servers took
longer than the deadline", 502 for an add — and publishes nothing: the servers
resolved by then are not the subscription.

`POST /api/servers/active` names the subscription and the server as well as
the index, counted within that subscription. Watchd's subscription watch or a
refresh in another tab can replace a list between the page load and the click,
and the index then names another server; a subscription deleted meanwhile is
gone altogether. Either way the route answers 409 "server list changed" and
switches nothing, and the Servers tab reloads the list.

## Authentication

- `POST /api/login` verifies the password against `/etc/shadow` (MD5, SHA-256
  and SHA-512 MCF hashes, pure Go), then issues an HS256 JWT valid for 24 hours
  in an `HttpOnly; Secure; SameSite=Strict` cookie.
- The token carries `pwh`: `ShadowAuth.Fingerprint`, the first 8 bytes of the
  SHA-256 of the stored password hash, in hex. `authMiddleware` recomputes it
  on **every** request — no cache — so changing the router password ends every
  session at once. A missing or mismatched claim is 401; an unreadable
  `/etc/shadow` is 500, because a 401 would send the SPA to a login page that
  fails the same way.
- `Authorization: Bearer <token>` is accepted wherever the cookie is, so a
  script can reuse a token. There is no endpoint that hands one out: obtain it
  from the login response's `Set-Cookie`.
- Failed logins are rate limited per IP: 5 attempts a minute, then a 30-second
  lockout.
- `jwt_secret` is generated on first start when empty and written back under
  the config lock. It is never rewritten, which is what lets a login session
  survive an update. `GET /api/config` blanks `jwt_secret`. Subscription links,
  whose paths carry tokens, are never in the config: they live in their own
  files, and no answer carries one — `GET /api/subscriptions` shows the host.
- The file paths in `vpn-director.json` — `data_dir`, `webui.cert_file`,
  `webui.key_file` — are read against **the config file's own directory** when
  they are relative (`paths.Resolve`). They cannot be read against the working
  directory: outside dev mode all three daemons move to `/` at startup, and before
  that the directory was whatever the launcher had. Everything the project
  writes is absolute anyway; the rule is what a hand-edited relative value
  means.

## Dev mode

```bash
cd server && go run ./cmd/webui --dev
```

`testdata/dev/` is gitignored and recreated when missing. A sandbox from before
the paths rule above carries `"data_dir": "testdata/dev/data"`, which now
resolves beside the config and lands in `testdata/dev/testdata/dev/data`: delete
`testdata/dev/vpn-director.json` once, or change the value to `"data"`. Dev mode
keeps the directory it was started in — `DevPaths` are relative to `server/`, so
`--dev` still has to be run from there.

Plain HTTP instead of TLS, `server/testdata/dev/` for config, shadow and logs,
`devmode.Executor` instead of real shell commands (including a mock JSON answer for
`status vpn-only --json`), and an `admin`/`admin`
shadow file created on first run. `testdata/dev/vpn-director.json` is
gitignored, and so is `testdata/dev/data/`, the dev `data_dir`: a subscription
added in dev mode is written there, link and all. Run a separate `watchd --dev` with the same
dev paths to see independent automation status; without watch IPC, the page reports
`not_running`. Watchd uses fake endpoint health, mock shell and bypassed router bot attestation,
but still writes dev configuration and queue files. Use synthetic data and RFC1918 LAN-client
examples. These observations do not prove real Xray/Telegram/router behavior or authorize
hardware changes; dev mode is not an OS/network sandbox.

## Build with embed

```bash
make build-webui          # web -> web-embed -> make -C server build-webui
make build-webui-arm64    # the same, cross-compiled
```

`make web-embed` copies `web/dist` into `server/cmd/webui/web/dist`, which
`go:embed` picks up; that directory is gitignored. `spaHandler` serves hashed
bundles under `assets/` as immutable and revalidates `index.html`, so a new
binary's bundle names are picked up right after an update.

## Update flow

`internal/updateflow` is shared with the bot; the Web UI handlers are adapters
over it. See `telegram-bot.md` for the handover's two steps, the script and the
daemon table. Points that belong to the Web UI half:

- Both GitHub-facing routes extend the write deadline twice — once for the API
  call, once after it returns — because the flow serializes its callers on one
  mutex and a queued caller could otherwise consume the whole deadline.
- The handover runs in the goroutine behind the 202. While step 2 downloads,
  `/api/update/status` reports the update running, because the lock names the
  live daemon that started it, and step 1 gives step 2 at most 15 minutes,
  inside the page's twenty-minute wait.
- The front end polls `/api/version` every 3 seconds with `skipAuthRedirect`,
  so the 401s and connection errors of a restarting server do not bounce the
  user to the login page. It reloads as soon as the new version answers. Five
  minutes is the restart window; past it the loop continues only while
  `/api/update/status` still reports an update running, up to twenty minutes.
  Both requests carry their own 8-second timeout: the loop awaits the status
  call, so a hung connection would otherwise keep it from reaching that limit.
  `/api/update/status` also lets a reloaded page rejoin an update it did not
  start — and such a rejoin has no target version, so it records the running
  version first: the script's `EXIT` trap restarts the old binaries, and
  without that baseline a failed update looks exactly like a finished one.
- The login session survives an update because nothing in the flow rewrites
  `jwt_secret`. The exception is the release that introduced the `pwh` claim:
  every token issued before it needs one repeat login.

## Trust model of self-update

Release metadata comes from `api.github.com`, binaries from the asset addresses
that response supplies (on the API, which redirects to GitHub's CDN) and the
shell scripts from `raw.githubusercontent.com` at the release tag; all of it is
written to the router and run as root. The **entire**
integrity guarantee is TLS to github.com plus GitHub account security — there
is no signature, no checksum and no pinning. That is the same model
`install.sh`'s `curl … | bash` establishes, and it is stated rather than
assumed. What the code does enforce: an asset URL must be `https`, an asset
answered with JSON (its description, not the file) is refused, every string
reaching the generated script passes a strict allow-list, downloads are capped
at 50 MB, and `files/` is wiped before every attempt so a partial download
cannot be executed later. Since the self-update handover the new release's
daemon binary also runs as root before it is installed: step 1 executes it as
the installer (`internal/updater/handover.go`). It is the binary the update
installs and starts anyway, so the trust does not change.

## Known limits

- The update script is a **restart** net, not a **rollback** net: its `EXIT`
  trap restores originally running daemons, leaves originally stopped ones stopped and removes
  owned attempted first-copy daemons. A partial copy can still leave mixed versions. First
  watchd/new bot introduction runs non-bot daemons before terminal status and bot startup;
  old installed/running/deleted bot bytes can keep watchd automation incompatible while its
  monitoring remains available. Repair the installation, not the capability gate; see `watchd.md`.
- Three GitHub consumers share the unauthenticated 60-requests-per-hour budget:
  the bot's `Flow`, the Web UI's `Flow` (separate processes, separate caches)
  and `updatechecker`'s own ticker. Nothing coordinates them.
- The update script hand-parses its daemon table in seven separate
  `for entry in $DAEMONS` loops, and the init-script field alone is read in two
  spellings (`${rest##*|}` and `${entry##*|}`). Adding a fourth field to
  `updater.Daemons` breaks all of them at once. What the table may contain is
  pinned by `TestDaemons_CarryNoShellMetacharacters`; what the script renders
  is pinned by the byte-exact golden.
