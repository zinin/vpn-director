# VPN-only services: Telegram, Meta, Google and Cloudflare

Date: 2026-12-08. Branch: `feat/vpn-only-catalog-expansion`. Builds on v0.27.0 (VPN-only direct-WAN
block) and v0.28.0 (forced tunnel routing, `vpn_only.routes`).

## 1. Intent

The owner wants to turn the household's routing around. Today the devices of Tunnel Director (TD) go
through a VPN for everything except `ru`, `by` and `kz`. In the new model everything goes direct, and
only the services that work badly without a VPN go through one: services Russian ISPs block or throttle
(Telegram, Facebook, Instagram, WhatsApp, YouTube, sites behind Cloudflare) and services that refuse
Russian addresses (Gemini, Antigravity, OpenAI, Grok, Anthropic). It must hold for every device on the
LAN and for the router itself.

Both models must keep working side by side: TD clients keep their exclusion-based routing, and a
forced service goes through its own tunnel for everyone. v0.28.0 already does this. The forced
service's `ip rule`s (pref 16382/16383) come ahead of TD's (16384+), so a forced service wins for TD
clients too, ahead of their exclusions.

The owner uses the `tunnel` mode (forced through one tunnel, fail-closed). The VPN-only catalog
(`router/opt/vpn-director/lib/vpnonly-services.json`) holds only Anthropic. This work adds four
services and the changes those services need.

## 2. Goals, non-goals, anti-goals

**Goals**

- Four new catalog services, each a row of its own in the Web UI Settings card and in the bot's
  `/vpnonly` menu, each with its own mode (`off`, `block`, `tunnel`) and tunnel, exactly as Anthropic
  today: **Telegram**, **Meta** (Facebook, Instagram, WhatsApp, Messenger, Threads), **Google**
  (Gemini, Antigravity, YouTube, Search, Gmail and the rest), **Cloudflare** (OpenAI, xAI's Grok and
  every site behind Cloudflare).
- Room for them: the forced-route cap goes from 128 to 256 prefixes, and the Layer 2 default
  `route_max` from 64 to 256.
- The router's own dedicated plumbing keeps working when it falls inside a service: the transport of
  its tunnels (OpenVPN servers, WireGuard peers, interface tunnels) and its NTP servers (§5.4). An Xray
  server inside a service gets a warning instead (§5.4).
- The daily drift check can watch a service spread over several networks, skip prefixes the catalog
  leaves out on purpose, and read a provider's published list.
- KeeneticOS works as Merlin does, by design. Real hardware is unverified (§5.7).

**Non-goals**

- No rework of the forced-routing mechanism. The per-prefix destination `ip rule`s stay (§4). The
  owner decided this after the measurement in §3.3.
- No domain-based routing (dnsmasq `ipset=`, Keenetic FQDN routes, Xray sniffing). OpenAI and Grok are
  covered through Cloudflare.
- No splitting of Facebook, Instagram and WhatsApp, and no Gemini apart from the rest of Google:
  they share addresses (§3.1).
- No "tunnel, else direct" fallback mode. The owner accepted fail-closed: while a service's tunnel is
  down the service is refused, never sent direct.
- No IPv6 (the module stays IPv4-only and keeps its warning) and no user-defined services.

**Anti-goals** (a failure even if everything else works)

- A forced or blocked service captures a tunnel's own transport, so the tunnel loops or dies, or cuts
  the router off from its clock.
- A carve-out sends other sites direct: carving a shared CDN address (a Cloudflare-fronted Xray server)
  would send every site on that address direct, for every device.
- Google Public DNS (8.8.8.8, 8.8.4.4) goes through a tunnel or is blocked: devices that hard-code it
  (Chromecast, Android TV) would lose DNS whenever the tunnel is down.
- Anthropic, TD, Xray or any v0.28.0 guarantee regresses: fail-closed, explicit-disable-only, zero
  network calls in `apply vpn-only`, make-before-break `svcroute`, recovery after a WAN event or a
  firewall rebuild, the minute check.
- A drift alert that never goes away for a prefix the catalog leaves out on purpose.

## 3. What we found

### 3.1 Where the services live (2026-12-08, resolved through 1.1.1.1, origin AS from Team Cymru)

| Service | Hostnames checked | Network |
|---|---|---|
| OpenAI | chatgpt.com, api.openai.com, openai.com, auth.openai.com, cdn.oaistatic.com, files.oaiusercontent.com, sora.chatgpt.com | Cloudflare AS13335, assorted /24s |
| xAI (Grok) | grok.com, api.x.ai, x.ai, accounts.x.ai, assets.grok.com | Cloudflare AS13335 (104.18.16.0/20) |
| Google | gemini.google.com, generativelanguage.googleapis.com, aistudio.google.com, cloudcode-pa.googleapis.com, daily-cloudcode-pa.googleapis.com, accounts.google.com, www.youtube.com, redirector.googlevideo.com, an `rr1---sn-…googlevideo.com` video host, i.ytimg.com | AS15169, the front ends every Google service shares |
| Google | antigravity.google (the download site) | Google Cloud AS396982, shared with every Cloud customer |
| Telegram | web.telegram.org, t.me, telegram.org, core.telegram.org | AS62041 |
| Meta | www.facebook.com, www.instagram.com, static.xx.fbcdn.net, scontent.cdninstagram.com, web.whatsapp.com, g.whatsapp.net, mmg.whatsapp.net, www.threads.net | AS32934. www.facebook.com and www.instagram.com answer from the same 57.144.244.0/23 |

OpenAI and Grok have no addresses of their own. By prefix they can only come with all of Cloudflare:
15 prefixes that carry roughly one site in five.

### 3.2 Prefix lists (Appendix A has them in full)

| Service | Prefixes | Source |
|---|---|---|
| Anthropic | 3 | unchanged |
| Telegram | 8 | RIPEstat announced prefixes of AS62041, AS59930, AS62014, AS44907, AS211157, aggregated. `95.161.64.0/20` is announced by AS62041 but missing from core.telegram.org/resources/cidr.txt; it stays in |
| Meta | 79 | AS32934 (34 aggregated) and AS63293 `FACEBOOK-OFFNET`, Meta's off-net caches (45). AS54115 `FACEBOOK-CORP` (corporate) left out |
| Google | 66 | AS15169 and AS43515 (YouTube, Google Ireland), aggregated, minus `8.8.4.0/24` and `8.8.8.0/24` (Google Public DNS). AS43515 adds YouTube's legacy ranges (4 prefixes). AS36040 (mostly YouTube caches inside US ISPs) and AS36384 (Google corporate) left out |
| Cloudflare | 15 | https://www.cloudflare.com/ips-v4: the proxy ranges. Not AS13335 as announced, which also carries customers' own networks (BYOIP) and the 1.1.1.1 resolver |
| **Total** | **171** | |

No prefix overlaps another service's, and none overlaps a bogon.

### 3.3 Measurement on the owner's router

RT-AX86U, Asuswrt-Merlin, kernel 4.1.52, iproute2 5.11, Flow Cache and Runner on (`fc_disable=0`,
`runner_disable=0`). 300 dummy rules were added at pref 16000 (`to 198.18.x.0/24 prohibit`, the
RFC 2544 range, so no real traffic matches) and removed again. The rule list before and after matched
exactly. Method: Appendix B.

| | Without | With 300 dummy rules |
|---|---|---|
| 20,000 lookups (`ip -batch` of `route get 1.2.3.4 from 192.168.1.77 iif br0`) | 0.54 s, 3 runs; 0.54–0.57 s after removal | 0.76, 0.88, 0.77 s |
| `vpn-director.sh ensure-routes` | 0.63, 0.64 s | 1.09, 1.07 s |
| Add or delete 300 rules, one `ip` process each (the scripts' way) | | 0.29 s each way |

So:

- About **40 ns per rule per routing lookup**: 300 rules add about 12 µs to a packet that walks the
  whole list.
- Who pays is any packet the kernel routes past pref 16382:
  - tunnel-bound packets of TD clients, which walk every `svcroute` rule before reaching TD's;
  - forced-service packets, which walk until their own rule;
  - packets from a tunnel back to the LAN, unless an earlier rule takes them (on the owner's router
    the firmware's `10001: from all lookup ovpnc1` does);
  - the first packets of a direct flow. Flow Cache accelerates the rest.
- All five services forced is 171 prefixes, or 203 with the owner's carve-outs (§5.4), so up to 406
  rules: about 16 µs on such a packet, roughly 5–10% of one core at 100 Mbit/s through a VPN.
- The minute check costs about 1.5 ms more per rule in the list, so about 1.2–1.5 s a minute with
  everything forced.
- Adding rules is cheap. A WAN event's restore of 342 rules takes about 0.35 s.
- On KeeneticOS nothing is measured. Its fast path routes bound flows by `ip rule`, and many Keenetic
  models run slower MIPS CPUs, so one rule may cost several times more there (§5.7).

### 3.4 The owner's router plumbing

| | Address | Inside |
|---|---|---|
| WireGuard client `wgc1` (`cfwarp`, Cloudflare WARP, currently disabled) | endpoint 162.159.195.4 | Cloudflare `162.158.0.0/15` |
| NTP server `time.google.com` (`ntp_server0`) | 216.239.35.0, .4, .8, .12 | Google `216.239.32.0/19` |
| DNS upstream | 192.168.10.1 | none |
| OpenVPN servers of `ovpnc1`–`ovpnc5`, the Xray servers | | none |

Without §5.4, enabling Cloudflare in any mode would cut WARP off: Layer 1 `OUTPUT` and Layer 2 refuse
its transport through the WAN. Forcing Cloudflare through `wgc1` itself would loop. With Google
enabled, the router's clock would sync only through the tunnel, or never in `block` mode.

## 4. Approaches

**For the limits:**

- **A. Raise the numbers (chosen by the owner).** Same mechanism, bigger constants. Its cost grows
  with the rule count (§3.3). That is fine up to a few hundred prefixes on the owner's router, and
  untested on Keenetic.
- **B. One routing table for all forced prefixes (not chosen).** Two `ip rule`s in total: a lookup in
  a table with `<cidr> dev <tunnel>` routes, then a `prohibit` table. Trie lookups cost almost nothing
  per prefix. It reworks the mechanism released in v0.28.0. Every guarantee would have to be proven
  again: fail-closed, WAN-event flush, firewall rebuild, Keenetic fast path, drift checks, status. The
  routes in that table would also have to be restored after every tunnel reconnect. The owner did not
  want this risk while A is good enough. B stays the path if the catalog outgrows A.
- **C. Domain-based routing (not chosen).** It would separate Gemini from YouTube or ChatGPT from
  other Cloudflare sites, but only roughly: the same CDN addresses serve many names. It needs a new
  mechanism per platform. DoH in browsers and Android's Private DNS bypass the router's resolver.
- **D. Pin the Cloudflare /24s OpenAI resolves to today (not chosen).** Cloudflare shares anycast
  addresses between customers and moves them without notice. A stale list fails silently.

**For the plumbing:**

- **Split (chosen for dedicated plumbing).** Carve the plumbing addresses out of each service's
  prefixes, so every layer works from one effective list.
- **ipset `nomatch` plus exemption rules (not chosen).** That means three mechanisms for one rule:
  `nomatch` in the sets, an exemption `ip rule` per address, and split prefixes anyway for Layer 2,
  because a `prohibit` route in main would still catch an exemption that looks up main.
- **Only warn (chosen for Xray servers alone).** For dedicated plumbing it falls short: enabling
  Cloudflare would silently kill a WARP client. For Xray servers it is the only safe choice (§5.4).

## 5. Design

### 5.1 The new services

Catalog order: `anthropic`, `telegram`, `meta`, `google`, `cloudflare`. The UI and bot list services
in this order. The IDs are lower case and need no changes in `vpn_only.services` / `vpn_only.routes`
handling.

| id | name | asn (display) | drift sources | description (English, like the UI) |
|---|---|---|---|---|
| `telegram` | Telegram | AS62041 | RIPEstat: AS62041, AS59930, AS62014, AS44907, AS211157 | Telegram's networks: apps, calls, media, the Bot API |
| `meta` | Meta | AS32934 | RIPEstat: AS32934, AS63293 | Facebook, Instagram, WhatsApp, Messenger and Threads share these networks |
| `google` | Google | AS15169 | RIPEstat: AS15169, AS43515; ignore `8.8.4.0/24`, `8.8.8.0/24` | Gemini, Antigravity, YouTube, Search, Gmail and every other Google service; Google Public DNS left out. In block mode, devices without a VPN lose all of Google, Android's connectivity check included |
| `cloudflare` | Cloudflare | AS13335 | list: https://www.cloudflare.com/ips-v4 | OpenAI (ChatGPT), xAI (Grok) and every site behind Cloudflare, about one in five. In block mode, devices without a VPN lose them all |

The descriptions are a proposal. The builder may tighten the wording, but the cautions must stay.

### 5.2 Catalog schema

`vpnonly-services.json` goes to `"version": 2`. Each service keeps `id`, `name`, `description`, `asn`
(now display only: the UI shows `Name (ASN)`) and `cidrs`. `arin_org` is replaced by a `drift` object:

```json
{
  "id": "google",
  "name": "Google",
  "description": "…",
  "asn": "AS15169",
  "drift": {
    "ripestat_asns": ["AS15169", "AS43515"],
    "arin_orgs": [],
    "list_urls": [],
    "ignore": ["8.8.4.0/24", "8.8.8.0/24"]
  },
  "cidrs": ["…"]
}
```

Anthropic becomes `"drift": {"ripestat_asns": ["AS399358"], "arin_orgs": ["AP-2440"]}`. All four lists
are optional. The shell reads only `id` and `cidrs` (`_vpnonly_catalog_ids`,
`_vpnonly_catalog_cidrs`) and does not change. The Go literal `knownVPNOnlyServices`
(`server/internal/vpnconfig/vpnonly.go`) follows the same shape: `ARINOrg` gives way to a `Drift`
struct. The existing parity test (`vpnonly_test.go`) keeps the JSON and Go in step and also checks:
every CIDR valid and canonical, no overlap between services, no bogon, `ignore` entries outside the
service's `cidrs`, and every `list_urls` entry `https://`. The catalog and the daemons always ship
together, so no reader of version 1 survives the update.

### 5.3 Limits

- `VPN_ONLY_FORCED_MAX_PREFIXES` (`lib/vpnonly.sh`): 128 → **256**. Exceeding it keeps today's
  behavior: ERROR, the excess gets no lookup rule and stays refused, and the route shows `degraded`.
- `VPN_ONLY_DEFAULT_ROUTE_MAX`: 64 → **256**. The `advanced.vpn_only.route_max` range stays 0..1024.
  The template and `configure.sh` do not set the key, so existing installs pick up the new default.
- Both count **effective** prefixes, after the carve-out of §5.4.
- CLAUDE.md, `packet-flow.md` and the tests that pin 128 or 64 change with them.

### 5.4 Router plumbing carve-out

Dedicated addresses the router itself must reach the usual way are carved out of every enabled
service, in both `block` and `tunnel` mode:

1. **Firmware VPN clients' servers**: `platform_vpn_endpoints`. Merlin's version lists only the
   OpenVPN servers (`vpn_clientN_addr`). It gains the WireGuard clients' endpoints (`wgcN_ep_addr`,
   N = 1..5), listed whether the client is enabled or not, like the OpenVPN ones. As a side effect,
   `TPROXY_BYPASS` gains them too, which is right for Xray clients. Keenetic's version already lists
   OpenVPN remotes and WireGuard peers.
2. **Interface tunnels' peers** (`tunnel_director.interfaces`): best effort, from `wg show <if>
   endpoints` or `awg show <if> endpoints` when the tool exists. Nothing, and no error, when it does
   not.
3. **NTP servers**: a new platform function `platform_ntp_servers`. On Merlin it reads `nvram get
   ntp_server0` / `ntp_server1`. On Keenetic it uses whatever RCI exposes; if nothing usable, it
   prints nothing, and `keenetic.md` says so.

**Xray servers are not carved.** `xray.servers` lists every address of every server in every
subscription. A Cloudflare-fronted server's address is a shared anycast address: carving it would send
every site answering on it direct, ChatGPT and Grok included, for every device. Carving one address out
of a /13 also makes 19 prefixes, so a few servers would use up the 256. The list also changes without
any full apply: watchd's refresh every 5 minutes, imports, failover. Instead, every apply that loads the
configuration (full apply, `apply vpn-only`) compares `XRAY_SERVERS` (IP addresses, no DNS) with the
effective prefixes of the enabled services. For each server inside one it logs a WARN once per apply.
It records the pair in `vpn_only.state`, and `status vpn-only` (with `--json`) shows it. Example:
`Xray server 104.21.3.4 is inside cloudflare: the router reaches it through ovpnc4` in `tunnel` mode,
or `…: refused (block)` in `block` mode. The owner's servers are inside no service today (§3.4). A
server added between applies goes unwarned until the next one, which is accepted.

**When.** A full apply resolves the hostnames among these to IPv4 (DNS is allowed there; resolve with
the module's existing `resolve_ip` path). It writes the result atomically to
`/tmp/vpn-director/vpn_only.exempt`, one `<ipv4> <reason>` per line, the reason naming the source
(`wgc1 endpoint`, `ntp time.google.com`). `apply vpn-only` and the offline repairs of
`ensure-routes` read that file and resolve nothing, so their zero-network contract holds. With no
file yet, they carve nothing; the next full apply catches up. Before the first full apply after boot
there is no VPN-only state, so nothing is lost. A dedicated endpoint that moves (its hostname resolves
elsewhere) is carved again at the next full apply: a WAN event, a firewall rebuild, the 03:00 update.
Until then its new address may be captured, which is accepted: such moves are rare.

**Overflow.** Dedicated plumbing rarely sits inside the services. The owner's carve-outs use 32
prefixes and leave 53 of 256 free. If carving still pushes the total past a cap, today's behavior
holds:
- `_tunnel_svcroute_sync` installs lookup rules in catalog order up to the cap. The rest of the
  forced prefixes, Cloudflare's first since it comes last, stay refused, with an ERROR and the route
  `degraded`.
- `_vpnonly_routes_sync` drops Layer 2 with a WARN.

The ERROR names the service that overflowed and the carve-outs that cost the most.

**How.** A service's effective prefixes are its catalog `cidrs` minus every carved address inside them.
A /p prefix around one /32 becomes 32 − p prefixes: walk from the prefix to the /32, keeping the
sibling half at each step. Several addresses in one prefix are carved one after another. Every layer
takes the effective list:

- the `VPD_VPN_ONLY` and `VPD_VPN_ONLY_FORCED` ipsets;
- the strict per-CIDR rules of the filter chain;
- the `svcroute` rules;
- Layer 2 routes;
- `vpn_only.state` (`PREFIXES`, `FORCED_CIDRS`, `LAYER2_CIDRS`).

The drift checks of `ensure-routes` compare the kernel with the state, so they stay consistent. The
Go drift check compares the catalog, so it is unaffected. Carving the owner's plumbing (one /32 in a
/15, four in one /24 of a /19) adds 32 prefixes: 171 become 203, inside 256.

**What it means.** The router's own traffic to a carved address takes the route it would take without
VPN-only. So does a LAN device's traffic to it, a WARP app on a phone for example. That is accepted:
the address is a VPN endpoint or a time server.

**Status.** `status vpn-only` lists the carve-outs, for example
`Exempt: 162.159.195.4 (wgc1 endpoint) from cloudflare`. `--json` gains an `exempt` array of
`{"address", "reason", "service"}`. The Web UI may show it; that is not required.

### 5.5 Drift check (`server/internal/vpnonlydrift`, `server/cmd/watchd/vpnonly.go`)

- `CheckService` queries every source in `drift`: each ARIN org (RDAP entity, as today), each
  RIPEstat ASN (announced prefixes, as today), each list URL. The list URL source is new: plain text,
  one CIDR per line, `#` comments and blank lines skipped, IPv4 only, fetched by the same `Fetcher`
  with its SSRF guard and fallbacks.
- `ConfiguredSources` and `CheckedSources` count individual sources, so the existing "partial" logic
  applies unchanged.
- A candidate prefix covered by an `ignore` entry counts as covered.
- A service with no sources returns a sentinel error. watchd logs it at DEBUG, not WARN, and skips the
  service quietly.
- `maxUncovered` (16) and `minPrefixBits` (12) stay.
- Daily volume with all five services: 12 requests.

### 5.6 Web UI, bot, API, status

No structural change: the Settings card, the bot's overview and per-service menus, and
`GET /api/vpn-only` iterate over the catalog. The builder still checks with five services that:

- the bot's overview message stays well under Telegram's 4096-character limit, with the keyboard
  readable;
- `callback_data` stays within 64 bytes for the longest ID (`cloudflare`) and tunnel name;
- the Settings card renders five rows cleanly.

`GET /api/vpn-only` keeps `asn` (display). The rest of the API needs no new field, except the
optional `exempt` of §5.4.

### 5.7 KeeneticOS

Nothing in this design tests the platform name. The services, the carve-out and the limits go through
the existing `platform_*` and `vpd_*` layers. Only `platform_ntp_servers` (new) and
`platform_vpn_endpoints` (already listing WireGuard peers there) are platform code.

Known limits that do not change:

- A device under a Keenetic connection policy (prefs 102/103), and the whole router while on the LTE
  backup (100/101), get forced services refused: those rules come before 16382, and Layer 1 rejects
  the other interface. No leak, but no service.
- The cost per rule is unknown. The benchmark of Appendix B goes into the repository as a development
  tool (not in `files.manifest`, not shipped), parameterized by LAN source address and interface, so
  it can be run when a Keenetic is at hand. `keenetic.md` notes the open measurement.

### 5.8 Upgrade and downgrade

- The updater replaces scripts, catalog and all three daemons together.
- In the window between files and restarts, a v0.28.0 daemon that saves the configuration keeps
  unknown service IDs in `services` and `routes`: `setVPNOnlyState` copies every entry other than the
  one it changes.
- On a downgrade to v0.28.0, the old shell and catalog no longer know the four services. The builder
  checks what v0.28.0 then does with their IDs (expected: a WARN and no enforcement for them, with
  Anthropic unaffected) and records it in the release notes.
- No configuration migration is needed.

### 5.9 Documentation

- CLAUDE.md, "VPN-Only Services": the catalog's five services, the caps 256/256, the carve-out and
  `vpn_only.exempt`.
- `packet-flow.md`: caps, the carve-out, router-originated traffic.
- `watchd.md`: drift sources.
- `webui.md`, `telegram-bot.md`: the service list.
- `keenetic.md`: the open measurement.
- `tunnel-director.md`, wherever the cap appears.

The release notes come at release time.

## 6. Testing

- **Bats.**
  - The catalog loads; every new CIDR passes `_vpnonly_valid_catalog_cidr`.
  - Caps at 256 (`route_max` default and forced).
  - Carve-out math:
    - one /32 in a /15 gives 17 prefixes;
    - several addresses in one prefix;
    - an address outside every service changes nothing;
    - an address equal to a whole /32 entry.
  - Carve-out in both modes. `apply vpn-only` reads `vpn_only.exempt` and calls no resolver. A
    missing file carves nothing.
  - The offline repair of `ensure-routes` uses the same effective list. Status and JSON list the
    exemptions.
  - Merlin `platform_vpn_endpoints` includes `wgcN_ep_addr`; `platform_ntp_servers` on both
    platforms; the Keenetic variants of all of it.
  - An Xray server inside an enabled service, in each mode, is warned about, recorded and shown by
    status. It is not carved, and the effective prefixes do not change.
- **Go.**
  - Catalog parity and validation (§5.2).
  - Drift:
    - several ASNs, a list URL and its parser, `ignore`;
    - the no-sources sentinel and watchd's quiet skip;
    - partial results across several sources.
  - `GET /api/vpn-only` with five services; the bot's overview and menus with five services.
- **Vitest.** The Settings card with five services.
- **On the owner's router, after the release.**
  - All five services in `tunnel` mode through `ovpnc4`:
    - `status vpn-only --json` active;
    - `ip route get` to a sample address of each service from a LAN client, a paused client, a TD
      client of another tunnel and the router itself, all `dev tun14`;
    - conntrack for live traffic.
  - `route get` from the router to 162.159.195.4 and to 216.239.35.0 takes the WAN (carved out).
  - Time `ensure-routes`, and `apply vpn-only` with everything forced. If building the strict filter
    rules with one `iptables -A` per rule (iptables 1.4.15 rewrites the whole table on each) takes
    more than a few seconds, build the shadow chain with one `iptables-restore --noflush` instead.
    That is a build-time change, not a mechanism change.

## 7. Risks and trade-offs the owner accepted

- **Fail-closed has a wide reach now.** While a service's tunnel is down:
  - Google is refused everywhere, YouTube included. Android phones see no internet on Wi-Fi and fall
    back to mobile data.
  - About one site in five (Cloudflare) is refused.
  - Telegram is refused, including the router's own management bot. The Web UI keeps working.
  - Meta is refused.

  The owner can move a service to another tunnel in the bot or the Web UI.
- **Router-originated traffic follows forced routes**, except the carve-outs. For example, the bot
  reaches Telegram through Telegram's tunnel, and the jsDelivr fallback of the country lists goes
  through Cloudflare's.
- **An Xray server inside a service is not carved** (§5.4). In `tunnel` mode the router reaches it
  through that service's tunnel, Xray inside the VPN, and loses it while that tunnel is down. In
  `block` mode the router cannot reach it at all. Status warns. A Cloudflare-fronted server with
  Cloudflare enabled is the usual case. None of the owner's servers is inside a service today.
- **Per-packet cost** as in §3.3, and the minute check at about 1.2–1.5 s with everything forced.
- **Forced-service packets also walk the strict per-CIDR filter rules** of `VPD_VPN_ONLY`, up to two
  per forced prefix, though only packets to those prefixes do. Per-tunnel ipsets would remove that
  cost, but they are a Layer 1 change, left for later.
- **Coverage is approximate by nature:**
  - Google includes Cloud ranges that AS15169 and AS43515 announce, so some third-party sites on
    Google Cloud go through the tunnel. antigravity.google, the download site on AS396982, is not
    covered; the IDE's `googleapis.com` traffic is.
  - YouTube video from Google Global Cache nodes inside ISPs, and Meta's caches inside ISPs, use the
    ISPs' addresses and are not covered. With the APIs reached through the tunnel, both services hand
    out nodes near the VPN exit.
- **IPv6.** These services are IPv6-heavy. With the router's IPv6 on, devices reach them directly over
  IPv6. The existing warning stands; the owner's router has IPv6 off.
- **Keenetic is unmeasured** (§5.7).

## 8. Left to the builder

Function names and file layout. The splitting algorithm's implementation (bash or awk, 32-bit math as
`_vpnonly_valid_catalog_cidr` does). How `wg`/`awg` output is parsed. The exact UI strings within §5.1.
The benchmark tool's location and parameters. Test organization. Whether the `exempt` list appears in
the Web UI.

## Appendix A. Prefix lists

**Telegram (8)**: 91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22
95.161.64.0/20 149.154.160.0/20 185.76.151.0/24

**Meta (79)**: 31.13.24.0/21 31.13.64.0/18 45.64.40.0/22 57.141.0.0/24 57.141.2.0/23 57.141.4.0/23
57.141.6.0/24 57.141.8.0/24 57.141.10.0/24 57.141.12.0/23 57.141.14.0/24 57.141.16.0/22
57.141.20.0/24 57.141.22.0/24 57.141.24.0/24 57.144.0.0/14 66.220.144.0/20 69.63.176.0/20
69.171.224.0/19 74.119.76.0/22 102.132.96.0/20 102.132.112.0/24 102.132.115.0/24 102.132.116.0/23
102.132.119.0/24 102.132.120.0/23 102.132.123.0/24 102.132.125.0/24 102.132.126.0/24
102.221.188.0/22 103.4.96.0/22 129.134.0.0/17 129.134.130.0/24 129.134.132.0/24 129.134.135.0/24
129.134.136.0/22 129.134.140.0/24 129.134.143.0/24 129.134.144.0/24 129.134.148.0/23
129.134.150.0/24 129.134.154.0/23 129.134.156.0/22 129.134.160.0/22 129.134.164.0/23
129.134.168.0/21 129.134.176.0/20 129.134.194.0/23 129.134.196.0/23 157.240.0.0/17 157.240.128.0/23
157.240.131.0/24 157.240.132.0/24 157.240.134.0/24 157.240.136.0/23 157.240.139.0/24
157.240.140.0/24 157.240.143.0/24 157.240.144.0/24 157.240.156.0/23 157.240.158.0/24
157.240.169.0/24 157.240.170.0/24 157.240.175.0/24 157.240.177.0/24 157.240.179.0/24
157.240.181.0/24 157.240.182.0/23 157.240.184.0/21 157.240.192.0/18 163.70.128.0/17
163.77.132.0/23 163.77.136.0/23 163.77.160.0/20 173.252.64.0/18 179.60.192.0/22 185.60.216.0/22
185.89.216.0/22 204.15.20.0/22

**Google (66)**: 34.0.0.0/15 34.2.0.0/16 34.3.3.0/24 34.3.16.0/20 34.3.32.0/19 34.3.64.0/18
34.4.4.0/24 34.4.16.0/20 34.4.32.0/19 34.4.64.0/18 34.4.128.0/17 34.5.0.0/16 34.112.0.0/14
34.188.0.0/14 35.206.0.0/15 35.208.0.0/13 35.216.0.0/14 57.140.192.0/18 64.15.112.0/20
64.233.160.0/19 66.22.228.0/23 66.102.0.0/20 66.249.64.0/19 70.32.128.0/19 72.14.192.0/18
74.114.24.0/21 74.125.0.0/16 104.237.160.0/19 108.170.192.0/18 108.177.0.0/17 136.22.12.0/22
136.22.16.0/20 136.22.160.0/20 136.22.176.0/21 136.22.184.0/23 136.22.186.0/24 136.23.0.0/18
142.250.0.0/15 152.65.208.0/22 152.65.214.0/23 152.65.218.0/23 152.65.222.0/23 152.65.224.0/19
162.120.128.0/17 172.102.8.0/21 172.110.32.0/21 172.217.0.0/16 172.253.0.0/16 173.194.0.0/16
185.150.148.0/22 192.104.160.0/23 192.178.0.0/15 193.186.4.0/24 199.36.154.0/23 199.36.156.0/24
200.226.0.0/16 207.223.160.0/20 208.65.152.0/22 208.68.108.0/22 208.117.224.0/19 209.85.128.0/17
209.107.176.0/20 216.58.192.0/19 216.73.80.0/20 216.239.32.0/19 216.252.220.0/22

**Cloudflare (15)**: 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14
108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 172.64.0.0/13 173.245.48.0/20
188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17

The builder re-fetches the sources once at implementation time and reconciles any change. The lists
above are the 2026-12-08 snapshot.

## Appendix B. Measurement method

A POSIX `sh` script, run on the router as `admin`:

1. Abort if pref 16000 holds any rule, or any rule mentions 198.18.0.0/15.
2. Snapshot `ip rule show`.
3. Write the exact add and delete lists (`pref 16000 to 198.<18+i/256>.<i%256>.0/24 prohibit`,
   i = 0..299) and a batch of 20,000 `route get 1.2.3.4 from <LAN client> iif br0`.
4. Start a watchdog that deletes exactly those rules after 10 minutes in case the script is killed. A
   trap deletes them on any exit.
5. Wait for seconds 3–10 of a minute, clear of the minute cron.
6. Time: lookups ×3 and `ensure-routes` ×2; add the 300 rules one process each; lookups ×3,
   `ensure-routes` ×2; delete them one process each; lookups ×3.
7. Diff the rule list against the snapshot.
