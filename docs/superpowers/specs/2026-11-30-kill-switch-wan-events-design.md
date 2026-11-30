# A kill switch that holds through WAN events - design

Date: 2026-11-30. Branch `fix/kill-switch-wan-events`. Asuswrt-Merlin first; KeeneticOS through the
platform contract.

## Intent

The owner, on 2026-11-29: with the WAN cable pulled out and plugged back in, the kill switch did not
hold - `curl ifconfig.me` from a client of an OpenVPN tunnel printed the VPN address, nothing,
then the ISP's address, then the VPN address again. And after an Apply on the WAN
page (`restart_wan_if`) VPN Director had to be restarted by hand.

What the owner wants: a device VPN Director protects never reaches the Internet past its tunnel, on
any WAN event - the cable out and in, the failover to the USB modem and back, a WAN restart from the
UI, a firewall restart, a VPN client reconnecting - and VPN Director puts itself back in order
without a manual restart.

### Why it fails today

The kill switch rests on ip rules: a slot's lookup rule, its block rule (`prohibit`) for a table
with no route, the direct rule and the guards (`tunnel-director.md`, "The kill switch"). Its stated
assumption, "ip rules survive both" firmware rebuilds, does not hold on Merlin:

1. **The firmware flushes the rule list when a WAN comes up.** `wan_up()` (`rc/wan.c`, Merlin 388)
   runs, in this order: `update_wan_state(CONNECTED)`, which starts `wan-event ... connected`
   without waiting; `start_firewall()`, which rebuilds filter, nat and mangle and at its end starts
   `firewall-start` without waiting; `start_auth()`, `update_resolvconf()`; then
   `add_multi_routes()`, whose `ip rule flush` is followed by `ip rule add ... pref 32766` (main) and
   32767 (default); then `amvpn_set_kilswitch_rules_all()`. wanduck's failover switch calls
   `add_multi_routes()` too, and so does `wan_down()` in load-balance mode. The flush takes every
   rule of ours: Xray's (200), Tunnel Director's lookup (16384+) and block (16639+) rules, the direct
   rule (16894) and the guards (16895-16898). The applies the hooks queue race it: one that finishes
   before the flush leaves nothing behind it. Until a later apply runs, marked and unmarked packets
   of protected clients alike reach main and the WAN. Seen in `/tmp/vpn-director.log` on
   2026-11-29: every WAN transition was followed by "re-installed the ip rule at pref 16384/16385"
   and "Added ip rule: pref 200".
2. **The firmware fills a VPN client's table with a route to the WAN.** On every OpenVPN client
   start, `ovpn_client_up_handler()` (`libovpn/openvpn_control.c`) runs `ip route flush table
   ovpncN`, copies every route of main into it - the default through the current WAN included - and
   replaces that default with the tunnel only when the server pushed `route_vpn_gateway`. The
   owner's servers do not ("WARNING: no VPN gateway provided" in syslog). Until an apply replaces
   the default, the slot's lookup finds a route - through the WAN - and the block rule never fires.
   A WireGuard client built without `RTCONFIG_MULTILAN_CFG` copies main the same way before it adds
   `0.0.0.0/1` and `128.0.0.0/1` through its interface. Nothing applies when a client (re)connects:
   VPN Director has no `openvpn-event` hook.
3. **Nothing recovers a route that came up after the last apply.** After the WAN Apply, the last
   apply (10:47:25) took the up-to-date path although `ovpnc4`'s route could not be installed
   (interface down), and no apply ran when the tunnel came up, until the manual restart at 10:48:01.

## Goals

- A protected device's packet leaves through a WAN interface only where VPN Director's chains
  decided "direct": a destination in its tunnel's `exclude`; for an Xray client, what Xray lets
  through, as today. Otherwise it goes into its tunnel, into the LAN, or it is refused - at every
  moment, through every WAN event, every firewall rebuild and every reconnect of a tunnel.
- "Strict" (the owner, 2026-11-30): a private network behind the WAN - the upstream
  router's network, the modem's - is reachable only through `exclude`. The
  owner's router config got both in every tunnel's `exclude` on 2026-11-30.
- Protected: every client of every tunnel but `main` that is not paused, and every Xray client (the
  owner: Xray's clients must be protected as well).
- Recovery without a manual restart: a protected device's traffic flows again within seconds of its
  tunnel being up; a check every minute is the backstop.
- Devices VPN Director does not protect, and the router's own traffic, behave as today.

## Non-goals

- A lock in the firewall (filter FORWARD). It may come later, as a backstop against failures not
  known yet (Approaches).
- IPv6: neither module routes it.
- Editing a tunnel's CIDR exclusions from the Web UI or the bot (today only `vpn-director.json`).
- Notifications about refused traffic.
- A netlink watch of the rule list in watchd: the hooks and the minute check come first.
- A live check on KeeneticOS: the owner is away from the KN-4521. Unit tests only, and the new
  protection stays off there (Design, 5).

## Anti-goals

- A packet of a protected device to a destination that is not excluded, out through the WAN, at any
  moment - inside VPN Director's own apply too.
- Touching `0: from all lookup local`. `ip rule del pref 0` without the full selectors deletes it,
  and the router stops answering traffic to itself.
- An unprotected device losing its connection, or being refused, on a WAN event.
- A WAN event after which only a manual restart brings protected devices back.

## Constraints

- Owner's router: RT-AX86U, Asuswrt-Merlin 388.13, kernel 4.1.52 (Broadcom HND), the firmware's
  `/usr/sbin/ip` (iproute2-5.11.0) - no Entware ip-full there. Hardware acceleration on (`fc`).
  Dual WAN in failover mode (`wans_mode=fb`): WAN0 `eth0`, WAN1 the USB modem on `eth8`.
- What the rule list does, checked in the sources (`net/core/fib_rules.c` of the HND 4.1 kernel,
  `ip/iprule.c` of iproute2 3.x and 5.11) and in a network namespace (iproute2 6.19):
  - `ip rule flush` deletes only the rules dumped with `FRA_PRIORITY`, and the kernel dumps a rule
    at pref 0 without it: every rule at pref 0 survives the flush, as `0: from all lookup local`
    always has. The flush deletes in the order of the dump: ascending pref.
  - An explicit `pref 0` is honoured; the kernel picks a pref only when none is given:
    `fib_default_rule_pref`, the pref of the second rule less one - or 0 when that rule is at 0. A
    rule added without a pref by anyone lands at pref 0 once a rule of ours is there.
  - Rules of one pref are tried in the order they went in; a new one goes after them.
  - `goto N` jumps to the first rule at pref N and goes on from there. Its target deleted, it is
    unresolved (listed `[unresolved]`) and skipped; a rule added at N resolves it again. `nop`
    matches and goes on.
- The firmware passes a pref in every `ip rule add` (checked: `rc/wan.c`, `firewall.c`,
  `services.c`, `vpn.c`, `sdn.c`, `wireguard.c`, `vpnc_fusion.c`, `libovpn/`). Its prefs
  (`shared/shared.h`): 0 local, 5, 10 (static routes), 20 (SDN), 50, 90, 100, 999, 1000, 1200, 5000,
  10000+ (VPN Director), 14900, 15000, dual WAN 100-400 or 20100-20400 by build, 32766, 32767.
  Nothing at pref 1.
- The firmware deletes some rules by selector alone: `ip rule del iif <bridge>` (`sdn.c`,
  `vpnc_fusion.c`) takes the first rule with that `iif` - a guard today when the bridge is `br0`.
- The kernel has no `security` table (`/proc/net/ip_tables_names`: raw, nat, mangle, filter): a
  firewall rule cannot sit anywhere the firmware's rebuild leaves alone.
- Hooks: `wan-event`, `firewall-start` and `nat-start` run without the firmware waiting.
  `/jffs/scripts/openvpn-event` runs through `eval` from the OpenVPN client's route-up and
  route-pre-down scripts (and the servers' up and down) - synchronously: OpenVPN waits for it. Its
  arguments: `dev`, the MTUs, `ifconfig_local`, `ifconfig_remote`, `script_context`; the event is in
  `$script_type`. `/jffs/scripts/wgclient-start <unit>` runs at the end of `start_wgc()`, after its
  routes.
- `vpn-director.sh --wait` queues for the lock for 120 s at most; applies run one at a time.
- Shell conventions (`shell-conventions.md`): POSIX sh for the hooks, `umask 022`, BusyBox; Bats
  with mocks.

## Approaches

1. **A lock in the firewall.** A chain in filter FORWARD, ahead of the firmware's `RELATED,
   ESTABLISHED` accept: a protected source leaves only into its tunnel, into the LAN, or with the
   direct mark; anything else is refused. The firmware hooks restore it from a snapshot. It would
   catch any routing failure, not just the two known. On Merlin it cannot close the window it is
   for: at a WAN up the firmware rebuilds filter, starts `firewall-start` without waiting, and
   flushes the rule list right after - the lock can come back after the flush, on every WAN up. No
   table the firmware leaves alone exists (`security` is not in the kernel). A flow that slips
   through in the window may be taken over by the hardware acceleration, past the lock. Many new
   parts: filter in the snapshot, a chain, the tunnels' interfaces, a set of protected sources.
2. **Routing the firmware cannot break.** A fuse of ip rules at pref 0, which the flush leaves, with
   an anchor the flush takes; VPN Director's own tables for the firmware's tunnels on Merlin;
   recovery through the VPN clients' hooks and the minute check. No window for either known cause;
   independent of the firewall's rebuilds and of the acceleration; "strict" follows from the own
   tables. It catches the two known failures only. While the anchor is gone, protected devices are
   refused everything, exclusions included. A rule someone else adds without a pref lands at pref 0.
3. **Both.** The complexity of both, and the lock's window on Merlin stays.

The owner chose 2 (2026-11-30). 1 stays possible later, should a third cause show up.

## Design

### 1. The fuse and the anchor (`lib/guard.sh`)

For every protected client and LAN interface - the pairs the guards of either owner are written for
(Tunnel Director: `_tunnel_slot_guards`, every client of every slot but main's that is an IPv4
address or CIDR in RFC1918 and not paused; Xray: `_tproxy_guard_lines`, every member of
`XRAY_CLIENTS`) - two rules at pref 0, in this order:

```
0: from 192.168.1.3 iif br0 goto 1
0: from 192.168.1.3 iif br0 prohibit
```

A client both owners guard gets one pair. And one rule, the anchor:

```
1: from all nop
```

While the anchor is there, a protected packet jumps to it and goes on through the rule list as it
does today: no rule sits between 0 and 1. `ip rule flush` takes the anchor - the first rule it
deletes, ahead of every other rule of ours - and leaves the pairs: from that instant each goto is
unresolved and the `prohibit` after it refuses the client. The local table still answers traffic to
the router (pref 0 comes first), and nothing changes for an unprotected device.

The rules of the fuse:

- **Order.** A goto that no `prohibit` follows lets its client through once the anchor is gone. A
  pair is put in goto first; a pair found out of order or half - the firmware's `ip rule del iif
  br0` can take the goto - is rebuilt so that no moment leaves a goto without its `prohibit` after
  it. A `prohibit` without its goto refuses the client: allowed for the moment of a rebuild. The
  kernel 4.1 keeps a second identical rule; newer kernels refuse it (EEXIST).
- **Never pref 0 by preference alone.** Every delete at pref 0 names the rule's full selectors and
  its action. The local rule is never deleted.
- **The anchor goes in only over the whole layout.** A full apply commits it last: one listing of
  the rules, in which every rule the apply holds for both modules is present - Xray's rule at
  `rule_pref` while Xray has clients, the direct rule, each slot's block rule and the lookup rule of
  every slot whose rule went in, the guards both owners synced, the pairs - then the anchor, then
  one more listing; anything missing takes the anchor out again and repeats the routing steps a
  bounded number of times. The expected rules come from what each module put in or found in place,
  never from a listing taken after the apply: at a WAN up the flush can land in the middle of the
  hook's apply, and the rules that apply ensured before it are gone while the up-to-date path
  checked them as present. An anchor added over that layout would send protected clients into a
  rule list with holes. A flush that is still deleting while the second listing runs is caught by
  one more check a few seconds after a commit by an apply a firmware hook queued, and by the minute
  check.
- **Pairs only with the anchor.** A pair goes in through a full apply's commit, or through any
  apply while the anchor is there: a client `apply tunnel` adds is fused at once. An apply of one
  component - `apply tunnel`, `apply xray`, `restart tunnel`, `restart xray`, `ensure-routes` -
  never commits. One that finds pairs listed at pref 0 and no anchor runs in full instead, with a
  WARN that the firmware flushed the rule list: the flush took the other component's rules too (as
  `guard_layout_moved` escalates today). One that finds neither applies as today and writes no pair
  (my call): after a full `stop`, a server switch from the Web UI restarts Xray alone, as today, and
  its clients have no fuse until a full apply - escalating would bring Tunnel Director back against
  the stop.
- **Records** (my call). What the anchor stands for is recorded in parts - Tunnel Director's rules,
  Xray's, the direct rule, the pairs - as `ip rule show` prints them, for the minute check to
  compare without the config or jq (`GUARD_STATE_DIR`, held to the same `OwnedDir` policy as the
  guard records). The commit writes every part. While the anchor is there, each module's apply
  rewrites its own part once its rules are in place, and its stop removes it. The minute check
  compares the parts on record: after `stop tunnel` the anchor of Xray's clients is no flush to it,
  and a changed list of guards is no missing rule.
- **Pref 1 is ours.** A rule other than the anchor at pref 1 would resolve the gotos after a flush
  and let the clients through. While one is there the fuse is off (my call): no pair, no anchor, an
  ERROR naming the rule on every full apply, a line in the status, and a mark on record so that the
  minute check does not run a full apply every minute over it; the clients are protected as today.
  `guard_layout_check` refuses a `pref_base` or a `rule_pref` at or below the anchor's pref.
- **A commit that does not go through** (my call) - the retries used up while flushes kept landing:
  the pairs stay and refuse the protected clients, `failover_ready` and Xray's ready marker are
  taken back (no protected client is carried), and the apply logs an ERROR and returns 0, as Tunnel
  Director's other soft failures do: the watch reads the markers, not the exit status. The minute
  check runs a full apply every minute until a commit goes through: the clients are refused
  meanwhile, and getting them back is the point.
- **Stop.** A full stop removes the pairs, then the anchor, then what it removes today. A component's
  stop removes the pairs of the clients only it guards; the anchor goes with the last pair.
- **Status.** `status` shows the fuse: on, with the number of pairs; blown - the anchor missing, the
  firmware flushed the rule list, and protected clients are refused until the next full apply; or
  off, and why (the platform, a rule at pref 1). And a rule at pref 0 that is neither the local rule
  nor ours (one added without a pref). `status tunnel|xray` list the pairs.

While the anchor is gone, an Xray client is refused everything, its private ranges and
`exclude_ips` too, which today's guards would send direct; a Tunnel Director client loses its
exclusions the same way. Seconds, until the full apply.

### 2. Own tables for the firmware's tunnels on Merlin (`lib/platform/merlin.sh`)

- `platform_tunnel_table <id> <idx>`: `2000 + idx` for `wgcN` and `ovpncN` - the base
  `iftunnel.sh` and `keenetic.sh` use; a slot belongs to one tunnel - and `main` for main.
- `platform_tunnel_route_ensure`: `ip route replace <spec> table <2000 + idx>`, the spec as today
  (`default via <gateway> dev tun1N`; `default dev wgcN`), the refusal of a client that is not in
  VPN Director mode as today. The gateway (my call): the configured one; else the peer of a
  point-to-point address (`inet 10.8.0.6 peer 10.8.0.5/32`, a server's `net30` or `p2p` topology),
  which `_merlin_first_host` cannot read and which the firmware's default in `ovpncN` covers today;
  else the first host of the address's network, as today.
- `platform_tunnel_table_release`: flushes that table, as on KeeneticOS, and keeps today's cleanup
  of a default an earlier version left in `ovpncN` in "No" mode (`_merlin_drop_default`).
- Nothing of ours writes `ovpncN` or `wgcN` any more; they are the firmware's. A default an earlier
  version put in `ovpncN` stays until the client's next start flushes the table; no rule of ours
  reads it.
- The table holds the route into the tunnel and nothing else. When the firmware stops or restarts
  a client, the kernel deletes the routes through its interface, the table is empty, the block rule
  refuses - and nothing the firmware copies from main reaches it.
- What changes for the user: the networks only main knows - behind the WAN, guest networks, the
  clients of the router's own VPN servers, static routes - go into the tunnel from a protected
  device unless excluded: "strict", as on KeeneticOS and for interface tunnels already. The
  `gateway` key fills our table where it filled `ovpncN`.
- `_tunnel_format` goes to 3, so the first apply after the upgrade rebuilds in place; the lookup
  rules and the guards' lookup lines move from `ovpncN`/`wgcN` to the new tables
  (`_tunnel_pref_make_way`, `guard_sync`).

### 3. Recovery

- **`hooks/openvpn-event`** (new; Merlin's `_MERLIN_HOOKS` gains `openvpn-event`, and
  `platform_hooks_install` and `platform_hooks_status` handle it like the others): on
  `script_type=route-up` of a client device (`tun11`-`tun15`) it queues a detached
  `--unless-stopped --wait apply` and returns at once - OpenVPN waits for it. Every other event and
  device: nothing.
- **`hooks/wgclient-start`** (new, likewise): queues the same apply.
- `--unless-stopped` for the two: they bring routes back after a reconnect, and a stopped VPN
  Director has none to bring back. `wan-event`, `firewall-start` and `nat-start` stay as they are.
- **`ensure-routes`** (the cron job, every minute), beyond the interface tunnels:
  - pairs on record and no anchor: a full apply;
  - the anchor there and a rule of its record missing: the anchor out at once, then a full apply;
  - a firmware tunnel of `TUN_DIR_TABLES` whose interface is UP and whose table holds no default:
    `apply tunnel` (in full when the anchor is missing).
  A minute with nothing missing reads no config and runs no jq, as today. `_routes_cron_sync`
  schedules the job while any protected client or interface tunnel exists, no longer for interface
  tunnels alone.
- **After a self-update** (my call): the update script ends with `vpn-director.sh --unless-stopped
  --wait apply`, after `hooks`. Today it applies nothing, and the first apply after an update can be
  a component one, which writes no pair: until a full apply the router would have no fuse, and a WAN
  event in between could leak as it does today. The same apply moves the tables (format 3).

### 4. Xray

Xray's clients get pairs as Tunnel Director's do, from the members of `XRAY_CLIENTS`, the source of
Xray's guards. `tproxy_apply` puts rule 200 back as it does today; the full apply's commit covers it.

### 5. KeeneticOS

Neither cause is known there. Tunnel Director's tables are `2000 + idx` already, so no firmware
fills them, and `iflayerchanged.d` applies when a tunnel's IPv4 layer comes up. NDM leaves the rule
list alone: on the KN-4521, 40 of 40 DHCP renewals, the OpenVPN reconnects and a change of the LTE
modem's ping-check rebuilt filter, mangle and nat and left `ip rule`, the tables and the sets
(`keenetic.md`). Not measured: the WAN cable pulled and plugged back, a switch to the LTE backup and
back. Nor whether NDM adds a rule without a pref or holds one at pref 1: its sources are closed, and
a rule of NDM's that lands at pref 0 would sit ahead of its own policies and its LTE backup. A new
function of the platform contract says whether the fuse is on: Merlin yes, KeeneticOS no until
checked on the KN-4521, a remote router nobody can reach on site now (issue #77 holds the check). Where it is off, nothing of
section 1 is written or required; the minute check's firmware-tunnel part (section 3) runs on both.

### 6. Docs

README and README.ru (the behaviour change for networks behind the WAN on Merlin; the new shared
hooks), `CLAUDE.md`, `tunnel-director.md` ("The kill switch": the flush, the fuse, the tables; "ip
rules survive both" no longer stands on Merlin), `packet-flow.md` (pref 0 and 1 in the ip rule
diagram; "Left open"), `xray-tproxy.md` ("Fail-Safe"), `shell-conventions.md` (pitfalls: Merlin
flushes the rule list at a WAN up; never `ip rule del pref 0` without selectors; a rule added
without a pref lands at 0), `testing.md` (the `ip` mock).

## Tests

- The `ip` mock: `goto <pref>` and `nop`; `[unresolved]` in `ip rule show` for a goto whose target
  pref holds no rule; `ip rule flush`, which removes every rule but those at pref 0; the local rule
  held as a rule, and a test that every apply and stop leaves it.
- `guard.bats`: pairs in order; one pair for a client both owners guard; a half pair rebuilt without
  a goto left alone; the commit refused over a missing rule, and the anchor taken out by the second
  listing; a flush leaves the pairs and takes the anchor; a rule at pref 1 turns the fuse off, once;
  a commit that does not go through takes the ready markers back; the record's parts follow a
  component's apply and stop; stop.
- `tunnel.bats`, `tproxy.bats`: the pairs follow the guards while the anchor is there, and none goes
  in without it; the migration from `ovpncN` to `2000 + idx` (format 3).
- `platform_merlin.bats`: the tables, route ensure and release, the gateway of a point-to-point
  address, the "No"-mode cleanup kept, the contract's answer.
- `platform_keenetic.bats`: the contract's answer (off).
- `hooks.bats`: `openvpn-event` queues the apply on a client's route-up and returns at once, and
  ignores other events, servers and TAP; `wgclient-start`; both installed and reported by `hooks`.
- `vpn_director.bats`: `ensure-routes` in each of its cases; a component apply that runs in full
  when pairs are listed without the anchor, and one that applies as today when neither is there;
  `stop tunnel` followed by the minute check leaves Xray's anchor; the cron job with protected
  clients and no interface tunnels.
- `server/internal/updater/script_test.go`: the update script ends with the apply.

## Verification on the router (with the owner)

A recorder on the router writes to `/tmp` every second: the pairs and the anchor (`ip rule show`),
the default of each tunnel table, and the conntrack entries of protected sources whose reply comes
to a WAN address and whose destination is not excluded. It runs while the owner pulls the cable and
plugs it back, the router fails over to the modem and back, the WAN page is applied, an OpenVPN
client is restarted, and the firewall is restarted. The workstation is itself a protected client:
the record is read afterwards. Success: no such conntrack entry; the anchor back and traffic flowing
within seconds of the tunnel being up; unprotected devices unaffected.

## Left to the builder

- Names: functions, records, the contract function.
- The sequence that rebuilds a pair, within the rules of section 1.
- The bound on the commit's retries; how the later check runs after a hook's apply.
- Whether the new hooks coalesce queued applies.
- The minute check leaving out a tunnel the platform refuses (not in VPN Director mode), so that it
  does not apply every minute for it.
- The wording of the status.

## Seen along the way, not in this change

- Merlin's `rt_tables` names table 100 `wan0`, and dual-WAN builds put `IP_RULE_PREF_DUALWAN_FROM_WAN`
  at pref 200: Xray's defaults (`route_table` 100, `rule_pref` 200) sit on the firmware's numbers.
  Failover mode on the owner's router showed only Xray's rule at 200.
- `ip rule del iif <bridge>` in `sdn.c` and `vpnc_fusion.c` can take a guard of `br0` today; after
  this change, a pair's goto too - the minute check repairs it.
