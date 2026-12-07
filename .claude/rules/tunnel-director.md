---
paths: "router/opt/vpn-director/**"
---

# Tunnel Director

Policy-based outbound routing through VPN tunnels (WireGuard/OpenVPN) using exclusion-based logic.

Module location: `lib/tunnel.sh`

## Overview

Routes LAN client traffic through VPN tunnels. All traffic goes through the tunnel except destinations in exclude lists (country ipsets, IPv4 addresses and CIDRs).

## Configuration Format

```json
{
  "tunnel_director": {
    "interfaces": ["awg1"],
    "tunnels": {
      "wgc1": {
        "clients": ["192.168.50.0/24", "192.168.50.100"],
        "exclude": ["<country_code>"]
      },
      "ovpnc1": {
        "clients": ["192.168.1.5"],
        "exclude": ["<country_code>"]
      },
      "OpenVPN0": {
        "clients": ["192.168.1.10"],
        "exclude": ["<country_code>"],
        "gateway": "10.73.149.1"
      },
      "awg1": {
        "clients": ["192.168.1.30"],
        "exclude": ["<country_code>", "203.0.113.7"]
      }
    }
  }
}
```

| Field | Description |
|-------|-------------|
| `interfaces` | Linux interfaces Tunnel Director may route through beside the firmware's tunnels; a tunnel key equal to one of them is an interface tunnel (see "Interface tunnels") |
| Tunnel key | A tunnel id `platform_tunnels` lists (Merlin: `wgcN` from `/etc/iproute2/rt_tables`, and `ovpncN` while its OpenVPN client is in "VPN Director (policy rules)" mode, plus `main`; Keenetic: `OpenVPNN`, `WireguardN` from RCI, plus `main`), or a kept name of `interfaces`; see "Which tunnels the platform lists" and "Interface tunnels". A name that is empty or holds whitespace or a control character makes `tunnel_apply` refuse the whole configuration with an ERROR before touching a rule |
| `clients` | Array of LAN IPs/CIDRs (RFC1918 only) |
| `exclude` | Array of country codes, IPv4 addresses and CIDRs; a client's traffic to them goes direct |
| `gateway` | Optional. OpenVPN next hop; ignored on WireGuard. Without it the first host of the tunnel's subnet - on Merlin the peer of a point-to-point address first. On Merlin it fills the tunnel's own table (see "Which tunnels the platform lists") |

## Behavior

- All traffic from `clients` routes through the tunnel
- Traffic to destinations in `exclude` - country ipsets, IPv4 addresses and CIDRs - bypasses VPN (goes direct)
- A tunnel whose table holds no route refuses its clients' traffic instead of sending it to the WAN (see "The kill switch"); excluded destinations still go direct
- Order of tunnels in JSON decides which rule a client meets first; a tunnel's fwmark comes from its slot, which it keeps while it has clients (see "Stable slots and the rebuild in place")

- **Route-only slots & `svcroute` rules for `vpn_only.routes`**: `_tunnel_collect_applied` also allocates slots for unique valid tunnel IDs returned by `vpnonly_route_tunnels` (excluding `main`/`xray`), even when a tunnel has zero regular clients (`clients: []` kept for Keenetic `gateway` suppresses the `"has no clients; skipping"` `WARN`; unlisted forced tunnels still get a slot with `skipped_unknown=1` so the hash is withheld and the next apply retries). When `has_client_tunnels == 0` (only route-only slots), `tunnel_apply` skips building/jumping `TUN_DIR` (cleaning up any leftover `TUN_DIR` chain/jumps/tunnel guards and releasing the direct rule if unused) while still managing slots, tables `2000+idx`, default routes, NAT/MSS, `TUN_DIR_ROUTES`, `IFTUNNEL_STATE_FILE`, and forced service routes. `_tunnel_svcroute_sync` installs `from all to <cidr> lookup <table>` + `from all to <cidr> prohibit` (or `prohibit` alone when invalid/routeless) at `pref_base - 2`/`- 1` (`16382`/`16383`) via `guard_sync_svcroute` on both rebuild (Step 1.5, before dropping old slots) and up-to-date paths (where `_tunnel_svcroute_present` triggers repair), writes `$GUARD_STATE_DIR/svcroute.tables`, appends `vpn_only_routes` to `hash_input`, and sets `TUNNEL_SVCROUTE_OK` (`0` sets `incomplete=1` and fails `apply vpn-only`). `tunnel_stop` clears `svcroute` via `guard_clear_svcroute`; `svcroute` is deliberately excluded from Merlin's `_GUARD_FUSE_PARTS`. Because config-independent `stop vpn-only` does not read `vpn-director.json`, any route-only slots in `TUN_DIR_TABLES`/`TUN_DIR_ROUTES` stay inert (unreferenced by `svcroute` or `TUN_DIR`) until the next `apply`, `apply tunnel`, or `stop tunnel` (normal disable via Web UI, `/vpnonly`, or `apply vpn-only` releases them immediately). `apply vpn-only` moves these slots through `tunnel_apply_svcroute_only`, which keeps every slot a MARK rule anywhere in mangle still sets (the live chain, a `_NEW` one, one under the name the last apply gave it) and drops `TUN_DIR_HASH` when the slots change: the hash covers the configuration, not the slots, so a full apply over a configuration that matches it again rebuilds them instead of taking the up-to-date path. Under `TUN_DIR_OFFLINE_APPLY=1` (used by zero-network `apply vpn-only`), a valid 2-letter country exclusion whose ipset is not yet loaded sets `incomplete=1` so `TUN_DIR_HASH` is not recorded over a missing exclusion. `tunnel_status` prints a `--- Service Routes (vpn-only) ---` section when live `svcroute` rules exist.

## Which tunnels the platform lists

`platform_tunnels` lists the firmware's tunnels Tunnel Director may route through; `vpd_tunnels`
adds the interface tunnels (see "Interface tunnels"). On Merlin the platform's list is every
`wgcN` in `rt_tables`, and an `ovpncN` only while its OpenVPN client's "Redirect Internet traffic
through tunnel" (nvram `vpn_clientN_rgw`) is "VPN Director (policy rules)" (`2`). In "No" (`0`, or
unset: the firmware reads an empty value as 0) and "Yes (all)" (`1`) the firmware adds
`from all lookup ovpncN` at priority 10000+N while the client runs (`amvpn_set_routing_rules`,
`libovpn/amvpn_routing.c` in Merlin 388). Every packet of the router reads that table ahead of
Tunnel Director's fwmark rule, so a default there takes them all into the tunnel: the direct
clients, the router itself, Xray's upstream and the other tunnels' clients. A WireGuard client has
no such setting; the firmware routes every `wgcN` by VPN Director rules alone.

Tunnel Director routes a Merlin tunnel through a table of its own, `2000 + idx`
(`MERLIN_TABLE_BASE`, `platform_tunnel_table`), as KeeneticOS and the interface tunnels do. The
firmware's `ovpncN` and `wgcN` are the firmware's to fill: on every start of an OpenVPN client it
flushes `ovpncN` and copies main into it, the default through the current WAN among it, and
replaces that default only when the server pushes a VPN gateway (`libovpn/openvpn_control.c`); a
WireGuard client copies main into `wgcN` as well. A lookup there followed the WAN until an apply
put the tunnel's default back. The own table holds the LAN's own networks - main's connected
routes of each LAN interface (`_merlin_lan_routes`), which a connection DNAT sends on to a LAN host
needs ("The kill switch") - and the route into the tunnel, and nothing else of main
(`platform_tunnel_route`: through `tun1N` via `gateway`, else via the peer of a point-to-point
address - `inet 10.8.0.6 peer 10.8.0.5/32`, a server's `net30` or `p2p` topology - else via the
first host of the subnet; `dev wgcN`), and the kernel deletes it with the interface when the
firmware stops or restarts the client. The slot's block rule refuses its clients until the apply
the client's hook queues puts the route back (`openvpn-event` on the `route-up` of `tun11`-`tun15`,
`wgclient-start`; `--unless-stopped --wait apply`, detached), or the minute check's
(`ensure-routes`, "Interface tunnels"). Nothing of ours writes `ovpncN` or `wgcN` any more, but for
the cleanup in "No" mode below; a release flushes the own table (`platform_tunnel_table_release`).
The networks only main knows go into the tunnel or nowhere ("The kill switch"). A router an earlier
version applied moves with its first apply after the upgrade, a rebuild in place (`_tunnel_format`
3, "Chain Architecture"): each slot's lookup rule makes way for the new one
(`_tunnel_pref_make_way`), and the guards' lookup lines follow (`guard_sync`). A default an earlier
version left in `ovpncN` stays until the client's next start flushes the table; no rule of ours
reads it.

If Merlin cannot read `rt_tables`, `platform_tunnels` returns an error while still printing `main`
for local routing callers. The `platform` CLI propagates that error instead of reporting an empty
tunnel list: the failover watch treats a successful empty Merlin list as no remaining exits, but a
failed lookup is no answer. A readable table with no eligible tunnels still produces a successful
empty list. KeeneticOS keeps `platform_tunnels` at rc 0 while RCI does not answer (spec 13):
`platform` then lists no firmware tunnel but every interface of `tunnel_director.interfaces`, which
the failover watch reads so. `vpd_tunnels` takes that status from `platform_tunnels_strict`, and
`vpd_tunnels_inventory`, which `tunnel.sh` and `vpnonly.sh` use to tell an outage from an empty
list, fails on both platforms - both from one inventory query.

The configuration can still name such a client, and `TUN_DIR_TABLES` can still hold one whose mode
was switched after it was applied, which the up-to-date branch ensures like any tunnel on record.
So Merlin's `platform_tunnel_route_ensure` refuses a client `platform_tunnels` does not list, and
in "No" mode it and `platform_tunnel_table_release` take out a default through the tunnel
(`ip route del default dev tun1N table ovpncN`, `_merlin_drop_default`). The firmware deletes its
own default in that mode whenever the client comes up (`libovpn/openvpn_control.c`), so a default
found there is one an earlier version of Tunnel Director left. In "Yes (all)" the default is the
firmware's and stays.

The mode is read from nvram, and a switch in the router UI writes it just before the firmware
restarts the client. An apply in between acts on the new mode while the firmware's rules are still
those of the old one. From "No" to VPN Director, the route goes into Tunnel Director's own table,
which the `from all` rule does not read (an earlier version put it into `ovpncN`, and the whole
router followed it into the tunnel until the client's stop took the rule away); the other way, the
cleanup takes a default out of `ovpncN` a moment before the restart flushes the table anyway. A mode
changed with `nvram set` and no restart of the client leaves the firmware's rules in the old mode
until the client restarts, and Tunnel Director, which reads nvram alone, follows the new one all
that time.

`tunnel.sh` asks `vpd_tunnel_unlisted_reason` why a tunnel is left out - a rejected name of
`tunnel_director.interfaces` first, the platform's reason otherwise - and puts the answer in its
warning. A tunnel with clients that the platform does not list keeps a slot, its clients' MARK
rules and the slot's block rule: `Tunnel 'ovpnc1' is not on the platform's list: OpenVPN client 1
is not in VPN Director mode ("Redirect Internet traffic through tunnel" is "No"); its clients are
refused`, or `Tunnel 'wgc9' is not a tunnel this platform knows; its clients are refused`. When the
layer still names its table - KeeneticOS's `WireguardN` by its naming convention while RCI is
silent, Merlin's `wgcN` and `ovpncN` by their slot - its route and lookup rule are ensured as for a
listed tunnel, and the platform decides about the route: KeeneticOS still installs the route of a
`WireguardN`, whose clients keep flowing; Merlin refuses `ovpncN` in every mode but VPN Director,
and in "No" mode also takes out a default an earlier version left in `ovpncN`, and a `wgcN` with no
interface gets no route. When it names none - for a typo, as a rule - or the tunnel is
an interface taken off `tunnel_director.interfaces`, the slot keeps the block rule alone, and the
lookup rule and table a known past left go (`_tunnel_routeless`, `_tunnel_unroute`). An interface
whose record is gone - an interrupted first apply, a failed write, a removed file - is cleaned the
same way: the layer names no table for it, and its lookup rule can point only to the slot's own
table, 2000 + idx (`vpd_tunnel_slot_table`, `vpd_tunnel_slot_release`). Only that lookup rule in
place lets the slot's release take NAT and MSS rules by the tunnel's name: a key the platform does
not know and that was never routed may name a firmware interface (`tun12` instead of `ovpnc2`),
whose own `MASQUERADE` reads the same, and the release of its slot leaves them alone.
`route not installed: <reason>; its clients are refused` is the warning for a recorded tunnel on
the up-to-date branch. A configuration that gives such a tunnel clients records no hash, as one
with a typo in the id does: every apply rebuilds in place and repeats the warning, and the first
apply after the switch to VPN Director carries the tunnel's clients. One left with no clients
(moved, deleted or paused) gets no slot and keeps the old warning (`is skipped: <reason>`), and
records the hash: it has nothing to carry.

## Interface tunnels

`tunnel_director.interfaces` lists Linux interfaces no firmware manages - an AmneziaWG or WireGuard
interface an Entware init script brings up. `lib/iftunnel.sh` checks the list once per run
(`iftunnel_init`): a name is kept when it is 1-15 characters of `A-Za-z0-9_.-` (not `.` or `..`)
and is not `main`, an id `platform_tunnels` lists, a LAN interface or the WAN; each rejected name
logs one WARN, `tunnel_director.interfaces: <reason>; ignored`, and is no interface tunnel: a
tunnel key that names `main` or an id `platform_tunnels` lists stays that, and any other is
unknown. An entry holding whitespace or a control character reaches the check as one name, with
`?` for each such character (an empty one as `""`), and is rejected: split by the spaces of the
loaded list, `"awg1 "` would pass as `awg1`. The Tunnel Director hash covers the list as written
and the names the check keeps of it, so a change of either rebuilds - the platform's answers, the
LAN and the WAN can change the second under the same list - and the rebuild releases what a name
no longer kept left. The core reaches every tunnel through the `vpd_*` layer of the same file: a
kept name goes to `iftunnel_*`, and so do the table and the release of an interface the last apply
recorded and the list no longer names; any other id goes to the platform contract, which describes
the firmware alone.

An interface tunnel gets:

- table `2000 + idx` (`IFTUNNEL_TABLE_BASE`; KeeneticOS's own tables have the same numbering, and a
  slot belongs to one tunnel) and `ip route replace default dev <iface> table <T>` while the
  interface exists and is UP;
- at the head of their chains, `nat POSTROUTING -o <iface> -j MASQUERADE`, `mangle FORWARD -o
  <iface> -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu` and `mangle FORWARD
  -i <iface> ... --set-mss <MTU - 40>` (the SYN-ACK coming back, for which `--clamp-mss-to-pmtu`
  would read the LAN's MTU). The first two need no interface - iptables matches its name - and
  outlive its re-creation.

`iftunnel_route_ensure` runs on every apply, so the firmware's rebuilds get the rules back with
the next apply: Merlin's `iptables -t mangle -F` with `firewall-start`, a rebuild of `nat` with
`nat-start`, KeeneticOS's with its netfilter hook. A `MASQUERADE` that does not go in makes the
ensure fail and keeps the tunnel's route out, one already there included: the tunnel's peer takes
the router's own tunnel address only, so without NAT the far end would drop what the clients send.
The block rule refuses their traffic instead, the slot counts as down - its clients reported as
not carried, its failover not ready - and `ensure-routes`, which looks for the route, brings the
apply that retries the rule within a minute.
`iftunnel_table_release` flushes the table and removes the rules for a dropped slot and on `stop`.

Deleting an interface takes its route along. Each apply records the interface tunnels in
`/tmp/tunnel_director/iftunnels` (`<iface> <table>`), and the cron job `vpn_director_routes`, which
an apply schedules while one exists - or a firmware tunnel's route on record (`TUN_DIR_ROUTES`), or
an active VPN-only direct-WAN block (`VPN_ONLY_STATE_FILE`), or the fuse's pairs ("The fuse";
`_routes_cron_wanted`) - runs `vpn-director.sh ensure-routes` every minute: it checks VPN-only drift
first (restoring `filter` from snapshot or reapplying `vpn-only` even while `stopped`), then when
running checks tunnel interfaces that are UP with no default in their table (`vpd_routes_missing`,
running `apply tunnel`), drifted forced-tunnel rules when `! -e $TUN_DIR_STOPPED_FILE` (`vpnonly_routes_needs_repair`,
running the offline `COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply`, no country-list downloads, whose failure does not keep `apply tunnel` from running), and a blown fuse (`guard_fuse_check`, running a full apply) - under the
lock, or in a later minute while another command holds it (no config, no jq on a quiet minute). The
interface's own init script can
run `vpn-director.sh --unless-stopped --wait apply tunnel` after bringing it up - in the background,
its own lock descriptors closed - to make it seconds instead of a minute.

`vpn-director.sh platform` lists each kept interface after the firmware's tunnels with
`type: "interface"` and `connected` while it is UP, so the Web UI, the bot and watchd treat it like
any tunnel. `status tunnel` shows each one's table, route and rules.

## The kill switch

Every slot but `main`'s has two ip rules (one with no table to route through, the block rule
alone): the lookup rule at `pref_base + idx` and, right after the lookup range, the block rule at
`pref_base + field_max + idx` (16639-16893 with the defaults): `fwmark <mark>/<mask> prohibit`.
When the tunnel's table holds no route - the interface is missing or down, the route never went in,
the firmware flushed the table - the lookup falls through to the block rule, never to `main`, and
the client gets ICMP "administratively prohibited". Exclusions return ahead of the mark, so an
excluded destination still goes direct.

A tunnel that carries nothing refuses everything its clients send that is not excluded, private
networks beyond the LAN that only `main` knows included: a guest network, the modem on the WAN
side, the clients of the router's own VPN server. Every Tunnel Director table holds the route into
its tunnel and nothing behind the WAN - an interface tunnel's and a KeeneticOS tunnel's the default
alone, an Asuswrt-Merlin firmware tunnel's the LAN's own networks beside it, since its tunnels route
through tables of their own ("Which tunnels the platform lists") - so while such a tunnel is up that
traffic goes into it: the networks behind the WAN (the upstream router, the modem), the guest
networks, the clients of the router's own VPN servers, the static routes. Put such CIDRs in the
tunnel's `exclude`. A connection DNAT sends on to a LAN host - a port forward reached through the
router's WAN address (NAT loopback), DNS Director's redirect to a LAN resolver - is marked by
`TUN_DIR` (mangle PREROUTING) for the address the client asked for, before nat PREROUTING rewrites
it, and the routing takes the mark to the tunnel's table: a Merlin firmware tunnel's knows the LAN
and delivers it, as the firmware's `ovpncN` did; through a KeeneticOS tunnel or an interface tunnel
it goes into the tunnel, and only an `exclude` of the address asked for - a static WAN address -
sends it to main. Both wizards (`configure.sh`,
the bot's `/configure`) keep the addresses and CIDRs of every tunnel they give clients - each entry
with a `.`, `:` or `/` - and set only its countries.

A rebuild puts each slot's block rule in before its route and lookup rule; the up-to-date path
ensures it beside the lookup rule (`_tunnel_block_ensure`), which is how a router an earlier
version applied gets it on its first apply after the upgrade; a dropped slot loses it after the
swap; `tunnel_stop` clears both ranges. A slot whose block rule the kernel refuses carries nothing
until an apply puts it in - a route that goes would send its marks to main: its clients are
reported as not carried, and its failover is not ready. `tunnel_apply` refuses, with an ERROR and
before touching a rule, a `pref_base` and mark field whose block range would reach main's rule at
32766. The firmware's own killswitch (`vpn_clientN_enforce`, `wgcN_enforce`) no longer matters for
Tunnel Director's clients.

The kill switch rests on the mark, and the firmware's firewall rebuilds take the chain that sets it
away: KeeneticOS's NDM deletes `TUN_DIR` (every WAN lease renewal did on the KN-4521), Merlin's
firewall start empties it (`iptables -t mangle -F`). Until the hook's apply puts it back, a client's
packets carry no mark: the lookup and block rules never see them, and they would reach main and the
WAN. ip rules survive both - on Asuswrt-Merlin a WAN coming up flushes them too ("The fuse" below) -
so every client the chain marks for a tunnel also has guards (`lib/guard.sh`): ip rules by source
and LAN interface (`platform_lan_ifaces`; `iif` takes one name, so each interface has its own) at
Tunnel Director's guard preferences, 16895-16896, behind the direct rule at 16894. The client of
awg1 in "Configuration Format", in slot 3:

```
16895: from 192.168.1.30 to 203.0.113.7 iif br0 lookup main   # each address or CIDR exclusion
16895: from 192.168.1.30 iif br0 lookup 2003                  # while the slot's lookup rule is in
16895: from 192.168.1.30 iif br0 prohibit                     # refused when it holds no route
```

A packet the chain marked - for its tunnel, or direct - meets the fwmark rules or the direct rule
first, so in normal operation only an unmarked packet reaches a guard. While the chain is gone, a
client goes on through its tunnel or is refused, and its address and CIDR exclusions go direct. A
country exclusion is no ip rule (no rule matches a set): that traffic goes through the tunnel until
the chain is back. `iif` keeps the router's own traffic out - a client CIDR may hold the router's
LAN address - and the local table, at preference 0, answers traffic to the router before any guard.

`_tunnel_guard_lines` lists the guards in the chain's order, so the first match is the same one:
the failover clients still on the failover tunnel first, then the clients of each slot. The lookup
guard follows the slot's lookup rule: it is written only while that rule is listed (one
`ip rule show` read for every slot), so an unmarked packet goes where the slot sends its marks. A
slot whose lookup rule is not in place - refused, or taken off a slot with no table to route
through - gets the refusing guard alone, as its marks meet the block rule. A guard line refused on every apply would keep
`guard_sync` from ever completing: the list that guarded before would stay at its other preference,
less the guards of the clients the new list no longer names, and the failover would never be ready.
No guard goes to a client of `main` - it goes direct anyway, and a guard sending it to main would
take it past the guard of an Xray client entry that covers it - nor to a client the chain skips (no
IPv4 address or CIDR, outside RFC1918) or a paused one, and an exclusion that is IPv6 or that
iptables would misread gets none.

A rebuild syncs the guards (`guard_sync`) right after the swap, once the new chain carries every
interface: the old guards route the old layout's clients until then, and a dropped slot is released
only after the sync. Not before the swap: the chain an earlier version left returns bare from every
exclusion, and that traffic would meet the new guards and go into the tunnel. The up-to-date path
syncs them after the routes: a guard that is gone goes back in, one in place is left alone.
`tunnel_stop` removes them, those a former `pref_base` left too (see "State Tracking"), and the
direct rule with them once neither module needs it (`guard_direct_release`: not while `XRAY_TPROXY`
is in mangle or Xray has guards). `lib/guard.sh` touches nothing from main's rule at 32766 on, as
the range loop stops short of it. A guard the kernel refuses is an ERROR: a rebuild with one missing
records no hash, so the next apply retries it, and on either path the failover is not ready. Its
client is not reported as not carried: while the chain is in place, it is. `status tunnel` lists
the direct rule and the guards; the full `status` shows the direct rule and counts the guards per
preference (`guard_status`), as the bot's `/status` keeps only the tail of it.

### The fuse

Asuswrt-Merlin flushes the ip rule list when a WAN comes up - the cable plugged back in, the backup
WAN taking over or handing back, an Apply on the WAN page: `add_multi_routes()` (`rc/wan.c`) runs
`ip rule flush` after the firewall's start and puts main's and default's rules back, and wanduck's
switch does the same. Every rule above goes - the lookup and block rules, the direct rule, the
guards, Xray's rule at 200 - and the marks the chains set lead nowhere: until the hooks' apply puts
the rules back, the protected clients reach main and the WAN. The flush leaves the rules at pref 0:
iproute2 deletes only the rules the kernel dumps with a priority, and the kernel (4.1 on the
RT-AX86U) dumps none for pref 0. So `lib/guard.sh` puts a pair there per client either owner
guards - Tunnel Director's of every slot but main's (`_tunnel_slot_guards`), every member of
`XRAY_CLIENTS` (`_tproxy_guard_lines`) - and LAN interface, and one rule at pref 1, the anchor
(`GUARD_ANCHOR_PREF`):

```
0:  from 192.168.1.30 iif br0 goto 1
0:  from 192.168.1.30 iif br0 prohibit
1:  from all nop
```

While the anchor is there, a protected packet jumps to it and goes on through the rule list as
without the fuse: no rule sits between 0 and 1. The flush takes the anchor first, ahead of every
other rule of ours; from that instant each goto is unresolved, the kernel skips it, and the
`prohibit` after it refuses the client - every destination, its exclusions too - until a full apply
commits the anchor again. The local rule comes first at pref 0, so traffic to the router is still
answered, and an unprotected device meets no rule of the fuse. A client both owners guard gets one
pair.

- **Order.** Once the anchor is gone every goto is skipped, and only a `prohibit` among the
  client's rules refuses it: a goto alone lets its client through. A pair goes in goto first, and
  one found out of order or half - the firmware's `ip rule del iif br0` takes the first rule with
  that iif, a goto among them - is rebuilt from its end so that no moment leaves the gotos without
  a `prohibit` (`_guard_fuse_fix`), on kernel 4.1, which keeps identical copies, as on one that
  refuses them; a `prohibit` ahead of the goto refuses the client while the anchor stands, for the
  moment of the rebuild.
- **Never pref 0 by preference alone.** Every delete at pref 0 names the rule's selectors and its
  action (`_guard_fuse_del`); the local rule and every rule of another shape there stay.
- **The commit** (`guard_fuse_commit`, the end of every full apply, `_apply_all_routing`). The
  flush can land in the middle of the hooks' apply and take rules the apply put in or found in
  place before it, which a listing taken after the apply no longer shows. So each module holds what
  it put in or found (`guard_held_add`, by part: `direct`, `tunnel.slots` - the slots' lookup and
  block rules - `tunnel.guards`, `xray.rule`, `xray.guards`), and the commit lists the rules: every
  one held there, it syncs the pairs (`guard_fuse_sync`), adds the anchor and lists the rules once
  more. Anything missing either time takes the anchor out and returns 2, and the apply runs the
  routing again, three times in all. After the third the anchor goes, one an earlier commit left
  included (`guard_fuse_withdraw`), and the pairs refuse the protected clients; `failover_ready` and
  Xray's ready marker are withdrawn, and an ERROR says so. The apply returns 0, and the next one -
  the minute check's among them - tries again. An apply a firmware hook queued
  (`VPD_FUSE_RECHECK=3`) checks the fuse once more 3 s after its commit (`guard_fuse_check`), for a
  flush that was still deleting, and runs the routing again when it finds it blown.
- **Pairs only with the anchor.** An apply of one component never commits. With the anchor in
  place it syncs the pairs - a client `apply tunnel` adds is fused at once - and checks its own
  parts and the pairs: one missing pulls the anchor, with a WARN (`guard_fuse_settle`). One that
  finds no anchor while pairs are listed - the flush took the other component's rules too - or on
  record - the firmware's deletes by selector took them - runs in full instead, with a WARN
  (`guard_fuse_blown`, `cmd_apply`). One that finds neither applies alone and puts in no pair: a
  pair without the anchor would refuse its client.
- **Records.** The commit and the settle write each part this process touched as `ip rule show`
  prints it (`$GUARD_STATE_DIR/fuse/<part>`, held to the same `OwnedDir` policy as the guards'
  records); a part it did not touch - a rebuild whose swap did not finish syncs no guard - keeps
  the record of the last commit, which is then the only word on its clients. The minute check
  reads them without the config or jq (`guard_fuse_check`): no anchor while pairs are listed or on
  record, or the anchor listed while a rule on record is gone - which pulls the anchor first, so
  that the clients are refused rather than routed through the hole - make `ensure-routes` apply in
  full. It looks without the lock (`--look`, which deletes nothing) and does the work under it,
  after a second look: a stop or an apply that holds the lock may be moving the very rules the
  records name, and the work waits for a minute in which the lock is free.
- **Pref 1 is ours.** Another owner's rule at pref 1 would resolve the gotos after a flush and let
  the clients through. While one is there the fuse is off: a full apply removes every pair and our
  anchor, names the rule in an ERROR and keeps it in the record `off`, and the minute check leaves
  the fuse alone. `guard_layout_check` refuses a `pref_base` or a `rule_pref` at or below 1, and
  when `VPN_ONLY_ROUTES` is non-empty additionally requires `pref_base >= 4` (`pref_base - 2 > 1`)
  and `XRAY_RULE_PREF` neither `pref_base - 2` nor `pref_base - 1`. Forced service routes
  (`svcroute`) are deliberately excluded from `_GUARD_FUSE_PARTS` so a missing `svcroute` rule
  never pulls the anchor and cuts off unrelated client traffic.
- **Stop.** A full stop removes every pair, then the anchor (`guard_fuse_clear`). A component's
  stop (`guard_clear`) removes the pairs of the clients only it guards, and the anchor goes with the
  last pair. A stop puts no pair in.
- **Status.** `status` says `Fuse: on (<N> pairs)`, `Fuse: blown - ...` while pairs are listed
  without the anchor or the pairs on record are gone with it, or `Fuse: off - <why>` (the
  platform, a rule at pref 1), and names every rule
  at pref 0 that is neither the local rule nor the fuse's: a rule added without a pref lands there
  once a rule of ours does (`fib_default_rule_pref`). `status tunnel` and `status xray` list their
  clients' pairs.

The fuse is on where `platform_rule_fuse` says the firmware flushes the rule list: Asuswrt-Merlin.
KeeneticOS's NDM left the list alone through every rebuild measured, and the fuse stays off there
until a pulled WAN cable and the switch to the LTE backup are checked on the KN-4521 (issue #77,
`keenetic.md`): nothing of it is written or required.

## Chain Architecture

Single chain in mangle table:

```
PREROUTING
    └─> TUN_DIR
          ├─ src 192.168.50.0/24 -> PPE                         (Keenetic only)
          ├─ src 192.168.50.0/24 + dst <country> -> MARK 0x200  (direct)
          ├─ src 192.168.50.0/24 + dst <country> -> RETURN
          ├─ src 192.168.50.0/24 -> MARK 0x10000 (wgc1)
          ├─ src 192.168.1.5 -> PPE                             (Keenetic only)
          ├─ src 192.168.1.5 + dst <country> -> MARK 0x200      (direct)
          ├─ src 192.168.1.5 + dst <country> -> RETURN
          ├─ src 192.168.1.5 -> MARK 0x20000 (ovpnc1)
          ├─ ...                                                (OpenVPN0: MARK 0x30000)
          ├─ src 192.168.1.30 -> PPE                            (Keenetic only)
          ├─ src 192.168.1.30 + dst <country> -> MARK 0x200     (direct)
          ├─ src 192.168.1.30 + dst <country> -> RETURN
          ├─ src 192.168.1.30 + dst 203.0.113.7 -> MARK 0x200   (direct; an address in exclude)
          ├─ src 192.168.1.30 + dst 203.0.113.7 -> RETURN
          └─ src 192.168.1.30 -> MARK 0x40000 (awg1)
```

The routing table for each tunnel comes from `vpd_tunnel_table`: `IFTUNNEL_TABLE_BASE + idx` for
an interface tunnel, the platform's `platform_tunnel_table` for any other id (Merlin:
`MERLIN_TABLE_BASE + idx`; Keenetic: `KEENETIC_TABLE_BASE + idx`; 2000 all three).

Each client's block opens with the offload opt-out: `platform_tunnel_offload_target` prints `PPE`
on Keenetic (nothing, rc 1 on Merlin), and `tunnel.sh` gives it the `MARK` rule's match, ahead of
the exclusions. No flow of a Tunnel Director client is accelerated, a client of `main` and the
flows to excluded destinations included: the fast path routes a flow it took over by the ip
rules alone, never by a mark, and an accelerated flow to an excluded country would follow the
client's guards into the tunnel, where it dies, or be refused. Every other device keeps its
acceleration.

Each exclusion sets the direct mark (`direct_mark`, `0x200`; see "Advanced Configuration") and
returns, both with its own match. The direct rule sends the mark to main ahead of the guards,
which a packet that returned bare would meet. A single `RETURN` on the direct mark would also
return what `XRAY_TPROXY` marks direct: what Xray lets through of a client that is on a tunnel
too would no longer reach the tunnel. `guard_direct_ensure` puts the direct rule in before
anything a rebuild puts in, and at the head of the up-to-date path; a rebuild without it records
no hash, and either path leaves the failover not ready.

The hash input ends with the direct mark and `format: 3` (`_tunnel_format`). A new `direct_mark`
rebuilds the chain in the same apply in which `guard_direct_ensure` takes the former direct rule
away. A raised format makes the first apply after an upgrade that changes the rules a rebuild in
place: the up-to-date path looks for the `MARK` rules alone and would leave the old ones where
they are - the bare `RETURN`s before format 2, the lookup rules into Merlin's `ovpncN` and `wgcN`
before format 3.

## Advanced Configuration

| JSON Path | Default | Purpose |
|-----------|---------|---------|
| `advanced.tunnel_director.chain` | `TUN_DIR` | Chain name |
| `advanced.tunnel_director.pref_base` | `16384` | ip rule priority base. The module owns `pref_base` to `pref_base + 2 × field_max − 1` (`field_max` is 255 with the default mask): the lookup range, then the block range - 16384-16893 with the defaults. Another owner's rule on a preference there makes way for the module's, so a base near the firmware's own rules (Merlin's `ovpncN` rule sits at 10000+N) can delete one of them. A new base moves every slot's rules with the next apply: a slot's new rule goes in beside the old rule of another slot the layout holds on the same preference (`_tunnel_pref_make_way`; one of a slot no layout holds makes way), and what the former base left of a slot - a rule carrying its mark under the module's mask on any preference that is no longer its own (`_tunnel_stale_rules_release`) - goes once the slot's own lookup and block rules are in place, on both paths; a released slot and `stop` take it whatever. The direct rule and the guards after the block range move with the base too (`direct_mark` below). An apply of one component would move the direct rule and that component's rules alone: one that finds the direct rule's record at another preference than the configuration gives while the other component's chain is in mangle (`guard_layout_moved`) applies in full instead, with a WARN, and so does a change of `mark_mask` or `mark_shift` |
| `advanced.tunnel_director.mark_mask` | `0x00ff0000` | Fwmark mask |
| `advanced.tunnel_director.mark_shift` | `16` | Bit position |
| `advanced.tunnel_director.direct_mark` | `0x200` | The direct mark (`lib/guard.sh`): the bit both chains set on what they let go direct. The direct rule, `fwmark <mark>/<mark> lookup main`, takes `pref_base + 2 × field_max` (16894 with the defaults), right after the block range and ahead of the guards at the four preferences after it: Tunnel Director's 16895-16896, Xray's 16897-16898. Once the rule is in, any other rule of its shape on that preference goes, one an earlier value left, and so does any guard there, a former layout's (`guard_direct_ensure`); a rule of another shape stays - `lib/guard.sh` lists, compares and deletes only its own shapes, and nothing at 32766 or above. A new `pref_base`, `mark_mask` or `mark_shift` moves the direct rule and the guards: those at the preferences `lib/guard.sh` recorded go once the new ones are in, and `stop` takes both (see "State Tracking"). A configuration without the key takes `0x200`, unless that bit lies in `mark_mask` or in Xray's `fwmark_mask`: then the lowest bit above it outside both, up to `0x80000000`, the same bit for the same masks, and a WARN once per run names it, the mask that holds `0x200` and the key that pins it. The template leaves the key out, so the wizard's merge never sets it: `configure.sh` merges the template under the existing configuration, and a `0x200` from there would be a value that is set, refused in such a mask rather than moved. The hash carries the mark, so a bit that moves with the masks rebuilds the chain as a new value does. An apply of one component after such a change runs in full, with a WARN, while the other component's chain is in mangle (`guard_direct_mark_moved`): alone it would put the rule of the new bit in place of the former one, which the other chain still sets. `guard_layout_check` refuses, with an ERROR, a value that is set and is not one bit of the fwmark or lies in the firmware's mark byte (`0xff`), in `mark_mask` or in Xray's `fwmark_mask` (a value that is set is never moved), masks that leave a configuration without the key no bit, and a `pref_base` whose guards would reach main's rule at 32766 |

## Fwmark Layout

Default: bits 16-23 (8 bits = 255 tunnels max)

## Stable slots and the rebuild in place

A tunnel's slot `idx` gives its mark (`(idx + 1) << mark_shift`), its ip rule preferences
(`pref_base + idx`, and `pref_base + field_max + idx` for the block rule) and its table
(`2000 + idx`, on either platform and for an interface tunnel). `_tunnel_collect_applied` reads the
previous layout from `TUN_DIR_TABLES`: a tunnel in it keeps its idx - found by its id as a string
(`_tunnel_slot_idx`: awk would compare the interfaces `01` and `1` as one number) - and a tunnel new to the layout
takes the lowest idx that neither the previous nor the new layout holds, so an apply never reuses a
slot it frees. The chain keeps the JSON order (the failover clients first), so the first match still
wins between overlapping CIDRs. The slots used to follow the JSON order, and a tunnel that gained
its first client or lost its last shifted the mark, preference and table of every tunnel after it.

A rebuild no longer starts with `tunnel_stop`:

1. Routing first, for every tunnel of the new layout, each slot but `main`'s starting with its
   block rule ("The kill switch"). A new slot's table is released, its route ensured and its
   lookup rule replaced; a kept slot's route and rule are only ensured (`_tunnel_rule_ensure`
   leaves a correct rule alone), and its table is never released. A slot with no table to route
   through keeps the block rule alone ("Which tunnels the platform lists").
2. `TUN_DIR_NEW` is built (`_tunnel_build_chain`) and swapped in by `swap_fw_chain`. Once it
   carries every interface, the guards of the new layout replace the old ones (`guard_sync`; "The
   kill switch").
3. Every slot the new layout dropped loses its lookup and block rules (only when they are ours)
   and its table (`_tunnel_slot_release`) — after the swap, when no packet carries its mark.
4. The hash and `failover_ready` are recorded. `TUN_DIR_TABLES` holds the union of both layouts
   from step 1 to step 3, and the new layout after.

The hash is removed when a rebuild starts and written back only by one that completes: a rebuild
that dies part-way leaves the next apply a rebuild, which finishes the interrupted swap
(`swap_fw_chain` does that before anything else; see "An apply never flushes a live chain or set"
in `shell-conventions.md`) and releases the slots left on record. A rebuild whose swap did not take
over every interface (`swap_fw_chain` returned 2 or 3) records no hash and releases nothing.

Both writes of `TUN_DIR_TABLES` go into `tun_dir_tables.new` beside it, which a rename then puts in
its place (`_tunnel_tables_write`). Written in place, the record was emptied before the new lines
went in: an apply killed in that instant, or a full `/tmp` failing the write, left it empty or
partial after the hash was already gone, and the next rebuild handed out slots the live chain still
marked with as free ones.

## What tunnel_apply reports as not carried

`tunnel_apply` returns 0 on a failure that costs some clients - a refused rule, a swap that did not
take over every interface, a tunnel the platform does not list - so its status cannot tell a full
apply whether the clients that left Xray are carried now. It lists in `TUNNEL_UNCARRIED`, an array
reset at its start, the clients the live `TUN_DIR` may not mark or route when it returns: each
spelled as its tunnel's client list spells it (paused clients are not in those lists), each once.
`tunnel_uncarried` prints them. A client of `main` is never among them, on any path below: `main`
is no tunnel. Its slot sends a mark to the main table, which an unmarked packet reaches as well, so
a client of `main` that `TUN_DIR` does not mark, or whose ip rule is not in place, still goes
direct - what `main` means - or, where `main` carves it out of a later tunnel's network, into that
tunnel; neither is a leak. Reported, it would stay proxied instead: a client moved from Xray to
`main` is let go, as one that left Xray for direct is (`_tunnel_not_carried_on`, `tunnel_clients`).

| Path | Reported |
|------|----------|
| Rebuild | The clients of a tunnel the platform does not list (it keeps a slot whose block rule refuses them, unless the platform still routes it), and of one the mark field has no room for |
| Rebuild | The clients of a slot whose route or lookup rule is not in place after the routing step, new or kept: its mark meets the block rule; and of one whose block rule is not: a route that goes would send its marks to main |
| Rebuild | A client `_tunnel_emit_client` skipped as outside RFC1918, or whose MARK rule was refused - or whose offload opt-out was: the fast path then takes its flows past mangle after their first packets |
| Rebuild | Every client, when `swap_fw_chain` did not take over every interface (rc 2 or 3): an interface still on the old chain marks none of the clients new to it |
| Up to date | The clients of a slot whose route, lookup rule or block rule did not go back in (`_tunnel_ensure_routes`), every client when a PREROUTING jump did not, and every client outside RFC1918: the rebuild that skipped it recorded the hash, and no path marks it |
| No tunnels (`{}`) | Nothing: no client is on a tunnel |

The failover clients are clients of their tunnel and are reported with it. `vpn-director.sh` hands
the list to `tproxy_prune`, which keeps each client `XRAY_CLIENTS` still holds: a client moving from
Xray to a tunnel stays proxied until an apply in which Tunnel Director carries it, instead of
leaving through the WAN. A client that left Xray for direct is not in the list, and a client that
was not proxied - one moving between two tunnels - is not added to Xray (`packet-flow.md`, "The
apply: make before break"). `apply xray` and `restart xray` run no `tunnel_apply`: they hand the
prune every client the config puts on a tunnel, `main`'s left out (`tunnel_clients`) - unless
`pref_base`, `mark_mask` or `mark_shift` moved the direct rule since the last apply, or its mark
changed, when they apply in full, with a WARN (`guard_layout_moved`, `guard_direct_mark_moved`;
"Advanced Configuration"). `apply tunnel`, `restart tunnel` and `ensure-routes` do the same while
`XRAY_TPROXY` is in mangle: Xray's guards and the bit its chain sets have to move with the rule.

## State Tracking

| File | Purpose |
|------|---------|
| `/tmp/tunnel_director/tun_dir_rules.sha256` | Hash of last applied config (`TUN_DIR_HASH`) |
| `/tmp/tunnel_director/tun_dir_tables` | Applied tunnels, `<idx> <id>` per line (`TUN_DIR_TABLES`) |
| `/tmp/tunnel_director/iftunnels` | The applied interface tunnels, `<iface> <table>` per line (`IFTUNNEL_STATE_FILE`) |
| `/tmp/tunnel_director/routes` | The applied firmware tunnels the platform lists, `<iface> <table>` per line (`TUN_DIR_ROUTES`, `_tunnel_routes_write`): what the minute check looks at beside `iftunnels` (`vpd_routes_missing`) |
| `/tmp/tunnel_director/routes_cron` | Marker: the cron job of `ensure-routes` is scheduled (`IFTUNNEL_CRON_MARKER`) |
| `/tmp/tunnel_director/stopped` | Marker written by `stop tunnel` (`TUN_DIR_STOPPED_FILE`); respected by `ensure-routes` and `apply vpn-only`, cleared by full `apply`/`apply tunnel`/`restart`/`restart tunnel`/`update`/`stop` |
| `/tmp/vpn-director/guards/{direct,tunnel,xray,svcroute}` | The preferences the direct rule, each owner's guards, and forced service routes (`16382 16383`) last went in at (`GUARD_STATE_DIR`, `lib/guard.sh`); `svcroute.lines` and `svcroute.tables` persist active `svcroute` lines and `<service> <tunnel> <table>` mappings |
| `/tmp/vpn-director/guards/fuse/<part>` | The fuse's records ("The fuse"): per part - `direct`, `tunnel.slots`, `tunnel.guards`, `xray.rule`, `xray.guards`, `pairs` - the rules the anchor stands for, as `ip rule show` prints them; `off` the rule at pref 1 that turned the fuse off |
| `/tmp/vpn-director/fwsnap/{mangle,nat,filter}.rules` | The snapshot of our rules the last apply left, as `iptables-restore --noflush` input (per-rule specs for `nat.rules`), for the firmware hooks to restore after a rebuild of the firewall (`FWSNAP_DIR`, `lib/fwsnap.sh`; `filter.rules` holds `VPD_VPN_ONLY` and survives full `stop`) |
| `/tmp/tunnel_director/restored` | Marker: a firmware hook put the mangle rules back from the snapshot (`TUN_DIR_RESTORED`, `lib/fwsnap-restore.sh`); the next apply rebuilds, and no apply records the hash while it is there |

`tunnel_apply` writes the first four, `vpn-director.sh` the cron marker (`_routes_cron_sync`, after
every apply); `tunnel_stop` walks `TUN_DIR_TABLES` to release each tunnel's table through
`vpd_tunnel_slot_release`, then removes the first four files and the restored marker.

`lib/guard.sh` keeps a record per kind of the preferences its rules last went in at, both modules'
alike: the guards carry no mark a release could find them by. Once `guard_direct_ensure` has its
rule in, or a `guard_sync` every line, the rules of the kind's shape at the preferences its record
names go - after a change of `pref_base`, `mark_mask` or `mark_shift`, the former ones - and the
record names the current ones; it is written through a file beside it and a rename, and only when
it changes. `guard_clear` and `guard_direct_release` take the rules at the current and the recorded
preferences, then the record. A sync with a line refused leaves the former preferences and the
record as they are: the former guards are all that guard those clients until the list is whole. A
`pref_base` moved by less than five puts a preference a record names on a current one of another
kind. A guard left on another owner's preference stays for that owner's sync, which takes every
guard at its preferences as its own. A guard left on the direct rule's preference, and a direct rule
left on a guard's, are never live there and go with their former owner, on `stop` as on an apply;
`guard_direct_ensure` also deletes every guard at its preference. Without a record nothing says
where the rules were, and none at another preference goes; a write that fails is a WARN, and the
next change of `pref_base` leaves the rules where they were. A record decides at which preferences
root deletes rules, so the directory and its parent are held to watchd's `OwnedDir` policy
(`ensure_owned_dir`, `lib/common.sh`): a missing one is made `0755` whatever the umask, one of
root's own that group or others can write to loses that write - `/tmp/vpn-director` is watchd's
runtime directory as well - and a symlink, no directory or another user's records nothing, with
the same WARN. A record is written under umask 077, and read only while it is a regular file of
root's own, no symlink; any other reads as none.

`vpn-director.sh` ends every apply that gets there - in full, of one component, `update`,
`restart` - with `fwsnap_save`, which snapshots the rules that apply left, a file per table.
`mangle.rules` declares each of `XRAY_TPROXY` and `TUN_DIR` that exists (never the `_NEW` an
interrupted swap leaves), fills it with its rules as `iptables -S` lists them, and inserts the
PREROUTING jumps from the top, Xray's first, the mangle INPUT accept of Xray's mark (KeeneticOS) at
the head of INPUT and the interface tunnels' MSS rules at the head of FORWARD. `nat.rules` holds
`-o <iface> -j MASQUERADE` for each interface tunnel whose rule is in place. `filter.rules` holds
`VPD_VPN_ONLY` and its position-1 `FORWARD`/`OUTPUT` jumps when VPN-only direct-WAN blocking is
active. A file with nothing to hold goes: `mangle.rules` while neither chain exists, `nat.rules`
without such a rule, `filter.rules` when `VPD_VPN_ONLY` is absent. An apply that fails part-way ends
before the snapshot, and the one of an earlier apply stays. `stop` removes `mangle.rules` and
`nat.rules` before it tears anything down, whichever component it stops, and a full stop leaves none
of those two while keeping `filter.rules` intact until `stop vpn-only` (or an explicit disable +
apply) removes it; a component's stop then writes one of what keeps running (`fwsnap_save` declares
only the chains that exist, and the stopped one is gone by then), so a rebuild after `stop xray`
brings `TUN_DIR` back at once, and one after `stop tunnel` `XRAY_TPROXY`. A listing or a write that fails is a
WARN, and the apply goes on without the part of an earlier apply's snapshot it cannot bring up to
date: a failed listing of mangle removes both files, one of nat POSTROUTING `nat.rules` alone (the
`mangle.rules` that run wrote is current), a failed write its own file. Left in place, a stale file
would put back, after the next rebuild of the firewall, rules the configuration has dropped since -
an address taken out of a tunnel's `exclude`, marked direct and sent to main ahead of the new
guards - until the hook's apply rebuilds. The hooks hand the files to `iptables-restore` as root,
so the directory and its parent are held to watchd's `OwnedDir` policy (`ensure_owned_dir`): a
missing one is made `0755` whatever the umask, one of root's own that group or others can write to
loses that write, and a symlink, no directory or another user's gets nothing written and nothing
removed, with a WARN naming it - the restore refuses such a directory anyway. A file is written
under umask 077, then made `0644` and renamed into place.

The firmware hooks restore the snapshot, and wait for that, before they queue the apply
(`lib/fwsnap-restore.sh`, POSIX sh, no common.sh and no lock): KeeneticOS's `netfilter.d` hook the
table it was called for, Merlin's `firewall-start` `filter` then `mangle`, and `nat-start` `nat`.
`mangle` and `nat` restore nothing once `stop` has left its marker (`filter` restores `VPD_VPN_ONLY`
even while `stopped`), and nothing is restored from a snapshot file root cannot trust: it has to be a regular
file and no symlink, it, its directory and that directory's parent root's own, the two directories
no symlinks, and none of the three writable by group or others unless it has the sticky bit;
otherwise a syslog line says the snapshot was not restored. The restore runs under umask 077, and
creates the restored marker anew - removed first, then made with noclobber - so a symlink planted
at its path is never written through. Mangle goes back in one `iptables-restore --noflush`, and only
while PREROUTING jumps to no chain the snapshot declares: NDM calls the hook for mangle several
times in one rebuild, and a hook for a table the rebuild left whole must not add a second jump. Its
INPUT and FORWARD rules go in only where `iptables -C` does not find them (status 1), renumbered
from the head of their chains; any other status - iptables 1.4.21 exits 4 at once on a busy xtables
lock - restores nothing, as a PREROUTING listing that fails does: a rule read as missing would go
in twice. A restore of mangle that went in removes the hash and leaves the restored marker,
both rebuild triggers: the snapshot may be older than the configuration, and the up-to-date path
looks for the MARK rules alone. The marker covers the race the hash alone loses - an apply that was
rebuilding while the restore ran would record its hash after it, and the apply the hook queued would
take the up-to-date path over the snapshot's chain - because no rebuild records the hash while the
marker is there. A rebuild removes it at its start, and a restore that lands while that rebuild
runs leaves a new one; the rebuild's swap deletes every jump to the chain it replaces, the
restore's included (`swap_fw_chain`). A nat restore inserts each `MASQUERADE` of `nat.rules` that
`iptables -C` does not find in POSTROUTING (1) at its head, and leaves one it gets no answer for to
the apply the hook queues.

The hash and `TUN_DIR_TABLES` can be out of step in one direction: a tunnel with clients that the
platform does not list keeps a slot in `TUN_DIR_TABLES` - its clients' MARK rules and the slot's
block rule - but the apply deliberately records no hash, so the next apply retries instead of
reporting itself up-to-date. A rebuild reads its previous layout from `TUN_DIR_TABLES` whatever the
hash says, so the tunnels on record keep their slots and the ones gone from the layout are released.

A failover tunnel whose route or ip rule cannot be installed still writes the hash (when every
configured tunnel was applied) and returns 0 with a WARN, so S99 start, hooks and Web UI Apply do
not fail while the fallback interface is still coming up. The watch does not Commit Xray membership
until `/tmp/tunnel_director/failover_ready` names that tunnel (route, lookup and block rules installed);
`TUN_DIR_TABLES` alone is written even when those failed. The up-to-date path always re-installs
recorded routes **and ip rules** (`_tunnel_rule_ensure`, one per row of `TUN_DIR_TABLES`), then
re-checks the failover tunnel's row and its rule (`pref TUN_DIR_PREF_BASE+idx`) and rewrites or
removes `failover_ready` without a rebuild. Re-installing the rules is what makes a failed
`ip rule add` recoverable at all: the hash is recorded regardless, so every later apply lands in
this branch, and a rule that is only checked here would stay missing until the configuration
changed — the marks of that tunnel's clients meeting the block rule and refused (they reach `main`
only where the block rule is missing too), and the watch waiting on a `failover_ready` nothing
would write. A rule that is in place is left alone; deleting and re-adding it is a window in which
the block rule refuses marked packets. Whether a rule is there is read from
the whole `ip rule show` listing (`_tunnel_rule_listed`), never piped into `grep -q` — see the
pipefail pitfall in `shell-conventions.md`. "There" means this module's rule, not a rule on the
preference: `from all fwmark <mark>/<mask> lookup <table>`, the table as the kernel prints it
(`rt_table_label`) and every part a whole word, since iproute2 4.4 ends each rule with a space. A
look at the preference alone took another owner's rule for ours, so ours was never put back and
`failover_ready` went out with the failover marks routed by that rule or by `main`; such a rule now
makes way, as it does on a rebuild.

A client entry that is no IPv4 address or CIDR (`is_ipv4_net`: `192.168.1.1000`, an octet with a
leading zero, IPv6) or lies outside RFC1918 is skipped with a WARN, and the rest applies: `is_lan_ip`
looks at the prefix only, and the failover copies `xray.clients` into a tunnel. A chain rule the
kernel refuses costs that client only — `_tunnel_emit_client` checks every rule itself and runs
under `||`, because under errexit one refused MARK used to end the apply half-way. Such a rebuild
is not recorded as up-to-date, so the next apply rebuilds and retries it: the up-to-date branch
looks for the MARK rules only, not for an exclusion or offload rule.

The PREROUTING jumps: a rebuild whose new jumps did not all go in records no hash, and the next
apply finishes the swap. A jump that goes missing after a recorded rebuild is put back by the
up-to-date branch (`_tunnel_jumps_ensure`), which leaves one that is there where it is.
`failover_ready` needs the jumps, the direct rule, the guards - a sync that leaves one out withholds
it, so the failover clients have theirs: one taken off Xray without its guard would leave through
the WAN in the next firewall rebuild ("The kill switch") - and every failover client still on the
failover tunnel marked and, on KeeneticOS, out of the fast path (its offload opt-out in place) —
one outside RFC1918 is TPROXY's to take but never TUN_DIR's, and dropped from Xray it would leave
through the WAN; a marked one without its opt-out is marked for its first packets only, as the
fast path takes the rest past mangle (`_tunnel_emit_client` returns 4).

A chain can also lose rules a recorded rebuild put in. Merlin's firewall start runs
`iptables -t mangle -F`, which empties `TUN_DIR` without deleting it (the pitfall in
`shell-conventions.md`), and `firewall-start` then applies again with the hash, the chain and
`TUN_DIR_TABLES` all reading as applied. The up-to-date path used to put the jumps back into the
empty chain and write `failover_ready`; every client, the failover clients the watch then took off
Xray among them, left through the WAN until the configuration changed. It now asks `iptables -C`
for the MARK rule of every client of every row of `TUN_DIR_TABLES` (`_tunnel_marks_present`) and
rebuilds when one is gone. The failover clients are clients of their tunnel under its mark, so they
are among them. A client the rebuild skips (no IPv4 address, outside RFC1918) is skipped there
too: looking for its rule would rebuild the chain on every apply.

A rebuild releases the table of a new slot right before it ensures the route
(`vpd_tunnel_table_release`, then `vpd_tunnel_route_ensure`): an apply that died after
ensuring a route but before recording its slot — an earlier version recorded the slots last — left
that route with no record at all, and the next apply, handing the index to a tunnel whose route
cannot be installed, would otherwise send its clients through the previous owner's tunnel. A kept
slot's table is never released: it is carrying traffic.

**Rebuild triggers**:
- Config hash changed (it covers the direct mark and the format of the rules too; see "Chain
  Architecture")
- Chain does not exist
- `TUN_DIR_TABLES` is missing
- A client's MARK rule is missing from the chain (`_tunnel_marks_present`)
- The restored marker (`TUN_DIR_RESTORED`): a firmware hook put the chain back from the snapshot
  of the last apply (see the restore above)
- `TUN_DIR_FORCE_REBUILD=1` (`restart`, `restart tunnel`)

## Key Functions

**Public API**:

| Function | Purpose |
|----------|---------|
| `tunnel_status()` | Show chain, ip rules, the direct rule and the guards - listed, or counted per preference under `GUARD_STATUS_BRIEF=1`, as the full `status` runs it - configured tunnels |
| `tunnel_apply()` | Apply rules from config (idempotent; a rebuild happens in place); reports the clients it does not carry in `TUNNEL_UNCARRIED` |
| `tunnel_uncarried()` | Print `TUNNEL_UNCARRIED`, one client per line |
| `tunnel_clients()` | Print every client the config puts on a tunnel; `main`'s and the paused ones left out |
| `tunnel_stop()` | Remove chain, ip rules, the guards and the tunnel tables this module owns; the direct rule once neither module needs it |
| `tunnel_get_required_ipsets()` | Return list of exclude ipsets needed |

**Internal functions** (for testing):

| Function | Purpose |
|----------|---------|
| `_tunnel_init()` | Initialize module state (`iftunnel_init`, valid tables from `vpd_tunnels`, fwmark helpers) |
| `_tunnel_table_allowed(id)` | Check the tunnel id is one `vpd_tunnels` lists: the platform's tunnels, the kept interfaces, `main` |
| `_tunnel_ensure_routes()` | Re-install the routes of the applied tunnels (used when nothing needs rebuilding) |
| `_tunnel_marks_present()` | Does `TUN_DIR` still hold every client's MARK rule; one that is gone makes the apply a rebuild |
| `_tunnel_collect_applied(prev)` | The slot of every tunnel of the new layout: kept from `prev`, or the lowest idx neither layout holds |
| `_tunnel_build_chain(chain)` | `swap_fw_chain`'s build_fn: every client's rules, the failover clients first |
| `_tunnel_guard_lines(slots)` | The guards of a layout, one ip rule per line, in the chain's order; rc 1 when the platform names no LAN interface or the ip rules cannot be listed |
| `_tunnel_slot_guards(idx, tunnel, clients, lan_ifaces, rules)` | The guards of some clients of one slot: per client and LAN interface, each address or CIDR exclusion direct, the tunnel's table while the slot's lookup rule is listed in `rules`, the refusal |
| `_tunnel_guards_sync(slots)` | Make the guards those of a layout (`guard_sync`); rc 1 when one did not go in |
| `_tunnel_slot_release(idx, tunnel)` | Drop the lookup and block rules (ours only) and the table of a slot the layout dropped |
| `_tunnel_block_ensure(idx, tunnel)` | The slot's block rule, put back when it is gone |
| `_tunnel_route_warn(tunnel)` | The warning for a route that did not go in, with the layer's reason |
| `_tunnel_routeless(tunnel, idx)` | Has a tunnel the platform does not list no table to route through? |
| `_tunnel_unroute(idx, tunnel)` | Drop the lookup rule and the table a known past left on such a slot |
| `_tunnel_tables_write(file...)` | Replace `TUN_DIR_TABLES` with the lines of the files, each once, through a file beside it and a rename |
| `_tunnel_routes_write()` | Record `<iface> <table>` of every firmware tunnel of `TUN_DIR_TABLES` the platform lists in `TUN_DIR_ROUTES`, for the minute check |
| `_tunnel_held_add(pref, mark_hex, action...)` | Hold a slot's lookup or block rule for the fuse's commit (`guard_held_add`, part `tunnel.slots`), as ip prints it |
| `_tunnel_clients_of(tunnel)` | The clients of one tunnel, one per line; none for an entry that is no object or clients that are no array |
| `_tunnel_not_carried(clients...)` | Add clients to `TUNNEL_UNCARRIED`, each once |
| `_tunnel_not_carried_on(tunnel, clients...)` | The same for clients of one tunnel; nothing for `main` |
| `_tunnel_not_carried_non_rfc1918()` | Add every client of a tunnel outside RFC1918 (the up-to-date path) |
| `_tunnel_svcroute_sync(slots)` | Sync `pref_base - 2`/`- 1` `svcroute` rules via `guard_sync_svcroute` and write `$GUARD_STATE_DIR/svcroute.tables` (sets `TUNNEL_SVCROUTE_OK`) |
| `_tunnel_svcroute_present()` | Fast check on the up-to-date path that recorded `svcroute` rules are still live in `ip rule show` |

**Module state variables**:
- `_tunnel_valid_tables` - space-separated tunnel ids from `vpd_tunnels`
- `_tunnel_mark_field_max` - max tunnels that fit in fwmark field (default: 255)
- `_tunnel_mark_mask_hex` - hex string of `TUN_DIR_MARK_MASK`

## Dependencies

From `lib/common.sh`: `log`, `tmp_file`, `compute_hash`, `is_lan_ip`

From `lib/firewall.sh`: `swap_fw_chain`, `delete_fw_chain`, `ensure_fw_rule`, `sync_fw_rule`, `purge_fw_rules`, `find_fw_rules`, `fw_chain_exists`

From `lib/ipset.sh`: `_ipset_exists`, `parse_exclude_sets_from_json`, `TUN_DIR_HASH`,
`TUN_DIR_RESTORED`, `TUN_DIR_TABLES`

From `lib/guard.sh`: `guard_layout_check`, `guard_direct_mark_hex`, `guard_direct_ensure`,
`guard_direct_release`, `guard_sync`, `guard_clear`, `guard_status`, `guard_held_reset`,
`guard_held_add`, `guard_svcroute_prefs`, `guard_sync_svcroute`, `guard_clear_svcroute`,
`guard_list_svcroute`

Through the `vpd_*` layer of `lib/iftunnel.sh` (sourced by `common.sh`): `vpd_tunnels`,
`vpd_tunnel_unlisted_reason`, `vpd_tunnel_table`, `vpd_tunnel_route_ensure`,
`vpd_tunnel_table_release`, `vpd_tunnel_slot_table`, `vpd_tunnel_slot_release`,
`vpd_tunnel_retired`, and `iftunnel_init`, `iftunnel_state_write`, `iftunnel_status`. From the
platform contract directly: `platform_tunnel_offload_target`, `platform_prerouting_base_pos`,
`platform_lan_ifaces`.

## Requirements

- Requires ipsets from `lib/ipset.sh` (country codes in exclude lists)
- A firmware VPN client must be active with NAT enabled; an interface tunnel gets its NAT from Tunnel Director
- On Asuswrt-Merlin, an OpenVPN client in "VPN Director (policy rules)" mode (see "Which tunnels the platform lists")
