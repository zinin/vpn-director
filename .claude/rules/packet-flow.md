# Packet Flow Architecture

Detailed description of how traffic routing works in VPN Director.

## Overview

VPN Director uses two independent routing mechanisms, plus an optional direct-WAN egress block:

| Mechanism | Purpose | Priority / Hook | Fwmark bits |
|-----------|---------|-----------------|-------------|
| **Xray TPROXY** | Transparent proxy via Xray | `mangle PREROUTING` pos 1 (higher) | bit 8 (0x100) |
| **Tunnel Director** | VPN tunnel routing (WG/OVPN) | `mangle PREROUTING` pos 2+ (lower) | bits 16-23 (0x00ff0000) |
| **VPN-Only Services** | Block direct ISP WAN IPv4 egress (`block`) or force strictly via one TD tunnel (`tunnel`) | `VPD_VPN_ONLY_FORCED` in `XRAY_TPROXY` (Rule 4b) + `ip rule` `16382`/`16383` + `filter FORWARD`/`OUTPUT` pos 1 + `table main` `proto 199` | none |

Xray TPROXY and Tunnel Director both work in `mangle` table's `PREROUTING` chain with separate fwmark bit fields, so they don't interfere with each other's marks. VPN-Only Services (`lib/vpnonly.sh`) sits in `filter` (`FORWARD` and `OUTPUT`) and `table main` (`prohibit` routes), plus — for forced-tunnel services — `VPD_VPN_ONLY_FORCED` bypass in `XRAY_TPROXY` and destination `ip rule`s at `pref_base - 2`/`- 1` (`16382`/`16383`) ahead of `TUN_DIR`, covering Xray clients, other-tunnel clients, unlisted/paused/`main`/excluded LAN devices, protocols TPROXY skips, and router-originated traffic (`OUTPUT`) without touching fwmarks.

## Packet Processing Order

```
Incoming packet from LAN (LAN interface)
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│                    mangle PREROUTING                         │
│                                                              │
│  pos 1: ──► XRAY_TPROXY chain                               │
│              │                                               │
│              ├─ src NOT in XRAY_CLIENTS? ──► RETURN         │
│              ├─ all ──► MARK 0x200 (direct), PPE (Keenetic) │
│              ├─ dst in TPROXY_BYPASS? ──► RETURN (bypass)   │
│              ├─ dst in VPD_VPN_ONLY_FORCED? ──► RETURN      │
│              ├─ dst is private/local? ──► RETURN            │
│              ├─ dst in exclude_sets? ──► RETURN             │
│              │                                               │
│              └─ TPROXY redirect to Xray port                │
│                 + set mark 0x100                             │
│                 ══► Packet goes to Xray, exits PREROUTING   │
│                                                              │
│  pos N: ──► TUN_DIR chain (if mark field 0x00ff0000 == 0)   │
│              │                                               │
│              ├─ src matched? ──► PPE (Keenetic)             │
│              ├─ src + dst excluded? ──► MARK 0x200, RETURN  │
│              ├─ src matched? ──► MARK 0xN0000               │
│              └─ first client match wins (linear order)      │
│                                                              │
└─────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│                    ip rule lookup                            │
│                                                              │
│  pref 0:     local table; the fuse (Merlin), from <client>  │
│    iif br0: goto 1 ──► on, while the anchor is there,       │
│    else (a flush took the anchor) ──► prohibit              │
│  pref 1:     from all ──► nop (the anchor)                  │
│  pref 200:   fwmark 0x100/0x100 ──► table 100 (Xray local)  │
│  pref 16382-16383: from all to <cidr> ──► table 2000+idx    │
│    then prohibit (VPN-only forced service routes, 2-pref)   │
│  pref 16384: fwmark 0x10000/0xff0000 ──► table 2000 (wgc1)  │
│  pref 16385: fwmark 0x20000/0xff0000 ──► table 2001 (ovpnc1)│
│  pref 16639+: same marks ──► prohibit (no route in table)   │
│  pref 16894: fwmark 0x200/0x200 ──► table main (direct)     │
│  pref 16895-16896: Tunnel Director guards, from <client>    │
│    iif br0: to an address/CIDR exclusion ──► table main,    │
│    else ──► its tunnel's table, then ──► prohibit           │
│  pref 16897-16898: Xray guards, from <client> iif br0:      │
│    to private ranges, exclude_ips ──► table main,           │
│    else ──► prohibit                                        │
│  ...                                                         │
│  pref 32766: from all ──► table main (WAN)                  │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

A packet a chain marked - for Xray, for a tunnel, or direct - meets its fwmark rule before any
guard, so in normal operation only an unmarked packet of a protected client reaches one. The guards
exist for the moment a firmware rebuild of the firewall has taken the chains away ("Left open"
below): ip rules by source and LAN interface, which the rebuild leaves alone, one per interface
(`iif` takes one name). The local table at preference 0 answers traffic to the router before any
of them. Tunnel Director's come first, so a client on Xray and on a tunnel goes through its tunnel
meanwhile, but for what Xray lets through while an apply that finds both chains gone has put
`XRAY_TPROXY` back and not yet `TUN_DIR` ("Left open" below). The direct rule and the guards
follow the block range and move with `pref_base` (`lib/guard.sh`); an owner's changed list goes
in before the old one goes, and an extended one is appended at the same preference
(`guard_sync`). The rules in full: `tunnel-director.md`, "The kill switch", and `xray-tproxy.md`,
"Fail-Safe".

On Asuswrt-Merlin a WAN coming up flushes the rule list, and every rule from pref 1 on goes with it
("Left open" below). The flush leaves pref 0, where after the local rule each protected client -
either owner's - has a pair per LAN interface, `goto 1` then `prohibit`, and pref 1 holds the
anchor, `from all nop`. With the anchor a protected packet goes on through the list as above; once
the flush took it, each goto is unresolved and the `prohibit` refuses the client, every
destination, until a full apply commits the anchor again over a layout it checked whole
(`guard_fuse_commit`; `tunnel-director.md`, "The fuse"). KeeneticOS has the fuse off
(`platform_rule_fuse`).

On KeeneticOS 5.1.5 pref 200 was free of NDM policies (no tables in the 40s).
Built-in LTE backup stays at prefs 100/101, fwmark `0xffffaaa`, table 4096.
A user connection policy measured at prefs 102/103, table 4097, fwmark `0xffffaab`.
`_tproxy_setup_routing` still reconciles only rules carrying our mark or our
table, because other firmware versions may still park policies at 200.

## Priority: Xray vs Tunnel Director

**Xray has absolute priority** because:

1. XRAY_TPROXY jumps are inserted from position 1 in PREROUTING, one per LAN interface
   (`platform_lan_ifaces`; Merlin and Keenetic: `br0`)
2. TPROXY target **redirects** the packet to local Xray socket
3. Packet never continues to the TUN_DIR chain

TUN_DIR's insert position is `platform_prerouting_base_pos`: Merlin after the
firmware's iface-mark rules (or 1 when it has none); Keenetic **2**, ahead of
every `_NDM_*` jump. `tunnel_apply` then counts the `XRAY_TPROXY` jumps already
in PREROUTING and goes behind them when the base position would land among
them, so the order is `[XRAY_TPROXY, TUN_DIR]` on both platforms.

**Implication**: A client in both `xray.clients` and a TD rule goes through Xray; what Xray lets through goes on to TUN_DIR and into its tunnel unless the tunnel excludes it too (`0x00010200` below), and while a firmware rebuild has taken the chains away the client goes through its tunnel, as Tunnel Director's guards come first - but for what Xray lets through between `tproxy_apply` and `tunnel_apply` of a full apply that finds both chains gone ("Left open" under "The apply: make before break").

## The apply: make before break

A full apply (`apply`, `update`, `restart`) moves every client make-before-break:

1. `tproxy_apply` adds every effective Xray client to `XRAY_CLIENTS` - `xray.clients` less
   `paused_clients`, an entry that is no IPv4 address or CIDR skipped - and removes none.
2. `tunnel_apply` puts Tunnel Director's rules in place and reports the clients the live `TUN_DIR`
   does not carry when it returns (`TUNNEL_UNCARRIED`) - never a client of `main`, which goes direct
   unmarked as well.
3. `tproxy_prune` swaps in the effective Xray clients, plus every reported client `XRAY_CLIENTS`
   still holds.

Xray wins over TUN_DIR (above). A client moving from Xray to a tunnel stays proxied until step 3
lets it go, when TUN_DIR already marks it; a client moving the other way is proxied from step 1,
before TUN_DIR lets it go in step 2. A Tunnel Director failure that stops the apply (a tunnels value
that is no object, a tunnel name that is empty or holds whitespace or a control character, block
rules that would reach main's rule at 32766, a direct mark or guard preferences
`guard_layout_check` refuses, no LAN interface, no PREROUTING position) ends the run
before step 3; `tproxy_apply` refuses such a direct mark or such guard preferences first, before
step 1 touches anything. One that
costs some clients returns 0 - a refused rule, a swap that did not take over every interface, a
tunnel the platform does not list, a slot whose route, lookup rule or block rule is not in place, a client outside
RFC1918 - and step 2 reports the clients it cost. Step 3 keeps each of them that `XRAY_CLIENTS`
still holds: a client that came from Xray stays proxied rather than leak, until an apply in which
Tunnel Director carries it. A client that left Xray for direct - paused, deleted - is let go, and
one that was not proxied is not made so (`tunnel-director.md`, "What tunnel_apply reports as not
carried").

No step flushes a chain or a set a packet is crossing. `XRAY_TPROXY` and a rebuilt `TUN_DIR` are
built as `<chain>_NEW` and swapped in by `swap_fw_chain` (`lib/firewall.sh`): the new jump goes in
ahead of the old one, the old jump and chain go, the new chain takes the name. `TPROXY_BYPASS`
and, in the prune, `XRAY_CLIENTS` are built as `<set>_NEW` and swapped in (`ipset swap`). A Tunnel
Director rebuild keeps every tunnel's slot and installs the routing of a new slot before the swap
and releases a dropped one after it (`tunnel-director.md`). `restart` and `restart xray` stop
nothing; while the Xray process restarts, TPROXY drops what no socket takes.

Left open:

- A WAN coming up on Asuswrt-Merlin - the cable plugged back in, the backup WAN taking over or
  handing back, an Apply on the WAN page - flushes the ip rule list after the firewall's start
  (`add_multi_routes`), every rule of ours with it but the fuse at pref 0. The fuse refuses every
  protected client, its exclusions, private ranges and `exclude_ips` included, which the guards
  would send direct, until a full apply commits the anchor again: the hooks' applies, each of which
  checks the fuse once more 3 s after its commit (`VPD_FUSE_RECHECK`), or the route check's within
  a minute (`ensure-routes`). A flush still deleting after the commit's second listing leaves the
  anchor over a rule list with holes, through which a protected client's packets reach main and the
  WAN until that recheck or the minute check pulls the anchor. The firmware's `ip rule del iif br0`
  takes the first rule with that iif, the goto of the first pair: its client is refused until the
  minute check's full apply rebuilds the pair, and a pair it took whole comes back the same way.
  Where the fuse is off - KeeneticOS until issue #77 is checked,
  and while another owner's rule holds pref 1 - a flush of the list would leave the protected
  clients without their rules until the next apply, as before the fuse.
- A firewall rebuild of the firmware (Merlin's `iptables -t mangle -F` on a firewall start, an NDM
  rebuild on KeeneticOS, which on a KN-4521 with a DHCP WAN every renewal of the lease brought:
  `keenetic.md`) takes our chains away until the hook puts them back, and the guards route the
  protected clients meanwhile ("Packet Processing Order"). A Tunnel Director client stays in its
  tunnel (one on Xray too: the next item), or is refused while the tunnel has no route, and its
  connections survive. An Xray client's new connections are refused and its proxied ones stall,
  but for the private ranges and `xray.exclude_ips`, which go direct. A country exclusion is no ip
  rule, so a tunnel client's excluded-country traffic goes through its tunnel, and an Xray
  client's is refused. On KeeneticOS a flow opened then can be bound to the fast path and keep
  that route for its whole life: `PPE` went with the chain ("The firmware fast path"). The hook
  shortens the window, which the apply alone held open for 1 to 4 s on the KN-4521 (from the DHCP
  ACK to a client's MARK rule): before it queues the apply, it restores the chains from the
  snapshot the last apply left, in one `iptables-restore` (`lib/fwsnap-restore.sh`;
  `tunnel-director.md`, "State Tracking").
- A client on Xray and on a tunnel, between `tproxy_apply` and `tunnel_apply` of a full apply that
  finds both chains gone because no restore of the rebuild brought them back - no snapshot, a busy
  xtables lock on every call of the hook, a refused `iptables-restore`. From the moment
  `XRAY_TPROXY` is swapped in, what Xray lets through (a protocol TPROXY does not take, such as
  ICMP, its exclusions and `TPROXY_BYPASS`) carries the direct mark alone, and the direct rule at
  16894 sends it to main ahead of the client's tunnel guard: out through the WAN, until
  `tunnel_apply` swaps `TUN_DIR` in - one `tunnel_apply`. Its TCP and UDP to other destinations go
  to Xray. Closing it would take a direct bit and rule of Xray's own, placed after Tunnel
  Director's guards: a change of the mark layout of both modules, not made.
- A tunnel that is down refuses its clients' traffic (the block rule after its lookup rule);
  excluded destinations still go direct. One that comes from Xray while the tunnel's route cannot
  be installed stays proxied instead (step 3).
- Xray that cannot intercept at all - no `xt_TPROXY`, so `tproxy_apply` sets up no rule and
  withholds the ready marker - carries no client: one moved from a tunnel to Xray leaves through
  the WAN once `tunnel_apply` lets it go, and nothing asks first. It is the router's state, not a
  window of the apply: while `XRAY_TPROXY` holds TPROXY targets the kernel keeps the module
  loaded, and an exclusion set that cannot be built ends the run before `tproxy_apply`
  (`_ensure_ipsets`).
- A client the kernel refuses to add to `XRAY_CLIENTS` (a WARN names it, and the ready marker is
  withheld) is not proxied until an add succeeds - the prune of the same apply tries again. One
  moving from a tunnel to Xray leaves through the WAN in between, once `tunnel_apply` has let it
  go: the cost a refused MARK rule has for a Tunnel Director client that did not come from Xray.
- A move changes the route of new connections only. An open connection breaks, or, on KeeneticOS,
  one the fast path already holds keeps its old path until its conntrack entry expires ("The
  firmware fast path" below); a UDP flow moved from Xray to a tunnel can stall until its entry
  expires. Nothing flushes conntrack: KeeneticOS has no conntrack-tools.
- A component command does not move a client between Xray and a tunnel. `apply xray` and
  `restart xray` run no Tunnel Director, so their prune keeps every client the config puts on a
  tunnel - `main`'s left out - that `XRAY_CLIENTS` still holds: a client moved from Xray to a tunnel
  by hand stays proxied until a full apply moves it, and only a client that left Xray for direct is
  let go. Once `pref_base`, `mark_mask` or `mark_shift` has moved the direct rule since the last
  apply (`guard_layout_moved`), they apply in full instead, with a WARN: Tunnel Director's lookup
  and block rules have to move with it, or the direct rule would come ahead of them and send a
  packet that carries a tunnel's mark beside the direct bit to main.
  `apply tunnel` and `restart tunnel` move a client between tunnels in place, but add nothing to
  `XRAY_CLIENTS`: one moved from a tunnel to Xray leaves through the WAN until the next full apply.
  They apply in full too, with a WARN, once the direct rule moved while `XRAY_TPROXY` is in mangle:
  Xray's guards left at the former preferences could come ahead of it.
  Either component's apply also runs in full when the direct mark changed - `direct_mark`, or a
  mask that moved the bit picked without it - while the other chain is in mangle
  (`guard_direct_mark_moved`): the rule of the new bit takes the place of the former one, and the
  chain left alone would keep setting the former bit, which no rule routes any more - Tunnel
  Director's exclusions into the tunnel, what Xray lets go direct refused by its guards.
  The daemons move clients with full applies; a server switch, which changes no client's route,
  runs `restart xray`.
- A component's stop (`stop xray`, `stop tunnel`) lasts until the next full apply: a firmware
  hook's (a WAN coming up or a firewall start: Merlin's `wan-event` and `firewall-start` run
  `--wait apply`), the daily `update` at 03:00, the minute check's on a blown fuse, and that of
  `apply vpn-only` when it finds the fuse blown (it heals the fuse with the whole routing,
  offline). `stop tunnel` leaves a marker (`TUN_DIR_STOPPED_FILE`) that the minute check and
  `apply vpn-only` keep: the minute check brings Xray and the fuse back without Tunnel Director
  (`_recover_xray_fuse_while_tunnel_stopped`), and `apply vpn-only` leaves the fuse to it.
  `stop xray` leaves none, so after a flush both bring Xray back as configured, as the hooks of
  the same WAN event do; until then its clients go direct through the WAN, `tproxy_stop` having
  taken the TPROXY rules and Xray's guards. The daemons stop VPN Director only whole (`stop`),
  and the firewall hooks and the daily update remove that marker as well.
- `S99vpn-director restart` is `stop`, then `start` (`vpn-director.sh stop`, then `apply`), with no
  routing in between: not the in-place `restart`.
- IPv6 is routed by neither module.

## Fwmark Bit Layout

```
31       24 23               16 15             8 7             0
├──────────┼───────────────────┼────────────────┼───────────────┤
│          │ Tunnel Director   │ Direct + Xray  │ VPN firmware  │
│          │ (8 bits: 0-255)   │                │               │
├──────────┼───────────────────┼────────────────┼───────────────┤
│          │ 0x00ff0000        │ 0x200 = direct │ 0x01 = VPN    │
│          │ mark = slot << 16 │ 0x100 = Xray   │               │
└──────────┴───────────────────┴────────────────┴───────────────┘

Examples:
  0x00000100 = Xray TPROXY (bit 8)
  0x00000200 = direct (bit 9): what a chain lets go direct; the rule at 16894 sends it to main
  0x00010000 = TD rule 0 (slot 1 << 16)
  0x00020000 = TD rule 1 (slot 2 << 16)
  0x00010100 = Both Xray and TD rule 0 (theoretically, but Xray wins)
  0x00010200 = TD rule 0 and direct: what Xray lets through of a client on a tunnel too;
               the lookup rule at 16384 comes before the direct rule
```

The direct mark is `advanced.tunnel_director.direct_mark`; `guard_layout_check` refuses a value
that is not one bit or lies in the firmware's mark byte (`0xff`), in `mark_mask` or in Xray's
`fwmark_mask`. Without the key it is `0x200`, or, where one of those masks holds that bit, the
lowest bit above it outside both, with a WARN (`lib/guard.sh`). NDM's policy marks on
KeeneticOS have bit 9 set as well, and NDM's own rules at prefs 100-105 route them first
(`keenetic.md`); Merlin's marks are unverified.

## Xray TPROXY Details

### Chain Structure (tproxy.sh)

```
XRAY_TPROXY chain:
  1. ! --match-set XRAY_CLIENTS src → RETURN
  2. → MARK 0x200/0x200 (direct; every packet past rule 1)
  3. → PPE (Keenetic only)
  4. --match-set TPROXY_BYPASS dst → RETURN
  4b. --match-set VPD_VPN_ONLY_FORCED dst → RETURN (forced-tunnel VPN-only bypass)
  5. -d 127.0.0.0/8 → RETURN (loopback)
  6. -d 10.0.0.0/8 → RETURN (RFC1918)
  7. -d 172.16.0.0/12 → RETURN (RFC1918)
  8. -d 192.168.0.0/16 → RETURN (RFC1918)
  9. -d 169.254.0.0/16 → RETURN (link-local)
  10. -d 224.0.0.0/4 → RETURN (multicast)
  11. -d 255.255.255.255/32 → RETURN (broadcast)
  12. --match-set {exclude_set} dst → RETURN (for each exclude_set)
  13. -p tcp → TPROXY --on-port PORT --tproxy-mark 0x100/0x100
  14. -p udp → TPROXY --on-port PORT --tproxy-mark 0x100/0x100
```

What the RETURNs let go, and what falls off the end (a protocol TPROXY does not take), leaves
with the direct mark, which the direct rule (`fwmark 0x200/0x200 lookup main`, `lib/guard.sh`)
sends to main; a packet TPROXY takes meets pref 200 first (`xray-tproxy.md`, "Chain Structure").

### IPSets

| IPSet | Type | Purpose |
|-------|------|---------|
| `XRAY_CLIENTS` | hash:net | Source IPs to proxy |
| `TPROXY_BYPASS` | hash:net | Bypass set (servers + user excludes + firmware VPN endpoints) |
| `VPD_VPN_ONLY_FORCED` | hash:net | Forced-tunnel VPN-only CIDRs (owned/flushed by `lib/vpnonly.sh`; never destroyed at runtime) |
| `{country}` or `{country}_ext` | hash:net | Country exclusions |

### Routing

```bash
# Route table for TPROXY (local delivery)
ip route add local default dev lo table 100

# IP rule: marked packets use table 100
ip rule add pref 200 fwmark 0x100/0x100 table 100
```

On Keenetic, `platform_tproxy_extra_rules apply` also puts `-m mark --mark <fwmark> -j ACCEPT`
at position 1 of `mangle INPUT`, so TPROXY-marked HTTPS never reaches
`_NDM_HTTP_INPUT_TLS_`.

## Tunnel Director Details

### Chain Structure (tunnel.sh)

Single chain with rules for all clients:

```
TUN_DIR chain:
  # Client 1 (wgc1)
  -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 → PPE                    (Keenetic only)
  -s 192.168.50.0/24 -m set --match-set <country> dst → MARK 0x200/0x200  (direct)
  -s 192.168.50.0/24 -m set --match-set <country> dst → RETURN
  -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 → MARK 0x10000

  # Client 2 (ovpnc1)
  -s 192.168.1.5 -m mark --mark 0x0/0xff0000 → PPE                        (Keenetic only)
  -s 192.168.1.5 -m set --match-set <country> dst → MARK 0x200/0x200      (direct)
  -s 192.168.1.5 -m set --match-set <country> dst → RETURN
  -s 192.168.1.5 -d 203.0.113.7 → MARK 0x200/0x200                        (an address in exclude)
  -s 192.168.1.5 -d 203.0.113.7 → RETURN
  -s 192.168.1.5 -m mark --mark 0x0/0xff0000 → MARK 0x20000
```

Each exclusion sets the direct mark and returns, both with its own match; the direct rule
(`fwmark 0x200/0x200 lookup main`, `lib/guard.sh`) sends what carries the mark to main
(`tunnel-director.md`, "Chain Architecture").

PREROUTING jump, one per LAN interface (`platform_lan_ifaces`; Merlin: `br0`):

```
-i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR
```

The `--mark 0x0/0xff0000` condition ensures **first-match-wins**: once a packet is marked, subsequent rules skip it.

### The firmware fast path (`platform_tunnel_offload_target`)

KeeneticOS binds an established **forwarded** flow to a NAT/route fast path that runs before
`mangle` and never returns to it — the conntrack hook sits at priority -200, `mangle` at -150.
Once a flow is bound, its packets never reach `TUN_DIR`, so the `MARK` is applied to the first
few packets only: before the opt-out below, the rest missed `ip rule 16384` and left through the
WAN carrying the tunnel's source address. Measured on a KN-4521: conntrack counted 24 packets of
one flow while `TUN_DIR` counted 6, and a 1 MB download stalled at exactly one TCP window (20610
bytes).

`platform_tunnel_offload_target` names the mangle target that opts a flow out of it — `PPE` on
Keenetic, which sets `ct->fast_ext` (a condition of both the `fastnat` and the `fastroute` entry
test) and `FOE_ALG_SKIP`, closing the hardware path too. Merlin has no such path and prints
nothing, so the rule does not exist there at all.

The fast path routes a flow it took over by the ip rules alone, with the flow's source,
destination and incoming interface - never by a mark. Measured on the KN-4521 (`keenetic.md`,
"Fast path"): with a stand-in for the direct mark, its rule and the guards behind them but no
`PPE`, a download from an excluded address timed out with 0 bytes - the six packets of its
handshake went direct, then the fast path took the flow and the guard sent it into the tunnel;
with `PPE` it ran at full rate. That is why the guards hold even the flows the fast path took
while the chains were gone, and why every flow of a protected client is kept off the fast path.

Placement carries the meaning: the opt-out opens each client's block with the `MARK` rule's
match, ahead of the exclusions, so no flow of a Tunnel Director client is accelerated - one to an
excluded destination included: an accelerated connection to an excluded country would follow the
client's guards into the tunnel, or be refused. Every other device keeps its acceleration.

A flow TPROXY takes needs none of this — it terminates in a local socket, so no forwarded flow is
left to accelerate. That is why Xray worked on KeeneticOS while Tunnel Director did not. What
`XRAY_TPROXY` lets through is forwarded, though: the opt-out follows its direct mark, right after
rule 1, so no flow of an Xray client is accelerated either.

A flow already bound to the fast path stays bound until its conntrack entry expires; new flows
are correct immediately. A firewall rebuild takes `PPE` away with the chains: a flow opened before
they are back can be bound, and keeps the route its guard gave it ("Left open"). A router
upgraded with its configuration unchanged gets the rules of a new placement on the first apply
after the upgrade: the hash input carries the format of the rules (`_tunnel_format`).
`restart tunnel` forces a rebuild at any time.

### Position Calculation

```bash
platform_prerouting_base_pos()  # Platform contract
                                # Merlin: the position after the firmware's iface-mark
                                #   rules, or 1 when it has none
                                # Keenetic: 2, ahead of every _NDM_* jump
```

Each LAN interface gets its own jump, at `base_pos`, `base_pos + 1`, … — one shared position would
make every interface displace the one before it, and each rewrite is a window with no jump.

`tunnel_apply` raises `base_pos` to one past the `XRAY_TPROXY` jumps already in PREROUTING when
it would otherwise land among them. On Merlin without firmware iface-mark rules the base
position is 1, the slot XRAY_TPROXY holds, and a rebuild used to put TUN_DIR ahead of it; the
next apply then found the Xray jump off its position and purged and re-inserted it — a window
with no TPROXY jump on every apply. A rebuild inserts its jumps to `TUN_DIR_NEW` at those
positions, ahead of the old jumps, which go after (`swap_fw_chain`).

Typically (one LAN interface):
- Position 1: XRAY_TPROXY
- Merlin: firmware iface-mark rules (if any), then TUN_DIR
- Keenetic: Position 2: TUN_DIR (ahead of every `_NDM_*` jump)

### IP Rules

```bash
# For each TD rule; the table is the one vpd_tunnel_table names for the tunnel id
# (an interface tunnel: 2000+idx; otherwise platform_tunnel_table's: Merlin and Keenetic
# 2000+idx), its route re-installed by vpd_tunnel_route_ensure:
ip rule add pref {16384 + idx} fwmark {mark}/{mask} table {2000 + idx|main}
```

```bash
# Right after the lookup range, for every slot but main's (the kill switch):
ip rule add pref {16384 + 255 + idx} fwmark {mark}/{mask} prohibit
```

```bash
# Right after the block range (lib/guard.sh): the direct rule, then the guards of each client of
# every slot but main's, per LAN interface, at 16895 or 16896 (tunnel-director.md, "The kill
# switch"); Xray's follow at 16897 or 16898 (xray-tproxy.md, "Fail-Safe"):
ip rule add pref {16384 + 2 × 255} fwmark 0x200/0x200 lookup main
ip rule add pref {16895|16896} from {client} to {address or CIDR exclusion} iif br0 lookup main
ip rule add pref {16895|16896} from {client} iif br0 lookup {table}
ip rule add pref {16895|16896} from {client} iif br0 prohibit
```

```bash
# Asuswrt-Merlin (platform_rule_fuse): the fuse, per protected client and LAN interface - the pairs
# of either owner's clients - goto first; the anchor last, by a full apply's commit
# (guard_fuse_commit; tunnel-director.md, "The fuse"):
ip rule add pref 0 from {client} iif br0 goto 1
ip rule add pref 0 from {client} iif br0 prohibit
ip rule add pref 1 nop
```

## VPN-Only Services: Direct Block & Forced Tunnel Routing (`lib/vpnonly.sh`)

Opt-in IPv4 enforcement for cataloged services (`lib/vpnonly-services.json`, version 2: `anthropic` (3 prefixes), `telegram` (8, five ASNs), `meta` (79: Facebook, Instagram, WhatsApp, Messenger and Threads answer from the same addresses), `google` (66: Gemini, Antigravity and YouTube share Google's front ends; Google Public DNS `8.8.8.0/24`/`8.8.4.0/24` left out), `cloudflare` (15 published proxy ranges: OpenAI, Grok and every site behind Cloudflare)). Every layer below takes a service's effective prefixes from `_vpnonly_service_cidrs`: its catalog CIDRs minus each address of `/tmp/vpn-director/vpn_only.exempt` inside them, split around it (`_vpnonly_cidr_carve`: a /p around one address becomes 32 - p pieces). That file is the router's dedicated plumbing - firmware VPN clients' servers (Merlin's list includes `wgcN_ep_addr`), interface tunnels' WireGuard/AmneziaWG peers, `platform_ntp_servers` (Merlin `ntp_server0`/`ntp_server1`; nothing on KeeneticOS yet) - which a full apply and the daily update resolve after their boot wait, whether VPN-only is on or not (`vpnonly_exempt_refresh`; a `--no-dns` pass before their early VPN-only apply carves what is written as an address; a name that stops resolving, or a source that cannot be listed - RCI silent, an interface tunnel down - keeps its previous addresses; IPv6 endpoints are skipped). The file keeps only addresses inside some catalog service, sorted, so it changes only when the carve-outs do, and VPN-only is applied again only then; `apply vpn-only`, `ensure-routes` and `status` only read it, and `stop vpn-only` leaves it. Xray servers are never carved out (many, changing every few minutes, often a CDN address shared with every site behind it): each apply logs a WARN for an Xray server inside a service - through its tunnel, or refused in block mode - and records it as `XRAY_INSIDE` in `vpn_only.state`; `status vpn-only` lists it and the carve-outs (`--json`: `exempt`, `xray_inside`). Uses fixed kernel identifiers (no user-configurable chain/ipset/proto) and downloads nothing: the catalog is static. The only network use is DNS for the carve-out list in a full apply or update (`vpnonly_exempt_refresh`); `apply vpn-only`, `ensure-routes`, `status` and the hooks' snapshot restores make no network calls. Configured via `vpn_only.services` (superset of enabled IDs) and `vpn_only.routes` (`<service> -> <tunnel>`, excluding `xray`/`main`; daemons always write explicit `"routes": {}` when clearing routes). Each service is in one of three modes: `off`, `block` (direct-WAN block, allow any VPN), or `tunnel` (strict destination routing via one chosen Tunnel Director tunnel, fail-closed if down/unlisted).

### Forced-Tunnel Routing (`svcroute` + `VPD_VPN_ONLY_FORCED`)

- **Xray bypass (`VPD_VPN_ONLY_FORCED`):** Dedicated `hash:net family inet` ipset owned by `lib/vpnonly.sh`, matched by Rule 4b (`-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN`) right after `TPROXY_BYPASS` in `XRAY_TPROXY` (and any PREROUTING-referenced `XRAY_TPROXY_NEW` left by an interrupted `swap_fw_chain` rename). Returns matching packets with direct mark `0x200` and no `0x100` mark so `svcroute` routes them into the chosen tunnel ahead of `TUN_DIR` and the direct rule. Published atomically via `VPD_VPN_ONLY_FORCED_NEW` swap **only after** `VPD_VPN_ONLY` ipset and strict `VPD_VPN_ONLY` filter chain install cleanly (so `off → tunnel` never exposes Xray clients to WAN if the filter fails), and **flushed** (never destroyed at runtime, keeping `fwsnap/mangle.rules` restorable) after verifying set existence via `ipset list -n` (all sets) before tearing down any protection layer on disable or config-independent `stop vpn-only` (if listing or flushing fails, teardown aborts and keeps all protection intact). If an active `XRAY_TPROXY` or `XRAY_TPROXY_NEW` lacks Rule 4b, `_ensure_xray_forced_bypass_rule` inserts Rule 4b in-place without DNS or country-list downloads (including ahead of `_ensure_ipsets` in `apply tunnel` / `apply` / `update`).
- **Destination `ip rule`s (`pref_base - 2` / `pref_base - 1`, default `16382`/`16383`):** Managed make-before-break by `guard_sync_svcroute` / `guard_clear_svcroute` (`lib/guard.sh`) and synced by `_tunnel_svcroute_sync` (`lib/tunnel.sh`) into Tunnel Director's `2000+idx` slots (including route-only slots for tunnels with zero regular clients):
  ```
  16382: from all to <cidr> lookup <table>    # omitted for invalid/routeless targets
  16382: from all to <cidr> prohibit          # fail-closed when tunnel down/unlisted
  ```
  `guard_sync_svcroute` refuses to overwrite or delete unowned `svcroute`-shaped rules occupying `pref_base - 2`/`- 1` before mutating the kernel (reporting a conflict so pre-existing admin rules are never clobbered). Capped internally at `VPN_ONLY_FORCED_MAX_PREFIXES=256` unique effective prefixes (≤ 512 rules; about 40 ns per rule on an RT-AX86U's routing lookup, measured with `tools/bench-ip-rules.sh`; excess prefixes stay in `VPD_VPN_ONLY_FORCED` and fail closed via strict Layer 1 `REJECT`). Recorded in `$GUARD_STATE_DIR/svcroute{,.lines,.tables}` for config-independent drift checks (checking only recorded owned prefs, never defaulting to `16382`/`16383`) and `status vpn-only --json`. Deliberately **excluded** from Merlin's `_GUARD_FUSE_PARTS` so a missing `svcroute` rule never pulls the `pref 1` anchor and cuts off unrelated LAN internet (Layer 1 + Layer 2 hold fail-closed while `vpnonly_routes_needs_repair` / `wan-event` restore it).

### Layer 1: `ipset` + strict `filter` (`FORWARD` and `OUTPUT`)

- **IPSet (`VPD_VPN_ONLY`):** Single `hash:net family inet` set holding deduplicated IPv4 CIDRs of all enabled services (both `block` and `tunnel` modes); updated atomically via `VPD_VPN_ONLY_NEW` → `ipset swap` → `ipset destroy` when already present.
- **Chain (`VPD_VPN_ONLY`):** Jumped to at position 1 of `filter FORWARD` and position 1 of `filter OUTPUT`, rebuilt make-before-break via `VPD_VPN_ONLY_NEW` (`_vpnonly_swap_chain`) without flushing a live chain (zero changes to `fwsnap-restore.sh`):

```
VPD_VPN_ONLY chain (filter FORWARD pos 1, filter OUTPUT pos 1):
  1. -m set ! --match-set VPD_VPN_ONLY dst → RETURN       # O(1) fast path for all other traffic
  # For each forced-routed CIDR (deduplicated, in catalog order):
  2. -d <cidr> -o <target_iface>           → RETURN       # ONLY when target tunnel is valid & routable
  3. -d <cidr>                             → REJECT --reject-with icmp-admin-prohibited (or DROP fallback)
  # When at least one block-direct-only service is enabled:
  4. -o <vpn_pattern_or_iface>             → RETURN       # one rule per allowed VPN interface
  # Final catch-all:
  5. (all remaining matching packets)      → REJECT --reject-with icmp-admin-prohibited (or DROP fallback)
```

For forced-routed services, `<target_iface>` is resolved strictly through the `vpd_*` layer (`vpd_tunnels`, `vpd_tunnel_iface`, `vpd_tunnel_unlisted_reason`, `vpd_tunnel_retired`) — invalid/retired/unlisted tunnels (e.g. Merlin OpenVPN outside VPN Director mode) emit Rule 3 (`REJECT`) alone. On KeeneticOS VPN-as-default setups where `platform_wan_if` returns a firmware VPN device (e.g. `nwg0`), `_vpnonly_iface_safe` allows `<iface> == <wan_if>` only for firmware-managed VPN tunnels matching `platform_vpn_iface_patterns` (never for arbitrary `tunnel_director.interfaces` or physical WAN interfaces). Allowed `-o` entries for block-only services are collected from:
1. `platform_vpn_iface_patterns` (`lib/platform.sh`):
   - **Asuswrt-Merlin (`lib/platform/merlin.sh`):** `wgc+`, `tun1+` (client OpenVPN `tun11`–`tun15`, never server `tun2N`)
   - **KeeneticOS (`lib/platform/keenetic.sh`):** `ovpn_br+`, `nwg+`
2. Kept interfaces from `tunnel_director.interfaces` (`iftunnel_init` / `iftunnel_list`), excluding `main`, `lo`, and `platform_lan_ifaces`.

In `block` mode, Xray TPROXY clients proxy through Xray and Tunnel Director / firmware VPN clients exit via any matching `-o` VPN interface while direct-WAN traffic is rejected. In `tunnel` mode, traffic from Xray clients, other-tunnel clients, unlisted/paused/`main`/excluded LAN devices, and router `OUTPUT` is forced through `<target_iface>` and rejected if it attempts to egress via WAN or any other VPN interface.

### Layer 2: Guarded `ip route prohibit` in `table main`

When `1 <= N <= advanced.vpn_only.route_max` (default `256`; `0` disables Layer 2 only, without affecting forced-tunnel routing; invalid values log `ERROR` and fall back to `256`), `_vpnonly_routes_sync` installs for all enabled services (both modes):

```bash
ip -4 route add prohibit <cidr> proto 199 table main
```

Safety guards (Layer 1 always stays active if Layer 2 is skipped):
- **VPN-as-default-WAN guard:** If `ip -4 route show table main default` uses a device matching an allowed VPN pattern or `tunnel_director.interfaces`, Layer 2 clears old `proto 199` routes and skips with a `WARN`.
- **No-clobber foreign routes:** Uses `add` (never `replace`); if `table main` already has a non-`proto 199` route for that exact CIDR, that CIDR is skipped with a `WARN`. Stale `proto 199` routes are pruned.
- **Merlin firmware VPN tables:** `hooks/openvpn-event` (client `tun11`–`tun15` `route-up`) and `hooks/wgclient-start` flush any firmware-copied `proto 199` routes out of `ovpncN`/`wgcN` (`ip route flush proto 199 table ...`) so non-Tunnel-Director firmware VPN clients are not blocked.

### Snapshots, persistence, recovery matrix, apply ordering, and self-healing

- **State file (`/tmp/vpn-director/vpn_only.state`):** `KEY=VALUE` lines (`SERVICES`, `ROUTES`, `ROUTE_IFACES`, `FORCED_CIDRS`, `FORCED_FILTER`, `PREFIXES`, `ROUTE_MAX`, `XRAY_CHAIN`, `LAYER1_OK`, `LAYER2_ACTIVE`, `LAYER2_CIDRS`, `LAST_ERROR`, `XRAY_INSIDE`), written atomically (`0644`) inside an `ensure_owned_dir`-vetted directory (refusing symlinks) so `stop vpn-only`, `ensure-routes`, and `status vpn-only --json` do not depend on `jq`/`config.sh`.
- **4-case config/state recovery (`_vpnonly_resolve_config`):** Single shared resolver used by `vpnonly_apply`, `vpnonly_route_tunnels`, `vpnonly_forced_entries`, and `vpnonly_forced_cidrs`, keyed on `VPN_ONLY_CONFIG_PRESENT` and `VPN_ONLY_ROUTES_PRESENT` from `lib/config.sh`:
  1. Neither present: recover `SERVICES`/`ROUTES`/`ROUTE_MAX` from `vpn_only.state` with `WARN` (never disarm).
  2. Only `routes` present (hand-edited): enable + force-route valid catalog keys (refuse to disarm if zero valid keys while active).
  3. Only `services` present: empty `services: []` disables cleanly; non-empty `services` preserves active `ROUTES` from `vpn_only.state` with a loud `WARN` + `LAST_ERROR` (preventing a `v0.27.0` daemon save from downgrading forced tunnels to `block`).
  4. Both present (including `"routes": {}`): authoritative config (`services` union valid keys of `routes`; empty `routes: {}` clears forced routes to `block`).
- **Persistence across `stop` (Option A), `stop tunnel`, and `stop` → `apply tunnel`:** Full `vpn-director.sh stop` writes `/tmp/vpn-director/stopped`, clears `TUN_DIR_STOPPED_FILE` and `TUN_DIR_STARTED_FILE`, and runs `tunnel_stop` (clearing owned `svcroute` rules and tunnel tables) while keeping `VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, Layer 2 `proto 199`, `filter.rules`, and `vpn_only.state` active (zero WAN leak while stopped). `stop tunnel` requires writing `TUN_DIR_STOPPED_FILE` (`/tmp/tunnel_director/stopped`) first (aborting with rc 1 before tearing down routes if the marker cannot be written), clears `TUN_DIR_STARTED_FILE`, and runs `tunnel_stop`, keeping `VPD_VPN_ONLY_FORCED` active so Xray clients still fail closed rather than sneaking through Xray; if `guard_clear_svcroute` fails inside `tunnel_stop`, slot table bindings still referenced by live `svcroute` rules are preserved in `TUN_DIR_TABLES` and `tunnel_stop` returns rc 1. Explicitly running `apply tunnel` / `restart tunnel` while `/tmp/vpn-director/stopped` is present writes `TUN_DIR_STARTED_FILE` (`/tmp/tunnel_director/started`) without clearing `/tmp/vpn-director/stopped` (keeping `watchd` paused), so subsequent `apply vpn-only`, status, and `ensure-routes` keep reconciling `svcroute` while Tunnel Director runs. `guard_clear_svcroute` deletes only rules backed by ownership records (`$GUARD_STATE_DIR/svcroute` / `svcroute.lines`) so turning off `block`-only mode never touches unrelated admin rules on `16382`/`16383`, and preserves failed prefs/records returning rc 1 on delete/list failure. Only an explicit disable or config-independent `vpn-director.sh stop vpn-only` (`_load_vpnonly_minimal`, sourcing `lib/guard.sh` without `config.sh`/`jq`/`ipset.sh`) verifies and flushes `VPD_VPN_ONLY_FORCED`, clears owned `svcroute` rules, and (once both succeed) tears down Layer 1/Layer 2 and removes `filter.rules` and `vpn_only.state`. Because `stop vpn-only` is strictly config-independent, any route-only slots allocated in `TUN_DIR_TABLES`/`TUN_DIR_ROUTES` stay inert (unreferenced by `svcroute` or `TUN_DIR`) until the next `apply`, `apply tunnel`, or `stop tunnel` (normal disable via Web UI, `/vpnonly`, or `apply vpn-only` releases them immediately).
- **`fwsnap` (`filter.rules`):** `fwsnap_save` writes `mangle.rules`, `nat.rules`, and `filter.rules`; `fwsnap_save_nat` writes/removes only `nat.rules`; `fwsnap_save_filter` writes/removes only `filter.rules`; `fwsnap_remove` removes only `mangle.rules` and `nat.rules` (preserving `filter.rules` across full `stop`); `fwsnap_remove_filter` (`vpnonly_stop`) removes `filter.rules`. `lib/fwsnap-restore.sh filter` runs **even when `/tmp/vpn-director/stopped` exists** and restores strict `VPD_VPN_ONLY` verbatim. On a zero-client router (neither `XRAY_TPROXY` nor `TUN_DIR` present) using a route-only interface tunnel (`tunnel_director.interfaces`) for forced VPN-only routing, `_fwsnap_mangle` does not emit `mangle.rules` for `FORWARD TCPMSS` alone, so `TCPMSS` rules wait for the firmware hook's queued `apply` after a mangle flush (`nat.rules` still restores `MASQUERADE` immediately and zero traffic leaks).
- **`ensure-routes` and cron:** `_routes_cron_wanted` includes `_vpnonly_state_active`, and `cmd_cron remove` (`S99vpn-director stop`) keeps `vpn_director_routes` while `vpn_only.state` exists. `cmd_ensure_routes` checks `vpnonly_needs_repair` (Layer 1 jumps + strict per-CIDR `FORCED_FILTER` rules inside `VPD_VPN_ONLY`, Layer 2, forced-service bypass including non-empty `VPD_VPN_ONLY_FORCED` in `block` mode and Rule 4b in `XRAY_TPROXY` / active `XRAY_TPROXY_NEW`, and uncleaned `svcroute*` records after `tunnel → block`) **before** returning on `/tmp/vpn-director/stopped` (and even while `TUN_DIR_STOPPED_FILE` is set, repairing via `COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply` without starting Tunnel Director); when Tunnel Director is not stopped (including `stop` → `apply tunnel` via `TUN_DIR_STARTED_FILE`), it also checks `vpnonly_routes_needs_repair` (config-independent check of forced bypass, `ROUTES` vs `svcroute.tables` parity, `ROUTE_IFACES` vs default-route egress dev when a table carries a default route, UP forced-tunnel interfaces whose table lost its default route - with no interface recorded for such a table, the one the platform names for the tunnel now (KeeneticOS lists a tunnel before its Linux interface carries the address RCI reports) - or, for a service recorded with table `-`, an UP `ROUTE_IFACES` interface whose tunnel has a slot with no default route in its table, exact ordered `svcroute.lines` match on active pref with every lookup followed by its prohibit (a clear that took the prohibit rules and left the lookups leaves a journal the live rules match; the status calls such a route degraded too), and stale recorded prefs) and repairs via offline `COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply` before checking remaining `vpd_routes_missing` for `COMPONENT=tunnel cmd_apply`; that repair runs in a subshell with errexit on, so a failure of it does not skip the tunnel's apply, and the run returns the repair's status after it.
- **CLI apply ordering:** Full `apply`/`update`/`restart` remove `stopped`, `TUN_DIR_STOPPED_FILE`, and `TUN_DIR_STARTED_FILE`, refresh the carve-out list without DNS (`_refresh_vpnonly_exempt_early`: `vpnonly_exempt_refresh --no-dns`, so plumbing written as an address is carved out of the early apply), run `_apply_vpnonly_soft` (including Rule 4b insertion into active Xray chains) before `_ipset_boot_wait` and country ipsets, refresh it again with DNS after the boot wait (`_refresh_vpnonly_exempt`, whether VPN-only is on or not, so a service `apply vpn-only` enables later finds the file; when the carve-outs changed while VPN-only is on, `_apply_vpnonly_soft` runs again), then `_apply_all_routing` (`tproxy_apply` → `tunnel_apply` → `_prune_keeping` → `guard_fuse_commit`), then `_reconcile_vpnonly_after_routing` (re-checking resolved forced-route egress interfaces via `vpnonly_filter_ifaces_stale` so an early fail-closed filter upgrades to strict `-o <iface> -j RETURN` once interfaces finish coming up after boot wait), then `fwsnap_save`. `apply tunnel`/`restart tunnel` remove `TUN_DIR_STOPPED_FILE`, run `_apply_vpnonly_soft` (and Rule 4b repair) ahead of `_ensure_ipsets` and `tunnel_apply` when active/configured, record `TUN_DIR_STARTED_FILE` if `/tmp/vpn-director/stopped` is present, and run `_reconcile_vpnonly_after_routing` before `fwsnap_save`. `apply vpn-only` / `restart vpn-only` make zero network calls in the normal path: run `vpnonly_apply` + `fwsnap_save_filter` + `_routes_cron_sync`, and when Tunnel Director is not stopped with forced routes present/previously present, ensure Rule 4b in active Xray chain(s) (zero DNS), run `tunnel_apply_svcroute_only` (preserving every slot a MARK rule anywhere in mangle still sets - the live `TUN_DIR`, a `TUN_DIR_NEW`, a chain under the name the last apply gave it - without rebuilding the client chain; slots that changed drop `TUN_DIR_HASH`, so the next full apply rebuilds over them), and refresh `nat.rules`/`mangle.rules` via `FWSNAP_SKIP_FILTER=1 fwsnap_save` (or `fwsnap_save_nat` while an interrupted `_NEW` swap has no primary chain yet, after which, while forced routes are active, `apply vpn-only` removes a kept `mangle.rules` whose Xray chain lacks Rule 4b (`fwsnap_drop_mangle_without_forced_bypass`), so a rebuild restores nothing rather than a chain that would TPROXY forced-service traffic; returning `0` when the chosen tunnel is merely disconnected `tunnel_down`, `1` on Layer 1 / `svcroute` / Rule 4b / layout failures); while Tunnel Director is stopped and an Xray chain (`XRAY_TPROXY` or live `XRAY_TPROXY_NEW`) is active, `apply vpn-only` still inserts Rule 4b in-place (refreshing `mangle.rules` if the primary chain was modified) without starting Tunnel Director. When `guard_fuse_blown` (while not globally stopped) or an Xray `guard_layout_moved` / `guard_direct_mark_moved` fires during `apply vpn-only`, it escalates to `TPROXY_OFFLINE_APPLY=1 TUN_DIR_OFFLINE_APPLY=1 _apply_all_routing` (on a blown fuse that brings back an Xray `stop xray` took away, as any full apply does: "Left open" under "The apply: make before break"); when only Tunnel Director is active (e.g. `stop` → `apply tunnel`, `stop xray`, or a TD-only router) and `TUN_DIR`'s layout or `direct_mark` moved, it rebuilds only Tunnel Director offline (`TUN_DIR_OFFLINE_APPLY=1 tunnel_apply` + `guard_fuse_settle tunnel`) without restarting stopped Xray.

### Left open (VPN-Only Services)

- **Firmware / NDM catch-all rules ahead of `pref 16382`:** Merlin non-policy OpenVPN rules (`from all lookup ovpncN` at `10000+N`), native Merlin VPN Director UI rules (`10000+`), and Keenetic NDM connection policies / LTE backup (`100–105`) match before `16382`, routing packets to another interface where strict Layer 1 `VPD_VPN_ONLY` rejects them (fail-closed, zero leak). `vpnonly_status_json` detects catch-all `from all lookup <T>` rules (`pref > 1`, `< svcroute pref`) whose table `<T>` holds a `default` route and marks affected routes `degraded`.
- **Mixed-version `v0.27.0` daemon + reboot:** Recovery Case 3 preserves live forced routes while `/tmp/vpn-director/vpn_only.state` exists (logging `WARN`/`last_error`); a reboot before upgrading the daemon clears `/tmp` and falls back to `block` (direct-WAN block remains active, zero WAN leak).
- **Guest / secondary LAN bridges (`br2`, `Bridge1`):** Destination `svcroute` rules carry no `iif` restriction, so guest traffic hits them by design, but firmware NAT/guest-isolation egress via `tun1N`/`wgcN`/`nwgN` is unverified on hardware (fails closed if blocked by firmware).
- **IPv6:** Neither routed nor blocked by VPN Director. When `platform_ipv6_enabled=1`, hosts with AAAA records (e.g. `claude.ai` → `2607:6bc0::10`) can still connect over ISP IPv6; VPN Director warns in logs, `status`, Web UI, and `/vpnonly`.
- **Pre-Entware boot window:** Between WAN coming up after a router reboot and Entware mounting + `S99vpn-director start` running, neither `filter` rules nor `proto 199` routes exist yet.
- **Firewall-rebuild window outside `table main`:** On Keenetic LTE backup (`table 4096`), Keenetic user connection policies (`table 4097`), and Merlin Dual-WAN tables, traffic bypasses `table main` (Layer 2), leaving the brief milliseconds-to-second window during firmware firewall rebuilds before `fwsnap-restore.sh filter` restores Layer 1. On Asuswrt-Merlin, `iptables 1.4.15` has no xtables lock, so concurrent firmware writes to `filter` during `firewall-start` are mitigated by the queued `apply` and minute check.
- **Already-established flows:** Long-lived connections already bound to hardware/software fast path (`fcache` on Merlin, `fastnat` on Keenetic) or Xray before changing `vpn_only` can persist until closed or conntrack expires.
- **Rule 4b that cannot go in:** While forced routes are active, a busy xtables lock or an `ipset` refusal can keep Rule 4b (`VPD_VPN_ONLY_FORCED` RETURN) out of the live Xray chain both in place (`_ensure_xray_forced_bypass_rule`) and through the rebuild (`_tproxy_build_chain` returns 2, the chain in place stays); a chain that lacks it - one from before the upgrade, or one whose earlier insertion failed - keeps TPROXYing Xray clients' connections to the forced services into Xray (through Xray's upstream, never directly to the ISP) until an attempt succeeds. The apply fails with an ERROR, `status vpn-only --json` reports `bypass_ok: false` (degraded in the Web UI and the bot), and `ensure-routes` retries every minute (`vpnonly_needs_repair`). Fallback per-CIDR RETURN rules would fail the same way on a busy lock, and dropping the TPROXY jumps would cut every Xray client off the proxy, so neither is done.
- **Lost `svcroute.lines`:** Ownership of the forced service routes is proven only by `$GUARD_STATE_DIR/svcroute.lines` (`/tmp/vpn-director/guards/svcroute.lines`), so that no admin rule at `pref_base - 2`/`- 1` is ever deleted. While it is missing or empty and svcroute-shaped rules remain at the preferences `svcroute` records, `guard_sync_svcroute` treats them as foreign and changes nothing ("Guard (svcroute): foreign ip rule at pref … conflicts with VPN-only service routes; …"), `guard_clear_svcroute` refuses to confirm the clear ("Guard (svcroute): svcroute.lines is missing or empty while unverified svcroute-shaped ip rules remain at recorded pref(s): …"), `apply vpn-only` and `stop vpn-only` fail, and `ensure-routes` retries every minute (a tunnel route lost meanwhile still comes back with the same minute's `apply tunnel`); the rules in place keep routing as they did, and Layer 1 keeps the services fail-closed. Nothing deletes an unverified rule by itself: recovery is by hand - list the rules with `ip rule show` at `pref_base - 2` and `pref_base - 1` (16382/16383 with the defaults), delete VPN Director's own (`ip rule del pref <pref> to <cidr> lookup <table>` and `ip rule del pref <pref> to <cidr> prohibit`), then run `vpn-director.sh apply vpn-only`.
- **Domains outside service IP ranges:** Third-party cloud asset/updater hosts (such as `a-cdn.anthropic.com` / `downloads.claude.ai` on GCP) and Bedrock/Vertex AI endpoints lie outside Anthropic's official IPv4 prefixes.
- **Disable micro-race:** A firmware firewall rebuild whose `fwsnap-restore.sh filter` reads `filter.rules` in the instant before `vpnonly_stop` removes it can briefly restore `VPD_VPN_ONLY`; running `apply` or `stop vpn-only` again removes it cleanly.
- **Inbound connections from a service's addresses:** every layer matches the destination alone, so replies to connections that a service's hosts open toward the router or a port-forwarded LAN host - a site Cloudflare proxies to the router, a Telegram webhook, a client on Google Cloud, Meta's webhooks - are refused in `block` mode (Layer 2's `prohibit` at the route lookup, Layer 1's `REJECT`) and sent into the forced tunnel in `tunnel` mode (`svcroute`), where they leave with the WAN address as their source and die. A Layer 1 `--ctdir REPLY` exemption alone would not help: Layer 2 and `svcroute` catch the reply at the route lookup. Carrying them would take WAN-originated connections connmarked and routed ahead of `pref_base - 2` into a table without the `proto 199` prohibits, a change of the mark layout that is not made; the Cloudflare and Telegram descriptions and the README say so.

## Traffic Flow Examples

### Example 1: Client in Xray only

Config:
```json
{
  "xray": { "clients": ["192.168.50.10"], "exclude_sets": ["<country_code>"] }
}
```

Packet from 192.168.50.10 to 8.8.8.8 (foreign):
1. XRAY_TPROXY: src in XRAY_CLIENTS? Yes
2. dst in TPROXY_BYPASS? No
3. dst private? No
4. dst in excluded country? No
5. **TPROXY to Xray port, mark 0x100**
6. Packet delivered to Xray process

Packet from 192.168.50.10 to 203.0.113.1 (excluded country):
1. XRAY_TPROXY: src in XRAY_CLIENTS? Yes
2. dst in excluded country? Yes → **RETURN** with the direct mark 0x200
3. TUN_DIR: no rules for this client
4. **Goes to main table → WAN (direct)**

### Example 2: Client in Tunnel Director only

Config:
```json
{
  "tunnel_director": {
    "tunnels": {
      "ovpnc3": {
        "clients": ["192.168.1.5"],
        "exclude": ["<country_code>"]
      }
    }
  }
}
```

Packet from 192.168.1.5 to 8.8.8.8 (foreign):
1. XRAY_TPROXY: src in XRAY_CLIENTS? No → RETURN
2. TUN_DIR: src=192.168.1.5 + dst in excluded country? No
3. TUN_DIR: src=192.168.1.5? Yes → **MARK 0x10000**
4. ip rule pref 16384: fwmark 0x10000 → table 2000 (ovpnc3's own)
5. **Goes through OpenVPN tunnel**

Packet from 192.168.1.5 to 203.0.113.1 (excluded country):
1. XRAY_TPROXY: src in XRAY_CLIENTS? No → RETURN
2. TUN_DIR: src=192.168.1.5 + dst in excluded country? Yes → **RETURN** with the direct mark 0x200
3. **Goes to main table → WAN (direct)**

### Example 3: Client in both Xray and TD

Config:
```json
{
  "xray": { "clients": ["192.168.50.0/24"], "exclude_sets": ["<country_code>"] },
  "tunnel_director": {
    "tunnels": {
      "wgc1": {
        "clients": ["192.168.50.10"],
        "exclude": ["<country_code>"]
      }
    }
  }
}
```

Packet from 192.168.50.10 to 8.8.8.8 (foreign):
1. XRAY_TPROXY: src in XRAY_CLIENTS (192.168.50.0/24)? Yes
2. dst in excluded country? No
3. **TPROXY to Xray** — TUN_DIR chain never evaluated

**Xray always wins** for overlapping clients.

## Where Routing Info is Stored

### Configuration (desired state)

| Location | Content |
|----------|---------|
| `vpn-director.json` | Rules, clients, exclusions |

### Kernel (applied state)

| Command | Shows |
|---------|-------|
| `ipset list -n` | All loaded ipsets |
| `ipset list {name}` | Entries in specific ipset |
| `iptables -t mangle -S XRAY_TPROXY` | Xray chain rules |
| `iptables -t mangle -S TUN_DIR` | TD chain rules |
| `iptables -t mangle -S PREROUTING` | Jump rules and positions |
| `iptables -t filter -S VPD_VPN_ONLY` | VPN-only direct-WAN block chain (`filter FORWARD`/`OUTPUT` pos 1 jumps) |
| `ip rule show` | Fwmark rules, the direct rule and the guards |
| `ip route show table {N\|name}` | Routes in specific table |
| `ip -4 route show table main proto 199` | VPN-only Layer 2 `prohibit` routes in `table main` |

### Temporary state

| File | Purpose |
|------|---------|
| `/tmp/tunnel_director/tun_dir_rules.sha256` | Hash of applied TD rules |
| `/tmp/tunnel_director/tun_dir_tables` | Applied tunnels, `<idx> <id>` per line (`TUN_DIR_TABLES`); a tunnel keeps its idx while it has clients; during a rebuild, the union of both layouts |
| `/tmp/tunnel_director/restored` | Marker: a firmware hook put the mangle rules back from the snapshot (`TUN_DIR_RESTORED`, `lib/fwsnap-restore.sh`); the next apply rebuilds, and no apply records the hash while it is there |
| `/tmp/vpn-director/guards/{direct,tunnel,xray,svcroute}` | The preferences the direct rule, each owner's guards, and forced service routes (`16382 16383`) last went in at (`GUARD_STATE_DIR`, `lib/guard.sh`); `svcroute.lines` and `svcroute.tables` record exact active `svcroute` lines and `<service> <tunnel> <table>` mappings |
| `/tmp/vpn-director/guards/fuse/<part>` | The fuse's records: the rules the anchor stands for, per part (`direct`, `tunnel.slots`, `tunnel.guards`, `xray.rule`, `xray.guards`, `pairs` — `svcroute` deliberately excluded), as `ip rule show` prints them, for the minute check; `off`, the rule at pref 1 that turned the fuse off |
| `/tmp/tunnel_director/routes` | The applied firmware tunnels, `<iface> <table>` per line (`TUN_DIR_ROUTES`): the minute check applies when one is UP with no default in its table |
| `/tmp/tunnel_director/stopped` | Marker written by `stop tunnel` (`TUN_DIR_STOPPED_FILE`); respected by `ensure-routes` and `apply vpn-only` so intentional tunnel stops are not undone; cleared by full `apply`/`apply tunnel`/`restart`/`restart tunnel`/`update`/`stop` |
| `/tmp/vpn-director/vpn_only.state` | Applied VPN-only metadata (`SERVICES`, `ROUTES`, `ROUTE_IFACES`, `FORCED_CIDRS`, `FORCED_FILTER`, `PREFIXES`, `ROUTE_MAX`, `XRAY_CHAIN`, `LAYER1_OK`, `LAYER2_ACTIVE`, `LAYER2_CIDRS`, `LAST_ERROR`, `XRAY_INSIDE`, `KEY=VALUE`, `0644`): read without `jq` by `ensure-routes`, `stop vpn-only`, and `status vpn-only` |
| `/tmp/vpn-director/vpn_only.exempt` | The router's plumbing carved out of the VPN-only services, `<ipv4> <reason>` per line, sorted; written by a full apply and `update` (`vpnonly_exempt_refresh`), read by every layer, kept by `stop vpn-only` |
| `/tmp/vpn-director/fwsnap/{mangle,nat,filter}.rules` | The snapshot of our rules the last apply left, as `iptables-restore --noflush` input, for the firmware hooks to restore (`FWSNAP_DIR`, `lib/fwsnap.sh`); a full `stop` removes `mangle.rules` and `nat.rules` while keeping `filter.rules` (removed by `fwsnap_remove_filter` / `vpnonly_stop`); a component's stop removes `mangle.rules`/`nat.rules` before its teardown, then writes one of what keeps running |

## Key Code Locations

| File | Function | Purpose |
|------|----------|---------|
| `lib/tproxy.sh` | `_tproxy_setup_iptables()` | Chain rules and PREROUTING jumps from pos 1 |
| `lib/platform/merlin.sh` | `platform_prerouting_base_pos()` | TD position after firmware iface-mark rules |
| `lib/platform/keenetic.sh` | `platform_prerouting_base_pos()` | prints `2`, ahead of every `_NDM_*` jump |
| `lib/platform/keenetic.sh` | `platform_tunnel_route_ensure()` | `ip route replace` into `2000+idx` |
| `lib/platform/keenetic.sh` | `platform_tproxy_extra_rules()` | `ACCEPT` at mangle INPUT pos 1 |
| `lib/tunnel.sh` | PREROUTING jump with mark check | First-match-wins |
| `lib/tunnel.sh` | ip rule creation | Fwmark → `vpd_tunnel_table` |
| `lib/tunnel.sh` | `_tunnel_ensure_routes()` | Re-install tunnel routes on an apply with no rebuild |
| `lib/tunnel.sh` | `_tunnel_marks_present()` | Rebuild when a client's MARK rule is gone (Merlin's firewall start flushes every mangle chain) |
| `lib/platform/keenetic.sh` | `platform_tunnel_offload_target()` | `PPE` — takes every flow of a protected client out of the firmware fast path |
| `lib/tunnel.sh` | `_tunnel_block_ensure()` | The slot's `prohibit` rule after its lookup rule |
| `lib/guard.sh` | `guard_direct_ensure()`, `guard_sync()`, `guard_sync_svcroute()`, `guard_clear_svcroute()` | The direct rule; per-owner guards; forced-tunnel `svcroute` rules (`16382`/`16383`) |
| `lib/guard.sh` | `guard_fuse_sync()`, `guard_fuse_commit()`, `guard_fuse_check()` | The fuse's pairs at pref 0; the anchor over a layout checked whole; the minute check's look |
| `lib/platform/merlin.sh` | `platform_tunnel_table()` | `2000 + idx`: Tunnel Director's own table for `wgcN` and `ovpncN` |
| `lib/fwsnap.sh` | `fwsnap_save()`, `fwsnap_save_filter()`, `fwsnap_remove_filter()` | The snapshot of our `mangle`, `nat`, and `filter` rules each apply leaves |
| `lib/fwsnap-restore.sh` | `restore_mangle()`, `restore_nat()`, `restore_filter()` | The firmware hooks put the snapshot back before they queue the apply (`filter` runs even while stopped) |
| `lib/vpnonly.sh` | `vpnonly_apply()`, `vpnonly_stop()`, `vpnonly_needs_repair()`, `vpnonly_routes_needs_repair()`, `vpnonly_route_tunnels()`, `vpnonly_forced_entries()`, `vpnonly_forced_cidrs()`, `vpnonly_status()`, `vpnonly_status_json()` | VPN-only direct-WAN block + forced-tunnel enforcement (`VPD_VPN_ONLY`, `VPD_VPN_ONLY_FORCED`, Layer 2 `proto 199`, drift checks, live JSON status) |
| `lib/platform/merlin.sh`, `lib/platform/keenetic.sh` | `platform_vpn_iface_patterns()` | Firmware VPN client `-o` patterns (`wgc+`/`tun1+` on Merlin; `ovpn_br+`/`nwg+` on Keenetic) |
| `lib/iftunnel.sh` | `iftunnel_route_ensure()`, `vpd_*` | Interface tunnels; the layer the core calls for any tunnel |
