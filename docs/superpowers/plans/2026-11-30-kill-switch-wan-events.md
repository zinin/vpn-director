# A Kill Switch That Holds Through WAN Events - Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Protected clients never leave through the WAN when Asuswrt-Merlin flushes the ip rule list or
refills a VPN client's table on a WAN event, and VPN Director recovers without a manual restart.

**Architecture:** A fuse of ip rules at pref 0, which `ip rule flush` leaves, refuses each protected
client once an anchor at pref 1, which the flush takes, is gone; full applies put the anchor back
only over a layout they have checked. Merlin's firmware tunnels move to tables of VPN Director's own
(`2000 + idx`), which the firmware never refills. Recovery comes from new firmware hooks
(`openvpn-event`, `wgclient-start`), an `ensure-routes` that also checks the fuse and the firmware
tunnels' routes, and an apply at the end of every self-update.

**Tech Stack:** bash (sourced libraries), POSIX sh (hooks), iproute2 `ip rule`/`ip route`, Bats with
the mocks in `router/test/mocks/`, Go (the updater's script template and its tests).

**Spec:** `docs/superpowers/specs/2026-11-30-kill-switch-wan-events-design.md`

## Global Constraints

- The fuse, per protected client and LAN interface, in this order at pref 0:
  `0: from <client> iif <lan> goto 1` then `0: from <client> iif <lan> prohibit`. One pair per client
  both owners guard.
- The anchor: `1: from all nop` (`GUARD_ANCHOR_PREF=1`).
- Never `ip rule del pref 0` without the rule's full selectors and action: it deletes
  `0: from all lookup local`. No code path deletes the local rule.
- The fuse is on only where `platform_rule_fuse` returns 0: Asuswrt-Merlin yes, KeeneticOS no (issue #77).
- Merlin's firmware tunnels (`wgcN`, `ovpncN`) route through table `2000 + idx`; `main` stays `main`.
  Nothing writes `ovpncN`/`wgcN` any more, except today's "No"-mode cleanup (`_merlin_drop_default`).
- `_tunnel_format=3`.
- The commit retries the routing at most 3 times.
- Records live in `${GUARD_STATE_DIR:-/tmp/vpn-director/guards}/fuse/`, held to the `OwnedDir` policy
  (`ensure_owned_dir`), written under umask 077 through a file beside them and a rename, read only when a
  regular file of this user's own and no symlink - as `_guard_record` reads today.
- Firmware hooks queue `--unless-stopped --wait apply` (the new ones) or `--wait apply` (the existing
  ones), detached, and return at once; every queued apply carries `VPD_FUSE_RECHECK=3`.
- `ensure-routes` reads no config and runs no jq on a minute with nothing missing.
- The self-update ends with `/opt/vpn-director/vpn-director.sh --unless-stopped --wait apply` after `hooks`;
  a failure there is a WARN, not a failed update.
- Shell conventions (`.claude/rules/shell-conventions.md`): `[[ ]]`, `log -l`, `ip rule show` read whole
  (never piped into `grep -q`), BusyBox-safe POSIX sh with `umask 022` first in hooks, no `command` builtin.
- Tests: `bats router/test/*.bats router/test/unit router/test/integration`; Go: `make -C server test`.

## Review Focus

- A failed `ip rule show` during the commit, a settle or the minute check: nothing is added or deleted,
  and the anchor is never pulled over a listing that failed (tests in Task 5).
- A third party's rule at pref 0 (added without a pref): no pair sync, clear or stop deletes it, and the
  status names it (tests in Tasks 4 and 5).
- The firmware's `ip rule del iif br0` takes a client's goto: the minute check finds the recorded rule
  missing and pulls the anchor; the full apply rebuilds the pair goto first (tests in Tasks 4 and 5).
- A client both Tunnel Director and Xray guard: one pair; `stop xray` keeps it, `stop tunnel` then takes it
  with the anchor (test in Task 4).
- A Merlin tunnel in "No" mode left in `TUN_DIR_TABLES`: it is not in the routes record, so the minute check
  does not apply every minute for it (test in Task 7).

---

### Task 1: The `ip` mock knows goto, nop, the flush and pref 0

**Files:**
- Modify: `router/test/mocks/ip`
- Create: `router/test/unit/ip_mock.bats`

**Interfaces:**
- Produces, for every later test:
  - `ip rule add ... goto <N>` and `ip rule add ... nop` stored and listed as iproute2 prints them
    (`0:\tfrom 192.168.1.3 iif br0 goto 1`, `1:\tfrom all nop`).
  - `ip rule show`: `0:\tfrom all lookup local` first (unless deleted), then the stored pref-0 rules in the
    order they went in, then every other stored rule in the order it went in (as today). A goto whose
    target pref holds no stored rule is listed with ` [unresolved]` appended.
  - `ip rule flush`: removes every stored rule but those at pref 0.
  - `ip rule del pref 0` with no other selector: the local rule is gone from then on, and the file
    `${BATS_IP_LOCAL_DELETED_FILE:-/tmp/bats_test_ip_local_deleted}` exists (the teardown removes
    `/tmp/bats_test_*`).
  - `ip rule del` with selectors matches goto and nop rules by their rendered line (the stored line, never
    the `[unresolved]` suffix).

- [ ] **Step 1: Write the failing tests** in `router/test/unit/ip_mock.bats` (`load '../test_helper'`, `load_common`):
  - `ip mock: goto and nop rules read back as iproute2 prints them` - after
    `ip rule add pref 0 from 192.168.1.3 iif br0 goto 1` and `ip rule add pref 1 nop`, `ip rule show` has
    the lines `0:	from 192.168.1.3 iif br0 goto 1` and `1:	from all nop`.
  - `ip mock: a goto whose target holds no rule is listed unresolved` - only the goto added: its line ends
    `goto 1 [unresolved]`; after `ip rule add pref 1 nop` it no longer does.
  - `ip mock: pref-0 rules come right after the local rule, in the order they went in` - add a rule at 16384,
    then two at pref 0: the listing's lines 2 and 3 are the pref-0 ones, in add order.
  - `ip mock: flush keeps pref 0 and the local rule, takes the rest` - pairs at 0, anchor at 1, a rule at
    16384, `ip rule flush`: the pref-0 rules and the local rule remain, nothing else.
  - `ip mock: del pref 0 alone deletes the local rule and leaves the marker` - the listing loses
    `0:	from all lookup local`, and `/tmp/bats_test_ip_local_deleted` exists.
  - `ip mock: del with selectors takes the first identical goto` - two clients' gotos; deleting one leaves
    the other.
- [ ] **Step 2: Run them to see them fail**: `bats router/test/unit/ip_mock.bats` - FAIL (goto/nop parsed as
  lookups, no flush).
- [ ] **Step 3: Implement in `router/test/mocks/ip`**: `_parse_rule_args` takes `goto <N>` (action `goto N`)
  and `nop` (action `nop`); `_rule_line` prints them in place of `lookup <table>`; `show` prints the local
  rule unless the marker exists, then the pref-0 lines, then the rest, appending ` [unresolved]` to a goto
  whose target pref has no stored line; `rule flush` keeps only `^0:` lines; `del` with `_pref` = `0` and no
  other selector creates the marker instead of deleting a stored line.
- [ ] **Step 4: Run them to see them pass**, then the whole suite: `bats router/test/*.bats router/test/unit
  router/test/integration` - all PASS (no existing test lists pref-0 rules).
- [ ] **Step 5: Commit**: `git add router/test/mocks/ip router/test/unit/ip_mock.bats && git commit -m "test(mock): ip knows goto, nop, the rule flush and the local rule at pref 0"`

---

### Task 2: Merlin routes its firmware tunnels through tables of its own

**Files:**
- Modify: `router/opt/vpn-director/lib/platform/merlin.sh` (`platform_tunnel_table`, `platform_tunnel_route`,
  `platform_tunnel_route_ensure`, `platform_tunnel_table_release`, header comments)
- Modify: `router/opt/vpn-director/lib/tunnel.sh` (`_tunnel_format=3` and its comment)
- Modify: `router/test/mocks/ip` (`_addr_line` prints whatever follows the interface name in
  `BATS_IP_ADDRS_FILE`, so a line `tun11 10.8.0.6 peer 10.8.0.5/32` lists
  `inet 10.8.0.6 peer 10.8.0.5/32 scope global tun11`)
- Test: `router/test/unit/platform_merlin.bats`, `router/test/unit/tunnel.bats`,
  `router/test/unit/iftunnel.bats`, `router/test/integration/vpn_director.bats`

**Interfaces:**
- Produces:
  - `MERLIN_TABLE_BASE=2000` (merlin.sh).
  - `platform_tunnel_table <id> <idx>`: `wgc[0-9]*|ovpnc[0-9]*` with a decimal idx → `2000 + idx`;
    `main` → `main`; anything else, or no decimal idx for a firmware tunnel → nothing, rc 1.
  - `platform_tunnel_route <id> [gateway]`: OpenVPN `default via <gw> dev tun1N`, where `<gw>` is the
    configured gateway, else the peer of a point-to-point address (`inet A peer P/len` → `P`), else the
    first host of `A/len` as today; WireGuard `default dev wgcN`.
  - `platform_tunnel_route_ensure <id> <idx> [gateway]`: `ip route replace <spec> table <2000 + idx>`; the
    refusal of a tunnel `_merlin_tunnel_routable` refuses, with `_merlin_drop_default`, as today.
  - `platform_tunnel_table_release <id> <idx>`: `_merlin_drop_default <id>`, then
    `ip route flush table <2000 + idx>` when the table is not main; rc 0.

- [ ] **Step 1: Write the failing tests** in `platform_merlin.bats`:
  - `platform_tunnel_table: Merlin's firmware tunnels get 2000 + idx, main stays main` -
    `wgc1 0` → `2000`; `ovpnc2 3` → `2003`; `main 5` → `main`; `ovpnc2 ''` and `foo 1` fail, printing nothing.
  - `platform_tunnel_route_ensure: the default goes into the tunnel's own table, never into ovpncN` - rgw 2,
    `tun12` at `10.74.150.53/24`, idx 1: the call log has
    `ip route replace default via 10.74.150.1 dev tun12 table 2001` and no `table ovpnc2`.
  - `platform_tunnel_route: a point-to-point address gives its peer as the gateway` - `tun11 10.8.0.6 peer
    10.8.0.5/32`: prints `default via 10.8.0.5 dev tun11`.
  - `platform_tunnel_table_release: flushes the tunnel's own table and keeps the No-mode cleanup` - rgw 0,
    `ovpnc1 2`: the log has `ip route del default dev tun11 table ovpnc1` and `ip route flush table 2002`.
  And in `tunnel.bats`:
  - `tunnel_apply: a router applied with ovpncN tables moves its lookup rule and guards to the tunnel's own
    table` - `TUN_DIR_TABLES` holds `0 ovpnc2`, the hash file holds another hash, the rules file holds
    `16384: from all fwmark 0x10000/0xff0000 lookup ovpnc2` and the guard
    `16895: from 192.168.1.5 iif br0 lookup ovpnc2`; after `tunnel_apply`, `ip rule show` has
    `16384:	from all fwmark 0x10000/0xff0000 lookup 2000` and no line with `lookup ovpnc2`.
- [ ] **Step 2: Run them to see them fail**: `bats router/test/unit/platform_merlin.bats router/test/unit/tunnel.bats`.
- [ ] **Step 3: Implement** the four functions in `merlin.sh` and `_tunnel_format=3` in `tunnel.sh`, then bring
  every existing expectation in the listed test files in line: a lookup rule, a guard's lookup and a route of
  a Merlin firmware tunnel now name `2000 + idx` of its slot (`lookup wgc1` in slot 0 → `lookup 2000`,
  `table ovpnc2` in slot 1 → `table 2001`); expectations of `_merlin_drop_default` (`ip route del default dev
  tun1N table ovpncN`) and of rules a test seeds as another owner's stay as they are; a test that recomputes
  the hash input uses `format: 3`. guard.bats takes its lines as literal strings and needs no change.
- [ ] **Step 4: Run the whole suite**: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(merlin): firmware tunnels route through tables of their own, 2000 + idx; a point-to-point peer is the gateway"`

---

### Task 3: The rules each apply holds

The commit (Task 5) checks the rules an apply put in or found in place, never a listing taken after the
apply. This task records them as they go in.

**Files:**
- Modify: `router/opt/vpn-director/lib/guard.sh` (the ledger; `guard_direct_ensure`, `guard_sync`, `guard_clear`)
- Modify: `router/opt/vpn-director/lib/tunnel.sh` (`tunnel_apply`, `_tunnel_block_ensure`, `_tunnel_rule_ensure`,
  the new slot's `ip rule add`, `tunnel_stop`)
- Modify: `router/opt/vpn-director/lib/tproxy.sh` (`tproxy_apply`, `_tproxy_setup_routing`, `tproxy_stop`)
- Test: `router/test/unit/guard.bats`, `router/test/unit/tunnel.bats`, `router/test/unit/tproxy.bats`

**Interfaces:**
- Produces (guard.sh), for Tasks 4-6:
  - Parts: `direct`, `tunnel.slots`, `tunnel.guards`, `xray.rule`, `xray.guards`, `pairs`.
  - `guard_held_reset <part>`: drops the part's lines and marks the part touched in this process.
  - `guard_held_add <part> <pref> <selectors...>`: adds `<pref>: <selectors as _guard_norm writes them>`,
    once.
  - `guard_held [<part>...]`: prints the lines of the parts (all parts without an argument), one per line,
    `<pref>: <selectors>`.
  - `guard_held_touched <part>`: rc 0 when this process reset the part.
- What holds what:
  - `guard_direct_ensure` on rc 0 (rule listed or added): `direct` is exactly
    `<direct pref>: from all fwmark <m>/<m> lookup main`.
  - `guard_sync <owner>` resets `<owner>.guards` at its start, and holds what it leaves: on rc 0 the list at
    the preference it settled on; on rc 1 the lines in place at that preference (found or added) and the
    lines it kept at the other one. `guard_clear <owner>` resets `<owner>.guards`.
  - `tunnel_apply` resets `tunnel.slots` before anything else (the no-tunnels branch too); a slot's block rule
    (`_tunnel_block_ensure`, not for main) and lookup rule (`_tunnel_rule_ensure`, and the new slot's
    `ip rule add`) are held when listed or added, written as `ip rule show` prints them:
    `from all fwmark <mark>/<mask> prohibit|lookup <rt_table_label table>`, the mask left out when it is
    `0xffffffff`. Helper `_tunnel_held_add <pref> <mark_hex> <action...>` in tunnel.sh. `tunnel_stop` resets it.
  - `tproxy_apply` resets `xray.rule` first; `_tproxy_setup_routing`, once its rule is kept or added, holds
    `<rule_pref>: from all fwmark <0x%x fwmark>/<0x%x mask> lookup <rt_table_label route_table>`.
    `tproxy_stop` resets it.

- [ ] **Step 1: Write the failing tests**:
  - guard.bats `guard_held: a part's lines come back normalized, once each` - adding
    `16895 from 192.168.1.5/32 iif br0 lookup 111` twice gives one line `16895: from 192.168.1.5 iif br0
    lookup wgc1`.
  - guard.bats `guard_direct_ensure: holds the direct rule whether it went in or was there` - two calls,
    `guard_held direct` is `16894: from all fwmark 0x200/0x200 lookup main` both times.
  - guard.bats `guard_sync: holds the list at the preference it settled on` - after a sync of two lines that
    lands at 16896, `guard_held tunnel.guards` is those two lines at 16896.
  - guard.bats `guard_sync: a refused line is not held; the old guards it kept are` - the ip mock refuses one
    new line (an existing identical rule at the target pref, or an `ip` wrapper failing on it): the held lines
    are the new lines that went in plus the kept old lines at the other pref.
  - tunnel.bats `tunnel_apply: holds the lookup and block rule of every slot, on a rebuild and on the
    up-to-date path` - two slots: `guard_held tunnel.slots` lists `16384: ... lookup 2000`, `16639: ...
    prohibit`, `16385: ... lookup 2001`, `16640: ... prohibit`; the same after a second `tunnel_apply`.
  - tunnel.bats `tunnel_apply: a lookup rule the kernel refuses is not held` - its block rule is.
  - tproxy.bats `tproxy_apply: holds its rule at rule_pref as ip prints it` - `200: from all fwmark 0x100/0x100
    lookup wan0`.
  - tproxy.bats `tproxy_apply: a soft-fail holds no rule` - xt_TPROXY missing: `guard_held xray.rule` is empty.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the ledger (a newline-separated global, `<part>\t<line>` per line) and the holds above.
- [ ] **Step 4: Run the whole suite**: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(guard): each apply holds the ip rules it put in or found in place"`

---

### Task 4: The fuse's pairs at pref 0

**Files:**
- Modify: `router/opt/vpn-director/lib/platform.sh` (contract list: `platform_rule_fuse`)
- Modify: `router/opt/vpn-director/lib/platform/merlin.sh`, `router/opt/vpn-director/lib/platform/keenetic.sh`
- Modify: `router/opt/vpn-director/lib/guard.sh` (pairs, records, clear; header)
- Test: `router/test/unit/guard.bats`, `router/test/unit/platform_merlin.bats`, `router/test/unit/platform_keenetic.bats`

**Interfaces:**
- Consumes: `guard_held`, `guard_held_touched`, `guard_held_reset`, `guard_held_add` (Task 3).
- Produces:
  - `platform_rule_fuse`: prints nothing; rc 0 on Merlin, rc 1 on KeeneticOS.
  - `GUARD_ANCHOR_PREF=1`; `guard_fuse_on`: rc 0 when `platform_rule_fuse` returns 0.
  - Records: `_guard_fuse_record_write <part> <lines>`, `_guard_fuse_record <part>` (prints the lines; nothing
    for a record it may not trust), `_guard_fuse_record_drop <part>`, in `$GUARD_STATE_DIR/fuse/`.
  - `_guard_fuse_clients`: prints `<from> <iif>` per protected client and LAN interface, sorted, unique: from
    each owner's guards - `guard_held <owner>.guards` when `guard_held_touched <owner>.guards`, else the
    record `<owner>.guards`.
  - `guard_fuse_sync`: makes pref 0 hold exactly one goto-then-prohibit pair per `_guard_fuse_clients` line,
    and none for any other client; holds `pairs` (each pair's two lines); rc 1 when a rule did not go in.
    Nothing where `guard_fuse_on` fails. A rule at pref 0 is the fuse's only in the shape
    `from <X> iif <Y> goto 1` or `from <X> iif <Y> prohibit` (no `to`, no `fwmark`); every other rule there is
    left alone.
  - `guard_fuse_clear [<owner>]`: with an owner (its stop), drops that owner's record parts
    (`<owner>.guards`, and `tunnel.slots` or `xray.rule`), resets `<owner>.guards`, and syncs the pairs of the
    clients the other owner still guards; with no pairs left, deletes the anchor and every record. Without an
    owner (a full stop): every pair, then the anchor, then every record. `guard_clear <owner>` calls
    `guard_fuse_clear <owner>` last.

A client's pair is fixed with this procedure; it never leaves a goto that no prohibit follows on a kernel
that keeps identical copies (4.1), and only for a moment on one that refuses them (EEXIST):

```
L = the client's fuse rules at pref 0, in listing order (G = its goto, P = its prohibit)
if L == G P: done
add G (an EEXIST failure is fine); add P (likewise)
L = re-list; delete, first to last, each rule of L that precedes its last G (a delete takes the oldest copy)
L = re-list; if L == G: add P
L == G P, or rc 1
```

A client no longer protected loses its G first, then its P (each copy).

- [ ] **Step 1: Write the failing tests** in guard.bats (VPD_PLATFORM=merlin; guard lines given through
  `guard_held_reset`/`guard_held_add`):
  - `guard_fuse_sync: one goto then one prohibit per client and LAN interface, after the local rule` - two
    clients: the listing's lines 2-5 are `0:	from 192.168.1.3 iif br0 goto 1`, `0:	from 192.168.1.3 iif br0
    prohibit`, then the same for the second client.
  - `guard_fuse_sync: a client both owners guard gets one pair`.
  - `guard_fuse_sync: a half pair is rebuilt goto first` - starting from `[P]`, `[P, G]` and `[G]`: the
    client ends with `[G, P]`; `/tmp/bats_test_ip_local_deleted` does not exist.
  - `guard_fuse_sync: a client no owner guards any more loses its pair, goto first` - the call log deletes its
    goto before its prohibit.
  - `guard_fuse_sync: a rule at pref 0 that is not the fuse's stays` - seed `0: from 192.168.1.50 lookup 300`;
    it is listed after the sync, and after `guard_fuse_clear`.
  - `guard_fuse_sync: the other owner's record supplies its clients` - Xray's guards only in the record
    `xray.guards`, Tunnel Director's held: both clients get pairs.
  - `guard_fuse_clear: stop xray keeps a pair Tunnel Director still guards; stop tunnel takes it and the anchor`
    - both owners guard 192.168.1.3, anchor `1: from all nop` seeded: after `guard_clear xray` the pair and the
    anchor stay; after `guard_clear tunnel` neither is listed and `$GUARD_STATE_DIR/fuse` holds no record.
  - `guard_fuse_sync: nothing on KeeneticOS` - `VPD_PLATFORM=keenetic`: no `ip rule` call at pref 0.
  And `platform_rule_fuse: on for Asuswrt-Merlin` (platform_merlin.bats), `platform_rule_fuse: off for
  KeeneticOS` (platform_keenetic.bats).
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the functions above.
- [ ] **Step 4: Run the whole suite**: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(guard): the fuse's pairs at pref 0, one per protected client, and their records"`

---

### Task 5: The fuse's anchor - commit, settle, check, status

**Files:**
- Modify: `router/opt/vpn-director/lib/guard.sh` (anchor functions; `guard_layout_check`; `guard_status`)
- Test: `router/test/unit/guard.bats`

**Interfaces:**
- Consumes: Task 3's ledger, Task 4's pairs and records.
- Produces, for Tasks 6 and 7 (each a no-op returning 0, or 1 for `guard_fuse_blown`, where `guard_fuse_on`
  fails):
  - `guard_fuse_blown`: rc 0 when the listing holds a fuse pair at pref 0 and no anchor; rc 1 otherwise, a
    listing that fails included.
  - `guard_fuse_commit` (full applies): rc 0 committed, or nothing to commit (no client: pairs, anchor and
    records go), or the fuse turned off; rc 2 when the layout is not whole - the caller applies again.
    Order: one listing; a rule at pref 1 that is not `from all nop` → the fuse is off: every pair and the
    anchor go, the record `off` holds the rule, an ERROR `The fuse is off: pref 1 holds a rule that is not
    its anchor: <rule>`, rc 0; otherwise the record `off` goes. Then every `guard_held` line (all parts but
    `pairs`) must be listed, else rc 2. Then `guard_fuse_sync` (rc 1 → rc 2). Then
    `ip rule add pref 1 nop` unless listed. Then one more listing: every held line, every pair and the anchor
    listed, else `ip rule del pref 1 nop` and rc 2. Then every part's record written from `guard_held`.
  - `guard_fuse_settle <owner>` (component applies): with the anchor listed, `guard_fuse_sync`, then each
    line of the parts this owner holds (`tunnel.slots`/`xray.rule`, `<owner>.guards`, `direct`) and of `pairs`
    must be listed: their records are written; a line missing pulls the anchor with a WARN. Without the anchor
    it writes nothing and adds no pair. rc 0.
  - `guard_fuse_check` (the minute check): rc 1 when an apply is needed - pairs listed and no anchor; or the
    anchor listed while a line of a record is not, in which case the anchor is deleted first. rc 0 otherwise:
    nothing on record, the record `off` present, or a listing that failed.
  - `guard_fuse_status [<owner>]`: `Fuse: on (<N> pairs)`, `Fuse: blown - the anchor at pref 1 is gone;
    protected clients are refused until the next full apply`, `Fuse: off - <reason>` (the platform, or the
    `off` record's rule), plus `Pref 0 holds a rule that is neither the local rule nor the fuse: <rule>` for
    each such rule; with an owner and no `GUARD_STATUS_BRIEF=1`, the pairs of that owner's clients.
    `guard_status <owner>` prints it after the guards.
  - `guard_layout_check` refuses, with an ERROR and rc 1, a `TUN_DIR_PREF_BASE` or an `XRAY_RULE_PREF` that
    is 1 or less: `... must be above 1, the fuse's anchor; rules not applied`.

- [ ] **Step 1: Write the failing tests** in guard.bats:
  - `guard_fuse_commit: the pairs, then the anchor, and every part recorded` - the call log adds the pairs
    before `ip rule add pref 1 nop`; each record file holds its part's lines.
  - `guard_fuse_commit: a held rule that is not listed leaves the anchor out, rc 2`.
  - `guard_fuse_commit: a rule gone after the anchor went in takes the anchor out again` - an `ip` wrapper
    function deletes a held rule right after `rule add pref 1 nop`: rc 2, the anchor not listed.
  - `guard_fuse_commit: a rule of another owner at pref 1 turns the fuse off` - no pair, no anchor, the ERROR,
    the record `off`; rc 0.
  - `guard_fuse_commit: no protected client - no pair, no anchor, no record`.
  - `guard_fuse_commit: a listing that fails adds and deletes nothing, rc 2`.
  - `guard_fuse_blown: pairs without the anchor` - and rc 1 with the anchor, without pairs, when the listing
    fails, and on KeeneticOS.
  - `guard_fuse_check: after ip rule flush it asks for an apply`.
  - `guard_fuse_check: the anchor there, a recorded rule gone - the anchor goes, rc 1` - delete the pair's
    goto with `ip rule del pref 0 from 192.168.1.3 iif br0 goto 1` (what the firmware's `ip rule del iif br0`
    does), then check.
  - `guard_fuse_check: a listing that fails pulls no anchor, rc 0`.
  - `guard_fuse_check: the off record asks for nothing`.
  - `guard_fuse_settle: with the anchor it rewrites its owner's parts and the pairs; without it nothing` -
    a listing that fails counts as no anchor: nothing written, no pair added; and `stop tunnel`-like: after
    `guard_fuse_clear tunnel`, `guard_fuse_check` returns 0 with Xray's records only.
  - `guard_fuse_status: on, blown, off, and a foreign rule at pref 0 named`.
  - `guard_layout_check: refuses a pref_base or a rule_pref of 1 or less`.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the functions; compare listings through one helper that normalizes each
  `<pref>: <selectors>` line with `_guard_norm` and drops a trailing `[unresolved]`.
- [ ] **Step 4: Run the whole suite**: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(guard): the fuse's anchor goes in only over a whole layout; check and status"`

---

### Task 6: The CLI applies, settles, commits and stops with the fuse

**Files:**
- Modify: `router/opt/vpn-director/vpn-director.sh` (`cmd_apply`, `cmd_update`, `cmd_stop`; new `_apply_all_routing`)
- Test: `router/test/integration/vpn_director.bats`

**Interfaces:**
- Consumes: `guard_fuse_blown`, `guard_fuse_commit`, `guard_fuse_settle`, `guard_fuse_check`, `guard_fuse_clear` (Tasks 4-5).
- Produces:
  - `_apply_all_routing`: up to 3 times `tproxy_apply`, `tunnel_apply`, `_prune_keeping "$(tunnel_uncarried)"`,
    `guard_fuse_commit` (plain calls - no `||` around the applies, as the comment in `cmd_apply` requires); rc 2
    from the commit logs `The ip rules changed under the apply; applying the routing again (attempt <n> of 3)`
    and loops; after the third, `The fuse's anchor did not go in after 3 attempts; protected clients are refused
    until an apply puts it in` (ERROR), `rm -f "$XRAY_TPROXY_READY" "$TUN_DIR_FAILOVER_READY"`, rc 0. The full
    branch of `cmd_apply` and `cmd_update` call it in place of their three calls.
  - In `cmd_apply`, ahead of the existing `guard_layout_moved` check: a component apply (`$other` set) that finds
    `guard_fuse_blown` runs in full: WARN `The firmware flushed the ip rules (the fuse's anchor at pref 1 is
    gone); this apply runs in full`, `COMPONENT=all`.
  - The `tunnel` branch calls `guard_fuse_settle tunnel` after `tunnel_apply`; the `xray|tproxy` branch calls
    `guard_fuse_settle xray` after `_prune_keeping`.
  - After `_apply_all_routing` in `cmd_apply`, when `VPD_FUSE_RECHECK` is a positive integer: `sleep` that many
    seconds, then `guard_fuse_check`; rc 1 → `_apply_all_routing` once more.
  - `cmd_stop` all: `fwsnap_remove; guard_fuse_clear; tproxy_stop; tunnel_stop`.

- [ ] **Step 1: Write the failing tests** in vpn_director.bats, in the style of `run_ensure_routes`: source the
  script with `--source-only`, `_load_modules`, then stub `tproxy_apply`, `tunnel_apply`, `_prune_keeping`,
  `_ensure_ipsets`, `_ipset_boot_wait`, `fwsnap_save`, `_routes_cron_sync` to note their calls:
  - `apply tunnel runs in full when pairs are listed and the anchor is gone` - seed a pair at pref 0: the WARN,
    and `tproxy_apply` called.
  - `apply tunnel with neither pairs nor anchor applies the tunnel alone and writes no pair`.
  - `a full apply repeats the routing while the commit finds the layout incomplete, three times at most` -
    `guard_fuse_commit` stubbed to return 2: `tunnel_apply` called 3 times, the ERROR, both ready markers gone,
    rc 0.
  - `a full apply commits once` - `guard_fuse_commit` called once after the prune.
  - `VPD_FUSE_RECHECK re-checks after the commit and applies again when the anchor went` - `sleep` stubbed;
    `guard_fuse_check` stubbed to return 1 once.
  - `update commits the fuse after its apply` - `cmd_update` runs `_apply_all_routing`.
  - `stop clears the fuse before tearing the modules down` - call order `guard_fuse_clear`, `tproxy_stop`,
    `tunnel_stop`.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the changes above.
- [ ] **Step 4: Run the whole suite**: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(cli): full applies commit the fuse, component applies settle it or run in full after a flush"`

---

### Task 7: The minute check sees the fuse and the firmware tunnels' routes

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (`TUN_DIR_ROUTES="$TUN_DIRECTOR_DIR/routes"` beside the other
  `TUN_DIR_*` paths)
- Modify: `router/opt/vpn-director/lib/tunnel.sh` (`_tunnel_routes_write`; called by both paths; `tunnel_stop`
  removes the file)
- Modify: `router/opt/vpn-director/lib/iftunnel.sh` (`vpd_routes_missing`)
- Modify: `router/opt/vpn-director/vpn-director.sh` (`cmd_ensure_routes`, `_routes_cron_sync`, new
  `_routes_cron_wanted`; the `xray|tproxy` branch of `cmd_apply` calls `_routes_cron_sync` too)
- Test: `router/test/unit/tunnel.bats`, `router/test/unit/iftunnel.bats`, `router/test/integration/vpn_director.bats`

**Interfaces:**
- Consumes: `guard_fuse_check` (Task 5).
- Produces:
  - `_tunnel_routes_write`: replaces `TUN_DIR_ROUTES` (through a file beside it and a rename) with
    `<iface> <table>` for each row of `TUN_DIR_TABLES` that is not main, not an interface tunnel (those are in
    `IFTUNNEL_STATE_FILE`) and that `_tunnel_table_allowed` lists, from `vpd_tunnel_iface` and
    `vpd_tunnel_table`; called at the end of the up-to-date path and after step 3 of a rebuild.
  - `vpd_routes_missing`: prints each interface of `IFTUNNEL_STATE_FILE` and `TUN_DIR_ROUTES` that is UP with no
    default in its table (the helpers `iftunnel_routes_missing` uses); rc 1 when none.
  - `cmd_ensure_routes`: after the stopped check, sources `lib/firewall.sh` and `lib/guard.sh` (no config);
    `guard_fuse_check` rc 1 logs `The fuse's anchor is gone (a firmware flush?); applying`, routes missing log
    `Tunnel back without its route: <ifaces>; applying Tunnel Director`; either runs
    `UNLESS_STOPPED=1 COMPONENT=tunnel cmd_apply` (which runs in full when the fuse is blown).
  - `_routes_cron_wanted`: rc 0 when `IFTUNNEL_STATE_FILE`, `TUN_DIR_ROUTES` or the record
    `$GUARD_STATE_DIR/fuse/pairs` is non-empty; `_routes_cron_sync` schedules on it.

- [ ] **Step 1: Write the failing tests**:
  - tunnel.bats `tunnel_apply: records the interface and table of every routed firmware tunnel` - wgc1 slot 0:
    `TUN_DIR_ROUTES` is `wgc1 2000`.
  - tunnel.bats `tunnel_apply: a Merlin tunnel in No mode is not in the routes record` - rgw 0 for ovpnc1 left
    in `TUN_DIR_TABLES`: no `tun11` line.
  - tunnel.bats `tunnel_stop: removes the routes record`.
  - iftunnel.bats `vpd_routes_missing: an interface of either record that is UP without its default` - `ip_links`
    up, no route in 2000: prints `wgc1`; with the route: rc 1.
  - vpn_director.bats `ensure-routes: a blown fuse applies` - pairs seeded, no anchor: the calls log
    `cmd_apply COMPONENT=tunnel UNLESS_STOPPED=1`.
  - vpn_director.bats `ensure-routes: a recorded rule gone under the anchor pulls the anchor and applies`.
  - vpn_director.bats `ensure-routes: a firmware tunnel UP without its default applies Tunnel Director`.
  - vpn_director.bats `ensure-routes: a quiet minute reads no config` - `VPD_CONFIG_FILE` pointing at a file
    that does not exist, nothing missing: rc 0, no output, no calls log.
  - vpn_director.bats `_routes_cron_sync: schedules the job for protected clients without interface tunnels` -
    the pairs record non-empty, no `IFTUNNEL_STATE_FILE`: `cru a vpn_director_routes` called.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the changes above.
- [ ] **Step 4: Run the whole suite**: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(cli): ensure-routes puts back the fuse after a flush and a firmware tunnel's route"`

---

### Task 8: Merlin's VPN client hooks

**Files:**
- Create: `router/opt/vpn-director/hooks/openvpn-event`, `router/opt/vpn-director/hooks/wgclient-start`
- Modify: `router/opt/vpn-director/hooks/wan-event`, `firewall-start`, `nat-start` (the apply's environment)
- Modify: `router/opt/vpn-director/lib/platform/merlin.sh` (`_MERLIN_HOOKS="firewall-start wan-event nat-start
  openvpn-event wgclient-start"`)
- Modify: `router/files.manifest` (`merlin` lines for the two new hooks)
- Test: `router/test/unit/hooks.bats`, `router/test/unit/platform_merlin.bats`

**Interfaces:**
- `openvpn-event`: the firmware runs it synchronously from OpenVPN's route-up script, with `dev` as `$1` and the
  event in `$script_type`. Only `script_type=route-up` with `$1` matching `tun1[1-5]` queues the apply; every other
  event, a server (`tun2*`) and a TAP device queue nothing. It returns at once.
- `wgclient-start <unit>`: always queues the apply.
- Both queue, detached as the other hooks do (descriptors closed, waiting for `VPD_HOOK_SHELL` a minute at most):
  `VPD_FUSE_RECHECK=3 exec "$VPD_SCRIPT" --unless-stopped --wait apply`. `wan-event`, `firewall-start` and
  `nat-start` keep `--wait apply` and gain `VPD_FUSE_RECHECK=3`.
- POSIX sh, `#!/bin/sh`, `umask 022` first, `PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin`, a `logger`
  line when `VPD_SCRIPT` is not executable - as the existing hooks.

- [ ] **Step 1: Write the failing tests** in hooks.bats (`setup_merlin_hook_env`; the fake script also writes
  `VPD_FUSE_RECHECK=<value>` to `$BATS_TEST_TMPDIR/env.log`, so that `apply.log` keeps the arguments alone and
  the existing assertions stand):
  - `openvpn-event: a client's route-up queues the apply, unless stopped` - `script_type=route-up`, args
    `tun12 1500 1553 10.8.0.6 10.8.0.5 init`: apply.log holds `--unless-stopped --wait apply`.
  - `openvpn-event: other events, servers and TAP devices queue nothing` - `route-pre-down` on `tun12`,
    `route-up` on `tun21` and on `tap11`.
  - `wgclient-start: queues the apply, unless stopped`.
  - `Merlin hooks: every queued apply carries VPD_FUSE_RECHECK=3` - all five hooks.
  - Extend `Merlin hooks: are POSIX sh and executable in the tree` and `Merlin hooks: return before the apply
    ends` to the five hooks.
  And in platform_merlin.bats: `platform_hooks_install: creates the missing hooks...` expects five lines and the
  five hooks; `platform_hooks_status` lists five.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement** the hooks, the `_MERLIN_HOOKS` list and the manifest lines.
- [ ] **Step 4: Run the whole suite**: all PASS (entrypoints.bats checks the new files on its own).
- [ ] **Step 5: Commit**: `git commit -am "feat(hooks): Merlin's openvpn-event and wgclient-start bring a VPN client's routes back"`

---

### Task 9: The self-update applies

**Files:**
- Modify: `server/internal/updater/update_script.sh.tmpl` (after step 5b, before step 6)
- Modify: `server/internal/updater/script_test.go`, `server/internal/updater/testdata/update_script.golden.sh`

**Interfaces:**
- The template, right after the hooks step:

```sh
log "Applying the routing"
if ! /opt/vpn-director/vpn-director.sh --unless-stopped --wait apply >> "$LOG_FILE" 2>&1; then
    log "WARN: the apply after the update failed; see the lines above"
fi
```

- [ ] **Step 1: Write the failing test** `TestGenerateScript_AppliesAfterTheHooks`: in the generated body,
  `if ! /opt/vpn-director/vpn-director.sh --unless-stopped --wait apply` appears after
  `if ! /opt/vpn-director/vpn-director.sh hooks` and before `if ! start_except "$NOTIFY_INIT"` (the calls, not
  the function definitions earlier in the script).
- [ ] **Step 2: Run it to see it fail**: `cd server && go test ./internal/updater -run TestGenerateScript_AppliesAfterTheHooks -count=1`.
- [ ] **Step 3: Implement** the lines, then regenerate the golden file:
  `cd server && UPDATE_GOLDEN=1 go test ./internal/updater -run TestGenerateScript_Golden -count=1`, and read
  its diff: only the four lines.
- [ ] **Step 4: Run** `make -C server test`: all PASS.
- [ ] **Step 5: Commit**: `git commit -am "feat(updater): the update ends with an apply, so the fuse and the new tables come at once"`

---

### Task 10: Docs

**Files:**
- Modify: `README.md`, `README.ru.md` - the kill switch on Asuswrt-Merlin through WAN events; the behaviour
  change: networks behind the WAN, guest networks, the router's VPN servers' clients and static routes go into
  the tunnel from a protected device unless in `exclude`; the new shared hooks; the minute check; the apply
  after an update.
- Modify: `CLAUDE.md` - the `ensure-routes` and `hooks` lines of "Commands"; the two new hooks in
  "Architecture"; "Key Concepts": the fuse, and `gateway` filling the tunnel's own table on Merlin.
- Modify: `.claude/rules/tunnel-director.md` - "Which tunnels the platform lists" (tables), "The kill switch"
  (the flush, the fuse, the anchor and its commit; "ip rules survive both" no longer on Merlin), "Stable slots"
  (2000 + idx on Merlin), "State Tracking" (the fuse's records, `TUN_DIR_ROUTES`), "Key Functions".
- Modify: `.claude/rules/packet-flow.md` - pref 0 and 1 in the ip rule diagram; "Left open" (the window inside
  the commit's checks; the fuse off on KeeneticOS); the state table.
- Modify: `.claude/rules/xray-tproxy.md` - "Fail-Safe": Xray's clients in the fuse, refused whole while the
  anchor is gone.
- Modify: `.claude/rules/shell-conventions.md` - pitfalls: Merlin flushes the ip rule list when a WAN comes up;
  never `ip rule del pref 0` without the selectors; a rule added without a pref lands at 0 once one of ours is there.
- Modify: `.claude/rules/testing.md` - the `ip` mock's goto, nop, flush, `[unresolved]`, local-rule marker and
  peer addresses; `unit/ip_mock.bats` in the tree.
- Modify: `.claude/rules/keenetic.md` - the fuse off, issue #77.

- [ ] **Step 1: Write** the changes, each in the voice and the structure of the file it changes.
- [ ] **Step 2: Check** that every name the docs give exists in the code (`grep` each function and file name).
- [ ] **Step 3: Commit**: `git commit -am "docs: the fuse, own tables on Merlin, the VPN client hooks and the minute check"`

---

## Before the pull request

The owner's rule: `git rm` `docs/superpowers/specs/2026-11-30-kill-switch-wan-events-design.md` and this plan,
and commit, so neither is in the pull request's diff; they stay in the branch's history. Then the check on the
router with the owner (the spec's "Verification on the router").
