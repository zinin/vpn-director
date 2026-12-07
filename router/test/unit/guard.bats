#!/usr/bin/env bats

load '../test_helper'

# Note: load_tunnel_module is provided by test_helper.bash
# It loads: common.sh, config.sh, guard.sh, ipset.sh, firewall.sh, tunnel.sh

# load_guard - common.sh, firewall.sh and guard.sh, without config.sh. config.sh makes the
# settings readonly, so a test that varies one sets it after this; guard.sh reads each when it is
# called, and has a default for each that is not set.
load_guard() {
    load_common
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/guard.sh"
}

# ============================================================================
# The layout: preferences and the direct mark
# ============================================================================

@test "guard_owner_prefs: the tunnel's two follow the direct rule, Xray's follow those" {
    load_tunnel_module
    assert_equal "$(guard_direct_pref)" 16894
    assert_equal "$(guard_owner_prefs tunnel)" "16895 16896"
    assert_equal "$(guard_owner_prefs xray)" "16897 16898"
    run guard_owner_prefs main
    assert_failure
    refute_output
}

@test "guard_direct_mark_hex: prints the mark as ip prints it" {
    load_guard
    assert_equal "$(guard_direct_mark_hex)" 0x200
    TUN_DIR_DIRECT_MARK=1024
    assert_equal "$(guard_direct_mark_hex)" 0x400
    TUN_DIR_DIRECT_MARK=0X0800
    assert_equal "$(guard_direct_mark_hex)" 0x800
}

@test "guard_layout_check: accepts the defaults" {
    load_tunnel_module
    run guard_layout_check
    assert_success
    refute_output
}

@test "guard_layout_check: refuses a direct mark inside Tunnel Director's field" {
    load_guard
    TUN_DIR_DIRECT_MARK=0x10000
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "direct_mark 0x10000"
    assert_output --partial "Tunnel Director's mark field"
}

@test "guard_layout_check: refuses a direct mark that is Xray's bit" {
    load_guard
    XRAY_FWMARK_MASK=0x100
    TUN_DIR_DIRECT_MARK=0x100
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "direct_mark 0x100"
    assert_output --partial "Xray's fwmark_mask"
}

@test "guard_layout_check: refuses a direct mark of more than one bit" {
    load_guard
    TUN_DIR_DIRECT_MARK=0x300
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "direct_mark '0x300' is not a single bit"
}

# Arithmetic on a value that is no number would end the caller with a bash error, not this ERROR;
# a leading zero would make bash read the rest as octal. 0 is no bit, and a mark has 32 bits.
@test "guard_layout_check: refuses a direct mark that is no bit of the fwmark" {
    load_guard
    local mark
    for mark in 0x2g0 0200 0 0x100000000; do
        TUN_DIR_DIRECT_MARK=$mark
        run guard_layout_check
        assert_failure
        assert_output --partial "direct_mark '$mark' is not a single bit"
    done
}

# The low byte is the firmware's (0x01 its VPN mark): a direct mark there would read as one of the
# firmware's marks. Without direct_mark the pick starts at 0x200, above that byte.
@test "guard_layout_check: refuses a direct mark in the firmware's mark byte" {
    load_guard
    local mark
    for mark in 0x1 0x80; do
        TUN_DIR_DIRECT_MARK=$mark
        run guard_layout_check
        assert_failure 1
        assert_output --partial "ERROR"
        assert_output --partial "advanced.tunnel_director.direct_mark $mark lies in the firmware's mark byte (0xff); rules not applied"
    done
}

# A configuration has no direct_mark unless the user set one - the template leaves it out - and one
# whose masks hold 0x200 would fail every apply on it. Without the key the mark is the lowest bit
# above 0x100 outside both masks, and a WARN names it. Xray's 0xff00 holds 0x200 to 0x8000, Tunnel
# Director's field 0x10000 to 0x800000; 0x300 holds 0x200 alone; a mark field at bits 8-15 holds it
# too.
@test "guard_layout_check: without direct_mark, a mask that holds 0x200 makes it the lowest bit outside both" {
    load_guard
    XRAY_FWMARK_MASK=0xff00
    assert_equal "$(guard_direct_mark_hex)" 0x1000000
    run guard_layout_check
    assert_success
    assert_output --partial "WARN"
    assert_output --partial "direct_mark is not set, and 0x200 is a bit of Xray's fwmark_mask (0xff00): the direct mark is 0x1000000"
    assert_output --partial 'set advanced.tunnel_director.direct_mark to "0x1000000" to pin it'

    XRAY_FWMARK_MASK=0x300
    assert_equal "$(guard_direct_mark_hex)" 0x400
    run guard_layout_check
    assert_success
    assert_output --partial "the direct mark is 0x400"

    unset XRAY_FWMARK_MASK
    TUN_DIR_MARK_MASK=0x0000ff00 TUN_DIR_MARK_SHIFT=8
    assert_equal "$(guard_direct_mark_hex)" 0x10000
    run guard_layout_check
    assert_success
    assert_output --partial "0x200 lies in Tunnel Director's mark field (mark_mask 0x0000ff00): the direct mark is 0x10000"
}

@test "guard_layout_check: without direct_mark and with 0x200 free, the mark is 0x200 and nothing is said" {
    load_guard
    XRAY_FWMARK_MASK=0x100
    assert_equal "$(guard_direct_mark_hex)" 0x200
    run guard_layout_check
    assert_success
    refute_output
}

# A value that is set is the user's: in a mask it is refused, never moved.
@test "guard_layout_check: a direct_mark that is set is refused in a mask, not moved" {
    load_guard
    TUN_DIR_DIRECT_MARK=0x200 XRAY_FWMARK_MASK=0x300
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "direct_mark 0x200 is a bit of Xray's fwmark_mask (0x300); rules not applied"
    refute_output --partial "WARN"
}

# Xray's 0xff00ff00 and Tunnel Director's field take every bit from 0x100 up. The direct rule has no
# mark to go in with either.
@test "guard_layout_check: without direct_mark and no bit left outside the masks, refuses" {
    load_guard
    XRAY_FWMARK_MASK=0xff00ff00
    run guard_direct_mark_hex
    assert_failure
    refute_output
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "direct_mark is not set, and every bit from 0x200 to 0x80000000 is taken by Tunnel Director's mark field (mark_mask 0x00ff0000) or Xray's fwmark_mask (0xff00ff00); rules not applied"
    run guard_direct_ensure
    assert_failure
    assert_output --partial "the direct rule did not go in (pref 16894): no bit outside the mark masks is left for the direct mark"
}

# A full apply checks the layout twice, tproxy_apply and tunnel_apply each in the CLI's shell: the
# WARN of a picked mark comes once. Counted on stderr: the log file common.sh names holds the
# earlier tests' lines too.
@test "guard_layout_check: the WARN of a picked mark comes once per run" {
    load_guard
    XRAY_FWMARK_MASK=0x300
    guard_layout_check 2>> "$BATS_TEST_TMPDIR/stderr"
    guard_layout_check 2>> "$BATS_TEST_TMPDIR/stderr"
    assert_equal "$(grep -c 'WARN.*the direct mark is 0x400' "$BATS_TEST_TMPDIR/stderr")" 1
}

# 32252: the block range still fits (32252 + 2 * 255 = 32762 is the direct rule), and the last
# Xray guard would sit on main's rule at 32766. One less, and it ends at 32765.
@test "guard_layout_check: refuses guards that would reach main's rule" {
    load_guard
    TUN_DIR_PREF_BASE=32252
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "32762-32766"
    assert_output --partial "main's rule (32766)"
    TUN_DIR_PREF_BASE=32251
    run guard_layout_check
    assert_success
}

# A packet TPROXY takes carries the direct bit beside Xray's: --tproxy-mark changes the bits of
# fwmark_mask alone. Xray's rule at the direct rule's preference or after it would never see such a
# packet: main would route it for forwarding instead of delivering it to Xray, and drop it.
@test "guard_layout_check: refuses an Xray rule_pref at or above the direct rule" {
    load_guard
    XRAY_RULE_PREF=16894
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "advanced.xray.rule_pref 16894 must be below 16894, the direct rule's preference"
    XRAY_RULE_PREF=200
    run guard_layout_check
    assert_success
    refute_output
}

# ip reads a preference written in hex or with a leading zero as another number - 0x4200 is 16896,
# past the direct rule - and a check of a decimal string alone let it through. Only a decimal
# without a leading zero is a rule_pref; an unset or empty one stays unchecked.
@test "guard_layout_check: refuses an Xray rule_pref that is no decimal preference" {
    load_guard
    local pref
    for pref in 0x4200 016000; do
        XRAY_RULE_PREF=$pref
        run guard_layout_check
        assert_failure 1
        assert_output --partial "ERROR"
        assert_output --partial "advanced.xray.rule_pref '$pref' is not a decimal preference (such as 200); rules not applied"
    done
    XRAY_RULE_PREF=200
    run guard_layout_check
    assert_success
    refute_output
    XRAY_RULE_PREF=""
    run guard_layout_check
    assert_success
    refute_output
}

# An apply of one component moves the direct rule and rebuilds its own chain alone: after a change
# of pref_base it would leave the other component's rules at the former base. Moved: the record
# names another preference than the configuration gives, while the chain named is in mangle.
@test "guard_layout_moved: a recorded preference that is not the current one, with the chain named in mangle" {
    load_guard
    use_stateful_iptables
    iptables -t mangle -N TUN_DIR
    run guard_layout_moved TUN_DIR
    assert_failure
    refute_output

    mkdir -p "$GUARD_STATE_DIR"
    echo 16894 > "$GUARD_STATE_DIR/direct"
    run guard_layout_moved TUN_DIR
    assert_failure
    refute_output

    TUN_DIR_PREF_BASE=15000
    run guard_layout_moved TUN_DIR
    assert_success
    refute_output

    run guard_layout_moved XRAY_TPROXY
    assert_failure
    refute_output

    iptables -t mangle -X TUN_DIR
    run guard_layout_moved TUN_DIR
    assert_failure
    refute_output
}

# A change of direct_mark - or of a mask that moves the bit picked without it - leaves the
# preference where it is: the direct rule in place carries the former mark, which the chain that an
# apply of the other component does not rebuild still sets. The mark in place is printed.
@test "guard_direct_mark_moved: the direct rule in place carries another mark, with the chain named in mangle" {
    load_guard
    use_stateful_iptables
    iptables -t mangle -N XRAY_TPROXY
    run guard_direct_mark_moved XRAY_TPROXY
    assert_failure
    refute_output

    ip rule add pref 16894 fwmark 0x200/0x200 lookup main
    run guard_direct_mark_moved XRAY_TPROXY
    assert_failure
    refute_output

    TUN_DIR_DIRECT_MARK=0x400
    run guard_direct_mark_moved XRAY_TPROXY
    assert_success
    assert_output "0x200"

    run guard_direct_mark_moved TUN_DIR
    assert_failure
    refute_output

    # With a record, the rule in place is looked for where it names: 16894, not 15510.
    mkdir -p "$GUARD_STATE_DIR"
    echo 16894 > "$GUARD_STATE_DIR/direct"
    TUN_DIR_PREF_BASE=15000
    run guard_direct_mark_moved XRAY_TPROXY
    assert_success
    assert_output "0x200"
}

# ============================================================================
# guard_direct_ensure / guard_direct_release
# ============================================================================

@test "guard_direct_ensure: puts the direct rule after the block range, once" {
    load_tunnel_module
    guard_direct_ensure; guard_direct_ensure
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(grep -c '^16894:' <<< "$output")" 1
}

# The rule of an earlier direct_mark would route a mark nothing sets any more for good.
@test "guard_direct_ensure: removes an earlier direct_mark's rule at its preference and keeps its own" {
    load_tunnel_module
    guard_direct_ensure
    ip rule add pref 16894 fwmark 0x400/0x400 lookup main
    : > /tmp/bats_ip_calls.log
    run guard_direct_ensure
    assert_success
    run grep -E '^ip rule (add|del)' /tmp/bats_ip_calls.log
    assert_output 'ip rule del pref 16894 from all fwmark 0x400/0x400 lookup main'
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(grep -c '^16894:' <<< "$output")" 1
}

# No guard belongs at the direct rule's preference: one there is a former layout's - a pref_base
# raised by one puts the direct rule on Tunnel Director's former guards - and, in ahead of the rule
# at that preference, it would take what the chains mark direct.
@test "guard_direct_ensure: its own rule goes in before the others at its preference go" {
    load_tunnel_module
    ip rule add pref 16894 fwmark 0x400/0x400 lookup main
    ip rule add pref 16894 from 192.168.1.5 iif br0 lookup wgc1
    : > /tmp/bats_ip_calls.log
    run guard_direct_ensure
    assert_success
    run grep -E '^ip rule (add|del)' /tmp/bats_ip_calls.log
    assert_line --index 0 'ip rule add pref 16894 fwmark 0x200/0x200 lookup main'
    assert_line --index 1 'ip rule del pref 16894 from all fwmark 0x400/0x400 lookup main'
    assert_line --index 2 'ip rule del pref 16894 from 192.168.1.5 iif br0 lookup wgc1'
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(grep -c '^16894:' <<< "$output")" 1
}

# While its own rule is not in, the rule of an earlier direct_mark is all that sends to main what
# a chain built under that mark lets go direct.
@test "guard_direct_ensure: a refused rule is an ERROR and rc 1, and the others stay" {
    load_tunnel_module
    ip rule add pref 16894 fwmark 0x400/0x400 lookup main
    ip() {
        [[ ${1:-} == rule && ${2:-} == add ]] && return 2
        command ip "$@"
    }
    run guard_direct_ensure
    assert_failure
    grep -q 'ERROR.*direct rule.*pref 16894' "$LOG_FILE"
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x400/0x400 lookup main'
}

# Each of the conditions alone keeps the rule: either chain could mark a packet direct, and a guard
# at any of the four preferences would take such a packet if the rule went.
@test "guard_direct_release: keeps the direct rule while a chain or a guard is there" {
    load_tunnel_module
    use_stateful_iptables
    guard_direct_ensure

    iptables -t mangle -N TUN_DIR
    guard_direct_release
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    iptables -t mangle -X TUN_DIR

    iptables -t mangle -N XRAY_TPROXY
    guard_direct_release
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    iptables -t mangle -X XRAY_TPROXY

    local pref
    for pref in 16895 16896 16897 16898; do
        ip rule add pref "$pref" from 192.168.1.5 iif br0 prohibit
        guard_direct_release
        run ip rule show
        assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
        ip rule del pref "$pref" from 192.168.1.5 iif br0 prohibit
    done

    guard_direct_release
    run ip rule show
    refute_line --partial '16894:'
}

@test "guard_direct_release: removes its rule at its preference, and an earlier direct_mark's" {
    load_tunnel_module
    use_stateful_iptables
    guard_direct_ensure
    ip rule add pref 16894 fwmark 0x400/0x400 lookup main
    ip rule add pref 16639 fwmark 0x10000/0xff0000 prohibit
    run guard_direct_release
    assert_success
    run ip rule show
    refute_line --partial '16894:'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

# ============================================================================
# guard_sync
# ============================================================================

@test "guard_sync: installs the lines in order at the owner's first preference" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 to 192.168.100.0/24 iif br0 lookup main\nfrom 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    run ip rule show
    assert_line --index 1 $'16895:\tfrom 192.168.1.5 to 192.168.100.0/24 iif br0 lookup main'
    assert_line --index 2 $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line --index 3 $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    refute_line --partial '16896:'
}

@test "guard_sync: an unchanged list adds and deletes nothing" {
    load_tunnel_module
    local list=$'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    guard_sync tunnel "$list"
    : > /tmp/bats_ip_calls.log
    run guard_sync tunnel "$list"
    assert_success
    refute grep -qE '^ip rule (add|del)' /tmp/bats_ip_calls.log
}

@test "guard_sync: a changed list goes in at the other preference before the old one goes" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    run guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.5 iif br0 prohibit'
    assert_success
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule add pref 16896 from 192.168.1.5 iif br0 lookup wgc2'
    assert_line --index 1 'ip rule add pref 16896 from 192.168.1.5 iif br0 prohibit'
    assert_line --index 2 'ip rule del pref 16895 from 192.168.1.5 iif br0 lookup wgc1'
    assert_line --index 3 'ip rule del pref 16895 from 192.168.1.5 iif br0 prohibit'
    run ip rule show
    assert_line --index 1 $'16896:\tfrom 192.168.1.5 iif br0 lookup wgc2'
    assert_line --index 2 $'16896:\tfrom 192.168.1.5 iif br0 prohibit'
    refute_line --partial '16895:'
}

# 192.168.1.5 moves, so the new list goes in at the other preference, and 192.168.1.6's lines are
# refused there.
@test "guard_sync: a refused rule keeps the old list and returns 1" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    ip() {
        [[ ${1:-} == rule && ${2:-} == add && " $* " == *" 192.168.1.6 "* ]] && return 2
        command ip "$@"
    }
    run guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.5 iif br0 prohibit\nfrom 192.168.1.6 iif br0 lookup wgc1\nfrom 192.168.1.6 iif br0 prohibit'
    assert_failure
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line $'16896:\tfrom 192.168.1.5 iif br0 lookup wgc2'
    grep -q 'ERROR.*from 192.168.1.6 iif br0 lookup wgc1' "$LOG_FILE"
    grep -q 'ERROR.*from 192.168.1.6 iif br0 prohibit' "$LOG_FILE"
}

# The list that guards sits at the second preference after every second change. A sync that does
# not get a client's new guard in leaves that client its old one - and so does the next sync of
# the same list, which must not clear the old list to start over.
@test "guard_sync: a client whose new guard is refused keeps its old one, sync after sync" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.6 iif br0 lookup wgc1'
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.6 iif br0 lookup wgc1'
    run ip rule show
    assert_line $'16896:\tfrom 192.168.1.5 iif br0 lookup wgc2'
    refute_line --partial '16895:'
    ip() {
        [[ ${1:-} == rule && ${2:-} == add && " $* " == *" ovpnc1 "* ]] && return 2
        command ip "$@"
    }
    local list=$'from 192.168.1.5 iif br0 lookup ovpnc1\nfrom 192.168.1.6 iif br0 lookup wgc1'
    run guard_sync tunnel "$list"
    assert_failure
    run ip rule show
    assert_line $'16896:\tfrom 192.168.1.5 iif br0 lookup wgc2'
    run guard_sync tunnel "$list"
    assert_failure
    run ip rule show
    assert_line $'16896:\tfrom 192.168.1.5 iif br0 lookup wgc2'
    assert_line $'16896:\tfrom 192.168.1.6 iif br0 lookup wgc1'
}

@test "guard_sync: a list that only grows gets the new lines appended where it is" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    : > /tmp/bats_ip_calls.log
    run guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit\nfrom 192.168.1.6 iif br0 lookup wgc2\nfrom 192.168.1.6 iif br0 prohibit'
    assert_success
    run grep -E '^ip rule (add|del)' /tmp/bats_ip_calls.log
    assert_output $'ip rule add pref 16895 from 192.168.1.6 iif br0 lookup wgc2\nip rule add pref 16895 from 192.168.1.6 iif br0 prohibit'
    run ip rule show
    assert_line --index 1 $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line --index 2 $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line --index 3 $'16895:\tfrom 192.168.1.6 iif br0 lookup wgc2'
    assert_line --index 4 $'16895:\tfrom 192.168.1.6 iif br0 prohibit'
    refute_line --partial '16896:'
}

# Neither preference holds a part of the new list in its order: the one holding fewer rules is
# rewritten, and the longer list - the one that guarded so far - goes only once the new one is in.
@test "guard_sync: with no part of the list in place, rewrites the preference holding fewer rules" {
    load_tunnel_module
    ip rule add pref 16895 from 192.168.1.5 iif br0 lookup wgc1
    ip rule add pref 16895 from 192.168.1.6 iif br0 lookup wgc1
    ip rule add pref 16896 from 192.168.1.7 iif br0 lookup wgc1
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    run guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.6 iif br0 lookup wgc2'
    assert_success
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule del pref 16896 from 192.168.1.7 iif br0 lookup wgc1'
    assert_line --index 1 'ip rule add pref 16896 from 192.168.1.5 iif br0 lookup wgc2'
    assert_line --index 2 'ip rule add pref 16896 from 192.168.1.6 iif br0 lookup wgc2'
    assert_line --index 3 'ip rule del pref 16895 from 192.168.1.5 iif br0 lookup wgc1'
    assert_line --index 4 'ip rule del pref 16895 from 192.168.1.6 iif br0 lookup wgc1'
    run ip rule show
    refute_line --partial '16895:'
}

@test "guard_sync: an empty list clears both preferences" {
    load_tunnel_module
    ip rule add pref 16895 from 192.168.1.5 iif br0 prohibit
    ip rule add pref 16896 from 192.168.1.6 iif br0 prohibit
    run guard_sync tunnel ""
    assert_success
    run ip rule show
    refute_line --partial '16895:'
    refute_line --partial '16896:'
}

# last_add_before_first_del <log> - does every "rule add" of an order log come before its first
# "rule del"? A del before the last add is a moment in which a client can be without a guard.
last_add_before_first_del() {
    local last_add first_del
    last_add=$(grep -n '^ip rule add ' "$1" | tail -1 | cut -d: -f1)
    first_del=$(grep -n '^ip rule del ' "$1" | head -1 | cut -d: -f1)
    [[ -n $last_add && -n $first_del ]] && (( last_add < first_del ))
}

# An apply killed between its adds and the old list's deletes: the old list A whole at 16895, the
# first line of the new list B at 16896.
@test "guard_sync: finishes a list an interrupted sync left half-written" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    ip rule add pref 16896 from 192.168.1.6 iif br0 lookup wgc2
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    run guard_sync tunnel $'from 192.168.1.6 iif br0 lookup wgc2\nfrom 192.168.1.6 iif br0 prohibit'
    assert_success
    last_add_before_first_del "$BATS_TEST_TMPDIR/order.log"
    run ip rule show
    assert_line --index 1 $'16896:\tfrom 192.168.1.6 iif br0 lookup wgc2'
    assert_line --index 2 $'16896:\tfrom 192.168.1.6 iif br0 prohibit'
    refute_line --partial '16895:'
}

# The mirror: the list that guarded so far whole at 16896, where it sits after every second change,
# the first line of the new one at 16895.
@test "guard_sync: finishes a list half-written at the first preference, the old one at the second" {
    load_tunnel_module
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.6 iif br0 lookup wgc1'
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.6 iif br0 lookup wgc1'
    ip rule add pref 16895 from 192.168.1.5 iif br0 lookup ovpnc1
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    run guard_sync tunnel $'from 192.168.1.5 iif br0 lookup ovpnc1\nfrom 192.168.1.6 iif br0 lookup ovpnc1'
    assert_success
    last_add_before_first_del "$BATS_TEST_TMPDIR/order.log"
    run ip rule show
    assert_line --index 1 $'16895:\tfrom 192.168.1.5 iif br0 lookup ovpnc1'
    assert_line --index 2 $'16895:\tfrom 192.168.1.6 iif br0 lookup ovpnc1'
    refute_line --partial '16896:'
}

# iproute2 prints a host without its /32: compared as written, the list would never match what is
# listed, and every apply would rewrite it.
@test "guard_sync: a client spelled x/32 is not rewritten on every apply" {
    load_tunnel_module
    guard_sync tunnel 'from 192.168.1.5/32 iif br0 prohibit'
    : > /tmp/bats_ip_calls.log
    run guard_sync tunnel 'from 192.168.1.5/32 iif br0 prohibit'
    assert_success
    refute grep -q '^ip rule add' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# The same for a table: the kernel prints it by its rt_tables name (111 is wgc1 in the fixture).
@test "guard_sync: a table given by its number is not rewritten on every apply" {
    load_tunnel_module
    guard_sync tunnel 'from 192.168.1.5 iif br0 lookup 111'
    : > /tmp/bats_ip_calls.log
    run guard_sync tunnel 'from 192.168.1.5 iif br0 lookup 111'
    assert_success
    refute grep -q '^ip rule add' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
}

# An Xray exclusion can repeat a private range, or name a host twice as x and x/32. The kernel
# refuses the second copy (an older one keeps a duplicate), which would fail the sync on every
# apply.
@test "guard_sync: a line given twice goes in once, where it came first" {
    load_tunnel_module
    run guard_sync xray $'from 192.168.1.100 to 10.0.0.0/8 iif br0 lookup main\nfrom 192.168.1.100 to 5.6.7.8 iif br0 lookup main\nfrom 192.168.1.100 to 10.0.0.0/8 iif br0 lookup main\nfrom 192.168.1.100 to 5.6.7.8/32 iif br0 lookup main\nfrom 192.168.1.100 iif br0 prohibit'
    assert_success
    run ip rule show
    assert_line --index 1 $'16897:\tfrom 192.168.1.100 to 10.0.0.0/8 iif br0 lookup main'
    assert_line --index 2 $'16897:\tfrom 192.168.1.100 to 5.6.7.8 iif br0 lookup main'
    assert_line --index 3 $'16897:\tfrom 192.168.1.100 iif br0 prohibit'
    assert_equal "${#lines[@]}" 4
}

# The kernel keeps no selector of length 0: "to x/0" reads back as no "to" at all, "from x/0" as
# "from all". Compared as written, such a line would never match what is listed.
@test "guard_sync: a /0 exclusion or client is not rewritten on every apply" {
    load_guard
    guard_sync tunnel 'from 192.168.1.5 to 0.0.0.0/0 iif br0 lookup main'
    : > /tmp/bats_ip_calls.log
    run guard_sync tunnel 'from 192.168.1.5 to 0.0.0.0/0 iif br0 lookup main'
    assert_success
    refute grep -q '^ip rule add' /tmp/bats_ip_calls.log
    guard_sync xray 'from 10.0.0.0/0 iif br0 prohibit'
    : > /tmp/bats_ip_calls.log
    run guard_sync xray 'from 10.0.0.0/0 iif br0 prohibit'
    assert_success
    refute grep -q '^ip rule add' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup main'
    assert_line $'16897:\tfrom all iif br0 prohibit'
}

# A line refused on every apply keeps the list that guarded before at the other preference. A
# client gone from the list since has nothing left to protect it, and its old guards would go on
# routing it in normal operation: they go, while those of the clients still listed stay.
@test "guard_sync: a refusal drops the old guards of a client the list no longer names" {
    load_guard
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit\nfrom 192.168.1.6 iif br0 lookup wgc1\nfrom 192.168.1.6 iif br0 prohibit'
    ip() {
        [[ ${1:-} == rule && ${2:-} == add && " $* " == *" wgc2 "* ]] && return 2
        command ip "$@"
    }
    run guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.5 iif br0 prohibit'
    assert_failure
    grep -q 'ERROR.*from 192.168.1.5 iif br0 lookup wgc2' "$LOG_FILE"
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line $'16896:\tfrom 192.168.1.5 iif br0 prohibit'
    refute_line --partial '192.168.1.6'
}

# ============================================================================
# guard_clear / guard_list
# ============================================================================

@test "guard_clear: removes the owner's rules and no other" {
    load_tunnel_module
    guard_direct_ensure
    ip rule add pref 16639 fwmark 0x10000/0xff0000 prohibit
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    ip rule add pref 16896 from 192.168.1.6 iif br0 prohibit
    guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
    run guard_clear tunnel
    assert_success
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    assert_line $'16897:\tfrom 192.168.1.100 iif br0 prohibit'
    refute_line --partial '16895:'
    refute_line --partial '16896:'
}

@test "guard_list: prints the owner's rules as ip rule show lists them" {
    load_tunnel_module
    guard_direct_ensure
    guard_sync tunnel $'from 192.168.1.5 to 192.168.100.0/24 iif br0 lookup main\nfrom 192.168.1.5 iif br0 lookup wgc1'
    guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
    run guard_list tunnel
    assert_success
    assert_output $'16895:\tfrom 192.168.1.5 to 192.168.100.0/24 iif br0 lookup main\n16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    run guard_list xray
    assert_success
    assert_output $'16897:\tfrom 192.168.1.100 iif br0 prohibit'
}

# The guards section of a status: the direct rule, then the owner's guards as guard_list prints
# them; in the brief form the full status takes, one line per preference that holds guards with
# their number, and the status that lists them. "No guards found." with neither.
@test "guard_status: the direct rule and the guards, listed or counted per preference" {
    load_tunnel_module
    run guard_status tunnel
    assert_success
    assert_output $'No guards found.\nFuse: on (0 pairs)'

    guard_direct_ensure
    run guard_status xray
    assert_success
    assert_output $'16894:\tfrom all fwmark 0x200/0x200 lookup main\nFuse: on (0 pairs)'

    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit\nfrom 192.168.1.6 iif br0 prohibit'
    ip rule add pref 16896 from 192.168.1.7 iif br0 prohibit
    run guard_status tunnel
    assert_success
    assert_output "$(cat <<'LIST'
16894:	from all fwmark 0x200/0x200 lookup main
16895:	from 192.168.1.5 iif br0 lookup wgc1
16895:	from 192.168.1.5 iif br0 prohibit
16895:	from 192.168.1.6 iif br0 prohibit
16896:	from 192.168.1.7 iif br0 prohibit
Fuse: on (0 pairs)
LIST
)"

    export GUARD_STATUS_BRIEF=1
    run guard_status tunnel
    assert_success
    assert_output "$(cat <<'LIST'
16894:	from all fwmark 0x200/0x200 lookup main
Pref 16895: 3 guards
Pref 16896: 1 guard
"vpn-director.sh status tunnel" lists them
Fuse: on (0 pairs)
LIST
)"
}

# Nothing from main's rule on is this layer's, in a status either: a pref_base that puts the direct
# rule on 32766 shows none there.
@test "guard_status: shows nothing from 32766 on" {
    load_guard
    printf '%s\n' $'32766:\tfrom all fwmark 0x200/0x200 lookup main' $'32767:\tfrom 192.168.1.5 iif br0 prohibit' \
        >> "${BATS_IP_RULES_FILE:-/tmp/bats_test_ip_rules}"
    TUN_DIR_PREF_BASE=32256
    run guard_status tunnel
    assert_success
    assert_output $'No guards found.\nFuse: on (0 pairs)'
}

# ============================================================================
# Preferences that move with pref_base: the record
# ============================================================================

# log_rule_changes - for the rest of the test, every "ip rule add" and "ip rule del" is appended
# to $BATS_TEST_TMPDIR/order.log before it runs.
log_rule_changes() {
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
}

# After a raise of pref_base the former direct rule sits ahead of Tunnel Director's whole new
# lookup range, and sends what carries a slot mark and the direct bit to main instead of into its
# tunnel. 20000 puts the direct rule at 20510.
@test "guard_direct_ensure: a pref_base change moves the direct rule, the former one going once the new one is in" {
    load_guard
    guard_direct_ensure
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894
    TUN_DIR_PREF_BASE=20000
    log_rule_changes
    run guard_direct_ensure
    assert_success
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_output $'ip rule add pref 20510 fwmark 0x200/0x200 lookup main\nip rule del pref 16894 from all fwmark 0x200/0x200 lookup main'
    run ip rule show
    refute_line --partial '16894:'
    assert_line $'20510:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 20510
}

# The former guards would sit ahead of the new lookup range too, and route every packet of their
# clients whatever its mark. Tunnel Director's guards move to 20511 and 20512.
@test "guard_sync: a pref_base change moves an owner's guards, make before break" {
    load_guard
    local list=$'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    guard_sync tunnel "$list"
    assert_equal "$(cat "$GUARD_STATE_DIR/tunnel")" "16895 16896"
    TUN_DIR_PREF_BASE=20000
    log_rule_changes
    run guard_sync tunnel "$list"
    assert_success
    last_add_before_first_del "$BATS_TEST_TMPDIR/order.log"
    assert_equal "$(grep -c '^ip rule del pref 16895 ' "$BATS_TEST_TMPDIR/order.log")" 2
    run ip rule show
    assert_line $'20511:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line $'20511:\tfrom 192.168.1.5 iif br0 prohibit'
    refute_line --regexp '^1689[56]:'
    assert_equal "$(cat "$GUARD_STATE_DIR/tunnel")" "20511 20512"
}

# Until the list is whole at the new preferences, the former ones are all that guard its clients.
@test "guard_sync: a refused guard at the new preferences keeps the former ones and the record" {
    load_guard
    local list=$'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    guard_sync tunnel "$list"
    TUN_DIR_PREF_BASE=20000
    ip() {
        [[ ${1:-} == rule && ${2:-} == add && " $* " == *" prohibit "* ]] && return 2
        command ip "$@"
    }
    run guard_sync tunnel "$list"
    assert_failure
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line $'20511:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_equal "$(cat "$GUARD_STATE_DIR/tunnel")" "16895 16896"
}

# A stop after a change of pref_base, with no apply in between: the rules at the preferences the
# records name go as well as those at the current ones, and so do the records.
@test "guard_clear and guard_direct_release take the recorded preferences too" {
    load_guard
    use_stateful_iptables
    guard_direct_ensure
    guard_sync tunnel 'from 192.168.1.5 iif br0 prohibit'
    guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
    TUN_DIR_PREF_BASE=20000
    ip rule add pref 20510 fwmark 0x200/0x200 lookup main
    ip rule add pref 20511 from 192.168.1.6 iif br0 prohibit
    ip rule add pref 20514 from 192.168.1.101 iif br0 prohibit
    run guard_clear tunnel
    assert_success
    run guard_clear xray
    assert_success
    run guard_direct_release
    assert_success
    run ip rule show
    refute_line --regexp '^(1689[4-8]|2051[0-4]):'
    [ ! -e "$GUARD_STATE_DIR/direct" ]
    [ ! -e "$GUARD_STATE_DIR/tunnel" ]
    [ ! -e "$GUARD_STATE_DIR/xray" ]
}

# Until a sync or a clear takes them, the guards at the preferences a record names are guards like
# any other: they would take what the chains mark direct, were the direct rule gone.
@test "guard_direct_release: a guard at a preference a record names keeps the direct rule" {
    load_guard
    use_stateful_iptables
    guard_direct_ensure
    guard_sync tunnel 'from 192.168.1.5 iif br0 prohibit'
    TUN_DIR_PREF_BASE=20000
    run guard_direct_release
    assert_success
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894
}

# Nothing else says where the rules were: without a record, no rule at another preference goes.
@test "no record: nothing is deleted at another preference" {
    load_guard
    use_stateful_iptables
    guard_direct_ensure
    guard_sync tunnel 'from 192.168.1.5 iif br0 prohibit'
    guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
    rm -rf "$GUARD_STATE_DIR"
    TUN_DIR_PREF_BASE=20000
    : > /tmp/bats_ip_calls.log
    run guard_direct_ensure
    assert_success
    run guard_sync tunnel 'from 192.168.1.5 iif br0 prohibit'
    assert_success
    run guard_clear tunnel
    assert_success
    run guard_clear xray
    assert_success
    run guard_direct_release
    assert_success
    run grep -E '^ip rule del pref 1689[4-8] ' /tmp/bats_ip_calls.log
    refute_output
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line $'16897:\tfrom 192.168.1.100 iif br0 prohibit'
}

# A pref_base change of less than five puts former preferences of one kind on current ones of
# another. Moved by one: the direct rule onto Tunnel Director's first former preference, Tunnel
# Director's guards onto their second and Xray's first, Xray's onto their second and the one after.
@test "a pref_base moved by one ends with each kind on its new preferences alone" {
    load_guard
    local tlist=$'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    local xlist=$'from 192.168.1.100 to 10.0.0.0/8 iif br0 lookup main\nfrom 192.168.1.100 iif br0 prohibit'
    guard_direct_ensure
    guard_sync tunnel "$tlist"
    guard_sync xray "$xlist"
    TUN_DIR_PREF_BASE=16385
    run guard_direct_ensure
    assert_success
    run guard_sync xray "$xlist"
    assert_success
    run guard_sync tunnel "$tlist"
    assert_success
    run ip rule show
    assert_line $'16895:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(grep -c '^16895:' <<< "$output")" 1
    assert_equal "$(grep -cE '^1689[4-9]:' <<< "$output")" 5
    run guard_list tunnel
    assert_output $'16896:\tfrom 192.168.1.5 iif br0 lookup wgc1\n16896:\tfrom 192.168.1.5 iif br0 prohibit'
    run guard_list xray
    assert_output $'16898:\tfrom 192.168.1.100 to 10.0.0.0/8 iif br0 lookup main\n16898:\tfrom 192.168.1.100 iif br0 prohibit'
}

# The same move, with Tunnel Director's list changed after it: the change goes in at 16897, Xray's
# first former preference, which Xray's record still names - nothing of Xray's has gone in since.
# "stop xray" must not take Tunnel Director's guards with its own.
@test "guard_clear of one owner leaves a preference another kind holds now" {
    load_guard
    guard_direct_ensure
    guard_sync tunnel 'from 192.168.1.5 iif br0 lookup wgc1'
    guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
    TUN_DIR_PREF_BASE=16385
    guard_direct_ensure
    guard_sync tunnel 'from 192.168.1.5 iif br0 lookup wgc1'
    guard_sync tunnel 'from 192.168.1.5 iif br0 lookup wgc2'
    run guard_list tunnel
    assert_output $'16897:\tfrom 192.168.1.5 iif br0 lookup wgc2'
    assert_equal "$(cat "$GUARD_STATE_DIR/xray")" "16897 16898"
    run guard_clear xray
    assert_success
    run ip rule show
    assert_line $'16895:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16897:\tfrom 192.168.1.5 iif br0 lookup wgc2'
}

# A raise by one to four puts the direct rule's preference on a former guard preference: one of
# Tunnel Director's by one or two, one of Xray's by three or four - here each holds a guard, a list
# or what an interrupted sync left. No live guard belongs at the direct rule's preference, so a stop
# with no apply since takes what their former owner left there, as a sync would.
@test "a stop after pref_base raised by one to four leaves no guard at the new direct preference" {
    load_guard
    use_stateful_iptables
    local k direct
    for k in 1 2 3 4; do
        TUN_DIR_PREF_BASE=16384
        guard_direct_ensure
        guard_sync tunnel 'from 192.168.1.5 iif br0 lookup wgc1'
        guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
        ip rule add pref 16896 from 192.168.1.6 iif br0 lookup wgc1
        ip rule add pref 16898 from 192.168.1.101 iif br0 prohibit
        TUN_DIR_PREF_BASE=$((16384 + k))
        direct=$(guard_direct_pref)
        run guard_clear xray
        assert_success
        run guard_clear tunnel
        assert_success
        run guard_direct_release
        assert_success
        run ip rule show
        refute_line --partial "$direct:"
        refute_line --partial 'iif br0'
        refute_line --partial 'fwmark 0x200/0x200'
        [ ! -e "$GUARD_STATE_DIR/direct" ]
        [ ! -e "$GUARD_STATE_DIR/tunnel" ]
        [ ! -e "$GUARD_STATE_DIR/xray" ]
    done
}

# Lowered by one to four, the direct rule's former preference is a guard preference now. No live
# direct rule belongs there, so the release takes it, and nothing is left for good once the records
# are gone.
@test "a stop after pref_base lowered by one to four leaves no direct rule at a guard preference" {
    load_guard
    use_stateful_iptables
    local k
    for k in 1 2 3 4; do
        TUN_DIR_PREF_BASE=16384
        guard_direct_ensure
        guard_sync tunnel 'from 192.168.1.5 iif br0 lookup wgc1'
        guard_sync xray 'from 192.168.1.100 iif br0 prohibit'
        TUN_DIR_PREF_BASE=$((16384 - k))
        run guard_clear xray
        assert_success
        run guard_clear tunnel
        assert_success
        run guard_direct_release
        assert_success
        run ip rule show
        refute_line --partial 'fwmark 0x200/0x200'
        refute_line --partial 'iif br0'
        [ ! -e "$GUARD_STATE_DIR/direct" ]
        [ ! -e "$GUARD_STATE_DIR/tunnel" ]
        [ ! -e "$GUARD_STATE_DIR/xray" ]
    done
}

# The cost of a record that cannot be written is the release of a later change of pref_base.
@test "a record that cannot be written is a WARN" {
    load_guard
    : > "$BATS_TEST_TMPDIR/file"
    export GUARD_STATE_DIR="$BATS_TEST_TMPDIR/file/guards"
    run guard_direct_ensure
    assert_success
    run guard_sync tunnel 'from 192.168.1.5 iif br0 prohibit'
    assert_success
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    grep -q "WARN.*cannot record preferences 16894 in $GUARD_STATE_DIR/direct" "$LOG_FILE"
    grep -q "WARN.*cannot record preferences 16895 16896 in $GUARD_STATE_DIR/tunnel" "$LOG_FILE"
}

# A record decides at which preferences root deletes rules of the guard shapes. One planted as a
# symlink - to a file that names the preference of a rule someone else wants gone - is no record:
# the rule there stays, and the record goes in anew, a file of its own, the symlink's target as it
# was.
@test "_guard_record: a record that is a symlink is no record" {
    load_guard
    mkdir -p "$GUARD_STATE_DIR"
    printf '20510\n' > "$BATS_TEST_TMPDIR/planted"
    ln -s "$BATS_TEST_TMPDIR/planted" "$GUARD_STATE_DIR/direct"
    run _guard_record direct
    assert_success
    refute_output

    ip rule add pref 20510 fwmark 0x200/0x200 lookup main
    run guard_direct_ensure
    assert_success
    run ip rule show
    assert_line $'20510:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    [ ! -L "$GUARD_STATE_DIR/direct" ]
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894
    assert_equal "$(cat "$BATS_TEST_TMPDIR/planted")" 20510
}

# A GUARD_STATE_DIR that is a symlink is refused: nothing is written behind it, and the WARN of a
# record that cannot be written says so.
@test "_guard_record_set: a GUARD_STATE_DIR that is a symlink records nothing" {
    load_guard
    mkdir "$BATS_TEST_TMPDIR/elsewhere"
    ln -s "$BATS_TEST_TMPDIR/elsewhere" "$GUARD_STATE_DIR"
    run _guard_record_set direct 16894
    assert_success
    assert_output --partial "WARN"
    assert_output --partial "cannot record preferences 16894 in $GUARD_STATE_DIR/direct"
    run ls -A "$BATS_TEST_TMPDIR/elsewhere"
    refute_output
}

# A listing that fails shows no rule to release: the record goes on naming the former preference,
# whose rule the next apply takes.
@test "guard_direct_ensure: a listing that fails releases nothing, and the record stays" {
    load_guard
    guard_direct_ensure
    TUN_DIR_PREF_BASE=20000
    ip() {
        [[ ${1:-} == rule && ${2:-} == show ]] && return 1
        command ip "$@"
    }
    run guard_direct_ensure
    assert_success
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894
    unset -f ip
    run guard_direct_ensure
    assert_success
    run ip rule show
    refute_line --partial '16894:'
    assert_line $'20510:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 20510
}

# ============================================================================
# What this layer owns: its shapes at its preferences, below main's rule
# ============================================================================

# After a change of pref_base Tunnel Director's slot rules sit for a moment on what are guard
# preferences now, until it moves them; one deleted before then would leave its slot's marks
# refused, or with no rule at all. The slot of main looks the main table up too, under a mark
# that is not its mask; a rule with iif and a fwmark is no guard either.
@test "a rule of another shape at a guard or direct preference is neither listed nor deleted" {
    load_guard
    use_stateful_iptables
    ip rule add pref 16894 fwmark 0x10000/0xff0000 lookup wgc1
    ip rule add pref 16895 fwmark 0x10000/0xff0000 lookup wgc1
    ip rule add pref 16894 fwmark 0x20000/0xff0000 lookup main
    ip rule add pref 16896 fwmark 0x30000/0xff0000 iif br0 lookup wgc2
    local list=$'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    run guard_direct_ensure
    assert_success
    run guard_sync tunnel "$list"
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1\n16895:\tfrom 192.168.1.5 iif br0 prohibit'
    : > /tmp/bats_ip_calls.log
    run guard_sync tunnel "$list"
    assert_success
    refute grep -qE '^ip rule (add|del)' /tmp/bats_ip_calls.log
    run guard_clear tunnel
    assert_success
    run guard_direct_release
    assert_success
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x10000/0xff0000 lookup wgc1'
    assert_line $'16895:\tfrom all fwmark 0x10000/0xff0000 lookup wgc1'
    assert_line $'16894:\tfrom all fwmark 0x20000/0xff0000 lookup main'
    assert_line $'16896:\tfrom all fwmark 0x30000/0xff0000 iif br0 lookup wgc2'
    refute_line --partial '192.168.1.5'
    refute_line --partial '0x200/0x200'
}

# stop runs with whatever pref_base the configuration holds, which guard_layout_check refuses for an
# apply: with 32256 the direct rule's preference is main's, 32766, and the guards' come after it.
# Nothing there is this layer's to take, a rule of its shapes no more than main's and default's.
@test "nothing at 32766 or above is touched" {
    load_guard
    use_stateful_iptables
    printf '%s\n' $'32766:\tfrom all lookup main' $'32766:\tfrom all fwmark 0x200/0x200 lookup main' \
        $'32767:\tfrom all lookup default' $'32768:\tfrom 192.168.1.5 iif br0 prohibit' \
        >> "${BATS_IP_RULES_FILE:-/tmp/bats_test_ip_rules}"
    TUN_DIR_PREF_BASE=32256
    : > /tmp/bats_ip_calls.log
    run guard_clear tunnel
    assert_success
    run guard_clear xray
    assert_success
    run guard_direct_release
    assert_success
    run guard_list tunnel
    refute_output
    # A record that names such a preference, the preferences back below it.
    TUN_DIR_PREF_BASE=16384
    mkdir -p "$GUARD_STATE_DIR"
    echo 32766 > "$GUARD_STATE_DIR/direct"
    echo '32767 32768' > "$GUARD_STATE_DIR/tunnel"
    echo '32769 32770' > "$GUARD_STATE_DIR/xray"
    run guard_direct_ensure
    assert_success
    run guard_sync tunnel 'from 192.168.1.6 iif br0 prohibit'
    assert_success
    echo 32766 > "$GUARD_STATE_DIR/direct"
    echo '32767 32768' > "$GUARD_STATE_DIR/tunnel"
    run guard_clear tunnel
    assert_success
    run guard_clear xray
    assert_success
    run guard_direct_release
    assert_success
    run ip rule show
    assert_line $'32766:\tfrom all lookup main'
    assert_line $'32766:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'32767:\tfrom all lookup default'
    assert_line $'32768:\tfrom 192.168.1.5 iif br0 prohibit'
    run awk '$2 == "rule" && ($3 == "add" || $3 == "del") && $4 == "pref" && $5 >= 32766' /tmp/bats_ip_calls.log
    refute_output
}

@test "nothing goes in at 32766 or above: a WARN and rc 1" {
    load_guard
    TUN_DIR_PREF_BASE=32256
    : > /tmp/bats_ip_calls.log
    run guard_direct_ensure
    assert_failure
    assert_output --partial "WARN"
    assert_output --partial "pref 32766 reaches main's rule (32766)"
    run guard_sync tunnel 'from 192.168.1.5 iif br0 prohibit'
    assert_failure
    assert_output --partial "WARN"
    assert_output --partial "pref 32767 reaches main's rule (32766)"
    run grep -E '^ip rule (add|del)' /tmp/bats_ip_calls.log
    refute_output
}

# ============================================================================
# The rules an apply holds: what the fuse's commit checks the listing against
# ============================================================================

@test "guard_held: a part's lines come back normalized, once each" {
    load_guard
    guard_held_reset tunnel.guards
    guard_held_add tunnel.guards 16895 from 192.168.1.5/32 iif br0 lookup 111
    guard_held_add tunnel.guards 16895 from 192.168.1.5/32 iif br0 lookup 111
    guard_held_add xray.rule 200 from all fwmark 0x100/0x100 lookup 100
    run guard_held tunnel.guards
    assert_output "16895: from 192.168.1.5 iif br0 lookup wgc1"
    run guard_held
    assert_output $'16895: from 192.168.1.5 iif br0 lookup wgc1\n200: from all fwmark 0x100/0x100 lookup wan0'
    guard_held_touched tunnel.guards
    run guard_held_touched xray.rule
    assert_failure
    guard_held_reset tunnel.guards
    run guard_held tunnel.guards
    refute_output
}

@test "guard_direct_ensure: holds the direct rule whether it went in or was there" {
    load_guard
    guard_direct_ensure
    assert_equal "$(guard_held direct)" "16894: from all fwmark 0x200/0x200 lookup main"
    guard_direct_ensure
    assert_equal "$(guard_held direct)" "16894: from all fwmark 0x200/0x200 lookup main"
}

@test "guard_sync: holds the list at the preference it settled on" {
    load_guard
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    assert_equal "$(guard_held tunnel.guards)" $'16895: from 192.168.1.5 iif br0 lookup wgc1\n16895: from 192.168.1.5 iif br0 prohibit'
    # A changed list goes in at the other preference, and the first goes.
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.5 iif br0 prohibit'
    assert_equal "$(guard_held tunnel.guards)" $'16896: from 192.168.1.5 iif br0 lookup wgc2\n16896: from 192.168.1.5 iif br0 prohibit'
}

@test "guard_sync: a refused line is not held; the old guards it kept are" {
    load_guard
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && $* == *"pref 16896 from 192.168.1.5 iif br0 prohibit"* ]]; then
            return 2
        fi
        command ip "$@"
    }
    # Not through `run`: the held rules have to outlive the call.
    local rc=0
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc2\nfrom 192.168.1.5 iif br0 prohibit' || rc=$?
    assert_equal "$rc" 1
    run guard_held tunnel.guards
    assert_line '16896: from 192.168.1.5 iif br0 lookup wgc2'
    assert_line '16895: from 192.168.1.5 iif br0 lookup wgc1'
    assert_line '16895: from 192.168.1.5 iif br0 prohibit'
    refute_line '16896: from 192.168.1.5 iif br0 prohibit'
    assert_equal "${#lines[@]}" 3
}

# ============================================================================
# The fuse's pairs at pref 0: what refuses a protected client once the firmware's flush of the
# ip rule list has taken the anchor at pref 1
# ============================================================================

# hold_guards <owner> <client>... - the owner's guards as an apply holds them: per client the
# refusal at the owner's first preference.
hold_guards() {
    local owner="$1" pref client
    shift
    pref=$(guard_owner_prefs "$owner")
    guard_held_reset "$owner.guards"
    for client in "$@"; do
        guard_held_add "$owner.guards" "${pref%% *}" from "$client" iif br0 prohibit
    done
}

# fuse_rules - the rules at pref 0 but the local one, as listed.
fuse_rules() {
    ip rule show | awk 'NR > 1 && /^0:/'
}

@test "guard_fuse_sync: one goto then one prohibit per client and LAN interface, after the local rule" {
    load_guard
    hold_guards tunnel 192.168.1.3 192.168.1.8
    guard_fuse_sync
    run ip rule show
    assert_line --index 0 $'0:\tfrom all lookup local'
    assert_line --index 1 $'0:\tfrom 192.168.1.3 iif br0 goto 1 [unresolved]'
    assert_line --index 2 $'0:\tfrom 192.168.1.3 iif br0 prohibit'
    assert_line --index 3 $'0:\tfrom 192.168.1.8 iif br0 goto 1 [unresolved]'
    assert_line --index 4 $'0:\tfrom 192.168.1.8 iif br0 prohibit'
    assert_equal "$(guard_held pairs)" $'0: from 192.168.1.3 iif br0 goto 1\n0: from 192.168.1.3 iif br0 prohibit\n0: from 192.168.1.8 iif br0 goto 1\n0: from 192.168.1.8 iif br0 prohibit'
}

@test "guard_fuse_sync: a client both owners guard gets one pair" {
    load_guard
    hold_guards tunnel 192.168.1.3
    hold_guards xray 192.168.1.3
    guard_fuse_sync
    run fuse_rules
    assert_output $'0:\tfrom 192.168.1.3 iif br0 goto 1 [unresolved]\n0:\tfrom 192.168.1.3 iif br0 prohibit'
}

@test "guard_fuse_sync: a half pair is rebuilt goto first" {
    load_guard
    hold_guards tunnel 192.168.1.3
    local start
    for start in P PG G; do
        ip rule flush
        case "$start" in
            P)  ip rule add pref 0 from 192.168.1.3 iif br0 prohibit ;;
            PG) ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
                ip rule add pref 0 from 192.168.1.3 iif br0 goto 1 ;;
            G)  ip rule add pref 0 from 192.168.1.3 iif br0 goto 1 ;;
        esac
        ip rule add pref 1 nop
        guard_fuse_sync
        run fuse_rules
        assert_output $'0:\tfrom 192.168.1.3 iif br0 goto 1\n0:\tfrom 192.168.1.3 iif br0 prohibit'
        ip rule del pref 0 from 192.168.1.3 iif br0 goto 1
        ip rule del pref 0 from 192.168.1.3 iif br0 prohibit
    done
    [ ! -e /tmp/bats_test_ip_local_deleted ]
}

@test "guard_fuse_sync: a client no owner guards any more loses its pair, goto first" {
    load_guard
    ip rule add pref 0 from 192.168.1.9 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.9 iif br0 prohibit
    hold_guards tunnel 192.168.1.3
    : > /tmp/bats_ip_calls.log
    guard_fuse_sync
    run fuse_rules
    refute_output --partial '192.168.1.9'
    run grep -n 'ip rule del pref 0 from 192.168.1.9' /tmp/bats_ip_calls.log
    assert_line --index 0 --partial 'from 192.168.1.9 iif br0 goto 1'
    assert_line --index 1 --partial 'from 192.168.1.9 iif br0 prohibit'
}

@test "guard_fuse_sync: a rule at pref 0 that is not the fuse's stays" {
    load_guard
    ip rule add pref 0 from 192.168.1.50 lookup 300
    hold_guards tunnel 192.168.1.3
    guard_fuse_sync
    run ip rule show
    assert_line $'0:\tfrom 192.168.1.50 lookup 300'
    guard_fuse_clear
    run ip rule show
    assert_line $'0:\tfrom 192.168.1.50 lookup 300'
    refute_line --partial 'from 192.168.1.3'
    [ ! -e /tmp/bats_test_ip_local_deleted ]
}

@test "guard_fuse_sync: the other owner's record supplies its clients" {
    load_guard
    _guard_fuse_record_write xray.guards '16897: from 192.168.1.8 iif br0 prohibit'
    hold_guards tunnel 192.168.1.3
    guard_fuse_sync
    run fuse_rules
    assert_line --partial 'from 192.168.1.3 iif br0 goto 1'
    assert_line --partial 'from 192.168.1.8 iif br0 goto 1'
    assert_equal "${#lines[@]}" 4
}

@test "guard_fuse_clear: stop xray keeps a pair Tunnel Director still guards; stop tunnel takes it and the anchor" {
    load_guard
    _guard_fuse_record_write tunnel.guards '16895: from 192.168.1.3 iif br0 prohibit'
    _guard_fuse_record_write xray.guards '16897: from 192.168.1.3 iif br0 prohibit'
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule add pref 1 nop
    guard_clear xray
    run ip rule show
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.1.3 iif br0 prohibit'
    assert_line $'1:\tfrom all nop'
    guard_clear tunnel
    run ip rule show
    refute_line --partial 'from 192.168.1.3'
    refute_line $'1:\tfrom all nop'
    run ls -A "$GUARD_STATE_DIR/fuse"
    refute_output
}

@test "guard_fuse_sync: nothing on KeeneticOS" {
    export VPD_PLATFORM=keenetic
    load_guard
    hold_guards tunnel 192.168.1.3
    : > /tmp/bats_ip_calls.log
    guard_fuse_sync
    run grep 'pref 0' /tmp/bats_ip_calls.log
    refute_output
}

# A stop only takes pairs away: one it put in without the anchor would refuse its client.
@test "guard_fuse_clear: a stop puts no pair in" {
    load_guard
    hold_guards tunnel 192.168.1.5
    guard_fuse_clear xray
    run fuse_rules
    refute_output
}

# ============================================================================
# The fuse's anchor: it goes in only over a whole layout, and comes out at the first sign that the
# layout is not whole any more
# ============================================================================

# fuse_layout <client>... - what a full apply leaves before its commit: the direct rule and Tunnel
# Director's guards of the clients, put in and held.
fuse_layout() {
    local client lines=""
    guard_direct_ensure
    for client in "$@"; do
        lines+="from $client iif br0 prohibit"$'\n'
    done
    guard_sync tunnel "$lines"
}

@test "guard_fuse_commit: the pairs, then the anchor, and every part recorded" {
    load_guard
    fuse_layout 192.168.1.3
    : > /tmp/bats_ip_calls.log
    guard_fuse_commit
    run grep -n -E '^ip rule add pref (0|1) ' /tmp/bats_ip_calls.log
    assert_line --index 0 --partial 'ip rule add pref 0 from 192.168.1.3 iif br0 goto 1'
    assert_line --index 1 --partial 'ip rule add pref 0 from 192.168.1.3 iif br0 prohibit'
    assert_line --index 2 --partial 'ip rule add pref 1 nop'
    run ip rule show
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1'
    assert_line $'1:\tfrom all nop'
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/direct")" '16894: from all fwmark 0x200/0x200 lookup main'
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/tunnel.guards")" '16895: from 192.168.1.3 iif br0 prohibit'
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/pairs")" $'0: from 192.168.1.3 iif br0 goto 1\n0: from 192.168.1.3 iif br0 prohibit'
}

@test "guard_fuse_commit: a held rule that is not listed leaves the anchor out, rc 2" {
    load_guard
    fuse_layout 192.168.1.3
    guard_held_reset tunnel.slots
    guard_held_add tunnel.slots 16384 from all fwmark 0x10000/0xff0000 lookup 2000
    run guard_fuse_commit
    assert_equal "$status" 2
    run ip rule show
    refute_line $'1:\tfrom all nop'
}

@test "guard_fuse_commit: a rule gone after the anchor went in takes the anchor out again" {
    load_guard
    fuse_layout 192.168.1.3
    ip() {
        command ip "$@"
        if [[ $* == "rule add pref 1 nop" ]]; then
            command ip rule del pref 16894 fwmark 0x200/0x200 lookup main
        fi
    }
    local rc=0
    guard_fuse_commit || rc=$?
    assert_equal "$rc" 2
    unset -f ip
    run ip rule show
    refute_line $'1:\tfrom all nop'
}

@test "guard_fuse_commit: a rule of another owner at pref 1 turns the fuse off" {
    load_guard
    fuse_layout 192.168.1.3
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule add pref 1 from 192.168.1.77 lookup 300
    run guard_fuse_commit
    assert_success
    assert_output --partial "The fuse is off: pref 1 holds a rule that is not its anchor: from 192.168.1.77 lookup 300"
    run ip rule show
    refute_line --partial 'iif br0 goto 1'
    refute_line $'0:\tfrom 192.168.1.3 iif br0 prohibit'
    refute_line $'1:\tfrom all nop'
    assert_line $'1:\tfrom 192.168.1.77 lookup 300'
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/off")" 'from 192.168.1.77 lookup 300'
}

@test "guard_fuse_commit: no protected client - no pair, no anchor, no record" {
    load_guard
    fuse_layout
    run guard_fuse_commit
    assert_success
    run ip rule show
    refute_line --regexp '^(0|1):.*(goto|nop|prohibit)'
    [ -z "$(ls -A "$GUARD_STATE_DIR/fuse" 2>/dev/null)" ]
}

@test "guard_fuse_commit: a listing that fails adds and deletes nothing, rc 2" {
    load_guard
    fuse_layout 192.168.1.3
    : > /tmp/bats_ip_calls.log
    ip() {
        [[ ${1:-} == rule && ${2:-} == show ]] && return 1
        command ip "$@"
    }
    run guard_fuse_commit
    assert_equal "$status" 2
    run grep -E '^ip rule (add|del)' /tmp/bats_ip_calls.log
    refute_output
}

@test "guard_fuse_blown: pairs without the anchor" {
    load_guard
    run guard_fuse_blown
    assert_failure
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    run guard_fuse_blown
    assert_success
    ip rule add pref 1 nop
    run guard_fuse_blown
    assert_failure
    ip rule del pref 1 nop
    ip() {
        [[ ${1:-} == rule && ${2:-} == show ]] && return 1
        command ip "$@"
    }
    run guard_fuse_blown
    assert_failure
    unset -f ip
    platform_rule_fuse() { return 1; }
    run guard_fuse_blown
    assert_failure
}

@test "guard_fuse_check: after ip rule flush it asks for an apply" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    run guard_fuse_check
    assert_success
    ip rule flush
    run guard_fuse_check
    assert_failure
}

@test "guard_fuse_check: the anchor there, a recorded rule gone - the anchor goes, rc 1" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    # What the firmware's "ip rule del iif br0" does: the first rule with that iif goes.
    ip rule del pref 0 from 192.168.1.3 iif br0 goto 1
    run guard_fuse_check
    assert_failure
    run ip rule show
    refute_line $'1:\tfrom all nop'
}

@test "guard_fuse_check: a listing that fails pulls no anchor, rc 0" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    ip rule del pref 16894 fwmark 0x200/0x200 lookup main
    ip() {
        [[ ${1:-} == rule && ${2:-} == show ]] && return 1
        command ip "$@"
    }
    run guard_fuse_check
    assert_success
    unset -f ip
    run ip rule show
    assert_line $'1:\tfrom all nop'
}

@test "guard_fuse_check: the off record asks for nothing" {
    load_guard
    _guard_fuse_record_write off 'from 192.168.1.77 lookup 300'
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    run guard_fuse_check
    assert_success
}

@test "guard_fuse_settle: with the anchor it rewrites its owner's parts and the pairs; without it nothing" {
    load_guard
    # Without the anchor: no pair, no record. A listing that fails counts as no anchor.
    fuse_layout 192.168.1.3
    guard_fuse_settle tunnel
    run fuse_rules
    refute_output
    [ ! -e "$GUARD_STATE_DIR/fuse/tunnel.guards" ]
    ip() {
        [[ ${1:-} == rule && ${2:-} == show ]] && return 1
        command ip "$@"
    }
    guard_fuse_settle tunnel
    unset -f ip
    [ ! -e "$GUARD_STATE_DIR/fuse/tunnel.guards" ]

    # With it: a client added by "apply tunnel" gets its pair, and the records follow.
    guard_fuse_commit
    guard_sync tunnel $'from 192.168.1.3 iif br0 prohibit\nfrom 192.168.1.8 iif br0 prohibit'
    guard_fuse_settle tunnel
    run fuse_rules
    assert_line $'0:\tfrom 192.168.1.8 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.1.8 iif br0 prohibit'
    run cat "$GUARD_STATE_DIR/fuse/tunnel.guards"
    assert_line --partial 'from 192.168.1.8 iif br0 prohibit'
    run guard_fuse_check
    assert_success

    # "stop tunnel": Xray's anchor stays no flush to the minute check.
    _guard_fuse_record_write xray.guards '16897: from 192.168.1.9 iif br0 prohibit'
    guard_fuse_clear tunnel
    run guard_fuse_check
    assert_success
}

@test "guard_fuse_status: on, blown, off, and a foreign rule at pref 0 named" {
    load_guard
    fuse_layout 192.168.1.3 192.168.1.8
    guard_fuse_commit
    run guard_fuse_status
    assert_line "Fuse: on (2 pairs)"
    ip rule add pref 0 from 192.168.1.50 lookup 300
    run guard_fuse_status
    assert_line "Pref 0 holds a rule that is neither the local rule nor the fuse: from 192.168.1.50 lookup 300"
    ip rule flush
    run guard_fuse_status
    assert_line "Fuse: blown - the anchor at pref 1 is gone; protected clients are refused until the next full apply"
    _guard_fuse_record_write off 'from 192.168.1.77 lookup 300'
    run guard_fuse_status
    assert_line "Fuse: off - pref 1 holds a rule that is not its anchor: from 192.168.1.77 lookup 300"
    platform_rule_fuse() { return 1; }
    run guard_fuse_status
    assert_line --partial "Fuse: off - "
}

# The firmware's "ip rule del iif br0" deleting both rules of the only pair, and the minute check
# that pulled the anchor over the first: no pair and no anchor listed, the pairs on record. Read as
# nothing to do, the router stayed without a fuse until some full apply.
@test "guard_fuse_check: the pairs on record gone with the anchor ask for a full apply" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    ip rule del pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule del pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule del pref 1 nop
    run guard_fuse_check
    assert_failure
    run guard_fuse_blown
    assert_success
    run guard_fuse_status
    assert_line "Fuse: blown - the anchor at pref 1 and the pairs on record are gone; the next full apply puts them back"
}

# The minute check looks without the lock first, and a look deletes nothing.
@test "guard_fuse_check --look: a recorded rule gone is rc 1, and the anchor stays" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    ip rule del pref 0 from 192.168.1.3 iif br0 goto 1
    run guard_fuse_check --look
    assert_failure
    run ip rule show
    assert_line $'1:\tfrom all nop'
}

# A Tunnel Director rebuild whose swap did not finish syncs no guard, an apply of Xray alone puts
# in no direct rule of its own: a part this process did not touch is not its to rewrite, and the
# record of the last commit stays the only word on it.
@test "guard_fuse_commit and guard_fuse_settle: a part this process did not touch keeps its record" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    # A new process: nothing held, nothing touched.
    _GUARD_HELD=""
    _GUARD_HELD_TOUCHED=" "
    guard_direct_ensure
    guard_sync xray "from 192.168.1.9 iif br0 prohibit"
    guard_fuse_commit
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/tunnel.guards")" '16895: from 192.168.1.3 iif br0 prohibit'
    run fuse_rules
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.1.9 iif br0 goto 1'

    _GUARD_HELD=""
    _GUARD_HELD_TOUCHED=" "
    guard_sync xray "from 192.168.1.9 iif br0 prohibit"
    guard_fuse_settle xray
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/direct")" '16894: from all fwmark 0x200/0x200 lookup main'
    assert_equal "$(cat "$GUARD_STATE_DIR/fuse/tunnel.guards")" '16895: from 192.168.1.3 iif br0 prohibit'
}

# A full apply whose commit did not go through: the pairs refuse the protected clients, as its
# ERROR says, until an apply commits the anchor again.
@test "guard_fuse_withdraw: the anchor goes, the pairs stay" {
    load_guard
    fuse_layout 192.168.1.3
    guard_fuse_commit
    guard_fuse_withdraw
    run ip rule show
    refute_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1 [unresolved]'
    assert_line $'0:\tfrom 192.168.1.3 iif br0 prohibit'
    platform_rule_fuse() { return 1; }
    ip rule add pref 1 nop
    guard_fuse_withdraw
    run ip rule show
    assert_line $'1:\tfrom all nop'
}

# The commit's last listing, after the anchor went in, failing: nothing says the layout is whole,
# and the anchor goes again - the side that leaks nothing; the apply tries anew.
@test "guard_fuse_commit: a listing that fails after the anchor went in takes the anchor out, rc 2" {
    load_guard
    fuse_layout 192.168.1.3
    ip() {
        if [[ ${1:-} == rule && ${2:-} == show && -e "$BATS_TEST_TMPDIR/anchor_in" ]]; then
            return 1
        fi
        command ip "$@" || return
        [[ $* != "rule add pref 1 nop" ]] || : > "$BATS_TEST_TMPDIR/anchor_in"
    }
    local rc=0
    guard_fuse_commit || rc=$?
    assert_equal "$rc" 2
    unset -f ip
    run ip rule show
    refute_line $'1:\tfrom all nop'
}

# Kernel 4.1, the owner's, keeps a second identical rule where newer kernels refuse it (EEXIST);
# the ip mock refuses it unless BATS_IP_KEEP_DUPLICATES=1. Once the flush took the anchor every goto
# is skipped, and only a prohibit among the client's rules refuses it: from a state that had one, no
# step of the rebuild may leave a goto without one.
@test "_guard_fuse_fix: on a kernel that keeps duplicates no step leaves a goto without a prohibit" {
    load_guard
    export BATS_IP_KEEP_DUPLICATES=1
    local start rule seq valid
    for start in "P" "G" "P G" "G G P P" "G P G" "P P G" "G P P" "P G G"; do
        rm -f /tmp/bats_test_ip_rules "$BATS_TEST_TMPDIR/broken"
        for rule in $start; do
            if [[ $rule == G ]]; then
                ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
            else
                ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
            fi
        done
        _guard_fuse_seq seq "$(ip rule show)" 192.168.1.3 br0
        assert_equal "$seq" "$start"
        valid=1
        [[ $seq != *G* || $seq == *P* ]] || valid=0
        echo "$valid" > "$BATS_TEST_TMPDIR/valid"
        ip() {
            command ip "$@" || return
            [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]] || return 0
            local s ok=1
            _guard_fuse_seq s "$(command ip rule show)" 192.168.1.3 br0
            [[ $s != *G* || $s == *P* ]] || ok=0
            if (( ok == 0 )) && [[ $(cat "$BATS_TEST_TMPDIR/valid") == 1 ]]; then
                echo "$start -> $s" >> "$BATS_TEST_TMPDIR/broken"
            fi
            echo "$ok" > "$BATS_TEST_TMPDIR/valid"
        }
        _guard_fuse_fix 192.168.1.3 br0
        unset -f ip
        _guard_fuse_seq seq "$(ip rule show)" 192.168.1.3 br0
        assert_equal "$seq" "G P"
        if [[ -e $BATS_TEST_TMPDIR/broken ]]; then
            cat "$BATS_TEST_TMPDIR/broken"
            false
        fi
    done
}

@test "guard_layout_check: refuses a pref_base or a rule_pref of 1 or less" {
    load_guard
    TUN_DIR_PREF_BASE=1
    run guard_layout_check
    assert_failure
    assert_output --partial "advanced.tunnel_director.pref_base 1 must be above 1, the fuse's anchor; rules not applied"
    TUN_DIR_PREF_BASE=16384
    XRAY_RULE_PREF=1
    run guard_layout_check
    assert_failure
    assert_output --partial "advanced.xray.rule_pref 1 must be above 1, the fuse's anchor; rules not applied"
}

# ============================================================================
# VPN-only forced service routes (svcroute)
# ============================================================================

@test "guard_svcroute_prefs: defaults to 16382 16383 and follows TUN_DIR_PREF_BASE" {
    load_guard
    assert_equal "$(guard_svcroute_prefs)" "16382 16383"
    TUN_DIR_PREF_BASE=20000
    assert_equal "$(guard_svcroute_prefs)" "19998 19999"
    TUN_DIR_PREF_BASE=4
    assert_equal "$(guard_svcroute_prefs)" "2 3"
}

@test "_guard_is svcroute: matches only destination lookup/prohibit rules without iif or fwmark" {
    load_guard
    run _guard_is svcroute "from all to 153.61.0.0/16 lookup 2000"
    assert_success
    run _guard_is svcroute "from all to 153.61.0.0/16 lookup wg0.5"
    assert_success
    run _guard_is svcroute "from all to 160.79.104.0/21 prohibit"
    assert_success
    run _guard_is svcroute "from all to 1.2.3.4 lookup ovpnc1 "
    assert_success

    local bad
    for bad in \
        "from all lookup local" \
        "from all lookup main" \
        "from all nop" \
        "from all fwmark 0x200/0x200 lookup main" \
        "from all fwmark 0x10000/0xff0000 lookup 2000" \
        "from all fwmark 0x10000/0xff0000 prohibit" \
        "from 192.168.1.5 to 153.61.0.0/16 lookup 2000" \
        "from 192.168.1.5 iif br0 lookup wgc1" \
        "from all to 153.61.0.0/16 iif br0 lookup 2000" \
        "from 192.168.1.5 iif br0 goto 1"; do
        run _guard_is svcroute "$bad"
        assert_failure
    done
}

@test "guard_layout_check: enforces svcroute bounds and Xray pref separation only when VPN_ONLY_ROUTES is non-empty" {
    load_guard

    # Defaults accepted when VPN_ONLY_ROUTES is configured
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    XRAY_RULE_PREF=200
    run guard_layout_check
    assert_success
    refute_output

    # pref_base=3 puts svcroute at 1-2, colliding with GUARD_ANCHOR_PREF=1
    TUN_DIR_PREF_BASE=3
    XRAY_RULE_PREF=""
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "pref_base 3"

    # pref_base=4 puts svcroute at 2-3 (above anchor 1) -> accepted
    TUN_DIR_PREF_BASE=4
    run guard_layout_check
    assert_success
    refute_output

    # XRAY_RULE_PREF colliding with svcroute prefs 16382 or 16383 -> refused
    TUN_DIR_PREF_BASE=16384
    XRAY_RULE_PREF=16382
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "16382"

    XRAY_RULE_PREF=16383
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "16383"

    # Without VPN_ONLY_ROUTES, existing bounds stay untouched
    VPN_ONLY_ROUTES=""
    TUN_DIR_PREF_BASE=3
    XRAY_RULE_PREF=""
    run guard_layout_check
    assert_success
    refute_output

    TUN_DIR_PREF_BASE=16384
    XRAY_RULE_PREF=16382
    run guard_layout_check
    assert_success
    refute_output
}

@test "guard_layout_check: enforces svcroute bounds when VPN_ONLY_ROUTES is empty but vpnonly_forced_cidrs reports recovered routes" {
    load_guard
    VPN_ONLY_ROUTES=""

    # Simulate §5.1 Recovery Case 1 / Case 3: raw VPN_ONLY_ROUTES is empty, but vpnonly_forced_cidrs returns CIDRs.
    vpnonly_forced_cidrs() { printf '%s\n' "153.61.0.0/16"; }

    TUN_DIR_PREF_BASE=3
    XRAY_RULE_PREF=""
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "pref_base 3"

    TUN_DIR_PREF_BASE=4
    run guard_layout_check
    assert_success
    refute_output

    TUN_DIR_PREF_BASE=16384
    XRAY_RULE_PREF=16382
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "16382"

    XRAY_RULE_PREF=16383
    run guard_layout_check
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "16383"

    XRAY_RULE_PREF=200
    run guard_layout_check
    assert_success
    refute_output

    # When vpnonly_forced_cidrs outputs nothing (or fails), existing non-svcroute bounds apply.
    vpnonly_forced_cidrs() { return 1; }
    TUN_DIR_PREF_BASE=3
    XRAY_RULE_PREF=""
    run guard_layout_check
    assert_success
    refute_output

    TUN_DIR_PREF_BASE=16384
    XRAY_RULE_PREF=16382
    run guard_layout_check
    assert_success
    refute_output
}

@test "guard_sync_svcroute: installs ordered rules (including dotted/numeric tables), is idempotent, and records state" {
    load_guard
    local list=$'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit\nfrom all to 160.79.104.0/21 lookup wg0.5\nfrom all to 160.79.104.0/21 prohibit\nfrom all to 216.73.216.0/22 lookup 111\nfrom all to 216.73.216.0/22 prohibit\nfrom all to 153.61.0.0/16 lookup 2000'

    ( umask 0; guard_sync_svcroute "$list" )
    run ip rule show
    assert_line --index 1 $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line --index 2 $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    assert_line --index 3 $'16382:\tfrom all to 160.79.104.0/21 lookup wg0.5'
    assert_line --index 4 $'16382:\tfrom all to 160.79.104.0/21 prohibit'
    assert_line --index 5 $'16382:\tfrom all to 216.73.216.0/22 lookup wgc1'
    assert_line --index 6 $'16382:\tfrom all to 216.73.216.0/22 prohibit'
    assert_equal "${#lines[@]}" 7
    refute_line --partial '16383:'

    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"
    assert_equal "$(stat -c '%a' "$GUARD_STATE_DIR/svcroute.lines")" "644"
    run cat "$GUARD_STATE_DIR/svcroute.lines"
    assert_output "$(cat <<'EOF'
16382: from all to 153.61.0.0/16 lookup 2000
16382: from all to 153.61.0.0/16 prohibit
16382: from all to 160.79.104.0/21 lookup wg0.5
16382: from all to 160.79.104.0/21 prohibit
16382: from all to 216.73.216.0/22 lookup wgc1
16382: from all to 216.73.216.0/22 prohibit
EOF
)"

    # Repeat call is idempotent (zero ip rule add/del calls)
    : > /tmp/bats_ip_calls.log
    run guard_sync_svcroute "$list"
    assert_success
    refute grep -qE '^ip rule (add|del)' /tmp/bats_ip_calls.log

    # Leaves fuse parts, held rules, and fuse state completely untouched
    [[ " $_GUARD_FUSE_PARTS " != *" svcroute "* ]]
    run guard_held
    refute_output
    [ ! -e "$GUARD_STATE_DIR/fuse" ]
}

@test "guard_sync_svcroute: swaps to alternate pref make-before-break on change and updates svcroute.lines" {
    load_guard
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'

    log_rule_changes
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_success
    last_add_before_first_del "$BATS_TEST_TMPDIR/order.log"

    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule add pref 16383 from all to 153.61.0.0/16 lookup 2001'
    assert_line --index 1 'ip rule add pref 16383 from all to 153.61.0.0/16 prohibit'
    assert_line --index 2 'ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000'
    assert_line --index 3 'ip rule del pref 16382 from all to 153.61.0.0/16 prohibit'

    run ip rule show
    assert_line --index 1 $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line --index 2 $'16383:\tfrom all to 153.61.0.0/16 prohibit'
    refute_line --partial '16382:'
    run cat "$GUARD_STATE_DIR/svcroute.lines"
    assert_output $'16383: from all to 153.61.0.0/16 lookup 2001\n16383: from all to 153.61.0.0/16 prohibit'
}

@test "guard_sync_svcroute: cleans up former prefs after TUN_DIR_PREF_BASE moves (distant and overlapping)" {
    load_guard
    local list=$'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    guard_sync_svcroute "$list"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"

    # Overlapping shift by +1: 16382 16383 -> 16383 16384
    TUN_DIR_PREF_BASE=16385
    log_rule_changes
    run guard_sync_svcroute "$list"
    assert_success
    last_add_before_first_del "$BATS_TEST_TMPDIR/order.log"
    run ip rule show
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16383:\tfrom all to 153.61.0.0/16 prohibit'
    refute_line --partial '16382:'
    refute_line --partial '16384:'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16383 16384"

    # Distant move: 16383 16384 -> 19998 19999
    TUN_DIR_PREF_BASE=20000
    : > "$BATS_TEST_TMPDIR/order.log"
    run guard_sync_svcroute "$list"
    assert_success
    last_add_before_first_del "$BATS_TEST_TMPDIR/order.log"
    run ip rule show
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 prohibit'
    refute_line --partial '16383:'
    refute_line --partial '16384:'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "19998 19999"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.lines")" $'19998: from all to 153.61.0.0/16 lookup 2000\n19998: from all to 153.61.0.0/16 prohibit'
}

@test "guard_sync_svcroute: partial ip rule add failure rolls back added rules in reverse order and keeps live pref and records intact" {
    load_guard
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    # Swap once so live rules sit on 16383 (the higher pref) to also verify p0=16382 does not leave a shadowing rule
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.lines")" $'16383: from all to 153.61.0.0/16 lookup 2001\n16383: from all to 153.61.0.0/16 prohibit'

    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" 160.79.104.0/21 "* ]]; then
            return 2
        fi
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2002\nfrom all to 153.61.0.0/16 prohibit\nfrom all to 160.79.104.0/21 lookup 2002\nfrom all to 160.79.104.0/21 prohibit'
    assert_failure 1
    grep -q 'ERROR.*160\.79\.104\.0/21.*2002' "$LOG_FILE"

    unset -f ip
    # Rules 1 and 2 succeeded at 16382 before rule 3 failed; rollback deleted them in reverse order (prohibit then lookup), and rule 4 was never added
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule add pref 16382 from all to 153.61.0.0/16 lookup 2002'
    assert_line --index 1 'ip rule add pref 16382 from all to 153.61.0.0/16 prohibit'
    assert_line --index 2 'ip rule del pref 16382 from all to 153.61.0.0/16 prohibit'
    assert_line --index 3 'ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2002'
    assert_equal "${#lines[@]}" 4

    run ip rule show
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line $'16383:\tfrom all to 153.61.0.0/16 prohibit'
    refute_line --partial '16382:'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.lines")" $'16383: from all to 153.61.0.0/16 lookup 2001\n16383: from all to 153.61.0.0/16 prohibit'
}

# svcroute_owned_at_both_prefs - owned service routes at both preferences, every one in
# svcroute.lines, as a sync interrupted between its adds and its clear leaves them: 16382 sends
# 153.61.0.0/16 to table 2000, 16383 160.79.104.0/21 to 2001. A sync of 153.61.0.0/16 into 2001
# then is at neither preference and extends neither, and is written anew at 16383 (its two rules
# against 16382's two), whose own rules have to go first.
svcroute_owned_at_both_prefs() {
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    ip rule add pref 16383 from all to 160.79.104.0/21 lookup 2001
    ip rule add pref 16383 from all to 160.79.104.0/21 prohibit
    printf '%s\n' \
        '16382: from all to 153.61.0.0/16 lookup 2000' \
        '16382: from all to 153.61.0.0/16 prohibit' \
        '16383: from all to 160.79.104.0/21 lookup 2001' \
        '16383: from all to 160.79.104.0/21 prohibit' > "$GUARD_STATE_DIR/svcroute.lines"
}

# A rule of ours at the preference written anew that does not go would stay ahead of the new rules
# there. Nothing goes in at 16383 and nothing at 16382 is touched: those rules keep routing. The
# record names what is still there - the rules at 16382 and the one at 16383 that did not go, not
# the one that did - and the preferences stay recorded.
@test "guard_sync_svcroute: writing anew adds nothing and leaves the other pref when a stale rule at the target pref does not go" {
    load_guard
    svcroute_owned_at_both_prefs
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16383 && " $* " == *" prohibit "* ]]; then
            return 2
        fi
        command ip "$@"
    }

    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "ERROR"
    assert_output --partial "Guard (svcroute) failed to clear stale ip rules at pref 16383; service routes not changed"

    unset -f ip
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_output $'ip rule del pref 16383 from all to 160.79.104.0/21 lookup 2001\nip rule del pref 16383 from all to 160.79.104.0/21 prohibit'
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    assert_line $'16383:\tfrom all to 160.79.104.0/21 prohibit'
    refute_line --partial 'to 153.61.0.0/16 lookup 2001'
    refute_line $'16383:\tfrom all to 153.61.0.0/16 prohibit'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.lines")" $'16382: from all to 153.61.0.0/16 lookup 2000\n16382: from all to 153.61.0.0/16 prohibit\n16383: from all to 160.79.104.0/21 prohibit'
}

# Written anew at 16383 once its own rules went, then an add there refused: the rules added go
# again, and the rules at 16382 keep routing. The rules the clear took from 16383 are gone, so the
# record no longer names them; it still names those at 16382.
@test "guard_sync_svcroute: an add refused after writing anew rolls back and drops the cleared target pref lines from svcroute.lines" {
    load_guard
    svcroute_owned_at_both_prefs
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        if [[ ${1:-} == rule && ${2:-} == add && ${4:-} == 16383 && " $* " == *" prohibit "* ]]; then
            return 2
        fi
        command ip "$@"
    }

    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "Guard (svcroute) not installed at pref 16383"

    unset -f ip
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule del pref 16383 from all to 160.79.104.0/21 lookup 2001'
    assert_line --index 1 'ip rule del pref 16383 from all to 160.79.104.0/21 prohibit'
    assert_line --index 2 'ip rule add pref 16383 from all to 153.61.0.0/16 lookup 2001'
    assert_line --index 3 'ip rule add pref 16383 from all to 153.61.0.0/16 prohibit'
    assert_line --index 4 'ip rule del pref 16383 from all to 153.61.0.0/16 lookup 2001'
    assert_equal "${#lines[@]}" 5
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    refute_line --partial '16383:'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.lines")" $'16382: from all to 153.61.0.0/16 lookup 2000\n16382: from all to 153.61.0.0/16 prohibit'
}

@test "guard_sync_svcroute: empty list clears rules and drops svcroute state files" {
    load_guard
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    run guard_sync_svcroute ""
    assert_success
    run ip rule show
    refute_line --partial '16382:'
    refute_line --partial '16383:'
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
}

@test "guard_list_svcroute and guard_clear_svcroute: manage svcroute at current and former prefs without touching other shapes or needing config.sh" {
    load_guard
    guard_direct_ensure
    guard_sync tunnel $'from 192.168.1.5 iif br0 lookup wgc1\nfrom 192.168.1.5 iif br0 prohibit'
    ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000
    ip rule add pref 16382 fwmark 0x30000/0xff0000 lookup 2003

    # Install svcroute at custom pref_base=20000 (19998/19999) and also place a rule at default 16382
    TUN_DIR_PREF_BASE=20000
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    printf 'anthropic ovpnc1 2000\n' > "$GUARD_STATE_DIR/svcroute.tables"

    run guard_list_svcroute
    assert_success
    assert_output $'19998:\tfrom all to 153.61.0.0/16 lookup 2000\n19998:\tfrom all to 153.61.0.0/16 prohibit'

    # Add a foreign admin svcroute-shaped rule at default pref 16382 (not recorded in svcroute)
    # and unset TUN_DIR_PREF_BASE (no config.sh)
    ip rule add pref 16382 from all to 160.79.104.0/21 lookup 500
    unset TUN_DIR_PREF_BASE

    run guard_list_svcroute
    assert_success
    assert_output $'16382:\tfrom all to 160.79.104.0/21 lookup 500'

    run guard_clear_svcroute
    assert_success

    # Recorded (19998) svcroute rules are gone; unrecorded foreign rule at 16382 stays untouched
    run ip rule show
    refute_line --partial 'to 153.61.0.0/16'
    assert_line $'16382:\tfrom all to 160.79.104.0/21 lookup 500'
    # Non-svcroute rules at 16382, 16384, 16894, 16895 are untouched
    assert_line $'16382:\tfrom all fwmark 0x30000/0xff0000 lookup 2003'
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup wgc1'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'

    # All three svcroute state files dropped
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
}

@test "guard_sync_svcroute: refuses unsafe prefs and refuses symlinked GUARD_STATE_DIR or svcroute.lines" {
    load_guard
    TUN_DIR_PREF_BASE=3
    : > /tmp/bats_ip_calls.log
    run guard_sync_svcroute 'from all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "WARN"
    refute grep -qE '^ip rule (add|del)' /tmp/bats_ip_calls.log

    TUN_DIR_PREF_BASE=16384
    mkdir "$BATS_TEST_TMPDIR/elsewhere"
    ln -s "$BATS_TEST_TMPDIR/elsewhere" "$GUARD_STATE_DIR"
    run _guard_svcroute_lines_write '16382: from all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "ERROR"
    run ls -A "$BATS_TEST_TMPDIR/elsewhere"
    refute_output

    # Symlink at $GUARD_STATE_DIR/svcroute.lines itself is refused (matching _vpnonly_state_write)
    rm -f "$GUARD_STATE_DIR"
    mkdir -p "$GUARD_STATE_DIR"
    local target="$BATS_TEST_TMPDIR/target_svcroute_lines"
    printf 'untouched\n' > "$target"
    ln -s "$target" "$GUARD_STATE_DIR/svcroute.lines"
    run _guard_svcroute_lines_write '16382: from all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "ERROR"
    assert_output --partial "symlink"
    [ -L "$GUARD_STATE_DIR/svcroute.lines" ]
    assert_equal "$(cat "$target")" "untouched"
}

@test "guard_sync_svcroute: clear failure keeps new rules, preserves lingering current and former prefs in svcroute, returns 1, and recovers on retry" {
    load_guard

    # 1. Start with rules at former pref_base=20000 (19998), then shift to 16384 (16382) with del failing on 19998.
    TUN_DIR_PREF_BASE=20000
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_success
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "19998 19999"

    # Shift to 16384 while del at 19998 fails -> adds 16382 cleanly, fails clear on 19998, preserves 19998 in record.
    TUN_DIR_PREF_BASE=16384
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 19998 ]]; then
            return 2
        fi
        command ip "$@"
    }
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "failed to clear stale ip rules at pref(s): 19998"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383 19998"
    # New rules at 16382 stayed intact (not rolled back); svcroute.lines stayed on prior record.
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2000'

    # 2. Now switch to table 2001 (adds at 16383) while BOTH 16382 and former 19998 fail to delete.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ( ${4:-} == 16382 || ${4:-} == 19998 ) ]]; then
            return 2
        fi
        command ip "$@"
    }
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "failed to clear stale ip rules at pref(s): 16382 19998"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383 19998"
    run ip rule show
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2000'

    # 3. Retry once ip rule del succeeds -> clears 16382 and 19998, records 16382 16383 and 16383 lines, returns 0.
    unset -f ip
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_success
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.lines")" $'16383: from all to 153.61.0.0/16 lookup 2001\n16383: from all to 153.61.0.0/16 prohibit'
    run ip rule show
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    refute_line --partial '16382:'
    refute_line --partial '19998:'

    # 4. Empty want with del failing keeps svcroute record and returns 1; succeeds on retry.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16383 ]]; then
            return 2
        fi
        command ip "$@"
    }
    run guard_sync_svcroute ""
    assert_failure 1
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    unset -f ip
    run guard_sync_svcroute ""
    assert_success
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    run ip rule show
    refute_line --partial '16383:'
}

@test "guard_clear_svcroute: leaves foreign svcroute-shaped rules at 16382/16383 untouched when no ownership records exist" {
    load_guard
    ip rule add pref 16382 from all to 198.51.100.0/24 lookup 500
    ip rule add pref 16383 from all to 203.0.113.0/24 lookup 501

    run guard_clear_svcroute
    assert_success

    run ip rule show
    assert_line $'16382:\tfrom all to 198.51.100.0/24 lookup 500'
    assert_line $'16383:\tfrom all to 203.0.113.0/24 lookup 501'

    # Also when only svcroute.lines exists (svcroute record missing), only recorded rules are removed
    mkdir -p "$GUARD_STATE_DIR"
    ip rule add pref 16382 from all to 153.61.0.0/16 prohibit
    printf '16382: from all to 153.61.0.0/16 prohibit\n' > "$GUARD_STATE_DIR/svcroute.lines"

    run guard_clear_svcroute
    assert_success

    run ip rule show
    refute_line --partial 'to 153.61.0.0/16'
    assert_line $'16382:\tfrom all to 198.51.100.0/24 lookup 500'
    assert_line $'16383:\tfrom all to 203.0.113.0/24 lookup 501'
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
}

@test "guard_clear_svcroute: preserves failed prefs and records and returns 1 on ip rule del or show failure" {
    load_guard
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    printf 'anthropic ovpnc1 2000\n' > "$GUARD_STATE_DIR/svcroute.tables"

    # 1. ip rule show failure keeps all records and returns 1
    ip() {
        if [[ ${1:-} == rule && ${2:-} == show ]]; then
            return 2
        fi
        command ip "$@"
    }
    run guard_clear_svcroute
    assert_failure 1
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
    [ -f "$GUARD_STATE_DIR/svcroute.tables" ]

    # 2. ip rule del failure keeps failed pref in svcroute, preserves svcroute.lines and svcroute.tables, returns 1
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16382 && $* == *"prohibit"* ]]; then
            return 2
        fi
        command ip "$@"
    }
    run guard_clear_svcroute
    assert_failure 1
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382"
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
    [ -f "$GUARD_STATE_DIR/svcroute.tables" ]
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'

    # 3. Retry after transient failure clears remaining rule and drops all three records
    unset -f ip
    run guard_clear_svcroute
    assert_success
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
    run ip rule show
    refute_line --partial '16382:'
}

@test "guard_sync_svcroute: refuses to clobber foreign svcroute-shaped rules on unowned pref at first install or pref_base move" {
    load_guard

    # 1. Pre-existing admin destination rule on 16382 before forced routing was ever enabled.
    ip rule add pref 16382 from all to 10.99.0.0/16 lookup 500

    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "foreign ip rule at pref 16382"

    # Admin rule on 16382 stays untouched, nothing added on 16383, no ownership files created.
    run ip rule show
    assert_line $'16382:\tfrom all to 10.99.0.0/16 lookup 500'
    refute_line --partial '16383:'
    refute_line --partial '153.61.0.0/16'
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]

    # 2. Moving to custom pref_base=20000 succeeds without touching 16382.
    TUN_DIR_PREF_BASE=20000
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 10.99.0.0/16 lookup 500'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2000'

    # 3. Moving pref_base back to 16384 conflicts with the foreign rule on 16382 and keeps 19998 intact.
    TUN_DIR_PREF_BASE=16384
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    run ip rule show
    assert_line $'16382:\tfrom all to 10.99.0.0/16 lookup 500'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2000'
    refute_line --partial '16383:'
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "19998 19999"
}

@test "guard_sync_svcroute: refuses to install ip rules when ownership record cannot be written" {
    load_guard

    # Point GUARD_STATE_DIR at a symlink so writing svcroute/svcroute.lines fails.
    local target="$BATS_TEST_TMPDIR/real_guards"
    mkdir -p "$target"
    GUARD_STATE_DIR="$BATS_TEST_TMPDIR/symlink_guards"
    ln -s "$target" "$GUARD_STATE_DIR"

    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1

    run ip rule show
    refute_line --partial '153.61.0.0/16'
    refute_line --partial '16382:'
    refute_line --partial '16383:'
}

@test "guard_sync_svcroute and guard_clear_svcroute: verify per-rule ownership on recorded prefs (preserve foreign rules added later)" {
    load_guard

    # 1. First install succeeds: svcroute records "16382 16383", svcroute.lines records rules at 16382.
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_success
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute")" "16382 16383"

    # 2. Admin adds an unrelated destination rule on the standby pref 16383 (already listed in svcroute!).
    ip rule add pref 16383 from all to 10.99.0.0/16 lookup 500

    # 3. Next sync must detect the foreign rule on 16383, refuse to clobber it, and keep our 16382 rules intact.
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "foreign ip rule at pref 16383"
    run ip rule show
    assert_line $'16383:\tfrom all to 10.99.0.0/16 lookup 500'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'

    # 4. guard_clear_svcroute must remove ONLY our recorded rules on 16382 and leave admin's rule on 16383 untouched.
    run guard_clear_svcroute
    assert_success
    run ip rule show
    assert_line $'16383:\tfrom all to 10.99.0.0/16 lookup 500'
    refute_line --partial '153.61.0.0/16'
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
}

@test "guard_sync_svcroute and guard_clear_svcroute: refuse ambiguous ip rule del when earlier narrower rule shares dst and action" {
    load_guard

    # Pre-place a narrower foreign rule at 16382 with same dst+action but narrower src (from 192.168.1.50).
    # It is NOT svcroute-shaped, so guard_sync_svcroute installs our broader rule after it at 16382.
    ip rule add pref 16382 from 192.168.1.50 to 153.61.0.0/16 lookup 2000
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_success

    # 1. Switching to table 2001 installs on 16383 and tries to clear 16382 via _guard_svcroute_clear_owned:
    #    deleting "from all to 153.61.0.0/16 lookup 2000" at 16382 would match the earlier narrower rule in Linux!
    : > /tmp/bats_ip_calls.log
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2001\nfrom all to 153.61.0.0/16 prohibit'
    assert_failure 1
    assert_output --partial "ambiguous"
    refute grep -qE '^ip rule del pref 16382 from all to 153\.61\.0\.0/16 lookup 2000$' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16382:\tfrom 192.168.1.50 to 153.61.0.0/16 lookup 2000'

    # 2. guard_clear_svcroute must also refuse ambiguous delete on 16382, preserve foreign rule and records, and return 1.
    : > /tmp/bats_ip_calls.log
    run guard_clear_svcroute
    assert_failure 1
    assert_output --partial "ambiguous"
    refute grep -qE '^ip rule del pref 16382 from all to 153\.61\.0\.0/16 lookup 2000$' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16382:\tfrom 192.168.1.50 to 153.61.0.0/16 lookup 2000'
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
}

@test "guard_clear_svcroute: refuses clean clear and keeps metadata when svcroute.lines is lost while recorded prefs still hold rules" {
    load_guard

    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    assert_success
    printf 'anthropic ovpnc1 2000\n' > "$GUARD_STATE_DIR/svcroute.tables"

    # Simulate loss/truncation of svcroute.lines while svcroute pref record and kernel rules remain.
    rm -f "$GUARD_STATE_DIR/svcroute.lines"

    : > /tmp/bats_ip_calls.log
    run guard_clear_svcroute
    assert_failure 1
    refute grep -qE '^ip rule del ' /tmp/bats_ip_calls.log
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.tables" ]
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'

    # Once rules are actually absent on recorded prefs, guard_clear_svcroute cleans up orphaned metadata and succeeds.
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000
    ip rule del pref 16382 from all to 153.61.0.0/16 prohibit
    run guard_clear_svcroute
    assert_success
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
}

@test "guard_sync_svcroute: rollback refuses ambiguous ip rule del and keeps ownership record for unrolled rule" {
    load_guard

    # Pre-place a narrower foreign rule at 16382 sharing dst+action with our first rule.
    ip rule add pref 16382 from 192.168.1.50 to 153.61.0.0/16 lookup 2000

    # Fail the 2nd ip rule add so guard_sync_svcroute enters rollback for the 1st rule.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && $* == *"160.79.104.0/21"* ]]; then
            return 2
        fi
        command ip "$@"
    }
    : > /tmp/bats_ip_calls.log
    run guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 160.79.104.0/21 lookup 2000'
    assert_failure 1
    unset -f ip

    # Rollback MUST NOT issue ambiguous ip rule del on 16382 for 153.61.0.0/16, must keep foreign
    # rule intact, and must keep ownership records for our installed rule.
    assert_output --partial "ambiguous"
    refute grep -qE '^ip rule del pref 16382 from all to 153\.61\.0\.0/16 lookup 2000$' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16382:\tfrom 192.168.1.50 to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
    run cat "$GUARD_STATE_DIR/svcroute.lines"
    assert_line '16382: from all to 153.61.0.0/16 lookup 2000'
}
