#!/usr/bin/env bats

# The ip mock's rule list as the fuse at pref 0 needs it: goto and nop, the firmware's
# "ip rule flush", the order of the rules at pref 0, and the local rule, which "ip rule del pref 0"
# without other selectors deletes on a router.

load '../test_helper'

@test "ip mock: goto and nop rules read back as iproute2 prints them" {
    load_common
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 1 nop
    run ip rule show
    assert_success
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1'
    assert_line $'1:\tfrom all nop'
}

@test "ip mock: a goto whose target holds no rule is listed unresolved" {
    load_common
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    run ip rule show
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1 [unresolved]'
    ip rule add pref 1 nop
    run ip rule show
    assert_line $'0:\tfrom 192.168.1.3 iif br0 goto 1'
    refute_output --partial '[unresolved]'
}

@test "ip mock: pref-0 rules come right after the local rule, in the order they went in" {
    load_common
    ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    run ip rule show
    assert_line --index 0 $'0:\tfrom all lookup local'
    assert_line --index 1 $'0:\tfrom 192.168.1.3 iif br0 goto 1 [unresolved]'
    assert_line --index 2 $'0:\tfrom 192.168.1.3 iif br0 prohibit'
    assert_line --index 3 $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
}

@test "ip mock: flush keeps pref 0 and the local rule, takes the rest" {
    load_common
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule add pref 1 nop
    ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000
    ip rule flush
    run ip rule show
    assert_success
    assert_output $'0:\tfrom all lookup local\n0:\tfrom 192.168.1.3 iif br0 goto 1 [unresolved]\n0:\tfrom 192.168.1.3 iif br0 prohibit'
}

@test "ip mock: del pref 0 alone deletes the local rule and leaves the marker" {
    load_common
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule del pref 0
    run ip rule show
    refute_line $'0:\tfrom all lookup local'
    assert_line $'0:\tfrom 192.168.1.3 iif br0 prohibit'
    [ -e /tmp/bats_test_ip_local_deleted ]
    # Deleted on purpose here: the teardown fails every other test that leaves the marker.
    rm -f /tmp/bats_test_ip_local_deleted
}

@test "ip mock: del with selectors takes the first identical goto" {
    load_common
    ip rule add pref 1 nop
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.8 iif br0 goto 1
    ip rule del pref 0 from 192.168.1.3 iif br0 goto 1
    run ip rule show
    refute_line --partial 'from 192.168.1.3'
    assert_line $'0:\tfrom 192.168.1.8 iif br0 goto 1'
}

@test "ip mock: multiple prohibit routes coexist, filter by proto, and delete independently" {
    load_common
    ip -4 route add prohibit 153.61.0.0/16 proto 199 table main
    ip -4 route add prohibit 160.79.104.0/21 proto 199 table main
    ip -4 route add 192.168.50.0/24 dev br0 proto kernel scope link table main

    # Unfiltered show keeps "proto 199" in the printed route.
    run ip -4 route show table main
    assert_success
    assert_line "prohibit 153.61.0.0/16 proto 199"
    assert_line "prohibit 160.79.104.0/21 proto 199"

    # Filtered show omits the matched selector pair, as real iproute2 does.
    run ip -4 route show table main proto 199
    assert_success
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 160.79.104.0/21"
    refute_output --partial "proto 199"
    [ "${#lines[@]}" -eq 2 ]

    # Stripping a middle selector preserves clean single-space separation.
    run ip -4 route show table main dev br0
    assert_success
    assert_output "192.168.50.0/24 proto kernel scope link"

    ip -4 route del prohibit 153.61.0.0/16 proto 199 table main

    run ip -4 route show table main proto 199
    assert_success
    assert_output "prohibit 160.79.104.0/21"

    # Deleting with proto 199 leaves a foreign prohibit route with a different proto intact.
    ip -4 route add prohibit 216.73.216.0/22 proto static table main
    ip -4 route del prohibit 216.73.216.0/22 proto 199 table main
    run ip -4 route show table main
    assert_success
    assert_line "prohibit 160.79.104.0/21 proto 199"
    assert_line "prohibit 216.73.216.0/22 proto static"
}

@test "ip mock: route show table <T> default returns explicit route or main fallback" {
    load_common
    ip -4 route add prohibit 153.61.0.0/16 proto 199 table main

    # No explicit default route in main: falls back to BATS_IP_DEFAULT_ROUTE4.
    run ip -4 route show table main default
    assert_success
    assert_output "default via 192.168.100.1 dev eth2.4  metric 1000"

    BATS_IP_DEFAULT_ROUTE4="default dev wgc1" run ip -4 route show table main default
    assert_success
    assert_output "default dev wgc1"

    BATS_IP_DEFAULT_ROUTE4="" run ip -4 route show table main default
    assert_success
    refute_output

    # Non-main table with no default route stays empty (no main fallback).
    run ip -4 route show table ovpnc1 default
    assert_success
    refute_output

    # Explicit default route stored in ROUTES_FILE wins over fallback.
    ip -4 route add default via 10.8.0.1 dev tun11 table main
    run ip -4 route show table main default
    assert_success
    assert_output "default via 10.8.0.1 dev tun11"

    ip -4 route add default via 10.9.0.1 dev tun12 table ovpnc1
    run ip -4 route show table ovpnc1 default
    assert_success
    assert_output "default via 10.9.0.1 dev tun12"
}

@test "ip mock: route flush proto <N> table <T> leaves non-matching routes intact" {
    load_common
    ip -4 route add default via 10.8.0.1 dev tun11 table ovpnc1
    ip -4 route add 10.8.0.0/24 dev tun11 proto kernel scope link table ovpnc1
    ip -4 route add prohibit 153.61.0.0/16 proto 199 table ovpnc1
    ip -4 route add prohibit 160.79.104.0/21 proto 199 table ovpnc1
    ip -4 route add prohibit 153.61.0.0/16 proto 199 table main

    ip route flush proto 199 table ovpnc1

    run ip -4 route show table ovpnc1
    assert_success
    assert_line "default via 10.8.0.1 dev tun11"
    assert_line "10.8.0.0/24 dev tun11 proto kernel scope link"
    refute_line --partial "proto 199"
    [ "${#lines[@]}" -eq 2 ]

    # main table untouched by flushing ovpnc1
    run ip -4 route show table main proto 199
    assert_success
    assert_output "prohibit 153.61.0.0/16"
    run ip -4 route show table main
    assert_success
    assert_line "prohibit 153.61.0.0/16 proto 199"

    # Reversed argument order: flush table <T> proto <N>
    ip -4 route add 192.168.50.0/24 dev br0 proto kernel scope link table main
    ip -4 route flush table main proto 199
    run ip -4 route show table main
    assert_success
    assert_output "192.168.50.0/24 dev br0 proto kernel scope link"
}
