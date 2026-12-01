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
