#!/usr/bin/env bats

# Country lists of lib/ipset.sh: parsing, facts, fetching, verdict.

load '../test_helper'

# parse <content> - writes <content> (printf %b) to a file and runs _zone_parse on it
parse() {
    printf '%b' "$1" > "$BATS_TEST_TMPDIR/zone"
    rm -f "$BATS_TEST_TMPDIR/out"
    run _zone_parse "$BATS_TEST_TMPDIR/zone" "$BATS_TEST_TMPDIR/out"
}

# ============================================================================
# _zone_parse, _dump_addresses - one line at a time, every address counted
# ============================================================================

@test "_zone_parse: keeps IPv4 networks; skips comments, blank lines, IPv6, a BOM and CRs" {
    load_ipset_module
    parse '\xef\xbb\xbf203.0.113.0/25\r\n# list\n\n  # indented\n198.51.100.7\n2001:db8::/32\n192.0.2.0/24\n'
    assert_success
    assert_output "3 385"
    run cat "$BATS_TEST_TMPDIR/out"
    assert_output $'192.0.2.0/24\n198.51.100.7/32\n203.0.113.0/25'
}

@test "_zone_parse: one bad line refuses the whole file" {
    load_ipset_module
    local c
    for c in '192.0.2.0/24\n<html>\n|line 2: not an IPv4 network' \
             '010.0.2.0/24\n|line 1: not an IPv4 network' \
             '192.0.2.0/33\n|line 1: not an IPv4 network' \
             '192.0.2.0/0\n|line 1: not an IPv4 network' \
             '256.0.2.0/24\n|line 1: not an IPv4 network' \
             '192.0.2.0/24\n192.0.2.\n|line 2: not an IPv4 network' \
             '192.0.2.1/24\n|line 1: bits set past the prefix' \
             '2001:db8::zz/32\n|line 1: not an IPv6 network'; do
        parse "${c%%|*}"
        assert_failure
        assert_output "${c#*|}"
        [ ! -e "$BATS_TEST_TMPDIR/out" ]
    done
}

@test "_zone_parse: a file without an IPv4 network is refused" {
    load_ipset_module
    parse '# comments only\n2001:db8::/32\n'
    assert_failure
    assert_output "no IPv4 network"
}

@test "_zone_parse: a network listed twice counts once" {
    load_ipset_module
    parse '192.0.2.0/24\n192.0.2.0/24\n10.0.0.0/8\n'
    assert_success
    assert_output "2 16777472"
}

@test "_zone_parse: BusyBox awk gives the same answers" {
    command -v busybox >/dev/null 2>&1 || skip "no BusyBox on this machine"
    load_ipset_module
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    printf '#!/bin/sh\nexec busybox awk "$@"\n' > "$BATS_TEST_TMPDIR/bin/awk"
    chmod +x "$BATS_TEST_TMPDIR/bin/awk"
    PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r
    parse '\xef\xbb\xbf198.18.0.0/15\r\n192.0.2.1\n'
    assert_success
    assert_output "2 131073"
    parse '192.0.2.1/24\n'
    assert_output "line 1: bits set past the prefix"
}

@test "_dump_addresses: counts the add lines of an ipset dump" {
    load_ipset_module
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\nadd ru 198.51.100.7\n' > "$BATS_TEST_TMPDIR/ru.dump"
    run _dump_addresses "$BATS_TEST_TMPDIR/ru.dump"
    assert_success
    assert_output "257"
}

@test "_dump_addresses: fails for a missing dump and for one without an add line" {
    load_ipset_module
    run _dump_addresses "$BATS_TEST_TMPDIR/none.dump"
    assert_failure 1
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\n' > "$BATS_TEST_TMPDIR/ru.dump"
    run _dump_addresses "$BATS_TEST_TMPDIR/ru.dump"
    assert_failure 1
}
