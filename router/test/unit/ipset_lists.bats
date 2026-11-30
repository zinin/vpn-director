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
    parse '10.0.0.0/8\n10.0.0.0/9\n'
    assert_output "2 16777216"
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

# ============================================================================
# Facts - per country and per source, under <data_dir>/ipsets
# ============================================================================

# facts <cc> <jq filter> - a field of the facts file of <cc>, compact
facts() { jq -c "$2" "$IPS_BDR_DIR/ipsets/$1.facts.json"; }

@test "_facts_accept: a new fingerprint starts the source's clock, the same one keeps it" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_accept ru Loyalsoldier aaa 1100 1767400000
    run facts ru '[.since, .source, .accepted, .addresses, .sources.Loyalsoldier.changed, .sources.Loyalsoldier.accepted, .sources.Loyalsoldier.outcome]'
    assert_output '[1767300000,"Loyalsoldier",1767400000,1100,1767300000,1767400000,"accepted"]'
    _facts_accept ru Loyalsoldier bbb 1100 1767500000
    run facts ru '.sources.Loyalsoldier.changed'
    assert_output '1767500000'
}

@test "_facts_accept: each source keeps its own clock" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_accept ru ipverse xxx 1000 1767400000
    _facts_accept ru Loyalsoldier aaa 1000 1767500000
    run facts ru '[.source, .sources.Loyalsoldier.changed, .sources.ipverse.changed]'
    assert_output '["Loyalsoldier",1767300000,1767400000]'
}

@test "_facts_turned_down: records the outcome and keeps the baseline" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_turned_down ru Loyalsoldier refused "71% of its previous list" 1767400000
    run facts ru '.sources.Loyalsoldier | [.outcome, .why, .at, .addresses, .accepted]'
    assert_output '["refused","71% of its previous list",1767400000,1000,1767300000]'
}

@test "_facts_read: a file that is no facts object counts as none" {
    load_ipset_module
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'garbage' > "$IPS_BDR_DIR/ipsets/ru.facts.json"
    [ "$(_facts_read ru 2>/dev/null)" = '{}' ]
    grep -q "Facts of 'ru' cannot be read; they start over" "$LOG_FILE"
}

@test "facts: nothing is recorded while the clock reads before 2026" {
    load_ipset_module
    run _facts_accept ru Loyalsoldier aaa 1000 1500000000
    assert_failure 1
    run _facts_turned_down ru Loyalsoldier "not downloaded" "" 1500000000
    assert_failure 1
    [ ! -e "$IPS_BDR_DIR/ipsets/ru.facts.json" ]
}

@test "ipset_facts_prune: drops the facts of countries no longer required" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_accept by Loyalsoldier bbb 1000 1767300000
    ipset_facts_prune ru
    [ -e "$IPS_BDR_DIR/ipsets/ru.facts.json" ]
    [ ! -e "$IPS_BDR_DIR/ipsets/by.facts.json" ]
}

# ============================================================================
# _ipset_fetch, ipset_update - the sources, the size check, keeping a list
# ============================================================================

NOW=1769817600   # 2026-01-31T00:00:00Z
DAY=86400

# source_url <n> <cc> - URL n of IPSET_SOURCES for <cc>
source_url() {
    local u
    u=$(sed -n "${1}p" <<< "$IPSET_SOURCES" | awk '{ print $2 }')
    printf '%s\n' "${u//\{cc\}/$2}"
}

# nets <n> - n /24 networks of 10.0.0.0/16, 256 addresses each
nets() {
    local i
    for ((i = 0; i < $1; i++)); do printf '10.0.%d.0/24\n' "$i"; done
}

# serve <url> <content> - what the fake download_file answers for <url>
serve() {
    mkdir -p "$BATS_TEST_TMPDIR/served"
    printf '%s\n' "$2" > "$BATS_TEST_TMPDIR/served/$(printf '%s' "$1" | sha256sum | cut -c1-16)"
}

# fake_downloads - download_file answers from serve(), logs each URL, and for a URL on a host of
# HANG_HOST (space-separated) spends 31 s of VPD_NOW and fails
fake_downloads() {
    export VPD_NOW=$NOW
    download_file() {
        printf '%s\n' "$1" >> "$BATS_TEST_TMPDIR/downloads"
        local host
        for host in ${HANG_HOST:-}; do
            if [[ $1 == *"://$host/"* ]]; then
                VPD_NOW=$((VPD_NOW + 31))
                return 1
            fi
        done
        local f
        f="$BATS_TEST_TMPDIR/served/$(printf '%s' "$1" | sha256sum | cut -c1-16)"
        [[ -f $f ]] && cp "$f" "$2"
    }
}

@test "IPSET_SOURCES: Loyalsoldier, the same through jsDelivr, then ipverse" {
    load_ipset_module
    run source_url 1 ru
    assert_output "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt"
    run source_url 2 ru
    assert_output "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt"
    run source_url 3 ru
    assert_output "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/ru/ru-ipv4.txt"
    run awk '{ print $1 }' <<< "$IPSET_SOURCES"
    assert_output $'Loyalsoldier\nLoyalsoldier\nipverse'
}

@test "_ipset_fetch: takes the first source whose file is accepted" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" "$(nets 4)"
    serve "$(source_url 3 ru)" "$(nets 8)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE $IPSET_FETCHED_NETWORKS $IPSET_FETCHED_ADDRESSES" = "Loyalsoldier 4 1024" ]
    run cat "$BATS_TEST_TMPDIR/downloads"
    assert_output "$(source_url 1 ru)"
}

@test "_ipset_fetch: falls back to jsDelivr, then to ipverse" {
    load_ipset_module; fake_downloads
    serve "$(source_url 2 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    serve "$(source_url 3 by)" "$(nets 2)"
    _ipset_fetch by "$BATS_TEST_TMPDIR/list2"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    run facts by '.sources.Loyalsoldier | [.outcome, .at]'
    assert_output "[\"not downloaded\",$NOW]"
}

@test "_ipset_fetch: refuses a file under 80% of the same source's last list" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    run facts ru '.sources.Loyalsoldier | [.outcome, .why, .addresses]'
    assert_output '["refused","75% of its previous list",1024]'
}

@test "_ipset_fetch: measures a source against its own last list, not another's" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 2 * DAY))
    _facts_accept ru ipverse xxx 4096 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
}

@test "_ipset_fetch: holds a source's first file to the list the set holds" {
    load_ipset_module; fake_downloads
    _facts_accept ru ipverse xxx 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    run _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    assert_failure 1
    run facts ru '.sources.Loyalsoldier.why'
    assert_output '"75% of its previous list"'
}

@test "_ipset_fetch: a list from before this version is measured by its dump" {
    load_ipset_module; fake_downloads
    mkdir -p "$IPS_BDR_DIR/ipsets"
    { echo "create ru hash:net family inet hashsize 1024 maxelem 1024"; nets 4 | sed 's/^/add ru /'; } > "$IPS_BDR_DIR/ipsets/ru.dump"
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    run _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    assert_failure 1
    run facts ru '.sources.Loyalsoldier.why'
    assert_output '"75% of its previous list"'
}

@test "_ipset_fetch: without a baseline any file with a network passes" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" "$(nets 1)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_ADDRESSES" = 256 ]
}

@test "_ipset_fetch: IPSET_ACCEPT_SMALLER takes a list that shrank" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    IPSET_ACCEPT_SMALLER=1 _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE $IPSET_FETCHED_ADDRESSES" = "Loyalsoldier 768" ]
}

@test "_ipset_fetch: an HTML page or a cut file is refused and the next source tried" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" '<!DOCTYPE html><html>404</html>'
    serve "$(source_url 2 ru)" "$(nets 2)"$'\n192.0.2.'
    serve "$(source_url 3 ru)" "$(nets 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    run facts ru '.sources.Loyalsoldier | [.outcome, .why]'
    assert_output '["refused","line 3: not an IPv4 network"]'
}

@test "_ipset_fetch: a host that does not answer is skipped for the rest of the run" {
    load_ipset_module; fake_downloads
    export HANG_HOST=raw.githubusercontent.com
    serve "$(source_url 2 ru)" "$(nets 2)"
    serve "$(source_url 2 by)" "$(nets 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/l1"
    _ipset_fetch by "$BATS_TEST_TMPDIR/l2"
    run cat "$BATS_TEST_TMPDIR/downloads"
    assert_output "$(source_url 1 ru)"$'\n'"$(source_url 2 ru)"$'\n'"$(source_url 2 by)"
    grep -q "raw.githubusercontent.com did not answer; skipping it for the rest of this run" "$LOG_FILE"
}

@test "_ipset_fetch: a quick failure does not skip its host" {
    load_ipset_module; fake_downloads
    serve "$(source_url 2 ru)" "$(nets 2)"
    serve "$(source_url 2 by)" "$(nets 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/l1"
    _ipset_fetch by "$BATS_TEST_TMPDIR/l2"
    run grep -c "^$(source_url 1 by)\$" "$BATS_TEST_TMPDIR/downloads"
    assert_output 1
}

@test "ipset_update: records the facts of a list it builds" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" "$(nets 4)"
    run ipset_update ru
    assert_success
    run facts ru '[.source, .addresses]'
    assert_output '["Loyalsoldier",1024]'
    [ -s "$IPS_BDR_DIR/ipsets/ru.dump" ]
}

@test "ipset_update: keeps the loaded set when no file is accepted" {
    load_ipset_module; fake_downloads
    run ipset_update ru
    assert_failure 1
    assert_output --partial "Country list 'ru' not updated; kept the list it holds"
}

@test "ipset_update: restores the dump of a set that is not loaded" {
    load_ipset_module; fake_downloads
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/by.dump"
    : > /tmp/bats_ipset_calls.log
    run ipset_update by
    assert_failure 1
    grep -q '^ipset restore -!' /tmp/bats_ipset_calls.log
}

@test "ipset_update: no set, no dump and no file is no list" {
    load_ipset_module; fake_downloads
    run ipset_update by
    assert_failure 2
    assert_output --partial "No country list for 'by'"
}

@test "ipset_update_all: tries every country and sorts the failures" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 kz)" "$(nets 2)"
    ipset_update_all ru by kz
    [ "${IPSET_NOT_UPDATED[*]}" = ru ]
    [ "${IPSET_MISSING[*]}" = by ]
}

@test "ipset_ensure: a forced ensure keeps the loaded set when no file is accepted" {
    load_ipset_module; fake_downloads
    IPSET_FORCE_UPDATE=1 run ipset_ensure ru
    assert_success
}

# ============================================================================
# ipset_verdict, ipset_verdict_write - are the lists stale, and the file for watchd
# ============================================================================

@test "ipset_verdict: fresh lists give no reason" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    run ipset_verdict ru
    assert_success
    assert_output ""
}

@test "ipset_verdict: a required country without a set or a dump has no list" {
    load_ipset_module; export VPD_NOW=$NOW
    run ipset_verdict by
    assert_output "by: no list"
}

@test "ipset_verdict: nothing accepted for more than 7 days" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 8 * DAY))
    _facts_turned_down ru Loyalsoldier "not downloaded" "" $((NOW - DAY))
    run ipset_verdict ru
    assert_output "ru: no list accepted since 2026-01-23; Loyalsoldier not downloaded"
}

@test "ipset_verdict: a week on ipverse while Loyalsoldier is refused" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 8 * DAY))
    _facts_accept ru ipverse xxx 1024 $((NOW - DAY))
    _facts_turned_down ru Loyalsoldier refused "71% of its previous list" $((NOW - DAY))
    run ipset_verdict ru
    assert_output "ru: no list from Loyalsoldier since 2026-01-23, on ipverse; Loyalsoldier refused: 71% of its previous list"
}

@test "ipset_verdict: a country Loyalsoldier never served counts from its first list" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru ipverse xxx 1024 $((NOW - 8 * DAY))
    _facts_accept ru ipverse xxx 1024 $((NOW - DAY))
    run ipset_verdict ru
    assert_output "ru: no list from Loyalsoldier since 2026-01-23, on ipverse; Loyalsoldier not tried yet"
}

@test "ipset_verdict: every list unchanged for more than 14 days" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 15 * DAY))
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    _facts_accept us Loyalsoldier bbb 1024 $((NOW - 30 * DAY))
    _facts_accept us Loyalsoldier bbb 1024 $((NOW - DAY))
    run ipset_verdict ru us
    assert_output $'ru: unchanged at Loyalsoldier since 2026-01-16\nus: unchanged at Loyalsoldier since 2026-01-01'
}

@test "ipset_verdict: a small unchanged list beside a changing one is no reason" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    _facts_accept us Loyalsoldier bbb 1024 $((NOW - 30 * DAY))
    _facts_accept us Loyalsoldier bbb 1024 $((NOW - DAY))
    run ipset_verdict ru us
    assert_output ""
}

@test "ipset_verdict: a country without a change history keeps rule 3 quiet" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 15 * DAY))
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    run ipset_verdict ru us
    assert_output ""
}

@test "ipset_verdict: a clock that went back counts no time" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW + 30 * DAY))
    run ipset_verdict ru
    assert_output ""
}

@test "ipset_verdict: a list from before this version counts from its dump" {
    load_ipset_module; export VPD_NOW=$NOW
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create us hash:net family inet hashsize 1024 maxelem 1024\nadd us 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/us.dump"
    touch -d "@$((NOW - 8 * DAY))" "$IPS_BDR_DIR/ipsets/us.dump"
    run ipset_verdict us
    assert_output "us: no list accepted since 2026-01-23; Loyalsoldier not tried yet"
}

@test "ipset_verdict_write: writes the verdict for watchd" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    ipset_verdict_write ru by
    run jq -c . "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output '{"version":1,"checked":"2026-01-31T00:00:00Z","countries":["by","ru"],"stale":true,"reasons":["by: no list"],"pending":[]}'
    run stat -c %a "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output 644
    [ "${IPSET_REASONS[*]}" = "by: no list" ]
}

@test "ipset_verdict_write: fresh lists, and none required, are not stale" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    ipset_verdict_write ru
    run jq -c '[.stale, .reasons]' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output '[false,[]]'
    ipset_verdict_write
    run jq -c '[.countries, .stale]' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output '[[],false]'
}

@test "ipset_verdict_write: at most 16 reasons of at most 200 characters" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 8 * DAY))
    _facts_turned_down ru Loyalsoldier refused "$(printf 'x%.0s' {1..300})" $((NOW - DAY))
    ipset_verdict_write ru ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be
    run jq -r '.reasons | length, .[15], (map(length) | max)' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output $'16\nand 6 more\n200'
}

@test "ipset_verdict_write: a verdict that cannot be written is a WARN" {
    load_ipset_module; export VPD_NOW=$NOW
    mkdir -p "$IPS_BDR_DIR/ipsets"
    chmod 555 "$IPS_BDR_DIR/ipsets"
    run ipset_verdict_write ru
    chmod 755 "$IPS_BDR_DIR/ipsets"
    assert_success
    assert_output --partial "Cannot write $IPS_BDR_DIR/ipsets/freshness.json; watchd keeps the last verdict"
}

@test "ipset_verdict_write: nothing is written while the clock reads before 2026" {
    load_ipset_module; export VPD_NOW=1500000000
    run ipset_verdict_write ru
    assert_success
    assert_output --partial "The clock reads before 2026; the verdict of the country lists is not written"
    [ ! -e "$IPS_BDR_DIR/ipsets/freshness.json" ]
}

# ============================================================================
# Fixes after the review of the whole branch
# ============================================================================

# int_mod_awk - for the rest of the test, an awk whose "%" takes the quotient as a C int, as
# BusyBox's did before 1.22 (L_d -= (int)(L_d / R_d) * R_d), the int saturating on ARM: an
# address of 128.0.0.0 or more taken modulo 1 is not 0 there. From 1.22 on, Asuswrt-Merlin's
# 1.25.1 among them, the quotient is a long long.
int_mod_awk() {
    local real_awk
    real_awk=$(command -v awk)
    mkdir -p "$BATS_TEST_TMPDIR/intmod"
    cat > "$BATS_TEST_TMPDIR/intmod/awk" <<WRAP
#!/bin/bash
args=()
program_seen=0
while [ \$# -gt 0 ]; do
    case \$1 in
        -v) args+=("\$1" "\$2"); shift 2 ;;
        -*) args+=("\$1"); shift ;;
        *)
            if [ \$program_seen -eq 0 ]; then
                prog=\$(printf '%s' "\$1" | sed -E 's/([A-Za-z_][A-Za-z_0-9]*(\[[^]]*\])?) % ([A-Za-z_][A-Za-z_0-9]*(\[[^]]*\])?)/int_mod(\1, \3)/g')
                args+=("function int_mod(a, b,  q) { q = a / b; if (q >= 2147483648) q = 2147483647; else if (q < -2147483648) q = -2147483648; else q = int(q); return a - q * b }
\$prog")
                program_seen=1
            else
                args+=("\$1")
            fi
            shift ;;
    esac
done
exec $real_awk "\${args[@]}"
WRAP
    chmod +x "$BATS_TEST_TMPDIR/intmod/awk"
    PATH="$BATS_TEST_TMPDIR/intmod:$PATH"
    hash -r
}

@test "_zone_parse: a /32 at 128.0.0.0 or above passes an awk whose % casts to int" {
    load_ipset_module
    int_mod_awk
    parse '203.0.113.7\n255.255.255.254/31\n192.0.2.0/24\n'
    assert_success
    assert_output "3 259"
    parse '255.255.255.255/31\n'
    assert_failure
    assert_output "line 1: bits set past the prefix"
}

# octal_input_awk - for the rest of the test, an awk that reads a number with a leading zero in
# its input as octal, as BusyBox's did before 1.36 when built with CONFIG_DESKTOP (getvar_i took
# a string through my_strtod, strtoull base 0): BusyBox 1.25.1, Asuswrt-Merlin's, reads
# "0167772160" as 31454320. gawk --non-decimal-data reads its input the same way.
octal_input_awk() {
    local gawk
    gawk=$(command -v gawk) || skip "no gawk on this machine"
    mkdir -p "$BATS_TEST_TMPDIR/octal"
    printf '#!/bin/sh\nexec %s --non-decimal-data "$@"\n' "$gawk" > "$BATS_TEST_TMPDIR/octal/awk"
    chmod +x "$BATS_TEST_TMPDIR/octal/awk"
    PATH="$BATS_TEST_TMPDIR/octal:$PATH"
    hash -r
}

@test "_zone_parse: an awk that reads a leading zero in its input as octal counts the same" {
    load_ipset_module
    octal_input_awk
    # 1.0.0.0 is 16777216 and 10.0.0.0 is 167772160: below 10^9, and their digits all under 8.
    parse '1.0.0.0/24\n10.0.0.0/8\n10.0.0.0/9\n'
    assert_success
    assert_output "3 16777472"
}

@test "ipset_verdict and status: a facts file with no numbers where times belong runs nothing" {
    load_ipset_module; export VPD_NOW=$NOW
    local mark="$BATS_TEST_TMPDIR/ran"
    mkdir -p "$IPS_BDR_DIR/ipsets"
    # An array that exists: bash evaluates its subscript, and the command in it, even under set -u.
    jq -n --arg x "BASH_VERSINFO[\$(touch $mark)]" '{version: 1, since: $x, source: "Loyalsoldier", accepted: $x,
        addresses: 1024, sources: {Loyalsoldier: {hash: "aaa", changed: $x, accepted: $x,
        addresses: 1024, outcome: "accepted", at: $x, why: ""}}}' > "$IPS_BDR_DIR/ipsets/ru.facts.json"
    run ipset_verdict ru
    assert_success
    assert_output ""
    run _ipset_lists_status ru
    assert_success
    [ ! -e "$mark" ]
}

@test "ipset_verdict and status: a text fact holding the field separator runs nothing" {
    load_ipset_module; export VPD_NOW=$NOW
    local mark="$BATS_TEST_TMPDIR/ran"
    mkdir -p "$IPS_BDR_DIR/ipsets"
    # The fields come back to the shell joined by \u001f: one inside a text fact would shift the
    # payload after it into a time, and the time into bash arithmetic.
    jq -n --arg x "BASH_VERSINFO[\$(touch $mark)]" --argjson t $((NOW - 20 * DAY)) '
        {version: 1, since: $t, source: ("Loyalsoldier\u001f" + $x), accepted: $t, addresses: 1024,
         sources: {Loyalsoldier: {hash: "aaa", changed: $t, accepted: $t, addresses: 1024,
             outcome: ("refused\u001f" + $x), at: $t, why: ("x\u001f" + $x + "\u001f" + $x)}}}' \
        > "$IPS_BDR_DIR/ipsets/ru.facts.json"
    run ipset_verdict ru
    assert_success
    run _ipset_lists_status ru
    assert_success
    [ ! -e "$mark" ]
    refute_output --partial $'\x1f'
}

@test "_ipset_baseline: a count that is no whole number of addresses is no baseline" {
    load_ipset_module
    local n
    for n in 1.5 1e20 -5 4294967297; do
        run _ipset_baseline "{\"version\": 1, \"sources\": {\"Loyalsoldier\": {\"addresses\": $n}}}" \
            Loyalsoldier "$BATS_TEST_TMPDIR/none.dump"
        assert_success
        assert_output ""
    done
    run _ipset_baseline '{"version": 1, "sources": {"Loyalsoldier": {"addresses": 4294967296}}}' \
        Loyalsoldier "$BATS_TEST_TMPDIR/none.dump"
    assert_output 4294967296
}

@test "_ipset_fetch: a source whose hosts are all skipped is recorded as not downloaded" {
    load_ipset_module; fake_downloads
    export HANG_HOST="raw.githubusercontent.com cdn.jsdelivr.net"
    _facts_accept kz Loyalsoldier aaa 512 $((NOW - DAY))
    _ipset_fetch ru "$BATS_TEST_TMPDIR/l1" || true
    _ipset_fetch kz "$BATS_TEST_TMPDIR/l2" || true
    run grep -c "kz" "$BATS_TEST_TMPDIR/downloads"
    assert_output 0
    run facts kz '.sources.Loyalsoldier | [.outcome, .at]'
    assert_output "[\"not downloaded\",$((NOW + 62))]"
}

# under_errexit - run a function the way vpn-director.sh runs it: bats' run clears errexit
under_errexit() { ( set -euo pipefail; "$@" ); }

@test "ipset_facts_prune: facts it cannot remove are a WARN, not the end of the run" {
    load_ipset_module
    _facts_accept by Loyalsoldier bbb 1000 1767300000
    chmod 555 "$IPS_BDR_DIR/ipsets"
    run under_errexit ipset_facts_prune ru
    chmod 755 "$IPS_BDR_DIR/ipsets"
    assert_success
    assert_output --partial "Cannot drop the facts of country list 'by'"
    [ -e "$IPS_BDR_DIR/ipsets/by.facts.json" ]
}

@test "ipset_verdict: a dump written before the clock was set dates nothing" {
    load_ipset_module; export VPD_NOW=$NOW
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create us hash:net family inet hashsize 1024 maxelem 1024\nadd us 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/us.dump"
    touch -d "@100000" "$IPS_BDR_DIR/ipsets/us.dump"
    run ipset_verdict us
    assert_success
    assert_output ""
}

@test "ipset_verdict_write: IPSET_REASONS_TOTAL counts the reasons before the cap" {
    load_ipset_module; export VPD_NOW=$NOW
    ipset_verdict_write ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf
    [ "${#IPSET_REASONS[@]}" = 16 ]
    [ "$IPSET_REASONS_TOTAL" = 21 ]
    ipset_verdict_write
    [ "$IPSET_REASONS_TOTAL" = 0 ]
}

@test "_ipset_fetch: the size check takes 80% exactly and refuses less" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1280 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/l1"
    [ "$IPSET_FETCHED_SOURCE $IPSET_FETCHED_ADDRESSES" = "Loyalsoldier 1024" ]
    _facts_accept by Loyalsoldier bbb 1281 $((NOW - DAY))
    serve "$(source_url 1 by)" "$(nets 4)"
    serve "$(source_url 2 by)" "$(nets 4)"
    run _ipset_fetch by "$BATS_TEST_TMPDIR/l2"
    assert_failure 1
    run facts by '.sources.Loyalsoldier.why'
    assert_output '"79% of its previous list"'
}

# ============================================================================
# Fixes after the Codex review of PR #75
# ============================================================================

@test "_zone_parse: nested networks count their addresses once" {
    load_ipset_module
    parse '10.0.0.0/8\n10.0.0.0/9\n10.1.0.0/16\n192.0.2.0/24\n192.0.2.0/25\n'
    assert_success
    assert_output "5 16777472"
}

@test "_dump_addresses: nested entries of a dump count once" {
    load_ipset_module
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 10.0.0.0/8\nadd ru 10.0.0.0/9\nadd ru 10.0.0.1\n' > "$BATS_TEST_TMPDIR/ru.dump"
    run _dump_addresses "$BATS_TEST_TMPDIR/ru.dump"
    assert_success
    assert_output "16777216"
}

# half_made_ipset <cc> - for the rest of the test, an ipset whose restore creates the set <cc>
# and then fails on an add, as one out of memory does; "list -n", "destroy" and the rest follow it
half_made_ipset() {
    export HALF_MADE="$1" HALF_MARK="$BATS_TEST_TMPDIR/$1.exists"
    ipset() {
        case $1 in
            restore) : > "$HALF_MARK"; return 1 ;;
            destroy) [[ ${2:-} == "$HALF_MADE" ]] && rm -f "$HALF_MARK"; return 0 ;;
            list) [[ ${2:-} == -n && ${3:-} == "$HALF_MADE" && -e $HALF_MARK ]] ;;
            *) return 0 ;;
        esac
    }
}

@test "ipset_update: a set its first build left half made is no list kept" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 by)" "$(nets 4)"
    half_made_ipset by
    run ipset_update by
    assert_failure 2
    [ ! -e "$HALF_MARK" ]
}

@test "_restore_from_cache: a set its restore left half made goes" {
    load_ipset_module
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/by.dump"
    half_made_ipset by
    run _restore_from_cache by "$IPS_BDR_DIR/ipsets/by.dump" 0
    assert_failure
    [ ! -e "$HALF_MARK" ]
}

# ============================================================================
# Dumps: written whole through a temp file, restored only as ipset save writes them
# ============================================================================

# restore_spy - for the rest of the test, an ipset that holds no set and keeps what restore is given
restore_spy() {
    ipset() {
        case $1 in
            restore) cat >> "$BATS_TEST_TMPDIR/restored" ;;
            list) return 1 ;;
        esac
        return 0
    }
}

@test "_restore_from_cache: a dump holding a line ipset save does not write is not restored" {
    load_ipset_module; restore_spy
    mkdir -p "$IPS_BDR_DIR/ipsets"
    local dump="$IPS_BDR_DIR/ipsets/by.dump" c
    for c in 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\nflush XRAY_CLIENTS\n' \
             'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\nadd XRAY_CLIENTS 192.168.1.5\n' \
             'create XRAY_CLIENTS hash:net family inet hashsize 1024 maxelem 1024\nadd XRAY_CLIENTS 192.0.2.0/24\n' \
             'create by hash:ip family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.7\n' \
             'create by hash:net family inet hashsize 1024 maxelem 1024\n' \
             'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\nadd by 192.0.2.\n' \
             'add by 192.0.2.0/24\n' \
             ''; do
        printf '%b' "$c" > "$dump"
        run _restore_from_cache by "$dump" 0
        assert_failure
    done
    [ ! -e "$BATS_TEST_TMPDIR/restored" ]
}

@test "_restore_from_cache: a dump as ipset save writes it is restored" {
    load_ipset_module; restore_spy
    mkdir -p "$IPS_BDR_DIR/ipsets"
    local dump="$IPS_BDR_DIR/ipsets/by.dump"
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024 bucketsize 12 initval 0x5c8e1a2b\nadd by 192.0.2.0/24\nadd by 198.51.100.7\n' > "$dump"
    run _restore_from_cache by "$dump" 0
    assert_success
    cmp "$dump" "$BATS_TEST_TMPDIR/restored"
}

@test "_restore_from_cache: a symlink in place of the dump is not restored" {
    load_ipset_module; restore_spy
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\n' > "$BATS_TEST_TMPDIR/elsewhere"
    ln -s "$BATS_TEST_TMPDIR/elsewhere" "$IPS_BDR_DIR/ipsets/by.dump"
    run _restore_from_cache by "$IPS_BDR_DIR/ipsets/by.dump" 0
    assert_failure
    [ ! -e "$BATS_TEST_TMPDIR/restored" ]
}

@test "_build_country_ipset: a dump ipset save cuts short leaves the dump before it in place" {
    load_ipset_module
    mkdir -p "$IPS_BDR_DIR/ipsets"
    local dump="$IPS_BDR_DIR/ipsets/ru.dump"
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\n' > "$dump"
    cp "$dump" "$BATS_TEST_TMPDIR/before"
    # The set holds 1000 entries (the mock), and save stops after nine of them: a full disk.
    ipset() {
        if [[ $1 == save ]]; then command ipset "$@" | head -n 10; return 0; fi
        command ipset "$@"
    }
    printf '192.0.2.0/24\n198.51.100.0/24\n' > "$BATS_TEST_TMPDIR/list"
    run _build_country_ipset ru "$IPS_BDR_DIR/ipsets" "$BATS_TEST_TMPDIR/list" 2
    assert_success
    assert_output --partial "Cannot save the dump of ipset 'ru'"
    cmp "$dump" "$BATS_TEST_TMPDIR/before"
    run ls -A "$IPS_BDR_DIR/ipsets"
    assert_output "ru.dump"
}

@test "_build_country_ipset: a symlink in place of the dump is replaced, not written through" {
    load_ipset_module
    mkdir -p "$IPS_BDR_DIR/ipsets"
    : > "$BATS_TEST_TMPDIR/elsewhere"
    ln -s "$BATS_TEST_TMPDIR/elsewhere" "$IPS_BDR_DIR/ipsets/ru.dump"
    printf '192.0.2.0/24\n' > "$BATS_TEST_TMPDIR/list"
    run _build_country_ipset ru "$IPS_BDR_DIR/ipsets" "$BATS_TEST_TMPDIR/list" 1
    assert_success
    [ ! -s "$BATS_TEST_TMPDIR/elsewhere" ]
    [ ! -L "$IPS_BDR_DIR/ipsets/ru.dump" ]
    run grep -c '^add ru ' "$IPS_BDR_DIR/ipsets/ru.dump"
    assert_output 1000
}

# ============================================================================
# IPv6 lines: skipped only when they are IPv6
# ============================================================================

@test "_zone_parse: a line with a colon that is no IPv6 network refuses the file" {
    load_ipset_module
    local c
    for c in '1.2.3.4:80' '2001:db8::1::2' '2001:db8:::1' '12345::1' '2001:db8::/129' \
             '2001:db8::/01' ':1:2:3' '1:2:3:' '1:2' '2001:db8::g' '::ffff:192.0.2.256' \
             '1.2::3' '::ffff:192.0.2.1/24/8'; do
        parse "192.0.2.0/24\n$c\n"
        assert_failure
        assert_output "line 2: not an IPv6 network"
    done
}

@test "_zone_parse: IPv6 addresses and networks in every form are skipped" {
    load_ipset_module
    parse '192.0.2.0/24\n::/0\n::1\n::\n2001:db8::/32\nfe80::/10\n2001:db8:0:0:0:0:0:1/128\n1:2:3:4:5:6:7::\n::ffff:192.0.2.1\n2001:DB8::A/64\n'
    assert_success
    assert_output "1 256"
}

# ============================================================================
# A dump that would not be restored is no list
# ============================================================================

@test "ipset_verdict: a dump that would not be restored is no list once the set is gone" {
    load_ipset_module; export VPD_NOW=$NOW
    mkdir -p "$IPS_BDR_DIR/ipsets"
    # The mock holds no set "by"; the dumps are fresh, and there are no facts.
    local c
    for c in '' 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\nflush XRAY_CLIENTS\n'; do
        printf '%b' "$c" > "$IPS_BDR_DIR/ipsets/by.dump"
        run ipset_verdict by
        assert_success
        assert_output "by: no list"
    done
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/by.dump"
    run ipset_verdict by
    assert_success
    assert_output ""
}

@test "_ipset_baseline: a dump that would not be restored is no baseline" {
    load_ipset_module
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\nadd XRAY_CLIENTS 0.0.0.0/1\n' > "$IPS_BDR_DIR/ipsets/by.dump"
    run _ipset_baseline '{}' Loyalsoldier "$IPS_BDR_DIR/ipsets/by.dump"
    assert_success
    assert_output ""
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/by.dump"
    run _ipset_baseline '{}' Loyalsoldier "$IPS_BDR_DIR/ipsets/by.dump"
    assert_output 256
}

# ============================================================================
# A size refusal remembers its file
# ============================================================================

# list_hash <n> - the fingerprint _ipset_fetch gives the list of nets <n>
list_hash() { nets "$1" | LC_ALL=C sort -u | sha256sum | cut -c1-64; }

@test "_ipset_fetch: a size refusal records the refused file" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    run facts ru '.sources.Loyalsoldier.refused'
    assert_output "{\"hash\":\"$(list_hash 3)\",\"addresses\":768,\"baseline\":1024,\"share\":75}"
}

@test "_ipset_fetch: a mirror that gives no file leaves the size refusal standing" {
    load_ipset_module; fake_downloads
    local mirror
    for mirror in none '<html>error</html>'; do
        rm -rf "$IPS_BDR_DIR/ipsets" "$BATS_TEST_TMPDIR/served"
        _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
        serve "$(source_url 1 ru)" "$(nets 3)"
        [[ $mirror == none ]] || serve "$(source_url 2 ru)" "$mirror"
        serve "$(source_url 3 ru)" "$(nets 4)"
        _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
        run facts ru '.sources.Loyalsoldier | [.outcome, .why, .refused.hash]'
        assert_output "[\"refused\",\"75% of its previous list\",\"$(list_hash 3)\"]"
    done
}

@test "_ipset_fetch: a later size refusal of the same source replaces the earlier" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 2)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    run facts ru '.sources.Loyalsoldier | [.why, .refused.hash, .refused.share]'
    assert_output "[\"50% of its previous list\",\"$(list_hash 2)\",50]"
}

@test "_facts_accept and every other outcome drop the refused file" {
    load_ipset_module
    local h; h=$(list_hash 3)
    local -a drops=('_facts_turned_down ru Loyalsoldier "not downloaded" "" "$NOW"'
                    '_facts_turned_down ru Loyalsoldier refused "line 2: not an IPv4 network" "$NOW"'
                    '_facts_accept ru Loyalsoldier bbb 1024 "$NOW"')
    local drop
    for drop in "${drops[@]}"; do
        _facts_turned_down ru Loyalsoldier refused "75% of its previous list" "$NOW" "$h" 768 1024 75
        run facts ru '.sources.Loyalsoldier.refused.hash'
        assert_output "\"$h\""
        eval "$drop"
        run facts ru '.sources.Loyalsoldier.refused'
        assert_output null
    done
}

# ============================================================================
# The refused files that wait for the owner (freshness.json's pending)
# ============================================================================

# pending_facts <cc> <facts json> - write the facts of <cc>
pending_facts() { mkdir -p "$IPS_BDR_DIR/ipsets"; printf '%s\n' "$2" > "$IPS_BDR_DIR/ipsets/$1.facts.json"; }
# refused_facts <cc> <hash> <share> [<source of the set's list>] - facts with a size refusal of Loyalsoldier
refused_facts() {
    pending_facts "$1" "$(jq -nc --arg h "$2" --argjson s "$3" --arg held "${4:-ipverse}" --argjson t "$NOW" \
        '{version: 1, since: $t, source: $held, accepted: $t, addresses: 1024,
          sources: {Loyalsoldier: {outcome: "refused", at: $t, why: "\($s)% of its previous list",
                                   refused: {hash: $h, addresses: 768, baseline: 1024, share: $s}}}}')"
}

@test "ipset_verdict_write: a size refusal of the primary source waits as pending" {
    load_ipset_module; export VPD_NOW=$NOW
    local h; h=$(list_hash 3)
    refused_facts by "$h" 75
    ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output "[{\"country\":\"by\",\"source\":\"Loyalsoldier\",\"fingerprint\":\"$h\",\"share\":75,\"addresses\":768,\"baseline\":1024,\"refused\":\"2026-01-31T00:00:00Z\",\"holding\":\"ipverse\"}]"
}

@test "ipset_verdict_write: nothing waits for another outcome, another source, or no facts" {
    load_ipset_module; export VPD_NOW=$NOW
    pending_facts by '{"version": 1, "source": "ipverse", "sources": {"Loyalsoldier": {"outcome": "not downloaded", "at": 1769817600}}}'
    pending_facts kz '{"version": 1, "source": "Loyalsoldier", "sources": {"ipverse": {"outcome": "refused", "at": 1769817600, "refused": {"hash": "'"$(list_hash 3)"'", "addresses": 768, "baseline": 1024, "share": 75}}}}'
    ipset_verdict_write by kz ru
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output '[]'
}

@test "ipset_verdict_write: a pending entry with a malformed value is left out" {
    load_ipset_module; export VPD_NOW=$NOW
    local h; h=$(list_hash 3)
    local -a bad=("abc" "${h^^}" "${h}0")
    local f
    for f in "${bad[@]}"; do
        refused_facts by "$f" 75
        ipset_verdict_write by
        run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"
        assert_output '[]'
    done
    refused_facts by "$h" 80; ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[]'
    refused_facts by "$h" 75 $'ipv\x1fverse'; ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[]'
    refused_facts by "$h" 75 "$(printf 'x%.0s' {1..65})"; ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[]'
}

@test "ipset_verdict_write: at most 16 entries pending" {
    load_ipset_module; export VPD_NOW=$NOW
    local cc; local -a ccs=()
    for cc in aa ab ac ad ae af ag ah ai aj ak al am an ao ap aq; do
        refused_facts "$cc" "$(list_hash 3)" 75; ccs+=("$cc")
    done
    ipset_verdict_write "${ccs[@]}"
    run jq '.pending | length' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output 16
}

# ============================================================================
# update --accept: the file the owner accepted (IPSET_ACCEPT)
# ============================================================================

@test "_ipset_fetch: the file the owner accepted is taken past the size check" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = taken ]
    grep -q "on the owner's acceptance" "$LOG_FILE"
}

@test "_ipset_fetch: another file of the named country is refused, and said so" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"; serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    export IPSET_ACCEPT="ru=$(list_hash 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier now gives another file, 75% of its previous list" ]
}

@test "_ipset_fetch: an acceptance lifts the check of its own country alone" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"; serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    export IPSET_ACCEPT="by=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    [ -z "${IPSET_ACCEPT_RESULT[ru]:-}" ]
}

@test "_ipset_fetch: the named file is taken from whichever URL of the source gives it" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 2)"; serve "$(source_url 2 ru)" "$(nets 3)"
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = taken ]
}

@test "_ipset_fetch: a named country whose source gave no file, or a passing other one, says so" {
    load_ipset_module; fake_downloads
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier was not downloaded" ]
    _IPSET_DOWN_HOSTS=""; IPSET_ACCEPT_RESULT=()
    HANG_HOST="raw.githubusercontent.com cdn.jsdelivr.net" _ipset_fetch ru "$BATS_TEST_TMPDIR/list" || true
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier did not answer" ]
    _IPSET_DOWN_HOSTS=""; IPSET_ACCEPT_RESULT=()
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier now gives another file, which passed the size check" ]
}

@test "_ipset_fetch: a later URL without a file keeps the reason a file gave" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 2)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier now gives another file, 50% of its previous list" ]
}

@test "ipset_update: a named file whose set fails to build is not taken" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    # No set yet, and ipset restore refuses the build.
    ipset() {
        case $1 in
            restore|list) return 1 ;;
        esac
        return 0
    }
    ipset_update ru || true
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "the set of ru could not be built" ]
}
