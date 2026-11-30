#!/usr/bin/env bats

# test/integration/ipset_sources.bats
# Network: the sources of the country lists answer, in a form _zone_parse accepts, and are fresh.
# The weekly workflow ipset-sources.yml runs this file; it reaches the real sources.

load '../test_helper'

setup() {
    # Opt-in: test.yml runs every file of router/test/integration on each push and pull request,
    # and a live source or a stale upstream release must not turn those red. The weekly
    # ipset-sources.yml sets VPD_NETWORK_TESTS=1; so does a run by hand.
    [[ ${VPD_NETWORK_TESTS:-0} == 1 ]] ||
        skip "network checks of the country-list sources (VPD_NETWORK_TESTS=1, ipset-sources.yml)"
    # GitHub-hosted runners drop ICMP: the ping that gated these tests skipped every one of them,
    # and the weekly job checked nothing. An HTTPS request decides instead.
    curl -sS --max-time 15 -o /dev/null https://raw.githubusercontent.com/ ||
        skip "raw.githubusercontent.com is unreachable"
}

# source_url <n> <cc> - URL n of IPSET_SOURCES for <cc>
source_url() {
    local u
    u=$(sed -n "${1}p" <<< "$IPSET_SOURCES" | awk '{ print $2 }')
    printf '%s\n' "${u//\{cc\}/$2}"
}

@test "sources: every URL serves ru as a list that passes validation" {
    load_ipset_module
    local n
    for n in 1 2 3; do
        run curl -fsS --max-time 60 -o "$BATS_TEST_TMPDIR/ru.$n" "$(source_url "$n" ru)"
        assert_success
        run _zone_parse "$BATS_TEST_TMPDIR/ru.$n" "$BATS_TEST_TMPDIR/ru.$n.out"
        assert_success
        [ "${output%% *}" -gt 5000 ]
    done
}

@test "sources: Loyalsoldier's file holds IPv6 lines, which the parser skips" {
    load_ipset_module
    curl -fsS --max-time 60 -o "$BATS_TEST_TMPDIR/ru" "$(source_url 1 ru)"
    [ "$(grep -c ':' "$BATS_TEST_TMPDIR/ru")" -gt 0 ]
    run _zone_parse "$BATS_TEST_TMPDIR/ru" "$BATS_TEST_TMPDIR/ru.out"
    assert_success
    run grep -c ':' "$BATS_TEST_TMPDIR/ru.out"
    assert_output 0
}

@test "sources: Loyalsoldier's latest release is at most 14 days old" {
    local -a auth=()
    [[ -z ${GITHUB_TOKEN:-} ]] || auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
    run curl -fsS --max-time 30 "${auth[@]}" https://api.github.com/repos/Loyalsoldier/geoip/releases/latest
    assert_success
    local published
    published=$(jq -r .published_at <<< "$output")
    [ $(( $(date +%s) - $(date -d "$published" +%s) )) -le $((14 * 86400)) ]
}
