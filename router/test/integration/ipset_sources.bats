#!/usr/bin/env bats

# test/integration/ipset_sources.bats
# Integration tests to verify IPSet source availability and full parse
# These tests require network connectivity

load '../test_helper'

setup() {
    # Skip all tests if no network connectivity
    if ! ping -c 1 -W 5 github.com >/dev/null 2>&1; then
        skip "No network connectivity"
    fi
}

# ============================================================================
# Loyalsoldier/geoip via GitHub raw
# ============================================================================

@test "loyalsoldier-raw: ru zone is downloadable" {
    run curl -sS --max-time 30 -o /dev/null -w "%{http_code}" \
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt"
    assert_success
    assert_output "200"
}

@test "loyalsoldier-raw: ru zone parses cleanly through _ipset_parse_zone (strips IPv6)" {
    load_ipset_module
    local raw="$BATS_TEST_TMPDIR/loyalsoldier_raw_ru.txt"
    local parsed="$BATS_TEST_TMPDIR/loyalsoldier_raw_ru.v4"
    run curl -fsSL --max-time 30 -o "$raw" \
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt"
    assert_success

    run _ipset_parse_zone "$raw" "$parsed"
    assert_success
    [ -s "$parsed" ]
    run grep ':' "$parsed"
    assert_failure
}

@test "loyalsoldier-raw: us zone is downloadable" {
    run curl -sS --max-time 30 -o /dev/null -w "%{http_code}" \
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/us.txt"
    assert_success
    assert_output "200"
}

# ============================================================================
# Loyalsoldier/geoip via jsDelivr CDN
# ============================================================================

@test "loyalsoldier-jsdelivr: ru zone is downloadable and parses cleanly" {
    load_ipset_module
    local raw="$BATS_TEST_TMPDIR/loyalsoldier_cdn_ru.txt"
    local parsed="$BATS_TEST_TMPDIR/loyalsoldier_cdn_ru.v4"
    run curl -fsSL --max-time 30 -o "$raw" \
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt"
    assert_success

    run _ipset_parse_zone "$raw" "$parsed"
    assert_success
    [ -s "$parsed" ]
    run grep ':' "$parsed"
    assert_failure
}

# ============================================================================
# ipverse/geo-ip-blocks via GitHub
# ============================================================================

@test "ipverse: ru zone is downloadable and parses cleanly" {
    load_ipset_module
    local raw="$BATS_TEST_TMPDIR/ipverse_ru.txt"
    local parsed="$BATS_TEST_TMPDIR/ipverse_ru.v4"
    run curl -fsSL --max-time 30 -o "$raw" \
        "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/ru/ru-ipv4.txt"
    assert_success

    run _ipset_parse_zone "$raw" "$parsed"
    assert_success
    [ -s "$parsed" ]
}
