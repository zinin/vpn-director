#!/usr/bin/env bats

load '../test_helper'

# Note: load_ipset_module is provided by test_helper.bash
# It loads: common.sh, config.sh, ipset.sh

# ============================================================================
# _next_pow2 - round up to next power of two
# ============================================================================

@test "_next_pow2: returns 1 for input 0" {
    load_ipset_module
    run _next_pow2 0
    assert_success
    assert_output "1"
}

@test "_next_pow2: returns 1 for input 1" {
    load_ipset_module
    run _next_pow2 1
    assert_success
    assert_output "1"
}

@test "_next_pow2: returns 2 for input 2" {
    load_ipset_module
    run _next_pow2 2
    assert_success
    assert_output "2"
}

@test "_next_pow2: rounds 3 up to 4" {
    load_ipset_module
    run _next_pow2 3
    assert_success
    assert_output "4"
}

@test "_next_pow2: rounds 1000 up to 1024" {
    load_ipset_module
    run _next_pow2 1000
    assert_success
    assert_output "1024"
}

@test "_next_pow2: returns exact power of two unchanged" {
    load_ipset_module
    run _next_pow2 512
    assert_success
    assert_output "512"
}

# ============================================================================
# _calc_ipset_size - calculate hashsize with minimum of 1024
# ============================================================================

@test "_calc_ipset_size: returns at least 1024 for 0 entries" {
    load_ipset_module
    run _calc_ipset_size 0
    assert_success
    assert_output "1024"
}

@test "_calc_ipset_size: returns at least 1024 for small entry counts" {
    load_ipset_module
    run _calc_ipset_size 100
    assert_success
    assert_output "1024"
}

@test "_calc_ipset_size: calculates correct size for large sets" {
    load_ipset_module
    # For 10000 entries: buckets = (4*10000+2)/3 = 13334, next pow2 = 16384
    run _calc_ipset_size 10000
    assert_success
    assert_output "16384"
}

# ============================================================================
# _derive_set_name - lowercase or hash for long names
# ============================================================================

@test "_derive_set_name: returns lowercase for short names" {
    load_ipset_module
    run _derive_set_name "RU"
    assert_success
    assert_output "ru"
}

@test "_derive_set_name: returns lowercase for names at limit (31 chars)" {
    load_ipset_module
    local name="abcdefghijklmnopqrstuvwxyz12345"  # 31 chars
    run _derive_set_name "$name"
    assert_success
    assert_output "$name"
}

@test "_derive_set_name: returns 24-char hash for names over 31 chars" {
    load_ipset_module
    local long_name="this_is_a_very_long_ipset_name_that_exceeds_limit"
    # Call directly (not via run) to avoid capturing TRACE logs
    local result
    result=$(_derive_set_name "$long_name")
    # Output should be 24 chars (SHA256 prefix)
    [ ${#result} -eq 24 ]
}

@test "_derive_set_name: hash is deterministic" {
    load_ipset_module
    local long_name="this_is_a_very_long_ipset_name_that_exceeds_limit"
    # Call directly (not via run): run merges the TRACE log line into $output,
    # and its timestamp has second resolution, so two calls on either side of a
    # second boundary differ for a reason that has nothing to do with the hash.
    local first second
    first=$(_derive_set_name "$long_name")
    second=$(_derive_set_name "$long_name")
    [ "$second" = "$first" ]
}

# ============================================================================
# parse_exclude_sets_from_json - extract exclude sets from tunnels JSON
# ============================================================================

@test "parse_exclude_sets_from_json: extracts exclude sets from tunnels JSON" {
    load_ipset_module
    local json='{"wgc1":{"clients":["192.168.50.0/24"],"exclude":["ru","ua"]}}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    echo "$result" | grep -q "ru"
    echo "$result" | grep -q "ua"
}

@test "parse_exclude_sets_from_json: handles multiple tunnels" {
    load_ipset_module
    local json='{"wgc1":{"exclude":["ru"]},"ovpnc1":{"exclude":["cn"]}}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    echo "$result" | grep -q "ru"
    echo "$result" | grep -q "cn"
}

@test "parse_exclude_sets_from_json: deduplicates codes" {
    load_ipset_module
    local json='{"wgc1":{"exclude":["ru"]},"ovpnc1":{"exclude":["ru"]}}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    [ "$(echo "$result" | wc -l)" -eq 1 ]
}

@test "parse_exclude_sets_from_json: handles empty tunnels" {
    load_ipset_module
    local json='{}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    [ -z "$result" ]
}

@test "parse_exclude_sets_from_json: ignores invalid country codes" {
    load_ipset_module
    local json='{"wgc1":{"exclude":["ru","invalid","zz"]}}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    [ "$result" = "ru" ]
}

# ============================================================================
# _ipset_exists - check if ipset exists
# ============================================================================

@test "_ipset_exists: returns success for existing ipset" {
    load_ipset_module
    run _ipset_exists "ru"
    assert_success
}

@test "_ipset_exists: returns failure for non-existing ipset" {
    load_ipset_module
    run _ipset_exists "nonexistent_ipset_xyz"
    assert_failure
}

# ============================================================================
# _ipset_count - get entry count
# ============================================================================

@test "_ipset_count: returns count for existing ipset" {
    load_ipset_module
    run _ipset_count "ru"
    assert_success
    assert_output "1000"
}

# KeeneticOS's kernel reports a set revision whose header has no "Number of
# entries:" line, so the header probe comes back empty. An empty count reads as
# zero in "[[ $cnt -eq 0 ]]", which turned every freshly built set into a
# "ipset 'ru' is empty" warning and left the status column blank - while the set
# held all 11464 entries.
@test "_ipset_count: counts the dump when the kernel's header omits the entry count" {
    load_ipset_module
    export BATS_IPSET_NO_ENTRY_COUNT=1
    run _ipset_count "ru"
    assert_success
    assert_output "1000"
}

@test "_ipset_count: answers 0, never empty, for a set that does not exist" {
    load_ipset_module
    run _ipset_count "nosuchset"
    assert_success
    assert_output "0"
}

# ============================================================================
# ipset_status - show ipset information
# ============================================================================

@test "ipset_status: outputs status header" {
    load_ipset_module
    run ipset_status
    assert_success
    assert_output --partial "IPSet Status"
}

@test "ipset_status: shows entry counts on a kernel whose header omits them" {
    load_ipset_module
    export BATS_IPSET_NO_ENTRY_COUNT=1
    run ipset_status
    assert_success
    assert_output --partial "1000"
}

# Run a function the way vpn-director.sh runs it. Bats' own "run" clears
# errexit, so a command that only fails under "set -e" reports success here -
# which is exactly how the SIGPIPE below stayed invisible to this suite while
# it truncated the report on every router with a country set.
under_errexit() { ( set -euo pipefail; "$@" ); }

@test "ipset_status: reads headers only, never a set's whole member list" {
    # The header carrying name, type and entry count is seven lines; a country
    # set's member list is hundreds of kilobytes. Asking for the whole listing
    # to pick one header line leaves the writer blocked on a full pipe when awk
    # stops at that line: SIGPIPE, which pipefail turns into 141 and errexit
    # turns into "the report ends here". Measured on an RT-AX86U, where "ru"
    # holds 9657 entries: status stopped at "kz" and exited 141, so Tunnel
    # Director and Xray never reached the report at all.
    #
    # The crash itself is not portable - the router's awk stops at the matching
    # line while a development box's gawk drains the rest and survives - so what
    # is pinned here is the request that makes it possible.
    load_ipset_module
    : > /tmp/bats_ipset_calls.log
    run under_errexit ipset_status
    assert_success
    assert_output --partial "bigset"
    assert_output --partial "us"

    run grep -c '^ipset list bigset$' /tmp/bats_ipset_calls.log
    assert_output "0"
}

# ============================================================================
# _is_valid_country_code - validate country codes
# ============================================================================

@test "_is_valid_country_code: returns success for valid code" {
    load_ipset_module
    _is_valid_country_code "ru"
    _is_valid_country_code "ad"
    _is_valid_country_code "zw"
}

@test "_is_valid_country_code: returns failure for invalid code" {
    load_ipset_module
    ! _is_valid_country_code "zz"
}

@test "_is_valid_country_code: returns failure for uppercase" {
    load_ipset_module
    ! _is_valid_country_code "RU"
}

@test "_is_valid_country_code: returns failure for 3-letter code" {
    load_ipset_module
    ! _is_valid_country_code "usa"
}

# ============================================================================
# _normalize_spec - normalize and validate ipset specs
# ============================================================================

@test "_normalize_spec: returns lowercase for uppercase input" {
    load_ipset_module
    run _normalize_spec "RU"
    assert_success
    assert_output "ru"
}

@test "_normalize_spec: trims leading/trailing whitespace" {
    load_ipset_module
    run _normalize_spec "  ru  "
    assert_success
    assert_output "ru"
}

@test "_normalize_spec: rejects comma-separated input (no combo support)" {
    load_ipset_module
    run _normalize_spec "us,ca"
    assert_failure
}

@test "_normalize_spec: returns failure for invalid country code" {
    load_ipset_module
    run _normalize_spec "invalid"
    assert_failure
}

@test "_normalize_spec: returns failure for empty input" {
    load_ipset_module
    run _normalize_spec ""
    assert_failure
}

@test "_normalize_spec: returns failure for whitespace-only input" {
    load_ipset_module
    run _normalize_spec "   "
    assert_failure
}

# ============================================================================
# ipset_ensure - ensure ipsets exist
# ============================================================================

@test "ipset_ensure: returns success for existing ipset" {
    load_ipset_module
    mkdir -p "${IPS_BDR_DIR}/ipsets"
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\n' > "${IPS_BDR_DIR}/ipsets/ru.dump"
    run ipset_ensure "ru"
    assert_success
}

@test "ipset_ensure: normalizes uppercase input" {
    load_ipset_module
    mkdir -p "${IPS_BDR_DIR}/ipsets"
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\n' > "${IPS_BDR_DIR}/ipsets/ru.dump"
    run ipset_ensure "RU"
    assert_success
}

@test "ipset_ensure: rejects invalid country code" {
    load_ipset_module
    run ipset_ensure "invalid"
    assert_failure
}

@test "ipset_ensure: rejects empty input" {
    load_ipset_module
    run ipset_ensure ""
    assert_failure
}

# ============================================================================
# ipset_update - force update ipsets
# ============================================================================

@test "ipset_update: rejects invalid country code" {
    load_ipset_module
    run ipset_update "invalid"
    assert_failure
}

@test "ipset_update: rejects empty input" {
    load_ipset_module
    run ipset_update ""
    assert_failure
}

# ============================================================================
# _try_download_zone - download and validate zone file
# ============================================================================

@test "_try_download_zone: filters comment lines from downloaded file" {
    load_ipset_module

    # Create mock zone file with comments
    local mock_zone="/tmp/bats_mock_zone.txt"
    cat > "$mock_zone" << 'EOF'
# GeoLite2 Country
# Generated: 2024-01-01
1.0.0.0/24
1.1.0.0/16
# Another comment
2.0.0.0/8
EOF

    # Override download_file to copy mock
    download_file() {
        cp "$mock_zone" "$2"
        return 0
    }

    local dest="/tmp/bats_test_dest.txt"
    run _try_download_zone "https://example.com/test.zone" "/tmp/bats_tmp.txt" "$dest"
    assert_success

    # Verify no comments in output
    run grep '^#' "$dest"
    assert_failure

    # Verify CIDRs present
    run grep '1.0.0.0/24' "$dest"
    assert_success

    rm -f "$mock_zone" "$dest"
}

@test "_try_download_zone: rejects file with invalid CIDR format" {
    load_ipset_module

    # Create mock with HTML error page
    local mock_zone="/tmp/bats_mock_html.txt"
    cat > "$mock_zone" << 'EOF'
<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body>Not Found</body></html>
EOF

    download_file() {
        cp "$mock_zone" "$2"
        return 0
    }

    local dest="/tmp/bats_test_dest.txt"
    run _try_download_zone "https://example.com/test.zone" "/tmp/bats_tmp.txt" "$dest"
    assert_failure

    rm -f "$mock_zone" "$dest"
}

@test "_try_download_zone: accepts valid zone file" {
    load_ipset_module

    local mock_zone="/tmp/bats_mock_valid.txt"
    cat > "$mock_zone" << 'EOF'
1.0.0.0/24
2.0.0.0/16
EOF

    download_file() {
        cp "$mock_zone" "$2"
        return 0
    }

    local dest="/tmp/bats_test_dest.txt"
    run _try_download_zone "https://example.com/test.zone" "/tmp/bats_tmp.txt" "$dest"
    assert_success

    [[ -f "$dest" ]]

    rm -f "$mock_zone" "$dest"
}

@test "_try_download_zone: returns failure on download error" {
    load_ipset_module

    download_file() {
        return 1
    }

    run _try_download_zone "https://example.com/test.zone" "/tmp/bats_tmp.txt" "/tmp/bats_dest.txt"
    assert_failure
}

@test "_try_download_zone: rejects file with only comments (empty after filtering)" {
    load_ipset_module

    local mock_zone="/tmp/bats_mock_comments_only.txt"
    cat > "$mock_zone" << 'EOF'
# This file has only comments
# No actual CIDR data
#
EOF

    download_file() {
        cp "$mock_zone" "$2"
        return 0
    }

    local dest="/tmp/bats_test_dest.txt"
    run _try_download_zone "https://example.com/test.zone" "/tmp/bats_tmp.txt" "$dest"
    assert_failure

    rm -f "$mock_zone" "$dest"
}

# ============================================================================
# _try_manual_fallback - manual fallback for interactive mode
# ============================================================================

@test "_try_manual_fallback: skipped in non-interactive mode" {
    load_ipset_module

    # Run with stdin from /dev/null (non-interactive)
    run bash -c '
        export TEST_MODE=1
        export LOG_FILE="/tmp/bats_test.log"
        export VPD_CONFIG_FILE="'"$TEST_ROOT"'/fixtures/vpn-director.json"
        export PATH="'"$TEST_ROOT"'/mocks:$PATH"
        source "'"$LIB_DIR"'/common.sh"
        source "'"$LIB_DIR"'/config.sh"
        source "'"$LIB_DIR"'/ipset.sh" --source-only
        _try_manual_fallback "ru" "/tmp/bats_dest.txt"
    ' < /dev/null

    assert_failure
    # Should not show interactive prompt
    refute_output --partial "Please download"
}

@test "_try_manual_fallback: uses file from fallback path when available" {
    load_ipset_module

    local fallback="/tmp/ru.zone"
    local dest="/tmp/bats_manual_dest.txt"

    # Create valid zone file at fallback path
    cat > "$fallback" << 'EOF'
# Manual download
1.0.0.0/24
2.0.0.0/16
EOF

    # Test the file processing logic directly by redefining the function
    # to skip the TTY check (since we can't simulate a real TTY in tests)
    run bash -c '
        export TEST_MODE=1
        export LOG_FILE="/tmp/bats_test.log"
        export VPD_CONFIG_FILE="'"$TEST_ROOT"'/fixtures/vpn-director.json"
        export PATH="'"$TEST_ROOT"'/mocks:$PATH"
        source "'"$LIB_DIR"'/common.sh"
        source "'"$LIB_DIR"'/config.sh"
        source "'"$LIB_DIR"'/ipset.sh" --source-only

        # Override function to skip TTY check for testing
        _try_manual_fallback_test() {
            local cc="$1" dest="$2"
            local fallback_path="/tmp/${cc}.zone"

            # Skip TTY check in test - simulate user pressed Enter
            if [[ -f "$fallback_path" ]]; then
                grep -v "^#" "$fallback_path" | grep -v "^[[:space:]]*$" > "$dest"
                if head -1 "$dest" | grep -qE "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+"; then
                    log "Using manually provided zone for '\''$cc'\''"
                    return 0
                fi
                rm -f "$dest"
            fi
            log -l ERROR "Manual fallback failed for '\''$cc'\''"
            return 1
        }

        _try_manual_fallback_test "ru" "'"$dest"'"
    '

    assert_success

    # Verify comments filtered
    run grep '^#' "$dest"
    assert_failure

    # Verify CIDR present
    run grep '1.0.0.0/24' "$dest"
    assert_success

    rm -f "$fallback" "$dest"
}

# ============================================================================
# _download_zone_multi_source - try multiple sources in order
# ============================================================================

@test "_download_zone_multi_source: tries sources in priority order" {
    load_ipset_module

    local call_count=0
    local dest="/tmp/bats_multi_dest.txt"

    # Mock _try_download_zone: fail first, succeed second
    _try_download_zone() {
        call_count=$((call_count + 1))
        if [[ $call_count -eq 1 ]]; then
            return 1  # loyalsoldier-raw fails
        fi
        # loyalsoldier-jsdelivr succeeds
        echo "1.0.0.0/24" > "$3"
        return 0
    }

    _try_manual_fallback() {
        return 1
    }

    run _download_zone_multi_source "ru" "$dest"
    assert_success

    rm -f "$dest"
}

@test "_download_zone_multi_source: all sources fail returns error" {
    load_ipset_module

    _try_download_zone() {
        return 1
    }

    _try_manual_fallback() {
        return 1
    }

    run _download_zone_multi_source "ru" "/tmp/bats_dest.txt"
    assert_failure
}

@test "_download_zone_multi_source: logs ERROR for each failed source" {
    load_ipset_module

    _try_download_zone() {
        return 1
    }

    _try_manual_fallback() {
        return 1
    }

    run _download_zone_multi_source "ru" "/tmp/bats_dest.txt"
    assert_failure

    # Check log file for ERROR entries
    run grep -c "ERROR" "$LOG_FILE"
    # Should have at least 3 ERROR logs (one per source)
    [[ "$output" -ge 3 ]]
}

# ============================================================================
# Edge cases - parse_exclude_sets_from_json
# ============================================================================

@test "parse_exclude_sets_from_json: handles exclude as string instead of array" {
    load_ipset_module
    # Input with exclude as string instead of array
    local json='{"wgc1":{"clients":["192.168.50.0/24"],"exclude":"ru"}}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    # Should return empty - string exclude is filtered out by jq select(type == "array")
    [ -z "$result" ]
}

@test "parse_exclude_sets_from_json: handles tunnel value as string (invalid structure)" {
    load_ipset_module
    local json='{"wgc1":"invalid_string"}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    # Should return empty - string tunnel values are filtered out by jq select(type == "object")
    [ -z "$result" ]
}

@test "parse_exclude_sets_from_json: handles mixed valid and invalid tunnels" {
    load_ipset_module
    local json='{"wgc1":"invalid","ovpnc1":{"exclude":["ru"]}}'
    result=$(echo "$json" | parse_exclude_sets_from_json)
    # Should skip invalid tunnel (string) and extract 'ru' from valid tunnel
    [ "$result" = "ru" ]
}

# ============================================================================
# _ipset_boot_wait - sleep for the network, at most once per boot
# ============================================================================

# config.sh makes MIN_BOOT_TIME and BOOT_WAIT_DELAY read-only, so these tests
# source ipset.sh without it and set the two values themselves. sleep is a
# function, which shadows the command for the subshell `run` uses; it records
# its argument, since the parent cannot see a variable set in there.
load_boot_wait() {
    load_common
    source "$LIB_DIR/ipset.sh" --source-only
    MIN_BOOT_TIME="${1:-120}"
    BOOT_WAIT_DELAY="${2:-30}"

    export VPD_PROC_UPTIME="$BATS_TEST_TMPDIR/uptime"
    export VPD_BOOT_ID_FILE="$BATS_TEST_TMPDIR/boot_id"
    export VPD_BOOT_WAIT_MARKER="$BATS_TEST_TMPDIR/marker"
    export SLEEP_LOG="$BATS_TEST_TMPDIR/slept"
    printf '10.00 5.00\n' > "$VPD_PROC_UPTIME"
    printf 'boot-id-one\n' > "$VPD_BOOT_ID_FILE"
    sleep() { printf '%s\n' "$1" >> "$SLEEP_LOG"; }
}

@test "_ipset_boot_wait: the first instance of a boot sleeps and records the boot id" {
    load_boot_wait

    run _ipset_boot_wait
    assert_success
    assert_output --partial "sleeping 30s"

    run cat "$SLEEP_LOG"
    assert_output "30"
    run cat "$VPD_BOOT_WAIT_MARKER"
    assert_output "boot-id-one"
}

@test "_ipset_boot_wait: a later instance of the same boot does not sleep again" {
    load_boot_wait
    printf 'boot-id-one\n' > "$VPD_BOOT_WAIT_MARKER"

    run _ipset_boot_wait
    assert_success
    assert_output --partial "already waited this boot"

    [ ! -e "$SLEEP_LOG" ]
}

@test "_ipset_boot_wait: a marker from an earlier boot does not suppress the wait" {
    load_boot_wait
    printf 'boot-id-zero\n' > "$VPD_BOOT_WAIT_MARKER"

    run _ipset_boot_wait
    assert_success
    assert_output --partial "sleeping 30s"

    run cat "$SLEEP_LOG"
    assert_output "30"
    run cat "$VPD_BOOT_WAIT_MARKER"
    assert_output "boot-id-one"
}

@test "_ipset_boot_wait: an uptime past MIN_BOOT_TIME neither sleeps nor writes a marker" {
    load_boot_wait
    printf '900.00 100.00\n' > "$VPD_PROC_UPTIME"

    run _ipset_boot_wait
    assert_success
    refute_output --partial "sleeping"

    [ ! -e "$SLEEP_LOG" ]
    [ ! -e "$VPD_BOOT_WAIT_MARKER" ]
}

@test "_ipset_boot_wait: BOOT_WAIT_DELAY=0 returns at once" {
    load_boot_wait 120 0

    run _ipset_boot_wait
    assert_success

    [ ! -e "$SLEEP_LOG" ]
    [ ! -e "$VPD_BOOT_WAIT_MARKER" ]
}

# ============================================================================
# _ipset_parse_zone - strict IPv4 CIDR parsing with IPv6 skipping
# ============================================================================

@test "_ipset_parse_zone: keeps valid IPv4 CIDRs, strips comments, CR and blanks, skips IPv6 CIDRs" {
    load_ipset_module
    local in_file="$BATS_TEST_TMPDIR/zone.in"
    local out_file="$BATS_TEST_TMPDIR/zone.out"
    printf '# header comment\r\n\r\n  192.0.2.0/24  \r\n2001:db8::/32\r\n::ffff:192.0.2.0/120\n# mid comment\n198.51.100.0/25\r\n\n' > "$in_file"

    run _ipset_parse_zone "$in_file" "$out_file"
    assert_success

    run cat "$out_file"
    assert_output $'192.0.2.0/24\n198.51.100.0/25'
}

@test "_ipset_parse_zone: rejects colon-containing error text, HTML, JSON, leading zeros, out-of-range octets, /0, and IPv6-only files" {
    load_ipset_module
    local in_file="$BATS_TEST_TMPDIR/bad.in"
    local out_file="$BATS_TEST_TMPDIR/bad.out"

    local -a bad_bodies=(
        $'192.0.2.0/24\nError: 503'
        '{"error": "rate limit"}'
        $'<!DOCTYPE html>\n<html><head><title>404: Not Found</title></head></html>'
        '01.2.3.0/24'
        '256.0.0.1/24'
        '192.0.2.0/0'
        '192.0.2.0/33'
        '192.0.2.1'
        '2001:db8::/32'
    )

    local body
    for body in "${bad_bodies[@]}"; do
        printf '%s\n' "$body" > "$in_file"
        rm -f "$out_file"
        run _ipset_parse_zone "$in_file" "$out_file"
        assert_equal "$status" 1
        [ ! -e "$out_file" ]
    done
}

# ============================================================================
# _ipset_analyze_cidrs - canonical merge, unique IPv4 count and SHA-256
# ============================================================================

@test "_ipset_analyze_cidrs: merges nested and adjacent CIDRs and is order-invariant" {
    load_ipset_module
    local file_a="$BATS_TEST_TMPDIR/a.cidr"
    local file_b="$BATS_TEST_TMPDIR/b.cidr"
    local file_bare="$BATS_TEST_TMPDIR/bare.cidr"
    local file_32="$BATS_TEST_TMPDIR/p32.cidr"
    local file_empty="$BATS_TEST_TMPDIR/empty.cidr"

    printf '192.0.2.0/24\n192.0.2.0/25\n198.51.100.128/25\n198.51.100.0/25\n' > "$file_a"
    printf '198.51.100.0/24\n192.0.2.0/24\n' > "$file_b"
    printf '203.0.113.7\n' > "$file_bare"
    printf '203.0.113.7/32\n' > "$file_32"
    : > "$file_empty"

    local res_a res_b count_a fp_a count_b fp_b
    res_a="$(_ipset_analyze_cidrs "$file_a")"
    res_b="$(_ipset_analyze_cidrs "$file_b")"
    read -r count_a fp_a <<< "$res_a"
    read -r count_b fp_b <<< "$res_b"

    assert_equal "$count_a" "512"
    assert_equal "$count_b" "512"
    assert_equal "$fp_a" "$fp_b"
    [[ $fp_a =~ ^[0-9a-f]{64}$ ]]

    local res_bare res_32 count_bare fp_bare count_32 fp_32
    res_bare="$(_ipset_analyze_cidrs "$file_bare" --allow-bare-ipv4)"
    res_32="$(_ipset_analyze_cidrs "$file_32")"
    read -r count_bare fp_bare <<< "$res_bare"
    read -r count_32 fp_32 <<< "$res_32"

    assert_equal "$count_bare" "1"
    assert_equal "$fp_bare" "$fp_32"

    run _ipset_analyze_cidrs "$file_empty"
    assert_failure
}

# ============================================================================
# _ipset_validate_dump - verify ipset save dump readability and structure
# ============================================================================

@test "_ipset_validate_dump: validates create header, add lines (including bare /32), and rejects missing/directory/empty/wrong-set/garbage dumps" {
    load_ipset_module
    local good="$BATS_TEST_TMPDIR/ru.dump"
    cat > "$good" << 'EOF'
create ru hash:net family inet hashsize 1024 maxelem 1024
add ru 192.0.2.0/24
add ru 203.0.113.7
EOF
    run _ipset_validate_dump "$good" "ru"
    assert_success

    # Missing file
    run _ipset_validate_dump "$BATS_TEST_TMPDIR/missing.dump" "ru"
    assert_failure

    # Directory at path
    mkdir -p "$BATS_TEST_TMPDIR/dir.dump"
    run _ipset_validate_dump "$BATS_TEST_TMPDIR/dir.dump" "ru"
    assert_failure

    # Empty file
    : > "$BATS_TEST_TMPDIR/empty.dump"
    run _ipset_validate_dump "$BATS_TEST_TMPDIR/empty.dump" "ru"
    assert_failure

    # Create-only (0 adds)
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\n' > "$BATS_TEST_TMPDIR/no_adds.dump"
    run _ipset_validate_dump "$BATS_TEST_TMPDIR/no_adds.dump" "ru"
    assert_failure

    # Wrong set name
    printf 'create us hash:net family inet hashsize 1024 maxelem 1024\nadd us 192.0.2.0/24\n' > "$BATS_TEST_TMPDIR/wrong_set.dump"
    run _ipset_validate_dump "$BATS_TEST_TMPDIR/wrong_set.dump" "ru"
    assert_failure

    # Garbage line
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\nadd ru not-an-ip\n' > "$BATS_TEST_TMPDIR/garbage.dump"
    run _ipset_validate_dump "$BATS_TEST_TMPDIR/garbage.dump" "ru"
    assert_failure
}

# ============================================================================
# _ipset_check_truncation - 80% threshold safe above 32-bit signed int
# ============================================================================

@test "_ipset_check_truncation: enforces 80% threshold safely above 32-bit signed int overflow" {
    load_ipset_module

    run _ipset_check_truncation 1 0
    assert_success

    run _ipset_check_truncation 36657000 45821247
    assert_success

    run _ipset_check_truncation 36656997 45821247
    assert_failure

    run _ipset_check_truncation 80 100
    assert_success

    run _ipset_check_truncation 79 100
    assert_failure
}

# ============================================================================
# Task 2: Source URLs, truncation guard, state.json, atomic dump
# ============================================================================

@test "source URLs: Loyalsoldier raw, Loyalsoldier jsDelivr, ipverse set; FireHOL and ipdeny removed" {
    load_ipset_module
    assert_equal "$LOYALSOLDIER_RAW_URL" "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text"
    assert_equal "$LOYALSOLDIER_JSDELIVR_URL" "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text"
    assert_equal "$IPVERSE_GITHUB_URL" "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country"
    [ -z "${GEOLITE2_GITHUB_URL:-}" ]
    [ -z "${IPDENY_GITHUB_URL:-}" ]
    [ -z "${IPDENY_DIRECT_URL:-}" ]
}

@test "_download_zone_multi_source: tries loyalsoldier raw, then jsDelivr (logical source loyalsoldier), then ipverse" {
    load_ipset_module
    local dest="$BATS_TEST_TMPDIR/zone.out"
    local urls_log="$BATS_TEST_TMPDIR/urls.log"

    # Case 1: raw fails, jsDelivr succeeds -> logical source is "loyalsoldier"
    : > "$urls_log"
    download_file() {
        printf '%s\n' "$1" >> "$urls_log"
        if [[ $1 == *"cdn.jsdelivr.net"* ]]; then
            printf '192.0.2.0/24\n2001:db8::/32\n' > "$2"
            return 0
        fi
        return 1
    }
    _try_manual_fallback() { return 1; }

    _download_zone_multi_source "ru" "$dest"
    assert_equal "$_IPSET_LAST_SOURCE" "loyalsoldier"
    assert_equal "$_IPSET_LAST_ADDR_COUNT" "256"
    [[ $_IPSET_LAST_FINGERPRINT =~ ^[0-9a-f]{64}$ ]]
    run cat "$urls_log"
    assert_output $'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt\nhttps://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt'

    # Case 2: both Loyalsoldier URLs fail, ipverse succeeds -> logical source is "ipverse"
    : > "$urls_log"
    download_file() {
        printf '%s\n' "$1" >> "$urls_log"
        if [[ $1 == *"ipverse/geo-ip-blocks"* ]]; then
            printf '# ipverse header\n198.51.100.0/24\n' > "$2"
            return 0
        fi
        return 1
    }

    _download_zone_multi_source "ru" "$dest"
    assert_equal "$_IPSET_LAST_SOURCE" "ipverse"
    assert_equal "$_IPSET_LAST_ADDR_COUNT" "256"
    run cat "$urls_log"
    assert_output $'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt\nhttps://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt\nhttps://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/ru/ru-ipv4.txt'
}

@test "_download_zone_multi_source: rejects truncated automatic source (<80%) against state.json and legacy dump with bare /32" {
    load_ipset_module
    local dump_dir="$BATS_TEST_TMPDIR/ipsets"
    local dest="$BATS_TEST_TMPDIR/zone.out"
    mkdir -p "$dump_dir"

    # Legacy dump only (no state.json): 256 + 256 + 128 + 64 + 1 = 705 unique IPv4 addresses (pure RFC 5737, including bare /32)
    cat > "$dump_dir/ru.dump" << 'EOF'
create ru hash:net family inet hashsize 1024 maxelem 1024
add ru 192.0.2.0/24
add ru 198.51.100.0/24
add ru 203.0.113.0/25
add ru 203.0.113.128/26
add ru 203.0.113.200
EOF

    run _ipset_prev_address_count "ru" "$dump_dir"
    assert_success
    assert_output "705"

    # Loyalsoldier raw returns 512 addresses (72.6% < 80% -> rejected), jsDelivr fails, ipverse returns 640 (90.8% >= 80% -> accepted)
    download_file() {
        if [[ $1 == *"raw.githubusercontent.com/Loyalsoldier"* ]]; then
            printf '192.0.2.0/24\n198.51.100.0/24\n' > "$2"
            return 0
        elif [[ $1 == *"ipverse/geo-ip-blocks"* ]]; then
            printf '192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/25\n' > "$2"
            return 0
        fi
        return 1
    }
    _try_manual_fallback() { return 1; }

    _download_zone_multi_source "ru" "$dest" "$dump_dir"
    assert_equal "$_IPSET_LAST_SOURCE" "ipverse"
    assert_equal "$_IPSET_LAST_ADDR_COUNT" "640"
    run grep -c "WARN" "$LOG_FILE"
    [ "$output" -ge 1 ]
}

@test "_download_zone_multi_source: manual fallback filters IPv6, rejects invalid text, warns but accepts below 80%" {
    load_ipset_module
    local dump_dir="$BATS_TEST_TMPDIR/ipsets"
    local dest="$BATS_TEST_TMPDIR/zone.out"
    mkdir -p "$dump_dir"
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/22\n' > "$dump_dir/ru.dump"

    download_file() { return 1; }

    # Simulate interactive manual fallback accepting a valid file containing IPv6 + 256 IPv4 (<80% of 1024)
    _try_manual_fallback() {
        local cc="$1" out="$2"
        local raw="$BATS_TEST_TMPDIR/manual.raw"
        printf '# manual\n2001:db8::/32\n192.0.2.0/24\n' > "$raw"
        _ipset_parse_zone "$raw" "$out"
    }

    _download_zone_multi_source "ru" "$dest" "$dump_dir"
    assert_equal "$_IPSET_LAST_SOURCE" "manual"
    assert_equal "$_IPSET_LAST_ADDR_COUNT" "256"
    run grep -c "WARN" "$LOG_FILE"
    [ "$output" -ge 1 ]
    run cat "$dest"
    assert_output "192.0.2.0/24"
}

@test "_ipset_state_update: writes version-1 JSON atomically, tracks per-source history across switches, recovers from corrupt file" {
    load_ipset_module
    local dump_dir="$BATS_TEST_TMPDIR/ipsets"
    mkdir -p "$dump_dir"
    local fp1="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    local fp2="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    local fp3="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

    # Initial write for ru (loyalsoldier) at t=1000
    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "$fp1" 1000 1000
    [ -f "$dump_dir/state.json" ]
    run stat -c %a "$dump_dir/state.json"
    assert_output "644"
    assert_equal "$(jq -r '.version' "$dump_dir/state.json")" "1"
    assert_equal "$(jq -r '.countries.ru.active_source' "$dump_dir/state.json")" "loyalsoldier"
    assert_equal "$(jq -r '.countries.ru.last_accepted_at' "$dump_dir/state.json")" "1000"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_changed_at' "$dump_dir/state.json")" "1000"

    # Same fingerprint at t=2000 -> last_changed_at preserved (1000), last_accepted_at/last_seen_at updated (2000)
    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "$fp1" 1000 2000
    assert_equal "$(jq -r '.countries.ru.last_accepted_at' "$dump_dir/state.json")" "2000"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_seen_at' "$dump_dir/state.json")" "2000"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_changed_at' "$dump_dir/state.json")" "1000"

    # Add second country by at t=2500 -> ru preserved
    _ipset_state_update "$dump_dir" "by" "loyalsoldier" "$fp3" 500 2500
    assert_equal "$(jq -r '.countries.by.address_count' "$dump_dir/state.json")" "500"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_changed_at' "$dump_dir/state.json")" "1000"

    # Switch ru to ipverse at t=3000, then back to loyalsoldier with SAME fp1 at t=4000 -> loyalsoldier last_changed_at stays 1000!
    _ipset_state_update "$dump_dir" "ru" "ipverse" "$fp2" 1010 3000
    assert_equal "$(jq -r '.countries.ru.active_source' "$dump_dir/state.json")" "ipverse"
    assert_equal "$(jq -r '.countries.ru.sources.ipverse.last_changed_at' "$dump_dir/state.json")" "3000"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_changed_at' "$dump_dir/state.json")" "1000"

    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "$fp1" 1000 4000
    assert_equal "$(jq -r '.countries.ru.active_source' "$dump_dir/state.json")" "loyalsoldier"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_changed_at' "$dump_dir/state.json")" "1000"
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_seen_at' "$dump_dir/state.json")" "4000"

    # Fingerprint changes for loyalsoldier at t=5000 -> last_changed_at updates to 5000
    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "$fp2" 1020 5000
    assert_equal "$(jq -r '.countries.ru.sources.loyalsoldier.last_changed_at' "$dump_dir/state.json")" "5000"

    # Corrupt state.json -> logs WARN and recovers cleanly
    printf '{corrupt' > "$dump_dir/state.json"
    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "$fp1" 1000 6000
    assert_equal "$(jq -r '.version' "$dump_dir/state.json")" "1"
    assert_equal "$(jq -r '.countries.ru.last_accepted_at' "$dump_dir/state.json")" "6000"
    run grep -c "WARN" "$LOG_FILE"
    [ "$output" -ge 1 ]
}

@test "_build_country_ipset: atomically writes dump (0644) and state.json; keeps previous dump/state on failure; cache restore does not touch state.json" {
    load_ipset_module
    local dump_dir="$BATS_TEST_TMPDIR/ipsets"
    mkdir -p "$dump_dir"
    export VPD_NOW=1795900800

    download_file() {
        printf '192.0.2.0/24\n2001:db8::/32\n' > "$2"
        return 0
    }
    _try_manual_fallback() { return 1; }

    run _build_country_ipset "ru" "$dump_dir"
    assert_success
    [ -f "$dump_dir/ru.dump" ]
    [ -f "$dump_dir/state.json" ]
    run stat -c %a "$dump_dir/ru.dump"
    assert_output "644"
    assert_equal "$(jq -r '.countries.ru.active_source' "$dump_dir/state.json")" "loyalsoldier"
    assert_equal "$(jq -r '.countries.ru.last_accepted_at' "$dump_dir/state.json")" "1795900800"

    local orig_dump orig_state
    orig_dump="$(cat "$dump_dir/ru.dump")"
    orig_state="$(cat "$dump_dir/state.json")"

    # Failed download leaves previous dump and state.json intact
    export VPD_NOW=1795999999
    download_file() { return 1; }
    run _build_country_ipset "ru" "$dump_dir"
    assert_failure
    assert_equal "$(cat "$dump_dir/ru.dump")" "$orig_dump"
    assert_equal "$(cat "$dump_dir/state.json")" "$orig_state"

    # Failed ipset save (returns empty/invalid output) leaves previous dump and state.json intact
    download_file() {
        printf '192.0.2.0/24\n' > "$2"
        return 0
    }
    ipset() {
        if [[ $1 == "save" ]]; then
            return 1
        fi
        command ipset "$@"
    }
    run _build_country_ipset "ru" "$dump_dir"
    assert_failure
    assert_equal "$(cat "$dump_dir/ru.dump")" "$orig_dump"
    assert_equal "$(cat "$dump_dir/state.json")" "$orig_state"
    unset -f ipset

    # _restore_from_cache must NOT modify state.json
    run _restore_from_cache "ru" "$dump_dir/ru.dump" 0
    assert_success
    assert_equal "$(cat "$dump_dir/state.json")" "$orig_state"
}

# ============================================================================
# Task 3: Shared testdata/ipset_health/ parity & ipset_status warnings
# ============================================================================

@test "_ipset_health_check: matches every shared fixture in testdata/ipset_health" {
    load_common
    source "$LIB_DIR/ipset.sh" --source-only

    local fixtures_root="$PROJECT_ROOT/../testdata/ipset_health"
    local case_dir case_name work_dir now want_healthy want_countries want_reasons
    local got_countries got_reasons_json rc f ts

    local count=0
    for case_dir in "$fixtures_root"/*/; do
        [ -d "$case_dir" ] || continue
        count=$((count + 1))
        case_name="$(basename "$case_dir")"
        work_dir="$BATS_TEST_TMPDIR/$case_name/ipsets"
        rm -rf "$BATS_TEST_TMPDIR/$case_name"
        if [ -d "$case_dir/ipsets" ]; then
            mkdir -p "$work_dir"
            cp -R "$case_dir/ipsets/." "$work_dir/"
        fi

        while IFS=$'\t' read -r f ts; do
            [[ -n $f ]] || continue
            touch -d "@$ts" "$work_dir/$f"
        done < <(jq -r '.mtimes // {} | to_entries[] | "\(.key)\t\(.value)"' "$case_dir/meta.json")

        now="$(jq -r '.now' "$case_dir/meta.json")"
        TUN_DIR_TUNNELS_JSON="$(jq -c '.config.tunnel_director.tunnels // {}' "$case_dir/meta.json")"
        XRAY_EXCLUDE_SETS="$(jq -r '(.config.xray.exclude_sets // []) | join(" ")' "$case_dir/meta.json")"

        got_countries="$(_ipset_configured_countries | jq -R . | jq -s -c .)"
        want_countries="$(jq -c '.countries' "$case_dir/want.json")"
        assert_equal "$got_countries" "$want_countries"

        local -a cc_args=()
        while IFS= read -r c; do
            [[ -n $c ]] && cc_args+=("$c")
        done < <(_ipset_configured_countries)

        rc=0
        local out=""
        if [[ ${#cc_args[@]} -gt 0 ]]; then
            out="$(_ipset_health_check "$work_dir" "$now" "${cc_args[@]}")" || rc=$?
        else
            out="$(_ipset_health_check "$work_dir" "$now")" || rc=$?
        fi

        want_healthy="$(jq -r '.healthy' "$case_dir/want.json")"
        if [[ $want_healthy == "true" ]]; then
            assert_equal "$rc" "0"
        else
            assert_equal "$rc" "1"
        fi

        if [[ -z $out ]]; then
            got_reasons_json='[]'
        else
            got_reasons_json="$(printf '%s\n' "$out" | jq -R . | jq -s -c .)"
        fi
        want_reasons="$(jq -c '.reasons' "$case_dir/want.json")"
        assert_equal "$got_reasons_json" "$want_reasons"
    done

    [ "$count" -ge 13 ]
}

@test "_ipset_health_check: handles directory at dump or state.json path cleanly" {
    load_ipset_module
    local dump_dir="$BATS_TEST_TMPDIR/dir_paths"
    mkdir -p "$dump_dir/ru.dump" "$dump_dir/state.json"

    run _ipset_health_check "$dump_dir" 1795900800 "ru"
    assert_equal "$status" 1
    assert_line "ru: cache dump unreadable or corrupt"
    assert_line "state.json is unreadable or corrupt"
}

@test "ipset_status: shows compact source summary when healthy, upgrade grace line, and WARNING lines when unhealthy while exiting 0" {
    load_common
    source "$LIB_DIR/ipset.sh" --source-only
    local data_dir="$BATS_TEST_TMPDIR/data"
    local dump_dir="$data_dir/ipsets"
    mkdir -p "$dump_dir"
    IPS_BDR_DIR="$data_dir"
    TUN_DIR_TUNNELS_JSON='{}'
    XRAY_EXCLUDE_SETS='ru'
    export VPD_NOW=1795900800

    # 1. Healthy with state.json
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\n' > "$dump_dir/ru.dump"
    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" 256 1795641600
    _ipset_state_update "$dump_dir" "ru" "loyalsoldier" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" 256 1795814400

    run under_errexit ipset_status
    assert_success
    assert_output --partial "=== IPSet Status ==="
    assert_output --partial "Configured sets:"
    assert_output --partial "ru (loyalsoldier, updated 1d ago, changed 3d ago)"
    refute_output --partial "WARNING:"

    # 2. Upgrade grace (valid dump, no state.json yet)
    rm -f "$dump_dir/state.json"
    touch -d "@1795814400" "$dump_dir/ru.dump"
    run under_errexit ipset_status
    assert_success
    assert_output --partial "ru (cached dump, awaiting first update)"
    refute_output --partial "WARNING:"

    # 3. Unhealthy (stale dump >7d) -> prints WARNING and STILL exits 0 under set -e
    touch -d "@1795123200" "$dump_dir/ru.dump"
    run under_errexit ipset_status
    assert_success
    assert_output --partial "WARNING: ru: no accepted download for 9d (>7d)"

    # 4. Partial state.json with empty active_source -> must NOT shift last_accepted_at into source name
    cat > "$dump_dir/state.json" << 'EOF'
{"version":1,"countries":{"ru":{"active_source":"","last_accepted_at":1795814400,"address_count":256,"sources":{}}}}
EOF
    run under_errexit ipset_status
    assert_success
    refute_output --partial "ru (1795814400"
    assert_output --partial "ru (cached dump, awaiting first update)"

    # 5. Corrupt state.json with valid dump -> distinguishes unreadable state from awaiting first update
    printf '{corrupt' > "$dump_dir/state.json"
    run under_errexit ipset_status
    assert_success
    assert_output --partial "ru (cached dump, state unreadable)"
    assert_output --partial "WARNING: state.json is unreadable or corrupt"
}

@test "_restore_from_cache: rejects empty, create-only, and corrupt dumps so ipset_ensure rebuilds" {
    load_common
    source "$LIB_DIR/ipset.sh" --source-only
    local dump_dir="$BATS_TEST_TMPDIR/corrupt_cache"
    mkdir -p "$dump_dir"

    # Empty 0-byte dump
    : > "$dump_dir/empty.dump"
    run _restore_from_cache "ru" "$dump_dir/empty.dump" 0
    assert_failure

    # Create-only dump (0 add lines)
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\n' > "$dump_dir/no_adds.dump"
    run _restore_from_cache "ru" "$dump_dir/no_adds.dump" 0
    assert_failure

    # Corrupt line inside dump
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru garbage\n' > "$dump_dir/bad.dump"
    run _restore_from_cache "ru" "$dump_dir/bad.dump" 0
    assert_failure

    # ipset_ensure falls through to _build_country_ipset when cached dump is empty
    local data_dir="$BATS_TEST_TMPDIR/ensure_data"
    mkdir -p "$data_dir/ipsets"
    : > "$data_dir/ipsets/ru.dump"
    local rebuilt="$BATS_TEST_TMPDIR/rebuilt"
    _build_country_ipset() {
        printf '%s\n' "$1" > "$rebuilt"
        return 0
    }
    IPS_BDR_DIR="$data_dir" run ipset_ensure "ru"
    assert_success
    [ -f "$rebuilt" ]
    assert_equal "$(cat "$rebuilt")" "ru"
}

@test "parse_exclude_sets_from_json: rejects space-separated adjacent country codes like 'ae af'" {
    load_ipset_module
    local json='{"wgc1":{"exclude":["ru","ae af","by bz"]}}'
    result=$(printf '%s\n' "$json" | parse_exclude_sets_from_json)
    assert_equal "$result" "ru"
}

@test "ipset_status: succeeds under real set -euo pipefail when state.json lacks a country or last_changed_at" {
    local data_dir="$BATS_TEST_TMPDIR/data"
    local dump_dir="$data_dir/ipsets"
    mkdir -p "$dump_dir"

    # Case 1: state.json exists, but configured country 'ru' has no entry and no dump yet
    printf '{"version":1,"countries":{"us":{"active_source":"loyalsoldier","last_accepted_at":1795814400,"address_count":256,"sources":{"loyalsoldier":{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","last_changed_at":1795641600,"last_seen_at":1795814400,"address_count":256}}}}}\n' > "$dump_dir/state.json"

    run bash -euo pipefail -c '
        source "$1/common.sh"
        source "$1/ipset.sh" --source-only
        IPS_BDR_DIR="$2"
        TUN_DIR_TUNNELS_JSON="{}"
        XRAY_EXCLUDE_SETS="ru"
        VPD_NOW=1795900800
        ipset_status
        echo AFTER_STATUS
    ' -- "$LIB_DIR" "$data_dir"
    assert_success
    assert_output --partial "ru (no valid dump)"
    assert_output --partial "WARNING: ru: cache dump missing"
    assert_output --partial "AFTER_STATUS"

    # Case 2: state.json has active_source + last_accepted_at, but missing last_changed_at
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\n' > "$dump_dir/ru.dump"
    printf '{"version":1,"countries":{"ru":{"active_source":"loyalsoldier","last_accepted_at":1795814400,"address_count":256,"sources":{}}}}\n' > "$dump_dir/state.json"

    run bash -euo pipefail -c '
        source "$1/common.sh"
        source "$1/ipset.sh" --source-only
        IPS_BDR_DIR="$2"
        TUN_DIR_TUNNELS_JSON="{}"
        XRAY_EXCLUDE_SETS="ru"
        VPD_NOW=1795900800
        ipset_status
        echo AFTER_STATUS
    ' -- "$LIB_DIR" "$data_dir"
    assert_success
    assert_output --partial "ru (loyalsoldier, updated 1d ago)"
    assert_output --partial "AFTER_STATUS"
}
