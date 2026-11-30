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
    download_file() { return 1; }
    run ipset_ensure "ru"
    assert_success
}

@test "ipset_ensure: normalizes uppercase input" {
    load_ipset_module
    download_file() { return 1; }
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
