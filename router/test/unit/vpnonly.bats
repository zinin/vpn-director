#!/usr/bin/env bats

load '../test_helper'

# Helper: stub platform_ipv6_enabled to return 0 (Merlin's nvram mock defaults to "native" -> 1).
disable_ipv6() {
    platform_ipv6_enabled() { printf '0\n'; }
}

# Helper: stub platform_ipv6_enabled to return 1.
enable_ipv6() {
    platform_ipv6_enabled() { printf '1\n'; }
}

# Helper: build a temporary vpn-director.json from fixture + jq filter.
make_config() {
    local filter="$1"
    local out="$BATS_TEST_TMPDIR/vpn-director.json"
    jq "$filter" "$TEST_ROOT/fixtures/vpn-director.json" > "$out"
    printf '%s\n' "$out"
}

# Helper: load vpnonly.sh with stateful iptables and stateful ipset, no config.sh (writable vars).
setup_vpnonly_stateful() {
    load_vpnonly_module --no-config
    use_stateful_iptables
    use_stateful_ipset
    : > /tmp/bats_ipset_calls.log
    : > /tmp/bats_iptables_calls.log
    : > /tmp/bats_ip_calls.log
}

# ============================================================================
# No-op when vpn_only is absent and no state file exists
# ============================================================================

@test "vpnonly_apply: no-op when VPN_ONLY_CONFIG_PRESENT=0 and no state file" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # No ipset created
    run ipset list -n VPD_VPN_ONLY
    assert_failure
    # No filter chain or jumps created
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run iptables -t filter -S FORWARD
    refute_output --partial "VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    refute_output --partial "VPD_VPN_ONLY"
    # No proto 199 routes
    run ip -4 route show table main proto 199
    assert_success
    assert_output ""
    # No state file
    [ ! -e "$VPN_ONLY_STATE_FILE" ]
    run vpnonly_active
    assert_failure
}

# ============================================================================
# Merlin apply (Layer 1 + Layer 2 + state file + zero live flushes)
# ============================================================================

@test "vpnonly_apply: enables anthropic on Merlin with ipset, filter chain pos-1 jumps, routes, and state" {
    local cfg
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"]}')"
    export VPD_PLATFORM=merlin
    load_vpnonly_module "$cfg"
    use_stateful_iptables
    use_stateful_ipset
    disable_ipv6

    # Pre-existing rules in FORWARD and OUTPUT to verify pos-1 insertion
    iptables -t filter -A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT
    iptables -t filter -A OUTPUT -o lo -j ACCEPT

    run vpnonly_apply
    assert_success

    # Zero live flushes
    [ ! -e "$BATS_IPT_DIR/live_flushes" ]

    # VPD_VPN_ONLY ipset has the exact 3 Anthropic CIDRs
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY 160.79.104.0/21
    assert_success
    run ipset test VPD_VPN_ONLY 216.73.216.0/22
    assert_success
    run ipset list VPD_VPN_ONLY
    assert_output --partial "Number of entries: 3"
    # Shadow ipset cleaned up
    run ipset list -n VPD_VPN_ONLY_NEW
    assert_failure

    # VPD_VPN_ONLY filter chain contents in exact order
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    local expected_chain
    expected_chain="$(cat <<'EOF'
-N VPD_VPN_ONLY
-A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
-A VPD_VPN_ONLY -o wgc+ -j RETURN
-A VPD_VPN_ONLY -o tun1+ -j RETURN
-A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
EOF
)"
    assert_output "$expected_chain"

    # Shadow chain cleaned up
    run iptables -t filter -S VPD_VPN_ONLY_NEW
    assert_failure

    # Jumps at position 1 of FORWARD and OUTPUT (ahead of pre-existing rules)
    run iptables -t filter -S FORWARD
    assert_success
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    assert_line --index 2 "-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT"

    run iptables -t filter -S OUTPUT
    assert_success
    assert_line --index 1 "-A OUTPUT -j VPD_VPN_ONLY"
    assert_line --index 2 "-A OUTPUT -o lo -j ACCEPT"

    # Layer 2: 3 prohibit proto 199 routes in table main
    run ip -4 route show table main proto 199
    assert_success
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 160.79.104.0/21"
    assert_line "prohibit 216.73.216.0/22"

    # State file written with expected keys
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run vpnonly_active
    assert_success
    run cat "$VPN_ONLY_STATE_FILE"
    assert_line "SERVICES=anthropic"
    assert_line "PREFIXES=153.61.0.0/16 160.79.104.0/21 216.73.216.0/22"
    assert_line "LAYER1_OK=1"
    assert_line "LAYER2_ACTIVE=1"
    assert_line "LAYER2_CIDRS=153.61.0.0/16 160.79.104.0/21 216.73.216.0/22"
    assert_line "LAST_ERROR="
}

# ============================================================================
# Keenetic apply with interface tunnels (TUN_DIR_INTERFACES)
# ============================================================================

@test "vpnonly_apply: on Keenetic with TUN_DIR_INTERFACES allows ovpn_br+, nwg+, awg1 and excludes br0/lo/main" {
    export VPD_PLATFORM=keenetic
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""
    TUN_DIR_INTERFACES="awg1 lo br0 main"

    run vpnonly_apply
    assert_success

    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    local expected_chain
    expected_chain="$(cat <<'EOF'
-N VPD_VPN_ONLY
-A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
-A VPD_VPN_ONLY -o ovpn_br+ -j RETURN
-A VPD_VPN_ONLY -o nwg+ -j RETURN
-A VPD_VPN_ONLY -o awg1 -j RETURN
-A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
EOF
)"
    assert_output "$expected_chain"
    refute_output --partial "-o br0 "
    refute_output --partial "-o lo "
    refute_output --partial "-o main "
}

# ============================================================================
# Re-apply idempotency, atomic swap, and interrupted shadow recovery
# ============================================================================

@test "vpnonly_apply: re-apply updates ipset via swap and replaces chain with zero live flushes" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Insert a foreign rule at pos 1 of FORWARD to verify re-apply restores pos 1 without duplicating
    iptables -t filter -I FORWARD 1 -s 192.168.50.10 -j ACCEPT

    : > /tmp/bats_ipset_calls.log
    run vpnonly_apply
    assert_success

    # Zero live flushes across both applies
    [ ! -e "$BATS_IPT_DIR/live_flushes" ]

    # Existing VPD_VPN_ONLY ipset updated atomically via swap (never flushed directly)
    run grep -F "ipset swap VPD_VPN_ONLY_NEW VPD_VPN_ONLY" /tmp/bats_ipset_calls.log
    assert_success
    run grep -F "ipset flush VPD_VPN_ONLY" /tmp/bats_ipset_calls.log
    assert_failure

    # Exactly one jump at position 1 of FORWARD and OUTPUT
    run iptables -t filter -S FORWARD
    assert_success
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    assert_line --index 2 "-A FORWARD -s 192.168.50.10 -j ACCEPT"
    [ "$(iptables -t filter -S FORWARD | grep -c -- '-j VPD_VPN_ONLY$')" -eq 1 ]
    [ "$(iptables -t filter -S OUTPUT | grep -c -- '-j VPD_VPN_ONLY$')" -eq 1 ]

    # Still exactly 3 routes
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]
}

@test "vpnonly_apply: recovers interrupted VPD_VPN_ONLY_NEW shadow (referenced by jump) without live flush" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    # Simulate an interrupted swap: both VPD_VPN_ONLY and VPD_VPN_ONLY_NEW exist, jumps point to _NEW and old
    iptables -t filter -N VPD_VPN_ONLY
    iptables -t filter -A VPD_VPN_ONLY -j DROP
    iptables -t filter -N VPD_VPN_ONLY_NEW
    iptables -t filter -A VPD_VPN_ONLY_NEW -j DROP
    iptables -t filter -I FORWARD 1 -j VPD_VPN_ONLY_NEW
    iptables -t filter -A FORWARD -j VPD_VPN_ONLY
    iptables -t filter -A OUTPUT -j VPD_VPN_ONLY

    run vpnonly_apply
    assert_success

    [ ! -e "$BATS_IPT_DIR/live_flushes" ]
    run iptables -t filter -S VPD_VPN_ONLY_NEW
    assert_failure
    run iptables -t filter -S FORWARD
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    [ "$(iptables -t filter -S FORWARD | grep -c -- '-j VPD_VPN_ONLY')" -eq 1 ]
    run iptables -t filter -S OUTPUT
    assert_line --index 1 "-A OUTPUT -j VPD_VPN_ONLY"
    [ "$(iptables -t filter -S OUTPUT | grep -c -- '-j VPD_VPN_ONLY')" -eq 1 ]
}

@test "vpnonly_apply: cleans up unreferenced VPD_VPN_ONLY_NEW shadow from interrupted build" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    iptables -t filter -N VPD_VPN_ONLY_NEW
    iptables -t filter -A VPD_VPN_ONLY_NEW -j DROP

    run vpnonly_apply
    assert_success

    [ ! -e "$BATS_IPT_DIR/live_flushes" ]
    run iptables -t filter -S VPD_VPN_ONLY_NEW
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    assert_output --partial "-j REJECT --reject-with icmp-admin-prohibited"
}

# ============================================================================
# REJECT fallback to DROP
# ============================================================================

@test "vpnonly_apply: falls back to DROP with WARN when iptables refuses REJECT" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/iptables" <<EOF
#!/bin/bash
for arg in "\$@"; do
    if [[ \$arg == "REJECT" ]]; then
        echo "iptables: No chain/target/match by that name." >&2
        exit 1
    fi
done
exec "$TEST_ROOT/mocks/stateful/iptables" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/iptables"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r

    run vpnonly_apply
    assert_success

    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    assert_line "-A VPD_VPN_ONLY -j DROP"
    refute_output --partial "REJECT"
    run grep -E "WARN.*REJECT.*DROP" "$LOG_FILE"
    assert_success
}

# ============================================================================
# Unknown service IDs
# ============================================================================

@test "vpnonly_apply: ignores unknown service ID with WARN while enforcing valid services" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic nonexistent_svc"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    run grep -E "WARN.*nonexistent_svc" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_success
    run grep -Fx "SERVICES=anthropic" "$VPN_ONLY_STATE_FILE"
    assert_success
}

@test "vpnonly_apply: tears down cleanly when VPN_ONLY_CONFIG_PRESENT=1 and only unknown IDs remain" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run vpnonly_active
    assert_success

    VPN_ONLY_SERVICES="unknown_only"
    run vpnonly_apply
    assert_success

    run grep -E "WARN.*unknown_only" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run ipset list -n VPD_VPN_ONLY
    assert_failure
    run ip -4 route show table main proto 199
    assert_output ""
}

# ============================================================================
# VPN_ONLY_ROUTE_MAX validation and Layer 2 disabling / capping
# ============================================================================

@test "vpnonly_apply: invalid VPN_ONLY_ROUTE_MAX logs ERROR, falls back to 64, and enforces both layers" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"

    for bad in "abc" "-1" "1025" "false"; do
        : > "$LOG_FILE"
        VPN_ONLY_ROUTE_MAX="$bad"
        run vpnonly_apply
        assert_success
        run grep -E "ERROR.*route_max" "$LOG_FILE"
        assert_success
        run iptables -t filter -S VPD_VPN_ONLY
        assert_success
        [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]
    done
}

@test "vpnonly_apply: VPN_ONLY_ROUTE_MAX=0 removes existing proto 199 routes and keeps Layer 1 active" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    # First enable with Layer 2
    run vpnonly_apply
    assert_success
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]

    # Now disable Layer 2 via route_max=0
    VPN_ONLY_ROUTE_MAX="0"
    run vpnonly_apply
    assert_success

    # Layer 2 routes gone
    run ip -4 route show table main proto 199
    assert_success
    assert_output ""
    # Layer 1 still intact
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    # JSON reports layer1_ok=true, layer2_active=false, layer2_routes=0
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_active')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_routes')" "0"
}

@test "vpnonly_apply: skips Layer 2 with WARN when prefix count exceeds route_max" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX="2"

    run vpnonly_apply
    assert_success

    run grep -E "WARN.*route_max" "$LOG_FILE"
    assert_success
    run ip -4 route show table main proto 199
    assert_output ""
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
}

# ============================================================================
# Review Focus #1: Explicit-disable-only contract
# ============================================================================

@test "vpnonly_apply: Review Focus #1 - missing vpn_only preserves live block with WARN; empty services tears down" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run vpnonly_active
    assert_success

    # Simulate an older daemon saving vpn-director.json without .vpn_only
    : > "$LOG_FILE"
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_SERVICES=""

    run vpnonly_apply
    assert_success

    # WARN logged and EVERYTHING preserved
    run grep -E "WARN.*vpn_only" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_success
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    run iptables -t filter -S FORWARD
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    assert_line --index 1 "-A OUTPUT -j VPD_VPN_ONLY"
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]

    # Now explicit disable: VPN_ONLY_CONFIG_PRESENT=1 with empty VPN_ONLY_SERVICES
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES=""

    run vpnonly_apply
    assert_success

    # Everything cleanly torn down
    run vpnonly_active
    assert_failure
    [ ! -e "$VPN_ONLY_STATE_FILE" ]
    run ipset list -n VPD_VPN_ONLY
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run iptables -t filter -S FORWARD
    refute_output --partial "VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    refute_output --partial "VPD_VPN_ONLY"
    run ip -4 route show table main proto 199
    assert_output ""

    # Second apply with explicit empty services: [] is a silent no-op (no repeated stop log spam)
    : > "$LOG_FILE"
    run vpnonly_apply
    assert_success
    run grep -F "VPN-only direct block stopped" "$LOG_FILE"
    assert_failure
}

# ============================================================================
# Review Focus #2a: VPN as default route in table main
# ============================================================================

@test "vpnonly_apply: Review Focus #2a - skips Layer 2 with WARN when main default route is VPN interface" {
    export VPD_PLATFORM=keenetic
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""
    export BATS_IP_DEFAULT_ROUTE4="default dev nwg0"

    # Pre-install an old proto 199 route to verify it gets cleaned when VPN becomes default
    ip -4 route add prohibit 153.61.0.0/16 proto 199 table main

    run vpnonly_apply
    assert_success

    # Layer 2 skipped with WARN and zero prohibit routes remain
    run grep -E "WARN.*nwg0" "$LOG_FILE"
    assert_success
    run ip -4 route show table main proto 199
    assert_success
    assert_output ""

    # Layer 1 stays active with -o nwg+ -j RETURN
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    assert_line "-A VPD_VPN_ONLY -o nwg+ -j RETURN"
    run iptables -t filter -S FORWARD
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    assert_line --index 1 "-A OUTPUT -j VPD_VPN_ONLY"

    # State file records LAYER2_ACTIVE=0 so needs_repair reports healthy
    run grep -Fx "LAYER2_ACTIVE=0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run vpnonly_needs_repair
    assert_failure
}

@test "_vpnonly_match_pattern: prefix (+ suffix) and exact interface matching" {
    load_vpnonly_module --no-config

    run _vpnonly_match_pattern "nwg0" "nwg+"
    assert_success
    run _vpnonly_match_pattern "ovpn_br0" "ovpn_br+"
    assert_success
    run _vpnonly_match_pattern "tun11" "tun1+"
    assert_success
    run _vpnonly_match_pattern "tun21" "tun1+"
    assert_failure
    run _vpnonly_match_pattern "eth2.4" "nwg+"
    assert_failure
    run _vpnonly_match_pattern "awg1" "awg1"
    assert_success
    run _vpnonly_match_pattern "awg10" "awg1"
    assert_failure
}

# ============================================================================
# Review Focus #2b: Foreign static route no-clobber
# ============================================================================

@test "vpnonly_apply: Review Focus #2b - skips foreign static route with WARN without clobbering it" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    # Pre-install user's foreign static route for one Anthropic CIDR
    ip -4 route add 160.79.104.0/21 via 10.8.0.1 dev tun11 table main
    : > /tmp/bats_ip_calls.log

    run vpnonly_apply
    assert_success

    # Never uses "ip route replace" (which would clobber foreign routes)
    run grep -E 'route replace' /tmp/bats_ip_calls.log
    assert_failure

    # WARN logged for the foreign route
    run grep -E "WARN.*160\.79\.104\.0/21" "$LOG_FILE"
    assert_success

    # Foreign route remains intact in table main
    run ip -4 route show table main
    assert_success
    assert_line "160.79.104.0/21 via 10.8.0.1 dev tun11"

    # Only the other 2 CIDRs got prohibit proto 199 routes
    run ip -4 route show table main proto 199
    assert_success
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 216.73.216.0/22"
    refute_output --partial "160.79.104.0/21"
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 2 ]

    # LAYER2_CIDRS records only the 2 installed CIDRs, so needs_repair does not loop
    run grep -Fx "LAYER2_CIDRS=153.61.0.0/16 216.73.216.0/22" "$VPN_ONLY_STATE_FILE"
    assert_success
    run vpnonly_needs_repair
    assert_failure
}

# ============================================================================
# Stale proto 199 route pruning
# ============================================================================

@test "vpnonly_apply: prunes stale proto 199 prohibit routes from table main" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    ip -4 route add prohibit 198.51.100.0/24 proto 199 table main

    run vpnonly_apply
    assert_success

    run ip -4 route show table main proto 199
    assert_success
    refute_output --partial "198.51.100.0/24"
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 160.79.104.0/21"
    assert_line "prohibit 216.73.216.0/22"
}

@test "vpnonly_apply: does not log stale route pruned when ip route del fails" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    ip -4 route add prohibit 198.51.100.0/24 proto 199 table main

    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/ip" <<EOF
#!/bin/bash
if [[ "\$*" == *"route del prohibit 198.51.100.0/24"* ]]; then
    exit 1
fi
exec "$TEST_ROOT/mocks/ip" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/ip"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r

    : > "$LOG_FILE"
    run vpnonly_apply
    assert_success

    run grep -F "Pruned stale VPN-only prohibit route: 198.51.100.0/24" "$LOG_FILE"
    assert_failure
}

# ============================================================================
# Layer 1 runtime failure still syncs Layer 2 and records last_error
# ============================================================================

@test "vpnonly_apply: Layer 1 iptables failure still syncs Layer 2, records last_error, returns 1" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/iptables" <<EOF
#!/bin/bash
for arg in "\$@"; do
    case "\$arg" in
        -N|-A|-I) echo "iptables: simulated failure" >&2; exit 1 ;;
    esac
done
exec "$TEST_ROOT/mocks/stateful/iptables" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/iptables"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r

    run vpnonly_apply
    assert_failure

    # Layer 2 still synced (3 routes)
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]

    # State file records LAYER1_OK=0, LAYER2_ACTIVE=1, non-empty LAST_ERROR
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run grep -Fx "LAYER1_OK=0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "LAYER2_ACTIVE=1" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -E "^LAST_ERROR=.+" "$VPN_ONLY_STATE_FILE"
    assert_success

    # Status JSON reflects live kernel failure and recorded last_error
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_routes')" "3"
    [ -n "$(printf '%s' "$output" | jq -r '.last_error')" ]
}

@test "vpnonly_apply: Layer 1 ipset failure still syncs Layer 2, records last_error, returns 1" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/ipset" <<'EOF'
#!/bin/bash
echo "ipset: simulated failure" >&2
exit 1
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/ipset"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r

    run vpnonly_apply
    assert_failure

    # Layer 2 still synced (3 routes)
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]

    # State file records LAYER1_OK=0, LAYER2_ACTIVE=1, non-empty LAST_ERROR
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run grep -Fx "LAYER1_OK=0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "LAYER2_ACTIVE=1" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -E "^LAST_ERROR=.*VPD_VPN_ONLY" "$VPN_ONLY_STATE_FILE"
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_routes')" "3"
    [ -n "$(printf '%s' "$output" | jq -r '.last_error')" ]
}

# ============================================================================
# Config-independent vpnonly_stop
# ============================================================================

@test "vpnonly_stop: tears down everything without any VPN_ONLY_* config vars and invokes fwsnap_remove_filter" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Add leftover _NEW shadow chain and ipset too
    iptables -t filter -N VPD_VPN_ONLY_NEW
    iptables -t filter -A FORWARD -j VPD_VPN_ONLY_NEW
    ipset create VPD_VPN_ONLY_NEW hash:net family inet

    # Unset all config variables
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTE_MAX TUN_DIR_INTERFACES

    # Define fwsnap_remove_filter hook to verify it is called before teardown
    local fwsnap_called="$BATS_TEST_TMPDIR/fwsnap_remove_filter.called"
    fwsnap_remove_filter() { : > "$fwsnap_called"; }

    run vpnonly_stop
    assert_success

    [ -f "$fwsnap_called" ]
    [ ! -e "$VPN_ONLY_STATE_FILE" ]
    run vpnonly_active
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY_NEW
    assert_failure
    run iptables -t filter -S FORWARD
    refute_output --partial "VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    refute_output --partial "VPD_VPN_ONLY"
    run ip -4 route show table main proto 199
    assert_output ""
    run ipset list -n VPD_VPN_ONLY
    assert_failure
    run ipset list -n VPD_VPN_ONLY_NEW
    assert_failure
}

# ============================================================================
# IPv6 warning
# ============================================================================

@test "vpnonly: IPv6 enabled logs WARN on apply, warns in status, and sets ipv6_enabled=true in JSON" {
    setup_vpnonly_stateful
    enable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    run grep -E "WARN.*IPv6" "$LOG_FILE"
    assert_success

    run vpnonly_status
    assert_success
    assert_output --partial "IPv6"
    assert_output --partial "WARN"

    VPN_ONLY_STATUS_BRIEF=1 run vpnonly_status
    assert_success
    assert_output --partial "WARN"
    assert_output --partial "IPv6"
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 2 ]

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.ipv6_enabled')" "true"
}

# ============================================================================
# vpnonly_needs_repair
# ============================================================================

@test "vpnonly_needs_repair: returns 1 when inactive or healthy, 0 on any Layer 1 or Layer 2 drift" {
    setup_vpnonly_stateful
    disable_ipv6

    # Inactive -> 1 (no repair needed)
    run vpnonly_needs_repair
    assert_failure

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success

    # Healthy -> 1 (no repair needed)
    run vpnonly_needs_repair
    assert_failure

    # (1) FORWARD rule 1 displaced by another rule -> 0 (needs repair)
    iptables -t filter -I FORWARD 1 -s 10.0.0.1 -j ACCEPT
    run vpnonly_needs_repair
    assert_success
    iptables -t filter -D FORWARD -s 10.0.0.1 -j ACCEPT
    run vpnonly_needs_repair
    assert_failure

    # (2) OUTPUT jump missing -> 0 (needs repair)
    iptables -t filter -D OUTPUT -j VPD_VPN_ONLY
    run vpnonly_needs_repair
    assert_success
    iptables -t filter -I OUTPUT 1 -j VPD_VPN_ONLY
    run vpnonly_needs_repair
    assert_failure

    # (3) VPD_VPN_ONLY chain emptied -> 0 (needs repair)
    iptables -t filter -F VPD_VPN_ONLY
    run vpnonly_needs_repair
    assert_success
    # Re-apply to restore healthy state
    run vpnonly_apply
    assert_success
    run vpnonly_needs_repair
    assert_failure

    # (4) A Layer 2 proto 199 route deleted -> 0 (needs repair)
    ip -4 route del prohibit 153.61.0.0/16 proto 199 table main
    run vpnonly_needs_repair
    assert_success
}

# ============================================================================
# vpnonly_status (brief & full) and vpnonly_status_json (live kernel state)
# ============================================================================

@test "vpnonly_status: brief mode is 1-2 compact lines; full mode is detailed" {
    setup_vpnonly_stateful
    disable_ipv6

    # Inactive brief
    VPN_ONLY_STATUS_BRIEF=1 run vpnonly_status
    assert_success
    assert_output --partial "Inactive"
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]

    # Active brief (IPv6 off -> 1 line)
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success

    VPN_ONLY_STATUS_BRIEF=1 run vpnonly_status
    assert_success
    assert_output --partial "Active"
    assert_output --partial "anthropic"
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]

    # Full status shows detailed breakdown
    run vpnonly_status
    assert_success
    assert_output --partial "=== VPN-Only Direct Block ==="
    assert_output --partial "anthropic"
    assert_output --partial "153.61.0.0/16"
    assert_output --partial "160.79.104.0/21"
    assert_output --partial "216.73.216.0/22"
    assert_output --partial "VPD_VPN_ONLY"
    assert_output --partial "199"
    [ "$(printf '%s\n' "$output" | wc -l)" -ge 5 ]
}

@test "vpnonly_status_json: emits single-line valid JSON reflecting live kernel state" {
    setup_vpnonly_stateful
    disable_ipv6

    # Inactive state
    run vpnonly_status_json
    assert_success
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]
    assert_equal "$(printf '%s' "$output" | jq -r '.active')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.services | length')" "0"
    assert_equal "$(printf '%s' "$output" | jq -r '.prefixes | length')" "0"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_active')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_routes')" "0"
    assert_equal "$(printf '%s' "$output" | jq -r '.ipv6_enabled')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.last_error')" ""

    # Active healthy state
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success

    run vpnonly_status_json
    assert_success
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]
    assert_equal "$(printf '%s' "$output" | jq -r '.active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -c '.services')" '["anthropic"]'
    assert_equal "$(printf '%s' "$output" | jq -c '.prefixes')" '["153.61.0.0/16","160.79.104.0/21","216.73.216.0/22"]'
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_routes')" "3"
    assert_equal "$(printf '%s' "$output" | jq -r '.ipv6_enabled')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.last_error')" ""

    # Delete VPD_VPN_ONLY chain out-of-band -> live status MUST report layer1_ok: false
    iptables -t filter -D FORWARD -j VPD_VPN_ONLY
    iptables -t filter -D OUTPUT -j VPD_VPN_ONLY
    iptables -t filter -F VPD_VPN_ONLY
    iptables -t filter -X VPD_VPN_ONLY

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer2_routes')" "3"
}

# ============================================================================
# State file symlink safety & module static invariants
# ============================================================================

@test "vpnonly_apply: refuses to write VPN_ONLY_STATE_FILE through a symlink" {
    setup_vpnonly_stateful
    disable_ipv6
    local target="$BATS_TEST_TMPDIR/target_file"
    printf 'untouched\n' > "$target"
    ln -s "$target" "$VPN_ONLY_STATE_FILE"

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    assert_equal "$(cat "$target")" "untouched"
    [ -L "$VPN_ONLY_STATE_FILE" ]
    run grep -E "WARN.*symlink" "$LOG_FILE"
    assert_success
}

@test "vpnonly_apply: refuses symlinked state directory and writes 0644 under umask 0" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    # Under Merlin's umask 0, state file must still be 0644 and its directory 0755 (not 0777)
    local nested_dir="$BATS_TEST_TMPDIR/state_dir"
    VPN_ONLY_STATE_FILE="$nested_dir/vpn_only.state"
    ( umask 0; vpnonly_apply )
    assert_equal "$(stat -c '%a' "$nested_dir")" "755"
    assert_equal "$(stat -c '%a' "$VPN_ONLY_STATE_FILE")" "644"

    # Symlinked state directory must be refused without creating a file inside target
    local real_dir="$BATS_TEST_TMPDIR/real_dir"
    local link_dir="$BATS_TEST_TMPDIR/link_dir"
    mkdir -p "$real_dir"
    ln -s "$real_dir" "$link_dir"
    VPN_ONLY_STATE_FILE="$link_dir/vpn_only.state"
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success
    [ ! -e "$real_dir/vpn_only.state" ]
    run grep -E "WARN.*symlink" "$LOG_FILE"
    assert_success
}

@test "vpnonly_apply: missing or structurally empty catalog preserves live enforcement and returns 1" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Missing catalog
    VPN_ONLY_CATALOG_FILE="$BATS_TEST_TMPDIR/missing-catalog.json"
    run vpnonly_apply
    assert_failure

    run grep -E "ERROR.*catalog" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]

    # Structurally empty JSON object {}
    local empty_obj="$BATS_TEST_TMPDIR/empty-obj-catalog.json"
    printf '{}\n' > "$empty_obj"
    VPN_ONLY_CATALOG_FILE="$empty_obj"
    : > "$LOG_FILE"
    run vpnonly_apply
    assert_failure

    run grep -E "ERROR.*catalog" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]

    # Empty services array {"version":1,"services":[]}
    local empty_arr="$BATS_TEST_TMPDIR/empty-arr-catalog.json"
    printf '{"version":1,"services":[]}\n' > "$empty_arr"
    VPN_ONLY_CATALOG_FILE="$empty_arr"
    : > "$LOG_FILE"
    run vpnonly_apply
    assert_failure

    run grep -E "ERROR.*catalog" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 3 ]
}

@test "vpnonly_stop: refuses to delete VPN_ONLY_STATE_FILE through a symlinked parent directory" {
    setup_vpnonly_stateful
    disable_ipv6

    local real_dir="$BATS_TEST_TMPDIR/real_stop_dir"
    local link_dir="$BATS_TEST_TMPDIR/link_stop_dir"
    mkdir -p "$real_dir"
    printf 'SERVICES=anthropic\n' > "$real_dir/vpn_only.state"
    ln -s "$real_dir" "$link_dir"
    VPN_ONLY_STATE_FILE="$link_dir/vpn_only.state"

    run vpnonly_stop
    assert_success
    [ -f "$real_dir/vpn_only.state" ]
}

@test "vpnonly_stop: succeeds cleanly when fwsnap_remove_filter is not declared" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    unset -f fwsnap_remove_filter 2>/dev/null || true
    run vpnonly_stop
    assert_success
    run vpnonly_active
    assert_failure
}

@test "vpnonly_apply: skips Layer 2 and prunes stale prohibit routes when split VPN routes (0.0.0.0/1, 128.0.0.0/1) cover prefixes in table main" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""
    export BATS_IP_DEFAULT_ROUTE4="default via 192.168.100.1 dev eth0"

    # OpenVPN redirect-gateway def1 style split routes in table main alongside ISP default.
    ip -4 route add 0.0.0.0/1 via 10.8.0.1 dev tun11 table main
    ip -4 route add 128.0.0.0/1 via 10.8.0.1 dev tun11 table main
    # Pre-install a stale proto 199 prohibit route from before the VPN came up.
    ip -4 route add prohibit 153.61.0.0/16 proto 199 table main

    run vpnonly_apply
    assert_success

    # All three Anthropic prefixes are covered by 128.0.0.0/1 via tun11 -> Layer 2 skipped & stale route pruned.
    run ip -4 route show table main proto 199
    assert_success
    assert_output ""
    run grep -E "WARN.*128\.0\.0\.0/1.*tun11" "$LOG_FILE"
    assert_success

    # Layer 1 stays active with VPN allow rules.
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    assert_line "-A VPD_VPN_ONLY -o tun1+ -j RETURN"

    # State file records LAYER2_ACTIVE=0 so needs_repair does not loop.
    run grep -Fx "LAYER2_ACTIVE=0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_apply: skips Layer 2 only for prefixes covered by a broader VPN route and installs Layer 2 under a more-specific WAN override" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    # Case 1: broader VPN route 160.79.0.0/16 dev wgc1 covers 160.79.104.0/21 only.
    ip -4 route add 160.79.0.0/16 dev wgc1 table main

    run vpnonly_apply
    assert_success

    run ip -4 route show table main proto 199
    assert_success
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 216.73.216.0/22"
    refute_output --partial "160.79.104.0/21"
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 2 ]
    run vpnonly_needs_repair
    assert_failure

    # Case 2: split VPN 0.0.0.0/1 + 128.0.0.0/1 via tun11, with a more-specific WAN route 160.79.0.0/16 dev eth0.
    ip -4 route del 160.79.0.0/16 table main
    ip -4 route add 0.0.0.0/1 via 10.8.0.1 dev tun11 table main
    ip -4 route add 128.0.0.0/1 via 10.8.0.1 dev tun11 table main
    ip -4 route add 160.79.0.0/16 via 192.168.100.1 dev eth0 table main

    run vpnonly_apply
    assert_success

    # Longest covering route for 160.79.104.0/21 is WAN (eth0) -> prohibit installed;
    # 153.61.0.0/16 and 216.73.216.0/22 are covered by tun11 -> previously installed prohibit routes pruned.
    run ip -4 route show table main proto 199
    assert_success
    assert_line "prohibit 160.79.104.0/21"
    refute_output --partial "153.61.0.0/16"
    refute_output --partial "216.73.216.0/22"
    [ "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" -eq 1 ]
    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_apply: recovers flushed Layer 1 from saved state when vpn_only section is missing and preserves route_max=0" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX="0"

    run vpnonly_apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    run ip -4 route show table main proto 199
    assert_output ""

    # Older daemon drops both .vpn_only and .advanced.vpn_only, then firmware flushes filter and destroys ipset.
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTE_MAX=""
    iptables -t filter -F
    iptables -t filter -X VPD_VPN_ONLY
    ipset destroy VPD_VPN_ONLY
    : > "$LOG_FILE"

    run vpnonly_needs_repair
    assert_success

    run vpnonly_apply
    assert_success

    # WARN logged, Layer 1 rebuilt, ipset repopulated, route_max=0 preserved (0 Layer 2 routes), healthy again.
    run grep -E "WARN.*vpn_only" "$LOG_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    run iptables -t filter -S FORWARD
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    assert_line --index 1 "-A OUTPUT -j VPD_VPN_ONLY"
    run ip -4 route show table main proto 199
    assert_output ""
    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_apply: returns 1 without tearing down when vpn_only section is missing and saved state has no valid services" {
    setup_vpnonly_stateful
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Simulate missing .vpn_only with corrupted/unrecoverable SERVICES in state file.
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_SERVICES=""
    printf 'SERVICES=\nPREFIXES=153.61.0.0/16\nLAYER1_OK=1\nLAYER2_ACTIVE=1\nLAYER2_CIDRS=\nLAST_ERROR=\n' > "$VPN_ONLY_STATE_FILE"

    run vpnonly_apply
    assert_failure 1
    run vpnonly_active
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success

    # Same if state file holds only an unknown service ID: never tear down, return 1.
    printf 'SERVICES=no_such_service\nPREFIXES=153.61.0.0/16\nLAYER1_OK=1\nLAYER2_ACTIVE=1\nLAYER2_CIDRS=\nLAST_ERROR=\n' > "$VPN_ONLY_STATE_FILE"

    run vpnonly_apply
    assert_failure 1
    run vpnonly_active
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
}

@test "lib/vpnonly.sh: never tests VPD_PLATFORM directly and uses no jq regex builtins" {
    local src="$LIB_DIR/vpnonly.sh"
    [ -f "$src" ]
    run grep -E 'VPD_PLATFORM' "$src"
    assert_failure
    # No jq regex builtins (test/match/sub/gsub/scan/splits) in jq expressions
    run grep -E 'jq.*(\btest\(|\bmatch\(|\bsub\(|\bgsub\(|\bscan\(|\bsplits\()' "$src"
    assert_failure
}

# ============================================================================
# config.sh: VPN_ONLY_ROUTES_PRESENT and VPN_ONLY_ROUTES
# ============================================================================

# Helper: source config.sh in a fresh bash subshell and print VPN_ONLY_ROUTES_PRESENT and VPN_ONLY_ROUTES.
load_routes_vars() {
    local cfg="$1"
    bash -c '
        export VPD_CONFIG_FILE="$1"
        source "$2/config.sh"
        printf "%s\n%s\n" "$VPN_ONLY_ROUTES_PRESENT" "$VPN_ONLY_ROUTES"
    ' _ "$cfg" "$LIB_DIR"
}

@test "config.sh: VPN_ONLY_ROUTES_PRESENT is 0 when routes absent/non-object and 1 for empty or populated object" {
    local cfg

    # .vpn_only absent entirely
    cfg="$(make_config 'del(.vpn_only)')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "0"
    assert_line --index 1 ""

    # .vpn_only is non-object (array / null) -> both CONFIG_PRESENT and ROUTES_PRESENT are 0
    local bad_vpn_only
    for bad_vpn_only in '[]' 'null'; do
        cfg="$(make_config ".vpn_only = $bad_vpn_only")"
        run bash -c '
            export VPD_CONFIG_FILE="$1"
            source "$2/config.sh"
            printf "%s\n%s\n%s\n" "$VPN_ONLY_CONFIG_PRESENT" "$VPN_ONLY_ROUTES_PRESENT" "$VPN_ONLY_ROUTES"
        ' _ "$cfg" "$LIB_DIR"
        assert_success
        assert_line --index 0 "0"
        assert_line --index 1 "0"
        assert_line --index 2 ""
    done

    # .vpn_only present with services only (v0.27.0 format)
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"]}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "0"
    assert_line --index 1 ""

    # .vpn_only.routes is non-object (array / string / null)
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": ["ovpnc1"]}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "0"
    assert_line --index 1 ""

    # .vpn_only.routes is empty object {}
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 ""

    # .vpn_only.routes is populated object
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 "anthropic=ovpnc1"
}

@test "config.sh: VPN_ONLY_ROUTES preserves tunnel case, lowercases service ID, preserves empty values, and sanitizes control chars" {
    local cfg

    # Preserves tunnel case (OpenVPN0, wg0.5, my-awg_1), lowercases service ID, preserves empty value
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"Anthropic": "OpenVPN0", "Foo": "wg0.5", "BAR": "my-awg_1", "empty_svc": ""}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 "anthropic=OpenVPN0 bar=my-awg_1 empty_svc= foo=wg0.5"

    # Sanitizes whitespace/control chars (and '=' in keys) to ?, non-string values become ?, empty key becomes ""=<val>
    cfg="$(make_config '.vpn_only = {"services": [], "routes": {"": "ovpnc1", "svc a": "ovpn\tc1", "svc\nb": "bad\u007fval", "anthropic=extra": "ovpnc1", "num_svc": 123, "null_svc": null}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 '""=ovpnc1 anthropic?extra=ovpnc1 null_svc=? num_svc=? svc?a=ovpn?c1 svc?b=bad?val'
}

@test "config.sh: VPN_ONLY_ROUTES resolves case-variant duplicate keys deterministically" {
    local cfg

    # Exact lowercase key beats mixed-case key regardless of order
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"Anthropic": "ovpnc2", "anthropic": "ovpnc1"}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 "anthropic=ovpnc1"

    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1", "Anthropic": "ovpnc2"}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 "anthropic=ovpnc1"

    # Without exact lowercase key, lexicographically first raw key by byte order wins ("ANTHROPIC" < "Anthropic")
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"ANTHROPIC": "ovpnc2", "Anthropic": "ovpnc1"}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 "anthropic=ovpnc2"

    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"Anthropic": "ovpnc1", "ANTHROPIC": "ovpnc2"}}')"
    run load_routes_vars "$cfg"
    assert_success
    assert_line --index 0 "1"
    assert_line --index 1 "anthropic=ovpnc2"
}

@test "config.sh: VPN_ONLY_ROUTES_PRESENT and VPN_ONLY_ROUTES are readonly" {
    local cfg
    cfg="$(make_config '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}')"

    run bash -c '
        export VPD_CONFIG_FILE="$1"
        source "$2/config.sh"
        VPN_ONLY_ROUTES_PRESENT=0
    ' _ "$cfg" "$LIB_DIR"
    assert_failure

    run bash -c '
        export VPD_CONFIG_FILE="$1"
        source "$2/config.sh"
        VPN_ONLY_ROUTES=""
    ' _ "$cfg" "$LIB_DIR"
    assert_failure
}
