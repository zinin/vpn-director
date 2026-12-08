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

@test "vpnonly_apply: invalid VPN_ONLY_ROUTE_MAX logs ERROR, falls back to 256, and enforces both layers" {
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
        assert_equal "$(_vpnonly_route_max "$bad" 2>/dev/null)" 256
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

# ============================================================================
# Forced-tunnel helpers & test fixtures
# ============================================================================

# Helper: create a two-service catalog with an overlapping CIDR (203.0.113.0/24).
make_two_service_catalog() {
    local out="$BATS_TEST_TMPDIR/two-services.json"
    cat > "$out" <<'EOF'
{
  "version": 1,
  "services": [
    {
      "id": "svc_a",
      "name": "Service A",
      "description": "First catalog service",
      "cidrs": [
        "198.51.100.0/24",
        "203.0.113.0/24"
      ]
    },
    {
      "id": "svc_b",
      "name": "Service B",
      "description": "Second catalog service",
      "cidrs": [
        "203.0.113.0/24",
        "192.0.2.0/24"
      ]
    }
  ]
}
EOF
    printf '%s\n' "$out"
}

# Helper: isolate stopped markers inside $BATS_TEST_TMPDIR for forced-route tests.
isolate_stopped_markers() {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/vpd_stopped"
    export TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/tun_stopped"
    export TUN_DIR_STARTED_FILE="$BATS_TEST_TMPDIR/tun_started"
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
}

# Helper: simulate tunnel.sh installing svcroute rules, svcroute.tables, and default route for anthropic.
install_mock_svcroute_for_anthropic() {
    local tunnel="${1:-ovpnc1}" table="${2:-2000}" with_default="${3:-1}"
    local rules_lines
    if [[ $table == "-" ]]; then
        rules_lines="$(cat <<'EOF'
from all to 153.61.0.0/16 prohibit
from all to 160.79.104.0/21 prohibit
from all to 216.73.216.0/22 prohibit
EOF
)"
    else
        rules_lines="$(cat <<EOF
from all to 153.61.0.0/16 lookup $table
from all to 153.61.0.0/16 prohibit
from all to 160.79.104.0/21 lookup $table
from all to 160.79.104.0/21 prohibit
from all to 216.73.216.0/22 lookup $table
from all to 216.73.216.0/22 prohibit
EOF
)"
    fi
    guard_sync_svcroute "$rules_lines"
    mkdir -p "$GUARD_STATE_DIR"
    printf 'anthropic %s %s\n' "$tunnel" "$table" > "$GUARD_STATE_DIR/svcroute.tables"
    if [[ $with_default == 1 && $table != "-" ]]; then
        ip -4 route replace default via 10.8.0.1 dev tun11 table "$table"
    fi
}

# ============================================================================
# §5.1 Recovery Matrix (Cases 1-4)
# ============================================================================

@test "vpnonly_apply: §5.1 Case 1 - both absent recovers SERVICES, ROUTES, ROUTE_MAX from state with WARN" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX="0"

    run vpnonly_apply
    assert_success

    # Simulate pre-v0.27.0 daemon saving config without .vpn_only and without .advanced.vpn_only,
    # and firmware flushing filter + VPD_VPN_ONLY_FORCED.
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_ROUTES_PRESENT=0
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""
    iptables -t filter -F
    iptables -t filter -X VPD_VPN_ONLY
    ipset flush VPD_VPN_ONLY_FORCED
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success

    run grep -E "WARN.*vpn_only" "$LOG_FILE"
    assert_success
    run grep -Fx "SERVICES=anthropic" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "ROUTES=anthropic=ovpnc1" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "ROUTE_MAX=0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run ip -4 route show table main proto 199
    assert_output ""
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT --reject-with icmp-admin-prohibited"

    # Shared resolver helpers agree with recovered policy
    run vpnonly_route_tunnels
    assert_success
    assert_output "ovpnc1"
    run vpnonly_forced_cidrs
    assert_success
    assert_line "153.61.0.0/16"
    assert_line "160.79.104.0/21"
    assert_line "216.73.216.0/22"
}

@test "vpnonly_apply: §5.1 Case 2 - routes-only enables valid service; unknown-only refuses to disarm when active" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Hand-edited routes-only without services array enables valid catalog service
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run grep -Fx "SERVICES=anthropic" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "ROUTES=anthropic=ovpnc1" "$VPN_ONLY_STATE_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"

    # Now routes-only contains ONLY an unknown service while active -> must refuse to disarm (rc 1)
    VPN_ONLY_ROUTES="no_such_service=ovpnc1"
    : > "$LOG_FILE"
    run vpnonly_apply
    assert_failure 1

    run grep -E "ERROR" "$LOG_FILE"
    assert_success
    run vpnonly_active
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"

    # Empty routes-only without services while active -> also refuses to disarm (rc 1)
    VPN_ONLY_ROUTES=""
    run vpnonly_apply
    assert_failure 1
    run vpnonly_active
    assert_success
}

@test "vpnonly_apply: §5.1 Case 3 - services without routes preserves active forced route with WARN+LAST_ERROR; empty services disarms" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Simulate v0.27.0 watchd save: .services preserved, .routes stripped
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=0
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success

    run grep -E "WARN.*routes" "$LOG_FILE"
    assert_success
    run grep -Fx "ROUTES=anthropic=ovpnc1" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -E "^LAST_ERROR=.+" "$VPN_ONLY_STATE_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"
    refute_output --partial "-o wgc+ -j RETURN"

    # Shared helpers see the preserved forced route too
    run vpnonly_route_tunnels
    assert_success
    assert_output "ovpnc1"

    # Explicit {"services": []} without routes disarms cleanly
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=0
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES=""
    : > /tmp/bats_ipset_calls.log

    run vpnonly_apply
    assert_success

    run vpnonly_active
    assert_failure
    run ipset list -n VPD_VPN_ONLY_FORCED
    assert_success
    run ipset list VPD_VPN_ONLY_FORCED
    assert_output --partial "Number of entries: 0"
    run grep -Fx "ipset destroy VPD_VPN_ONLY_FORCED" /tmp/bats_ipset_calls.log
    assert_failure
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
}

@test "vpnonly_apply: §5.1 Case 4 - explicit empty routes {} switches tunnel to block and flushes VPD_VPN_ONLY_FORCED" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success

    # Authoritative switch to block mode: services=["anthropic"], routes={}
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    : > /tmp/bats_ipset_calls.log

    run vpnonly_apply
    assert_success

    # VPD_VPN_ONLY_FORCED flushed (never destroyed!)
    run grep -F "ipset flush VPD_VPN_ONLY_FORCED" /tmp/bats_ipset_calls.log
    assert_success
    run grep -E "^ipset destroy VPD_VPN_ONLY_FORCED$" /tmp/bats_ipset_calls.log
    assert_failure
    run ipset list VPD_VPN_ONLY_FORCED
    assert_success
    assert_output --partial "Number of entries: 0"

    # Chain switches back to general any-VPN allow rules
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

    # State file clears ROUTES, ROUTE_IFACES, FORCED_CIDRS, LAST_ERROR
    run grep -Fx "ROUTES=" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "ROUTE_IFACES=" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "FORCED_CIDRS=" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "LAST_ERROR=" "$VPN_ONLY_STATE_FILE"
    assert_success
}

# ============================================================================
# Strict Layer 1 filter chain on Merlin & Keenetic
# ============================================================================

@test "vpnonly_apply: strict Layer 1 chain on Merlin for ovpnc1, wgc1, and dotted wg0.5" {
    export VPD_PLATFORM=merlin
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. ovpnc1 -> tun11 (forced-only: NO general -o wgc+ / -o tun1+ rules)
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    [ ! -e "$BATS_IPT_DIR/live_flushes" ]

    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    local expected_ovpn
    expected_ovpn="$(cat <<'EOF'
-N VPD_VPN_ONLY
-A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -d 160.79.104.0/21 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 160.79.104.0/21 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -d 216.73.216.0/22 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 216.73.216.0/22 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
EOF
)"
    assert_output "$expected_ovpn"

    # 2. wgc1 -> wgc1
    VPN_ONLY_ROUTES="anthropic=wgc1"
    run vpnonly_apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o wgc1 -j RETURN"
    refute_output --partial "-o wgc+ -j RETURN"
    refute_output --partial "-o tun1+ -j RETURN"

    # 3. dotted interface tunnel wg0.5 -> wg0.5
    TUN_DIR_INTERFACES="wg0.5"
    VPN_ONLY_ROUTES="anthropic=wg0.5"
    run vpnonly_apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o wg0.5 -j RETURN"
    run grep -Fx "ROUTE_IFACES=anthropic=wg0.5" "$VPN_ONLY_STATE_FILE"
    assert_success
}

@test "vpnonly_apply: strict Layer 1 chain on Keenetic for OpenVPN0 (ovpn_br0) and Wireguard0 (nwg0)" {
    export VPD_PLATFORM=keenetic
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Stub vpd_tunnels_inventory and vpd_tunnel_iface via Keenetic RCI-like inventory
    vpd_tunnels_inventory() { printf 'OpenVPN0\nWireguard0\nmain\n'; }
    vpd_tunnel_iface() {
        case "$1" in
            OpenVPN0)   printf 'ovpn_br0\n' ;;
            Wireguard0) printf 'nwg0\n' ;;
            *)          return 1 ;;
        esac
    }

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=OpenVPN0"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o ovpn_br0 -j RETURN"
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT --reject-with icmp-admin-prohibited"
    refute_output --partial "-o ovpn_br+ -j RETURN"
    refute_output --partial "-o nwg+ -j RETURN"

    VPN_ONLY_ROUTES="anthropic=Wireguard0"
    run vpnonly_apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o nwg0 -j RETURN"
    refute_output --partial "-o nwg+ -j RETURN"
}

@test "vpnonly_apply: mixed forced + block-only services includes general -o rules AFTER forced per-CIDR REJECTs" {
    export VPD_PLATFORM=merlin
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CATALOG_FILE="$(make_two_service_catalog)"

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="svc_a svc_b"
    VPN_ONLY_ROUTES="svc_a=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    local expected_chain
    expected_chain="$(cat <<'EOF'
-N VPD_VPN_ONLY
-A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
-A VPD_VPN_ONLY -d 198.51.100.0/24 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 198.51.100.0/24 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -d 203.0.113.0/24 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 203.0.113.0/24 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -o wgc+ -j RETURN
-A VPD_VPN_ONLY -o tun1+ -j RETURN
-A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
EOF
)"
    assert_output "$expected_chain"

    # VPD_VPN_ONLY holds all 3 CIDRs; VPD_VPN_ONLY_FORCED holds only svc_a's 2 CIDRs
    run ipset test VPD_VPN_ONLY 192.0.2.0/24
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 198.51.100.0/24
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 203.0.113.0/24
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 192.0.2.0/24
    assert_failure
}

# ============================================================================
# Target iface resolution via vpd_* only (unlisted reason, RCI silence, invalid/retired)
# ============================================================================

@test "vpnonly_apply: Merlin ovpnc1 out of policy mode emits REJECT-only, keeps VPD_VPN_ONLY_FORCED, records LAST_ERROR" {
    export VPD_PLATFORM=merlin
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Simulate ovpnc1 out of VPN Director policy mode (even if it were the only tunnel!)
    vpd_tunnels_inventory() { printf 'main\n'; }
    vpd_tunnel_unlisted_reason() {
        [[ $1 == "ovpnc1" ]] || return 1
        printf 'OpenVPN client 1 is not in VPN Director mode ("Redirect Internet traffic through tunnel" is "No")\n'
        return 0
    }

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Filter chain has NO -o tun11 allow rule, only per-CIDR REJECT
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    refute_output --partial "-o tun11"
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT --reject-with icmp-admin-prohibited"
    assert_line "-A VPD_VPN_ONLY -d 160.79.104.0/21 -j REJECT --reject-with icmp-admin-prohibited"
    assert_line "-A VPD_VPN_ONLY -d 216.73.216.0/22 -j REJECT --reject-with icmp-admin-prohibited"

    # CIDRs STILL in VPD_VPN_ONLY_FORCED so Xray never carries them
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run grep -Fx "ROUTE_IFACES=anthropic=" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -E "^LAST_ERROR=.*ovpnc1" "$VPN_ONLY_STATE_FILE"
    assert_success
}

@test "vpnonly_apply: Keenetic RCI silence (vpd_tunnels_inventory fails with only main) keeps -o nwg0 via vpd_tunnel_iface" {
    export VPD_PLATFORM=keenetic
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    vpd_tunnels_inventory() { printf 'main\n'; return 1; }
    vpd_tunnel_unlisted_reason() { return 1; }
    vpd_tunnel_retired() { return 1; }
    vpd_tunnel_iface() {
        [[ $1 == "Wireguard0" ]] || return 1
        printf 'nwg0\n'
    }

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=Wireguard0"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o nwg0 -j RETURN"
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT --reject-with icmp-admin-prohibited"
    run grep -Fx "ROUTE_IFACES=anthropic=nwg0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run grep -Fx "LAST_ERROR=" "$VPN_ONLY_STATE_FILE"
    assert_success
}

@test "vpnonly_apply: invalid targets ('', main, xray, retired interface) emit REJECT-only, populate VPD_VPN_ONLY_FORCED, record LAST_ERROR" {
    export VPD_PLATFORM=merlin
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Record awg_old as a retired interface tunnel (recorded in state file, absent from TUN_DIR_INTERFACES)
    printf 'awg_old 2000\n' > "$IFTUNNEL_STATE_FILE"
    TUN_DIR_INTERFACES=""

    local bad_target
    for bad_target in "" "main" "xray" "awg_old" "bad?tun"; do
        : > "$LOG_FILE"
        VPN_ONLY_CONFIG_PRESENT=1
        VPN_ONLY_ROUTES_PRESENT=1
        VPN_ONLY_SERVICES="anthropic"
        VPN_ONLY_ROUTES="anthropic=${bad_target}"
        VPN_ONLY_ROUTE_MAX=""

        run vpnonly_apply
        assert_success

        # Strict REJECT-only (zero -o allow rules)
        run iptables -t filter -S VPD_VPN_ONLY
        assert_success
        refute_output --partial " -o "
        assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT --reject-with icmp-admin-prohibited"

        # CIDRs MUST still be in VPD_VPN_ONLY_FORCED (fail-closed: Xray cannot carry them)
        run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
        assert_success
        run grep -Fx "ROUTE_IFACES=anthropic=" "$VPN_ONLY_STATE_FILE"
        assert_success
        run grep -E "^LAST_ERROR=.+" "$VPN_ONLY_STATE_FILE"
        assert_success
        run grep -E "ERROR" "$LOG_FILE"
        assert_success
    done

    # vpnonly_route_tunnels excludes "", main, xray, malformed names
    VPN_ONLY_ROUTES="anthropic=main"
    run vpnonly_route_tunnels
    assert_success
    assert_output ""

    VPN_ONLY_ROUTES="anthropic=xray"
    run vpnonly_route_tunnels
    assert_success
    assert_output ""

    VPN_ONLY_ROUTES="anthropic="
    run vpnonly_route_tunnels
    assert_success
    assert_output ""

    # vpnonly_forced_entries still emits 3-field lines even when tunnel is empty ""
    VPN_ONLY_ROUTES="anthropic="
    run vpnonly_forced_entries
    assert_success
    assert_line --index 0 "anthropic ? 153.61.0.0/16"
}

# ============================================================================
# Overlapping CIDRs across two services (catalog order wins, zero duplicates)
# ============================================================================

@test "vpnonly: overlapping CIDRs across two services - first catalog service wins with zero duplicate rules" {
    export VPD_PLATFORM=merlin
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CATALOG_FILE="$(make_two_service_catalog)"

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    # Intentionally reversed in config to prove catalog order wins
    VPN_ONLY_SERVICES="svc_b svc_a"
    VPN_ONLY_ROUTES="svc_b=ovpnc2 svc_a=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_forced_entries
    assert_success
    local expected_entries
    expected_entries="$(cat <<'EOF'
svc_a ovpnc1 198.51.100.0/24
svc_a ovpnc1 203.0.113.0/24
svc_b ovpnc2 192.0.2.0/24
EOF
)"
    assert_output "$expected_entries"

    run vpnonly_route_tunnels
    assert_success
    assert_line --index 0 "ovpnc1"
    assert_line --index 1 "ovpnc2"
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 2 ]

    run vpnonly_apply
    assert_success

    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    local expected_chain
    expected_chain="$(cat <<'EOF'
-N VPD_VPN_ONLY
-A VPD_VPN_ONLY -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
-A VPD_VPN_ONLY -d 198.51.100.0/24 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 198.51.100.0/24 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -d 203.0.113.0/24 -o tun11 -j RETURN
-A VPD_VPN_ONLY -d 203.0.113.0/24 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -d 192.0.2.0/24 -o tun12 -j RETURN
-A VPD_VPN_ONLY -d 192.0.2.0/24 -j REJECT --reject-with icmp-admin-prohibited
-A VPD_VPN_ONLY -j REJECT --reject-with icmp-admin-prohibited
EOF
)"
    assert_output "$expected_chain"
    # Confirm 203.0.113.0/24 has zero -o tun12 rule
    refute_output --partial "-d 203.0.113.0/24 -o tun12"
}

# ============================================================================
# VPD_VPN_ONLY_FORCED flush-never-destroy invariant & _vpnonly_has_state
# ============================================================================

@test "vpnonly_stop: flushes (never destroys) VPD_VPN_ONLY_FORCED and calls guard_clear_svcroute" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Leftover shadow ipset too
    ipset create VPD_VPN_ONLY_FORCED_NEW hash:net family inet
    : > /tmp/bats_ipset_calls.log

    # Config-independent stop
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_stop
    assert_success

    # VPD_VPN_ONLY_FORCED flushed and still exists (NEVER destroyed); _NEW shadow destroyed
    run grep -F "ipset flush VPD_VPN_ONLY_FORCED" /tmp/bats_ipset_calls.log
    assert_success
    run grep -E "^ipset destroy VPD_VPN_ONLY_FORCED$" /tmp/bats_ipset_calls.log
    assert_failure
    run ipset list VPD_VPN_ONLY_FORCED
    assert_success
    assert_output --partial "Number of entries: 0"
    run ipset list -n VPD_VPN_ONLY_FORCED_NEW
    assert_failure

    # svcroute rules and records cleared
    run guard_list_svcroute
    assert_success
    assert_output ""
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
}

@test "_vpnonly_has_state: detects non-empty VPD_VPN_ONLY_FORCED (not empty) and GUARD_STATE_DIR/svcroute" {
    setup_vpnonly_stateful
    isolate_stopped_markers

    # Clean start -> false
    run _vpnonly_has_state
    assert_failure

    # Empty VPD_VPN_ONLY_FORCED -> still false (kept alive by design!)
    ipset create VPD_VPN_ONLY_FORCED hash:net family inet
    run _vpnonly_has_state
    assert_failure

    # Non-empty VPD_VPN_ONLY_FORCED -> true
    ipset add VPD_VPN_ONLY_FORCED 153.61.0.0/16
    run _vpnonly_has_state
    assert_success

    # Flush -> false again
    ipset flush VPD_VPN_ONLY_FORCED
    run _vpnonly_has_state
    assert_failure

    # Leftover $GUARD_STATE_DIR/svcroute -> true
    mkdir -p "$GUARD_STATE_DIR"
    printf '16382 16383\n' > "$GUARD_STATE_DIR/svcroute"
    run _vpnonly_has_state
    assert_success
}

@test "lib/vpnonly.sh: never calls platform_tunnels/platform_tunnel_* directly and never destroys VPD_VPN_ONLY_FORCED" {
    local src="$LIB_DIR/vpnonly.sh"
    [ -f "$src" ]
    run grep -E 'platform_tunnels|platform_tunnel_' "$src"
    assert_failure
    run grep -E 'ipset destroy[[:space:]]+["'\'']?(\$VPN_ONLY_FORCED_IPSET|\$\{VPN_ONLY_FORCED_IPSET\}|VPD_VPN_ONLY_FORCED)["'\'']?([[:space:]]|$)' "$src"
    assert_failure
}

# ============================================================================
# vpnonly_routes_needs_repair (config-independent fast drift check)
# ============================================================================

@test "vpnonly_routes_needs_repair: detects ipset/svcroute drift, missing or empty svcroute.lines, and respects stopped markers" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Unset all config vars to verify config-independence
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # 1. Healthy -> rc 1
    run vpnonly_routes_needs_repair
    assert_failure

    # 2. Simulated Merlin WAN ip rule flush wipes svcroute -> rc 0 (needs repair)
    ip rule flush
    run vpnonly_routes_needs_repair
    assert_success

    # 3. With VPD_STOPPED_FILE present, even drifted routes return rc 1
    : > "$VPD_STOPPED_FILE"
    run vpnonly_routes_needs_repair
    assert_failure
    rm -f "$VPD_STOPPED_FILE"

    # 4. With TUN_DIR_STOPPED_FILE present, even drifted routes return rc 1
    : > "$TUN_DIR_STOPPED_FILE"
    run vpnonly_routes_needs_repair
    assert_failure
    rm -f "$TUN_DIR_STOPPED_FILE"

    # 5. Missing or empty svcroute.lines without stop markers -> rc 0 (needs repair); stop markers still suppress
    rm -f "$GUARD_STATE_DIR/svcroute.lines"
    run vpnonly_routes_needs_repair
    assert_success
    : > "$TUN_DIR_STOPPED_FILE"
    run vpnonly_routes_needs_repair
    assert_failure
    rm -f "$TUN_DIR_STOPPED_FILE"
    : > "$VPD_STOPPED_FILE"
    run vpnonly_routes_needs_repair
    assert_failure
    rm -f "$VPD_STOPPED_FILE"

    : > "$GUARD_STATE_DIR/svcroute.lines"
    run vpnonly_routes_needs_repair
    assert_success
    : > "$TUN_DIR_STOPPED_FILE"
    run vpnonly_routes_needs_repair
    assert_failure
    rm -f "$TUN_DIR_STOPPED_FILE"
    : > "$VPD_STOPPED_FILE"
    run vpnonly_routes_needs_repair
    assert_failure
    rm -f "$VPD_STOPPED_FILE"

    # 6. Restore healthy svcroute, then drop one CIDR from VPD_VPN_ONLY_FORCED -> rc 0
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    run vpnonly_routes_needs_repair
    assert_failure
    ipset del VPD_VPN_ONLY_FORCED 153.61.0.0/16
    run vpnonly_routes_needs_repair
    assert_success
}

# ============================================================================
# vpnonly_status_json & vpnonly_status for forced routes
# ============================================================================

@test "vpnonly_status_json: reports active, stopped (VPD and TUN_DIR), tunnel_down, and degraded states" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Config-independent status checks
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # 1. Healthy active state
    run vpnonly_status_json
    assert_success
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]
    assert_equal "$(printf '%s' "$output" | jq -r '.active')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.stopped')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.tunnel')" "ovpnc1"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.iface')" "tun11"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" ""

    # 2. Empty ovpnc1 table at pref 10001 (Merlin "No" mode) MUST NOT trigger false degradation
    ip rule add pref 10001 from all lookup ovpnc1
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" ""

    # 3. Pre-empting from all lookup ovpnc2 at pref 10002 WITH a default route -> degraded!
    ip rule add pref 10002 from all lookup ovpnc2
    ip -4 route replace default via 10.9.0.1 dev tun12 table ovpnc2
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"ovpnc2"* ]]
    # Clean up pre-empting rule
    ip -4 route flush table ovpnc2
    ip rule del pref 10002 from all lookup ovpnc2
    ip rule del pref 10001 from all lookup ovpnc1

    # 4. Live XRAY_TPROXY exists WITHOUT Rule 4b -> bypass_ok: false, degraded
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    # Adding Rule 4b restores bypass_ok: true and active
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"

    # 5. Missing CIDR from VPD_VPN_ONLY_FORCED -> bypass_ok: false, degraded
    ipset del VPD_VPN_ONLY_FORCED 216.73.216.0/22
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    ipset add VPD_VPN_ONLY_FORCED 216.73.216.0/22

    # 6. tunnel_down: table 2000 exists in svcroute.tables but holds no default route
    ip -4 route flush table 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "tunnel_down"

    # 7. Missing svcroute line in live ip rule show -> rules_ok: false, degraded
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"

    # 8. Stopped via TUN_DIR_STOPPED_FILE (VPN Director not stopped, Tunnel Director stopped; svcroute cleared)
    guard_clear_svcroute
    : > "$TUN_DIR_STOPPED_FILE"
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.stopped')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "stopped"
    rm -f "$TUN_DIR_STOPPED_FILE"

    # 9. Stopped via VPD_STOPPED_FILE (full stop)
    : > "$VPD_STOPPED_FILE"
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.stopped')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "stopped"

    # 9b. Stopped with broken Layer 1 -> degraded (not stopped!)
    iptables -t filter -D FORWARD -j VPD_VPN_ONLY
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.stopped')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    iptables -t filter -I FORWARD 1 -j VPD_VPN_ONLY
    rm -f "$VPD_STOPPED_FILE"

    # 10. Stale svcroute.tables pointing at a different tunnel -> rules_ok: false, degraded
    install_mock_svcroute_for_anthropic ovpnc2 2001 1
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"ovpnc2"* ]]
}

@test "vpnonly_status_json: invalid target iface reports degraded with empty iface" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=main"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic main - 0

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.tunnel')" "main"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.iface')" ""
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [ -n "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" ]
}

@test "vpnonly_status: full and brief modes distinguish 'any VPN' vs 'forced -> <tunnel> (<iface>): <state>'" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CATALOG_FILE="$(make_two_service_catalog)"

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="svc_a svc_b"
    VPN_ONLY_ROUTES="svc_a=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    local rules_lines
    rules_lines="$(cat <<'EOF'
from all to 198.51.100.0/24 lookup 2000
from all to 198.51.100.0/24 prohibit
from all to 203.0.113.0/24 lookup 2000
from all to 203.0.113.0/24 prohibit
EOF
)"
    guard_sync_svcroute "$rules_lines"
    mkdir -p "$GUARD_STATE_DIR"
    printf 'svc_a ovpnc1 2000\n' > "$GUARD_STATE_DIR/svcroute.tables"
    ip -4 route replace default via 10.8.0.1 dev tun11 table 2000

    # Full status
    run vpnonly_status
    assert_success
    assert_output --partial "svc_a"
    assert_output --partial "forced -> ovpnc1 (tun11): active"
    assert_output --partial "svc_b"
    assert_output --partial "any VPN"

    # Brief status (single line when IPv6 disabled)
    VPN_ONLY_STATUS_BRIEF=1 run vpnonly_status
    assert_success
    [ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]
    assert_output --partial "forced -> ovpnc1 (tun11): active"
    assert_output --partial "any VPN"
}

# ============================================================================
# Review round 1: query helper rc propagation, table == "-", guard, dedup & overlap status
# ============================================================================

@test "vpnonly query helpers: propagate rc 1 on resolver failure vs rc 0 on disable/block-only" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. Explicit disable -> rc 0, empty stdout
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES=""
    local fn
    for fn in vpnonly_route_tunnels vpnonly_forced_entries vpnonly_forced_cidrs; do
        run "$fn"
        assert_success
        assert_output ""
    done

    # 2. Block-only active config -> rc 0, empty stdout
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    for fn in vpnonly_route_tunnels vpnonly_forced_entries vpnonly_forced_cidrs; do
        run "$fn"
        assert_success
        assert_output ""
    done

    # Apply a forced route so vpnonly_active is true
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    run vpnonly_apply
    assert_success

    # 3. Case 2 refusal (routes-only with unknown service while active) -> rc 1, empty stdout
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES="no_such_service=ovpnc1"
    for fn in vpnonly_route_tunnels vpnonly_forced_entries vpnonly_forced_cidrs; do
        run "$fn"
        assert_failure 1
        assert_output ""
    done

    # 4. Missing/invalid catalog while services configured -> rc 1, empty stdout
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_CATALOG_FILE="$BATS_TEST_TMPDIR/missing-catalog.json"
    for fn in vpnonly_route_tunnels vpnonly_forced_entries vpnonly_forced_cidrs; do
        run "$fn"
        assert_failure 1
        assert_output ""
    done
}

@test "vpnonly_status_json: missing svcroute.tables or table '-' with prohibit-only rules reports rules_ok=false and degraded" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # (a) Missing svcroute.tables while svcroute.lines exists -> rules_ok: false, degraded
    rm -f "$GUARD_STATE_DIR/svcroute.tables"
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"svcroute.tables"* ]]

    # (b) svcroute.tables records 'anthropic ovpnc1 -' with prohibit-only svcroute.lines -> rules_ok: false, degraded
    install_mock_svcroute_for_anthropic ovpnc1 - 0
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"svcroute.tables"* ]]

    # (c) svcroute.tables records table 2000, but svcroute.lines has prohibit-only (no lookup 2000) -> rules_ok: false, degraded
    printf 'anthropic ovpnc1 2000\n' > "$GUARD_STATE_DIR/svcroute.tables"
    ip -4 route replace default via 10.8.0.1 dev tun11 table 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
}

@test "vpnonly_routes_needs_repair: safely returns 0 when _guard_listing_norm is undeclared" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Run inside a strict set -euo pipefail subshell (bats `run` disables errexit inside functions)
    run bash -c '
        set -euo pipefail
        source "$1/common.sh"
        source "$1/firewall.sh"
        source "$1/vpnonly.sh" --source-only
        vpnonly_routes_needs_repair
    ' _ "$LIB_DIR"
    assert_success
    assert_output ""
}

@test "_vpnonly_parse_routes_str: deterministic case-variant dedup and malformed token handling" {
    setup_vpnonly_stateful
    : > "$LOG_FILE"

    # Exact lowercase wins over mixed-case regardless of order
    _vpnonly_parse_routes_str "Anthropic=ovpnc1 anthropic=ovpnc2" 0
    assert_equal "${#_VPNONLY_PR_KEYS[@]}" "1"
    assert_equal "${_VPNONLY_PR_KEYS[0]}" "anthropic"
    assert_equal "${_VPNONLY_PR_VALS[0]}" "ovpnc2"

    _vpnonly_parse_routes_str "anthropic=ovpnc2 Anthropic=ovpnc1" 0
    assert_equal "${#_VPNONLY_PR_KEYS[@]}" "1"
    assert_equal "${_VPNONLY_PR_VALS[0]}" "ovpnc2"

    # Without exact lowercase, lexicographically first raw key in C byte order wins ("ANTHROPIC" < "Anthropic")
    _vpnonly_parse_routes_str "Anthropic=ovpnc2 ANTHROPIC=ovpnc1" 0
    assert_equal "${#_VPNONLY_PR_KEYS[@]}" "1"
    assert_equal "${_VPNONLY_PR_KEYS[0]}" "anthropic"
    assert_equal "${_VPNONLY_PR_VALS[0]}" "ovpnc1"

    _vpnonly_parse_routes_str "ANTHROPIC=ovpnc1 Anthropic=ovpnc2" 0
    assert_equal "${#_VPNONLY_PR_KEYS[@]}" "1"
    assert_equal "${_VPNONLY_PR_VALS[0]}" "ovpnc1"

    # Malformed token without '=' is ignored with WARN while valid token is kept
    : > "$LOG_FILE"
    _vpnonly_parse_routes_str "bogus_no_equals anthropic=ovpnc1" 0
    assert_equal "${#_VPNONLY_PR_KEYS[@]}" "1"
    assert_equal "${_VPNONLY_PR_KEYS[0]}" "anthropic"
    assert_equal "${_VPNONLY_PR_VALS[0]}" "ovpnc1"
    run grep -E "WARN.*bogus_no_equals" "$LOG_FILE"
    assert_success
}

@test "vpnonly_status_json: two overlapping forced services report independent accurate status" {
    export VPD_PLATFORM=merlin
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CATALOG_FILE="$(make_two_service_catalog)"

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="svc_a svc_b"
    VPN_ONLY_ROUTES="svc_a=ovpnc1 svc_b=ovpnc2"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    local rules_lines
    rules_lines="$(cat <<'EOF'
from all to 198.51.100.0/24 lookup 2000
from all to 198.51.100.0/24 prohibit
from all to 203.0.113.0/24 lookup 2000
from all to 203.0.113.0/24 prohibit
from all to 192.0.2.0/24 lookup 2001
from all to 192.0.2.0/24 prohibit
EOF
)"
    guard_sync_svcroute "$rules_lines"
    mkdir -p "$GUARD_STATE_DIR"
    printf 'svc_a ovpnc1 2000\nsvc_b ovpnc2 2001\n' > "$GUARD_STATE_DIR/svcroute.tables"
    ip -4 route replace default via 10.8.0.1 dev tun11 table 2000
    ip -4 route replace default via 10.9.0.1 dev tun12 table 2001

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.tunnel')" "ovpnc1"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.iface')" "tun11"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.rules_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.route_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.tunnel')" "ovpnc2"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.iface')" "tun12"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.rules_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.route_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.bypass_ok')" "true"

    # Drop svc_b's default route: svc_a stays active while svc_b becomes tunnel_down
    ip -4 route flush table 2001
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.state')" "tunnel_down"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.rules_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.route_ok')" "false"
}

@test "vpnonly_status_json: stopped state requires both Layer 1 and bypass_ok (degraded when Rule 4b or VPD_VPN_ONLY_FORCED drifts)" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Simulate stop tunnel (TUN_DIR_STOPPED_FILE active) with live pre-upgrade XRAY_TPROXY lacking Rule 4b.
    : > "$TUN_DIR_STOPPED_FILE"
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.stopped')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"XRAY_TPROXY"*"VPD_VPN_ONLY_FORCED"* ]]

    # Add Rule 4b, but drop a CIDR from VPD_VPN_ONLY_FORCED -> still degraded.
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    ipset del VPD_VPN_ONLY_FORCED 216.73.216.0/22
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"VPD_VPN_ONLY_FORCED"* ]]

    # Both Layer 1 missing and bypass_ok == 0 -> degraded with both diagnostics.
    iptables -t filter -D FORWARD -j VPD_VPN_ONLY
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"VPD_VPN_ONLY"* ]]
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"VPD_VPN_ONLY_FORCED"* ]]

    # Restoring Layer 1 and VPD_VPN_ONLY_FORCED brings stopped route back to healthy "stopped".
    iptables -t filter -I FORWARD 1 -j VPD_VPN_ONLY
    ipset add VPD_VPN_ONLY_FORCED 216.73.216.0/22
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "stopped"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" ""
}

# ============================================================================
# Review round 2 fixes: Rule 4b drift/ordering, custom XRAY_CHAIN, LAYER1_OK=0,
# stale svcroute cleanup & reporting, catalog CIDR canonicalization, tunnel ID validation
# ============================================================================

@test "vpnonly_routes_needs_repair: returns 0 when Rule 4b is deleted from live XRAY_TPROXY" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Live XRAY_TPROXY with Rule 4b before -j TPROXY -> healthy (rc 1)
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX XRAY_CHAIN
    run vpnonly_routes_needs_repair
    assert_failure

    # Delete Rule 4b -> needs repair (rc 0)
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_routes_needs_repair
    assert_success

    # Restore Rule 4b before TPROXY -> healthy again (rc 1)
    iptables -t mangle -I XRAY_TPROXY 2 -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_routes_needs_repair
    assert_failure
}

@test "_vpnonly_xray_has_forced_bypass: rejects Rule 4b placed after -j TPROXY" {
    setup_vpnonly_stateful

    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN

    run _vpnonly_xray_has_forced_bypass XRAY_TPROXY
    assert_failure

    # Inserting Rule 4b before -j TPROXY makes it valid.
    iptables -t mangle -I XRAY_TPROXY 2 -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run _vpnonly_xray_has_forced_bypass XRAY_TPROXY
    assert_success
}

@test "vpnonly_needs_repair: returns 0 when vpn_only.state records LAYER1_OK=0 even if old filter chain is live" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run vpnonly_needs_repair
    assert_failure

    # Simulate a soft _vpnonly_swap_chain failure that leaves the previous VPD_VPN_ONLY chain live
    # while recording LAYER1_OK=0 in vpn_only.state.
    _vpnonly_swap_chain() { return 1; }
    run vpnonly_apply
    assert_failure
    run grep -Fx "LAYER1_OK=0" "$VPN_ONLY_STATE_FILE"
    assert_success
    run _vpnonly_layer1_ok
    assert_success

    run vpnonly_needs_repair
    assert_success
}

@test "vpnonly_apply and vpnonly_status_json: switching forced-tunnel to block clears svcroute immediately, and stale svcroute reports degraded" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    run guard_list_svcroute
    assert_success
    [ -n "$output" ]

    # 1. Switching to block-only in vpnonly_apply immediately clears live svcroute rules and records.
    VPN_ONLY_ROUTES=""
    run vpnonly_apply
    assert_success
    run guard_list_svcroute
    assert_success
    assert_output ""
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]

    # 2. If stale svcroute.tables + live svcroute ip rules remain while ROUTES is empty,
    # vpnonly_status_json MUST report degraded instead of green Active.
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.tunnel')" "ovpnc1"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    [ -n "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" ]

    # 3. Also when another service IS forced while stale svcroute remains for a service now in block-only.
    VPN_ONLY_CATALOG_FILE="$(make_two_service_catalog)"
    VPN_ONLY_SERVICES="svc_a svc_b"
    VPN_ONLY_ROUTES="svc_a=ovpnc1"
    run vpnonly_apply
    assert_success
    local mixed_lines
    mixed_lines="$(cat <<'EOF'
from all to 198.51.100.0/24 lookup 2000
from all to 198.51.100.0/24 prohibit
from all to 203.0.113.0/24 lookup 2000
from all to 203.0.113.0/24 prohibit
from all to 192.0.2.0/24 lookup 2001
from all to 192.0.2.0/24 prohibit
EOF
)"
    guard_sync_svcroute "$mixed_lines"
    printf 'svc_a ovpnc1 2000\nsvc_b ovpnc2 2001\n' > "$GUARD_STATE_DIR/svcroute.tables"
    ip -4 route replace default via 10.8.0.1 dev tun11 table 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_a.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.state')" "degraded"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.tunnel')" "ovpnc2"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.svc_b.rules_ok')" "false"
    [ -n "$(printf '%s' "$output" | jq -r '.routes.svc_b.error')" ]
}

@test "vpnonly: custom XRAY_CHAIN is persisted in state and used when XRAY_CHAIN is unset in status and needs_repair" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    export XRAY_CHAIN="CUSTOM_XRAY"
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run grep -Fx "XRAY_CHAIN=CUSTOM_XRAY" "$VPN_ONLY_STATE_FILE"
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Custom chain exists WITHOUT Rule 4b (default XRAY_TPROXY does not exist).
    iptables -t mangle -N CUSTOM_XRAY
    iptables -t mangle -A CUSTOM_XRAY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A CUSTOM_XRAY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100

    # Unset XRAY_CHAIN and config vars (config-independent path).
    unset XRAY_CHAIN VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_routes_needs_repair
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"CUSTOM_XRAY"* ]]

    # Insert Rule 4b before TPROXY in CUSTOM_XRAY -> healthy.
    iptables -t mangle -I CUSTOM_XRAY 2 -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_routes_needs_repair
    assert_failure
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"

    # Case 1 recovery with XRAY_CHAIN unset preserves XRAY_CHAIN=CUSTOM_XRAY in state.
    VPN_ONLY_CONFIG_PRESENT=0
    VPN_ONLY_ROUTES_PRESENT=0
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES=""
    run vpnonly_apply
    assert_success
    run grep -Fx "XRAY_CHAIN=CUSTOM_XRAY" "$VPN_ONLY_STATE_FILE"
    assert_success
}

@test "_vpnonly_valid_catalog_cidr and _vpnonly_catalog_cidrs: reject /0 and non-canonical host bits" {
    setup_vpnonly_stateful

    run _vpnonly_valid_catalog_cidr "0.0.0.0/0"
    assert_failure
    run _vpnonly_valid_catalog_cidr "10.0.0.0/0"
    assert_failure
    run _vpnonly_valid_catalog_cidr "10.1.2.3/24"
    assert_failure
    run _vpnonly_valid_catalog_cidr "128.0.0.1/1"
    assert_failure

    run _vpnonly_valid_catalog_cidr "10.1.2.0/24"
    assert_success
    run _vpnonly_valid_catalog_cidr "128.0.0.0/1"
    assert_success
    run _vpnonly_valid_catalog_cidr "198.51.100.5/32"
    assert_success
    run _vpnonly_valid_catalog_cidr "198.51.100.5"
    assert_success

    local cat_file="$BATS_TEST_TMPDIR/catalog-bad-cidrs.json"
    printf '{"version":1,"services":[{"id":"testsvc","name":"Test","cidrs":["0.0.0.0/0","10.1.2.3/24","198.51.100.0/24"]}]}\n' > "$cat_file"
    VPN_ONLY_CATALOG_FILE="$cat_file"

    : > "$LOG_FILE"
    local cidrs_out
    cidrs_out="$(_vpnonly_catalog_cidrs testsvc)"
    assert_equal "$cidrs_out" "198.51.100.0/24"
    run grep -F "ignoring invalid IPv4 CIDR '0.0.0.0/0'" "$LOG_FILE"
    assert_success
    run grep -F "ignoring invalid IPv4 CIDR '10.1.2.3/24'" "$LOG_FILE"
    assert_success
}

@test "_vpnonly_tunnel_id_valid: rejects case-insensitive xray/main, dot segments, and unsafe chars" {
    setup_vpnonly_stateful

    local bad
    for bad in "" "xray" "XRAY" "Xray" "main" "MAIN" "Main" "." ".." "wg:0" "ovpn/1" "a=b" "wg 0"; do
        run _vpnonly_tunnel_id_valid "$bad"
        assert_failure
    done

    local good
    for good in "ovpnc1" "wgc1" "wg0.5" "OpenVPN0" "my-tun_1"; do
        run _vpnonly_tunnel_id_valid "$good"
        assert_success
    done
}

@test "_vpnonly_has_state and vpnonly_apply: leave foreign svcroute-shaped rule at 16382 untouched when no svcroute state files exist" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    ip rule add pref 16382 from all to 10.20.0.0/16 lookup 50

    run _vpnonly_has_state
    assert_failure

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 10.20.0.0/16 lookup 50'
}

@test "vpnonly_status_json and vpnonly_routes_needs_repair: detect lingering svcroute rules at inactive or former prefs" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc2"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Simulate active svcroute at 16383 for ovpnc2 (table 2001) WITH lingering stale rules at 16382.
    local active_lines
    active_lines="$(cat <<'EOF'
from all to 153.61.0.0/16 lookup 2001
from all to 153.61.0.0/16 prohibit
from all to 160.79.104.0/21 lookup 2001
from all to 160.79.104.0/21 prohibit
from all to 216.73.216.0/22 lookup 2001
from all to 216.73.216.0/22 prohibit
EOF
)"
    # First install at 16382, then switch to 16383 cleanly, then add back a lingering 16382 rule.
    guard_sync_svcroute $'from all to 153.61.0.0/16 lookup 2000\nfrom all to 153.61.0.0/16 prohibit'
    guard_sync_svcroute "$active_lines"
    printf 'anthropic ovpnc2 2001\n' > "$GUARD_STATE_DIR/svcroute.tables"
    ip -4 route replace default via 10.9.0.1 dev tun12 table 2001

    # Healthy baseline -> active, needs_repair returns 1.
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "true"
    run vpnonly_routes_needs_repair
    assert_failure

    # 1. Lingering stale svcroute rule at inactive pref 16382 alongside active 16383 -> degraded + needs_repair rc 0.
    ip rule add pref 16382 from all to 153.61.0.0/16 lookup 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"Stale svcroute ip rules remain at pref 16382 alongside active pref 16383"* ]]
    run vpnonly_routes_needs_repair
    assert_success

    # Remove lingering 16382 rule -> healthy again.
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "true"
    run vpnonly_routes_needs_repair
    assert_failure

    # 2. Lingering stale svcroute rule at former recorded pref 19998 in $GUARD_STATE_DIR/svcroute -> degraded + needs_repair rc 0.
    printf '16382 16383 19998\n' > "$GUARD_STATE_DIR/svcroute"
    ip rule add pref 19998 from all to 153.61.0.0/16 lookup 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"19998"* ]]
    run vpnonly_routes_needs_repair
    assert_success
}

@test "vpnonly_needs_repair: detects VPD_VPN_ONLY_FORCED and Rule 4b drift even while TUN_DIR_STOPPED_FILE or VPD_STOPPED_FILE is set" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Simulate stop tunnel: TUN_DIR_STOPPED_FILE present, svcroute cleared, live XRAY_TPROXY with Rule 4b.
    : > "$TUN_DIR_STOPPED_FILE"
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # 1. Healthy stop-tunnel state -> vpnonly_needs_repair returns 1 (healthy), vpnonly_routes_needs_repair suppressed (1).
    run vpnonly_needs_repair
    assert_failure
    run vpnonly_routes_needs_repair
    assert_failure

    # 2. Drop a member from VPD_VPN_ONLY_FORCED while TUN_DIR_STOPPED_FILE is set -> vpnonly_needs_repair returns 0.
    ipset del VPD_VPN_ONLY_FORCED 153.61.0.0/16
    run vpnonly_needs_repair
    assert_success
    run vpnonly_routes_needs_repair
    assert_failure

    # Restore member -> healthy again.
    ipset add VPD_VPN_ONLY_FORCED 153.61.0.0/16
    run vpnonly_needs_repair
    assert_failure

    # 3. Delete Rule 4b from live XRAY_TPROXY while TUN_DIR_STOPPED_FILE is set -> vpnonly_needs_repair returns 0.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_needs_repair
    assert_success
    run vpnonly_routes_needs_repair
    assert_failure

    # 4. Misplaced Rule 4b after -j TPROXY while TUN_DIR_STOPPED_FILE is set -> vpnonly_needs_repair returns 0.
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_needs_repair
    assert_success

    # Restore Rule 4b before -j TPROXY -> healthy again.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -I XRAY_TPROXY 2 -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run vpnonly_needs_repair
    assert_failure

    # 5. Full stop (VPD_STOPPED_FILE, no XRAY_TPROXY): intact VPD_VPN_ONLY_FORCED -> healthy; flushed -> needs repair.
    rm -f "$TUN_DIR_STOPPED_FILE"
    : > "$VPD_STOPPED_FILE"
    iptables -t mangle -F XRAY_TPROXY
    iptables -t mangle -X XRAY_TPROXY
    run vpnonly_needs_repair
    assert_failure
    ipset flush VPD_VPN_ONLY_FORCED
    run vpnonly_needs_repair
    assert_success
}

@test "vpnonly_stop: fails and preserves all protection if flushing VPD_VPN_ONLY_FORCED fails" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    mkdir -p "$FWSNAP_DIR"
    printf '*filter\n:VPD_VPN_ONLY - [0:0]\nCOMMIT\n' > "$FWSNAP_DIR/filter.rules"

    ipset() {
        if [[ ${1:-} == flush && ${2:-} == VPD_VPN_ONLY_FORCED ]]; then
            return 2
        fi
        command ipset "$@"
    }
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_stop
    assert_failure 1

    # All protection layers, filter snapshot, svcroute, and state file MUST remain intact.
    unset -f ipset
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run fw_chain_exists filter VPD_VPN_ONLY
    assert_success
    run guard_list_svcroute
    assert_line --partial 'to 153.61.0.0/16 lookup 2000'
    run ip -4 route show table main proto 199
    assert_line --partial 'prohibit 153.61.0.0/16'

    # Explicit disable via vpnonly_apply must also fail when flush fails.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES=""
    ipset() {
        if [[ ${1:-} == flush && ${2:-} == VPD_VPN_ONLY_FORCED ]]; then
            return 2
        fi
        command ipset "$@"
    }
    run vpnonly_apply
    assert_failure 1
    unset -f ipset
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run fw_chain_exists filter VPD_VPN_ONLY
    assert_success
}

@test "vpnonly_stop: turning off block-only mode leaves foreign svcroute-shaped rules at 16382 untouched" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Admin's independent destination ip rule at pref 16382 before VPN-only block is ever used.
    ip rule add pref 16382 from all to 198.51.100.0/24 lookup 500

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Disable block-only service -> triggers vpnonly_stop -> guard_clear_svcroute.
    VPN_ONLY_SERVICES=""
    run vpnonly_apply
    assert_success

    run ip rule show
    assert_line $'16382:\tfrom all to 198.51.100.0/24 lookup 500'
}

@test "vpnonly_apply: tunnel -> block failure in guard_clear_svcroute returns 1, keeps svcroute records, and vpnonly_needs_repair triggers retry" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Switch tunnel -> block while ip rule del fails on 16382 prohibit.
    VPN_ONLY_ROUTES=""
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16382 && $* == *"prohibit"* ]]; then
            return 2
        fi
        command ip "$@"
    }
    run vpnonly_apply
    assert_failure 1
    unset -f ip

    # Records remain so status reports stale svcroute and ensure-routes retries cleanup even though FORCED_CIDRS is empty.
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
    [ -f "$GUARD_STATE_DIR/svcroute.tables" ]
    run vpnonly_needs_repair
    assert_success
    run vpnonly_routes_needs_repair
    assert_success
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"

    # Retry succeeds and clears all svcroute records.
    run vpnonly_apply
    assert_success
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_routes_needs_repair: detects tunnel switch mismatch between ROUTES in state and svcroute.tables after rollback" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    run vpnonly_routes_needs_repair
    assert_failure

    # Switch config to ovpnc2: vpnonly_apply writes ROUTES=anthropic=ovpnc2, while simulated
    # guard_sync_svcroute rollback leaves live ip rules, svcroute.lines, and svcroute.tables on ovpnc1.
    VPN_ONLY_ROUTES="anthropic=ovpnc2"
    run vpnonly_apply
    assert_success

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_routes_needs_repair
    assert_success
}

@test "vpnonly_routes_needs_repair and vpnonly_status_json: detect inverted prohibit-before-lookup rule order on active pref" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # Delete lookup for 153.61.0.0/16 and re-insert it AFTER prohibit on pref 16382.
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000
    ip rule add pref 16382 from all to 153.61.0.0/16 lookup 2000

    run vpnonly_routes_needs_repair
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
}

# A clear that took the prohibit rules but not the lookup rules rewrites svcroute.lines with what is
# left (guard_clear_svcroute): lookups alone, which the live rules match. Each lookup has to be
# followed by its prohibit, or a tunnel that loses its route sends the service on to the next
# table: the minute check repairs it, and the status calls the route degraded.
@test "vpnonly_routes_needs_repair and vpnonly_status_json: a lookup a partial clear left without its prohibit is drift" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_routes_needs_repair
    assert_failure

    # The kernel refuses to delete the lookup rules; the prohibit rules go.
    ip() {
        if [[ $1 == rule && $2 == del && $* == *" lookup "* ]]; then
            return 1
        fi
        command ip "$@"
    }
    run guard_clear_svcroute
    assert_failure
    unset -f ip
    run cat "$GUARD_STATE_DIR/svcroute.lines"
    assert_output --partial 'lookup 2000'
    refute_output --partial 'prohibit'

    run vpnonly_routes_needs_repair
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
}

@test "vpnonly_status_json: checks default route dev against target iface before reporting active" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 0
    # Table 2000 has a default route via wrong interface tun12 instead of target tun11.
    ip -4 route replace default via 10.9.0.1 dev tun12 table 2000

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.iface')" "tun11"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "tunnel_down"

    # Replacing default route with matching dev tun11 restores route_ok and active.
    ip -4 route replace default via 10.8.0.1 dev tun11 table 2000
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.route_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
}

@test "vpnonly_status_json: verifies strict per-CIDR filter rules in stopped state" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. Start in block-only mode so VPD_VPN_ONLY holds general any-VPN allow rules (no strict per-CIDR rules).
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success

    # Simulate failed filter swap during block -> tunnel: state records forced route ovpnc1 (tun11),
    # while VPD_VPN_ONLY still holds the old block-only chain (and VPD_VPN_ONLY_FORCED was not published).
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    run eval '_vpnonly_swap_chain() { return 1; }; vpnonly_apply'
    assert_failure 1
    # Populate VPD_VPN_ONLY_FORCED manually so bypass_ok is true and strict filter check alone drives degraded.
    ipset create -exist VPD_VPN_ONLY_FORCED hash:net family inet
    ipset add -exist VPD_VPN_ONLY_FORCED 153.61.0.0/16
    ipset add -exist VPD_VPN_ONLY_FORCED 160.79.104.0/21
    ipset add -exist VPD_VPN_ONLY_FORCED 216.73.216.0/22

    # After stop tunnel, status MUST report degraded (NOT stopped!) because filter still permits any VPN.
    : > "$TUN_DIR_STOPPED_FILE"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" == *"strict egress"* ]]
    rm -f "$TUN_DIR_STOPPED_FILE"

    # 2. Unavailable target (empty iface) with valid fail-closed deny-only per-CIDR REJECT rules -> stopped when stopped!
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc9"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success
    : > "$TUN_DIR_STOPPED_FILE"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.iface')" ""
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "stopped"
}

@test "vpnonly_status_json and _vpnonly_forced_bypass_needs_repair: inspect active XRAY_TPROXY_NEW when PREROUTING jumps to _NEW" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Simulate failed rename in swap_fw_chain: XRAY_TPROXY is gone, PREROUTING jumps to XRAY_TPROXY_NEW without Rule 4b.
    iptables -t mangle -N XRAY_TPROXY_NEW
    iptables -t mangle -A XRAY_TPROXY_NEW -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY_NEW -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY_NEW

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run _vpnonly_forced_bypass_needs_repair
    assert_success
    run vpnonly_needs_repair
    assert_success
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"

    # Adding Rule 4b before -j TPROXY in XRAY_TPROXY_NEW restores healthy state.
    iptables -t mangle -I XRAY_TPROXY_NEW 2 -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run _vpnonly_forced_bypass_needs_repair
    assert_failure
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
}

@test "vpnonly_apply: installs strict filter chain before publishing VPD_VPN_ONLY_FORCED and leaves forced ipset empty on filter failure" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. off -> tunnel when _vpnonly_swap_chain fails: VPD_VPN_ONLY_FORCED must NOT be populated.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run eval '_vpnonly_swap_chain() { return 1; }; vpnonly_apply'
    assert_failure 1
    run _vpnonly_ipset_members VPD_VPN_ONLY_FORCED
    assert_failure

    # 2. off -> tunnel ordering: _vpnonly_swap_chain MUST run before _vpnonly_forced_ipset_sync.
    local order_log="$BATS_TEST_TMPDIR/apply_order.log"
    : > "$order_log"
    run eval '
        eval "_orig_swap() $(declare -f _vpnonly_swap_chain | tail -n +2)"
        eval "_orig_forced_sync() $(declare -f _vpnonly_forced_ipset_sync | tail -n +2)"
        _vpnonly_swap_chain() { echo "swap_chain" >> "'"$order_log"'"; _orig_swap "$@"; }
        _vpnonly_forced_ipset_sync() { echo "forced_ipset_sync" >> "'"$order_log"'"; _orig_forced_sync "$@"; }
        vpnonly_apply
    '
    assert_success
    run cat "$order_log"
    assert_output $'swap_chain\nforced_ipset_sync'
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
}

@test "vpnonly_stop: aborts without removing protection when ipset list -n fails" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    mkdir -p "$FWSNAP_DIR"
    printf '*filter\n:VPD_VPN_ONLY - [0:0]\nCOMMIT\n' > "$FWSNAP_DIR/filter.rules"

    # Simulate ipset unavailable / kernel error on list -n.
    ipset() {
        if [[ ${1:-} == list ]]; then
            return 127
        fi
        command ipset "$@"
    }
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_stop
    assert_failure 1

    unset -f ipset
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run fw_chain_exists filter VPD_VPN_ONLY
    assert_success
    run guard_list_svcroute
    assert_line --partial 'to 153.61.0.0/16 lookup 2000'
    run ip -4 route show table main proto 199
    assert_line --partial 'prohibit 153.61.0.0/16'
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
}

@test "vpnonly_apply: permits firmware VPN tunnel when it is the default route on Keenetic while still rejecting WAN iftunnels" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Simulate Keenetic VPN-as-default: platform_wan_if returns nwg0 (default dev nwg0),
    # platform_vpn_iface_patterns returns ovpn_br+ and nwg+, and Wireguard0 maps to nwg0.
    platform_vpn_iface_patterns() { printf 'ovpn_br+\nnwg+\n'; }
    platform_wan_if() { printf 'nwg0\n'; }
    platform_tunnels() { printf 'Wireguard0\nmain\n'; }
    platform_tunnel_iface() {
        case "${1:-}" in
            Wireguard0) printf 'nwg0\n' ;;
            *) return 1 ;;
        esac
    }
    platform_tunnel_unlisted_reason() { return 1; }

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=Wireguard0"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic=nwg0"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o nwg0 -j RETURN"

    # Physical WAN (eth3) returned by broken/arbitrary resolver MUST still be rejected.
    platform_wan_if() { printf 'eth3\n'; }
    platform_tunnel_iface() {
        case "${1:-}" in
            Wireguard0) printf 'eth3\n' ;;
            *) return 1 ;;
        esac
    }
    run vpnonly_apply
    assert_success
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="
    run iptables -t filter -S VPD_VPN_ONLY
    refute_line --partial "-o eth3 -j RETURN"

    # Arbitrary interface tunnel matching wan_if (e.g. awg0 when default dev awg0) must stay rejected.
    platform_wan_if() { printf 'awg0\n'; }
    TUN_DIR_INTERFACES="awg0"
    VPN_ONLY_ROUTES="anthropic=awg0"
    run vpnonly_apply
    assert_success
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="
    run iptables -t filter -S VPD_VPN_ONLY
    refute_line --partial "-o awg0 -j RETURN"
}

@test "vpnonly_needs_repair: detects missing strict per-CIDR filter allow/deny rules inside non-empty VPD_VPN_ONLY" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # Healthy right after apply.
    run vpnonly_needs_repair
    assert_failure

    # Remove -d 153.61.0.0/16 -o tun11 -j RETURN while keeping jumps and remaining rules intact.
    iptables -t filter -D VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN
    run vpnonly_needs_repair
    assert_success
}

@test "vpnonly_needs_repair: retries failed VPD_VPN_ONLY_FORCED flush in block mode even with empty FORCED_CIDRS" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. Apply forced tunnel mode.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success

    # 2. Switch tunnel -> block while ipset flush VPD_VPN_ONLY_FORCED fails.
    VPN_ONLY_ROUTES=""
    ipset() {
        if [[ ${1:-} == flush && ${2:-} == VPD_VPN_ONLY_FORCED ]]; then
            return 2
        fi
        command ipset "$@"
    }
    run vpnonly_apply
    assert_failure 1
    unset -f ipset

    # FORCED_CIDRS is empty in state, yet VPD_VPN_ONLY_FORCED still holds CIDRs.
    assert_equal "$(_vpnonly_state_get FORCED_CIDRS || true)" ""
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success

    # Minute check MUST report needs repair (rc 0) so ensure-routes retries flushing VPD_VPN_ONLY_FORCED.
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_needs_repair
    assert_success

    # After flushing VPD_VPN_ONLY_FORCED, minute check reports healthy (rc 1).
    ipset flush VPD_VPN_ONLY_FORCED
    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_status_json and vpnonly_routes_needs_repair: ignore foreign 16382 rule when custom pref_base=20000 is recorded" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Admin has an unrelated destination ip rule at default pref 16382 and configured pref_base=20000.
    ip rule add pref 16382 from all to 198.51.100.0/24 lookup 500

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    TUN_DIR_PREF_BASE=20000

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Simulate config-free status vpn-only and ensure-routes: TUN_DIR_PREF_BASE is unset!
    unset TUN_DIR_PREF_BASE VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.error')" ""

    run vpnonly_routes_needs_repair
    assert_failure
}

@test "vpnonly_routes_needs_repair: detects empty ROUTE_IFACES when svcroute table already carries a default route" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Early apply failed to resolve iface -> ROUTE_IFACES is empty while svcroute table 2000 has default dev tun11.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    run eval 'vpd_tunnel_iface() { return 1; }; vpnonly_apply'
    assert_success
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="

    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_routes_needs_repair
    assert_success
}

@test "vpnonly_needs_repair and vpnonly_status_json: detect missing prefix in live VPD_VPN_ONLY ipset" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=0

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Simulate stop tunnel (TUN_DIR_STOPPED_FILE set, svcroute cleared, VPD_VPN_ONLY_FORCED intact)
    guard_clear_svcroute
    printf '1\n' > "$TUN_DIR_STOPPED_FILE"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # Healthy stopped state first
    run vpnonly_needs_repair
    assert_failure
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "stopped"

    # Drop one prefix from live VPD_VPN_ONLY while keeping VPD_VPN_ONLY_FORCED and filter chain intact
    ipset del VPD_VPN_ONLY 153.61.0.0/16

    run vpnonly_needs_repair
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"

    run vpnonly_status
    assert_success
    assert_output --partial "State:    Degraded"
}

@test "_vpnonly_xray_has_forced_bypass and vpnonly_needs_repair: reject restricted Rule 4b (e.g. -p tcp or -s src)" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Create XRAY_TPROXY with a TCP-restricted RETURN rule before TPROXY (NOT an unconditional Rule 4b)
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -p tcp -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x1/0x1

    run _vpnonly_xray_has_forced_bypass XRAY_TPROXY
    assert_failure

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_needs_repair
    assert_success

    # Source-restricted RETURN rule before TPROXY must also be rejected
    iptables -t mangle -F XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -s 192.168.1.50/32 -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x1/0x1

    run _vpnonly_xray_has_forced_bypass XRAY_TPROXY
    assert_failure
}

@test "vpnonly_status_json: reports degraded instead of stopped when svcroute rules linger while Tunnel Director is stopped" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Marker written by stop tunnel, but svcroute rules were NOT cleared from the kernel
    printf '1\n' > "$TUN_DIR_STOPPED_FILE"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ $(printf '%s' "$output" | jq -r '.routes.anthropic.error') == *"svcroute"* ]]
}

@test "guard_layout_check: ignores unknown service IDs in VPN_ONLY_ROUTES when vpnonly.sh is loaded" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    TUN_DIR_PREF_BASE=16384
    XRAY_RULE_PREF=16383
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES=""
    VPN_ONLY_ROUTES="unknown_service=ovpnc1"

    run guard_layout_check
    assert_success
}

@test "_vpnonly_live_xray_chains and vpnonly_status_json: detect PREROUTING-referenced legacy Xray chain when XRAY_CHAIN was renamed" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    XRAY_CHAIN="XRAY_CUSTOM"

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Old Xray chain XRAY_TPROXY is still hooked into mangle PREROUTING and intercepts via TPROXY
    # without Rule 4b, while XRAY_CUSTOM does not exist yet.
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX XRAY_CHAIN

    run _vpnonly_live_xray_chains XRAY_CUSTOM
    assert_success
    assert_line "XRAY_TPROXY"

    run vpnonly_needs_repair
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
}

@test "vpnonly_stop: restores VPD_VPN_ONLY_FORCED members when guard_clear_svcroute fails" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Fail guard_clear_svcroute during vpnonly_stop.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del ]]; then
            return 2
        fi
        command ip "$@"
    }
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_stop
    assert_failure 1

    # VPD_VPN_ONLY_FORCED MUST still contain all forced CIDRs so Xray does not intercept traffic.
    unset -f ip
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 160.79.104.0/21
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 216.73.216.0/22
    assert_success
    [ -f "$VPN_ONLY_STATE_FILE" ]
    run fw_chain_exists filter VPD_VPN_ONLY
    assert_success
}

@test "vpnonly_status_json: separates requested tunnel from kernel-confirmed confirmed_tunnel" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. Start with active ovpnc1 (A): both tunnel and confirmed_tunnel are ovpnc1.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.tunnel')" "ovpnc1"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.confirmed_tunnel')" "ovpnc1"

    # 2. Failed switch A (ovpnc1) -> B (ovpnc2): vpn_only.state updated to ovpnc2, but kernel
    #    svcroute ip rules + svcroute.tables stayed on ovpnc1.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc2"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.tunnel')" "ovpnc2"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.confirmed_tunnel')" "ovpnc1"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.rules_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"

    # 3. Missing svcroute rules in kernel -> confirmed_tunnel must be empty string "".
    guard_clear_svcroute
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.tunnel')" "ovpnc2"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.confirmed_tunnel')" ""
}

@test "_vpnonly_live_xray_chains: ignores third-party TPROXY proxy chains in PREROUTING" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Third-party transparent proxy (e.g. Clash/Mihomo) hooked in mangle PREROUTING using -j TPROXY
    # with its own ipset — NOT owned by VPN Director.
    iptables -t mangle -N CLASH_TPROXY
    iptables -t mangle -A CLASH_TPROXY -m set ! --match-set CLASH_LAN src -j RETURN
    iptables -t mangle -A CLASH_TPROXY -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1/0x1
    iptables -t mangle -I PREROUTING 1 -i br0 -j CLASH_TPROXY

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run _vpnonly_live_xray_chains XRAY_TPROXY
    assert_success
    assert_output ""

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "true"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
}

@test "_vpnonly_preempting_rule and vpnonly_status_json: detect catch-all rule listed earlier at the SAME active_pref" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # Table 500 has a default route; place catch-all at the SAME pref 16382 BEFORE our svcroute rules.
    ip route replace default dev eth0 table 500
    ip rule add pref 16382 from all lookup 500
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ $(printf '%s' "$output" | jq -r '.routes.anthropic.error') == *"Pre-empted by ip rule pref 16382: from all lookup 500"* ]]

    # Catch-all placed AFTER our svcroute rules at 16382 must NOT be flagged as pre-empting.
    ip rule del pref 16382 from all lookup 500
    ip rule add pref 16382 from all lookup 500
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "active"
}

@test "vpnonly_status_json: reports degraded instead of stopped when svcroute.lines is missing while recorded prefs still hold rules" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Simulate stop tunnel after svcroute.lines was lost: marker written, svcroute pref record
    # and live kernel svcroute rules remain on 16382, but svcroute.lines is absent.
    rm -f "$GUARD_STATE_DIR/svcroute.lines"
    printf '1\n' > "$TUN_DIR_STOPPED_FILE"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
    [[ $(printf '%s' "$output" | jq -r '.routes.anthropic.error') == *"svcroute"* ]]
}

@test "_vpnonly_filter_route_ok, vpnonly_needs_repair, and vpnonly_status_json: treat extra allow rule for another iface before deny as drift" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    # Inject a stray allow rule for old iface tun12 before the REJECT rule for 153.61.0.0/16.
    iptables -t filter -I VPD_VPN_ONLY 2 -d 153.61.0.0/16 -o tun12 -j RETURN

    local chain_out
    chain_out="$(iptables -t filter -S VPD_VPN_ONLY)"
    run _vpnonly_filter_route_ok "$chain_out" tun11 153.61.0.0/16
    assert_failure

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    run vpnonly_needs_repair
    assert_success

    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
}

@test "vpnonly_apply: fails closed on Merlin when rt_tables is validly empty (0 firmware tunnels) even if wgc1 exists" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Merlin successfully reads rt_tables with zero VPN tunnels (returns 0, prints only main).
    platform_name() { printf 'merlin\n'; }
    platform_tunnels() { printf 'main\n'; return 0; }
    platform_tunnel_unlisted_reason() { return 1; }
    platform_tunnel_iface() {
        [[ $1 == wgc1 ]] && { printf 'wgc1\n'; return 0; }
        return 1
    }

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=wgc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    # wgc1 is NOT in the authoritative empty Merlin inventory -> must fail closed (empty ROUTE_IFACES, deny-only filter).
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="
    run iptables -t filter -S VPD_VPN_ONLY
    refute_line --partial "-o wgc1 -j RETURN"
    assert_line --partial "-d 153.61.0.0/16 -j REJECT"
}

@test "vpnonly_status_json and vpnonly_status: do not report active block mode when tunnel -> block filter rebuild failed after stop tunnel" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # 1. Active forced tunnel ovpnc1, then stop tunnel (clears svcroute and svcroute.tables).
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    guard_clear_svcroute
    printf '1\n' > "$TUN_DIR_STOPPED_FILE"

    # 2. Switch tunnel -> block while _vpnonly_swap_chain fails:
    #    live VPD_VPN_ONLY stays strict (only tun11) and VPD_VPN_ONLY_FORCED stays populated,
    #    while vpn_only.state drops ROUTES and records LAYER1_OK=0, with no svcroute.tables.
    VPN_ONLY_ROUTES=""
    run eval '_vpnonly_swap_chain() { return 1; }; vpnonly_apply'
    assert_failure 1

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # Status MUST report layer1_ok=false / Degraded (NOT active Any VPN!).
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"

    run vpnonly_status
    assert_success
    assert_output --partial "State:    Degraded"

    # Even if LAYER1_OK were 1 in state, lingering VPD_VPN_ONLY_FORCED or strict filter without
    # broad -o allow rules must STILL keep layer1_ok=false and vpnonly_needs_repair=0.
    sed -i 's/^LAYER1_OK=0$/LAYER1_OK=1/' "$VPN_ONLY_STATE_FILE"
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.layer1_ok')" "false"
    run vpnonly_needs_repair
    assert_success
}

@test "vpnonly_routes_needs_repair: flags UP forced tunnel interface whose table lost its default route, but ignores DOWN interface" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX

    # 1. tun11 is UP and table 2000 carries its default route -> healthy (rc 1).
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
    run vpnonly_routes_needs_repair
    assert_failure

    # 2. tun11 is UP, svcroute rules remain intact, but table 2000 lost its default route -> needs repair (rc 0).
    ip route flush table 2000
    run vpnonly_routes_needs_repair
    assert_success

    # 3. tun11 is DOWN while table 2000 has no default route -> disconnected VPN, do not churn (rc 1).
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP> 1500"
    run vpnonly_routes_needs_repair
    assert_failure
}

# A forced service applied while the platform named no interface for its tunnel - KeeneticOS lists
# one before its Linux interface carries the address RCI reports - holds its slot and table, but
# neither ROUTE_IFACES nor the routes files record an interface for it. Once the platform names one
# that is UP, the route that apply could not install comes back offline; while it names none, or
# one that is down, nothing churns.
@test "vpnonly_routes_needs_repair: flags a forced table without a route once the tunnel's interface, unnamed at apply, is UP" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    export TUN_DIR_TABLES="$BATS_TEST_TMPDIR/tun_dir_tables"
    export TUN_DIR_ROUTES="$BATS_TEST_TMPDIR/routes"
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    iface_named=0
    platform_tunnel_iface() {
        (( iface_named == 1 )) || return 1
        printf 'tun11\n'
    }

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    install_mock_svcroute_for_anthropic ovpnc1 2000 0
    printf '%s\n' '0 ovpnc1' > "$TUN_DIR_TABLES"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="

    # 1. The platform names no interface yet: nothing to repair.
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
    run vpnonly_routes_needs_repair
    assert_failure

    # 2. It names tun11, which is down: a disconnected tunnel, no churn.
    iface_named=1
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP> 1500"
    run vpnonly_routes_needs_repair
    assert_failure

    # 3. tun11 is UP while table 2000 still has no default route: repaired offline.
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
    run vpnonly_routes_needs_repair
    assert_success
}

# A forced service whose last svcroute sync recorded table "-" (prohibit-only rules: Merlin's ovpnc1
# outside "VPN Director (policy rules)" mode) while its tunnel is listed and UP now: the hook's full
# apply rewrote ROUTE_IFACES (tun11), then ended on another tunnel's missing country list before
# routing. Once the tunnel holds a slot whose table has no default route, the offline apply vpn-only
# installs it. A slot-starved service (no slot), a slot table with its default route (a prefix-capped
# service, its route in place) and a tunnel that is down call for nothing.
@test "vpnonly_routes_needs_repair: flags a service recorded with table - whose UP tunnel holds a slot without a default route" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    export TUN_DIR_TABLES="$BATS_TEST_TMPDIR/tun_dir_tables"

    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 - 0
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    assert_equal "$(_vpnonly_state_get ROUTES)" "anthropic=ovpnc1"
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic=tun11"
    [ -n "$(_vpnonly_state_get FORCED_CIDRS)" ]
    assert_equal "$(cat "$GUARD_STATE_DIR/svcroute.tables")" "anthropic ovpnc1 -"
    run _vpnonly_forced_bypass_needs_repair
    assert_failure
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"

    # 1. tun11 UP, ovpnc1 in slot 1 (table 2001) with no default route -> needs repair (rc 0).
    printf '%s\n' '0 wgc1' '1 ovpnc1' > "$TUN_DIR_TABLES"
    run vpnonly_routes_needs_repair
    assert_success

    # 2. No slot for ovpnc1 (slot-starved) -> nothing to repair here (rc 1).
    printf '%s\n' '0 wgc1' > "$TUN_DIR_TABLES"
    run vpnonly_routes_needs_repair
    assert_failure

    # 3. The slot's table holds its default route -> nothing to repair here (rc 1).
    printf '%s\n' '0 wgc1' '1 ovpnc1' > "$TUN_DIR_TABLES"
    ip -4 route replace default via 10.8.0.1 dev tun11 table 2001
    run vpnonly_routes_needs_repair
    assert_failure
    ip route flush table 2001

    # 4. tun11 down -> nothing to repair here (rc 1).
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP> 1500"
    run vpnonly_routes_needs_repair
    assert_failure
}

@test "_vpnonly_live_xray_chains and vpnonly_apply: detect prior custom Xray chain even when chain, clients_ipset, and bypass_ipset all change" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6

    # Old custom Xray chain hooked into mangle PREROUTING with custom ipsets and standard TPROXY mark/port,
    # missing Rule 4b, alongside an unrelated third-party CLASH_TPROXY chain.
    iptables -t mangle -N MY_OLD_XRAY
    iptables -t mangle -A MY_OLD_XRAY -m set ! --match-set OLD_CLIENTS src -j RETURN
    iptables -t mangle -A MY_OLD_XRAY -m set --match-set OLD_BYPASS dst -j RETURN
    iptables -t mangle -A MY_OLD_XRAY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j MY_OLD_XRAY

    iptables -t mangle -N CLASH_TPROXY
    iptables -t mangle -A CLASH_TPROXY -m set ! --match-set CLASH_LAN src -j RETURN
    iptables -t mangle -A CLASH_TPROXY -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1/0x1
    iptables -t mangle -I PREROUTING 2 -i br0 -j CLASH_TPROXY

    # Config simultaneously renamed chain, clients_ipset, and bypass_ipset before apply vpn-only.
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    XRAY_CHAIN="MY_NEW_XRAY"
    XRAY_CLIENTS_IPSET="NEW_CLIENTS"
    XRAY_BYPASS_IPSET="NEW_BYPASS"

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 2000 1

    run _vpnonly_live_xray_chains MY_NEW_XRAY
    assert_success
    assert_line "MY_OLD_XRAY"
    refute_line "CLASH_TPROXY"

    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX XRAY_CHAIN XRAY_CLIENTS_IPSET XRAY_BYPASS_IPSET
    run vpnonly_status_json
    assert_success
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.bypass_ok')" "false"
    assert_equal "$(printf '%s' "$output" | jq -r '.routes.anthropic.state')" "degraded"
}

@test "vpnonly_apply: Keenetic authoritative empty RCI fails closed for Wireguard0 even when nwg0 is UP, while RCI down keeps convention" {
    export VPD_PLATFORM=keenetic
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    ip_links "nwg0 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    # Authoritative empty RCI response ({}, rc 0) -> Wireguard0 is NOT listed -> fail closed (no -o nwg0).
    _rci_get() {
        case "${1:-}" in
            show/interface) printf '{}\n'; return 0 ;;
            *) return 1 ;;
        esac
    }
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=Wireguard0"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="
    run iptables -t filter -S VPD_VPN_ONLY
    refute_line --partial "-o nwg0 -j RETURN"
    assert_line --partial "-d 153.61.0.0/16 -j REJECT"

    # Actual RCI outage (_rci_get fails, rc 1) -> convention nwg0 still tolerated.
    _rci_get() { return 1; }
    run vpnonly_apply
    assert_success
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic=nwg0"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line --partial "-d 153.61.0.0/16 -o nwg0 -j RETURN"
}

@test "vpnonly_routes_needs_repair: flags forced service with table - and empty ROUTE_IFACES once its tunnel becomes listed, without churning while unlisted" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    export TUN_DIR_TABLES="$BATS_TEST_TMPDIR/tun_dir_tables"
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"

    # 1. Initial apply while ovpnc1 is NOT in VPN Director mode (rgw=0): ROUTE_IFACES is empty and svcroute table is "-".
    nvram() {
        [[ $* == "get vpn_client1_rgw" ]] && { printf '0\n'; return 0; }
        command nvram "$@"
    }
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    install_mock_svcroute_for_anthropic ovpnc1 - 0
    printf '%s\n' '0 ovpnc1' > "$TUN_DIR_TABLES"
    unset VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
    assert_equal "$(_vpnonly_state_get ROUTE_IFACES)" "anthropic="

    # While ovpnc1 is STILL unlisted (rgw=0), ensure-routes must NOT churn (rc 1).
    run vpnonly_routes_needs_repair
    assert_failure

    # 2. Operator switches ovpnc1 to VPN Director mode (rgw=2), without full apply rewriting ROUTE_IFACES:
    #    ensure-routes MUST detect that ovpnc1 is now listed and return 0 (needs repair).
    nvram() {
        [[ $* == "get vpn_client1_rgw" ]] && { printf '2\n'; return 0; }
        command nvram "$@"
    }
    run vpnonly_routes_needs_repair
    assert_success
}

# ============================================================================
# The shipped catalog
# ============================================================================

@test "vpnonly catalog: every service id and CIDR is valid" {
    load_vpnonly_module --no-config

    run _vpnonly_catalog_ids
    assert_success
    assert_output "$(printf '%s\n' anthropic telegram meta google cloudflare)"

    local id total=0 n
    : > "$LOG_FILE"
    for id in anthropic telegram meta google cloudflare; do
        n="$(_vpnonly_catalog_cidrs "$id" | wc -l)"
        total=$((total + n))
    done
    assert_equal "$total" 171
    assert_equal "$(jq '[.services[].cidrs[]] | length' "$VPN_ONLY_CATALOG_FILE")" 171
    run grep -c "ignoring invalid IPv4 CIDR" "$LOG_FILE"
    assert_output "0"
}

@test "vpnonly: the five catalog services forced fit the caps" {
    load_vpnonly_module --no-config
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_SERVICES="anthropic telegram meta google cloudflare"
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_ROUTES="anthropic=ovpnc4 telegram=ovpnc4 meta=ovpnc4 google=ovpnc4 cloudflare=ovpnc4"

    assert_equal "$VPN_ONLY_FORCED_MAX_PREFIXES" 256
    run _vpnonly_route_max ""
    assert_output "256"
    assert_equal "$(vpnonly_forced_cidrs | wc -l)" 171
}

# ============================================================================
# Carve-outs: the router's dedicated plumbing inside a service
# ============================================================================

# Helper: write VPN_ONLY_EXEMPT_FILE (one "<ipv4> <reason>" line per argument).
write_exempt_file() {
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' "$@" > "$VPN_ONLY_EXEMPT_FILE"
}

# Helper: over ${lines[@]}, assert the pieces are sorted, hold none of the given addresses,
# and together hold <want_total> addresses.
assert_pieces_exclude() {
    local want_total="$1" line u32 plen prev=-1 total=0 addr x
    shift
    for line in "${lines[@]}"; do
        read -r u32 plen <<< "$(_vpnonly_cidr_parse "$line")"
        (( u32 > prev )) || fail "pieces are not sorted at $line"
        prev=$u32
        for addr in "$@"; do
            read -r x _ <<< "$(_vpnonly_cidr_parse "$addr")"
            if _vpnonly_cidr_covers "$u32" "$plen" "$x" 32; then
                fail "$line holds $addr"
            fi
        done
        total=$(( total + (1 << (32 - plen)) ))
    done
    assert_equal "$total" "$want_total"
}

@test "_vpnonly_cidr_carve: one address in a /15 gives 17 sorted pieces" {
    load_vpnonly_module --no-config
    run _vpnonly_cidr_carve 162.158.0.0/15 162.159.195.4
    assert_success
    assert_equal "${#lines[@]}" 17
    assert_equal "${lines[0]}" "162.158.0.0/16"
    assert_line "162.159.195.5/32"
    assert_pieces_exclude "$(( (1 << 17) - 1 ))" 162.159.195.4
}

@test "_vpnonly_cidr_carve: four addresses in one /19 give 17 sorted pieces" {
    load_vpnonly_module --no-config
    run _vpnonly_cidr_carve 216.239.32.0/19 216.239.35.0 216.239.35.4 216.239.35.8 216.239.35.12
    assert_success
    assert_equal "${#lines[@]}" 17
    assert_pieces_exclude "$(( (1 << 13) - 4 ))" 216.239.35.0 216.239.35.4 216.239.35.8 216.239.35.12
}

@test "_vpnonly_cidr_carve: an address outside leaves the CIDR as is" {
    load_vpnonly_module --no-config
    run _vpnonly_cidr_carve 198.51.100.0/24 203.0.113.9
    assert_success
    assert_output "198.51.100.0/24"
}

@test "_vpnonly_cidr_carve: a /32 equal to the address leaves nothing" {
    load_vpnonly_module --no-config
    run _vpnonly_cidr_carve 203.0.113.9/32 203.0.113.9
    assert_success
    assert_output ""
}

@test "_vpnonly_service_cidrs carves exempt addresses and ignores malformed exempt lines" {
    load_vpnonly_module --no-config
    write_exempt_file "162.159.195.4 vpn endpoint 162.159.195.4" "garbage line" \
        "10.0.0.0/8 a CIDR is not an address" "2001:db8::1 an IPv6 address" "192.0.2.1 ntp outside every service"

    run _vpnonly_service_cidrs cloudflare
    assert_success
    assert_equal "${#lines[@]}" 31
    refute_line "162.158.0.0/15"
    assert_line "162.158.0.0/16"
    assert_line "104.16.0.0/13"

    run _vpnonly_service_cidrs anthropic
    assert_success
    assert_output "$(_vpnonly_catalog_cidrs anthropic)"
}

@test "vpnonly_apply: block mode with an exempt address keeps it out of every layer" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    write_exempt_file "162.159.195.4 vpn endpoint 162.159.195.4"
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_failure
    run ipset test VPD_VPN_ONLY 162.159.195.5
    assert_success
    run ip -4 route show table main proto 199
    refute_output --partial "162.158.0.0/15"
    assert_output --partial "162.158.0.0/16"
    assert_equal "$(ip -4 route show table main proto 199 | grep -c '^prohibit ')" 31
    run grep '^PREFIXES=' "$VPN_ONLY_STATE_FILE"
    refute_output --partial "162.158.0.0/15"
    assert_output --partial "162.158.0.0/16"

    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_apply: tunnel mode with an exempt address keeps it out of every layer" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    write_exempt_file "162.159.195.4 vpn endpoint 162.159.195.4"
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES="cloudflare=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success

    run ipset test VPD_VPN_ONLY_FORCED 162.159.195.4
    assert_failure
    run ipset test VPD_VPN_ONLY_FORCED 162.159.195.5
    assert_success
    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY
    refute_output --partial "162.158.0.0/15"
    assert_output --partial "-d 162.158.0.0/16 -o tun11 -j RETURN"
    run ip -4 route show table main proto 199
    refute_output --partial "162.158.0.0/15"
    run grep '^FORCED_CIDRS=' "$VPN_ONLY_STATE_FILE"
    refute_output --partial "162.158.0.0/15"
    assert_output --partial "162.158.0.0/16"
    local forced
    forced="$(_vpnonly_state_get FORCED_CIDRS)"
    assert_equal "$(wc -w <<< "$forced")" 31

    run vpnonly_needs_repair
    assert_failure
}

@test "vpnonly_apply: an exempt address outside every enabled service changes nothing" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""

    run vpnonly_apply
    assert_success
    cp "$VPN_ONLY_STATE_FILE" "$BATS_TEST_TMPDIR/state.without"

    write_exempt_file "162.159.195.4 vpn endpoint 162.159.195.4"
    run vpnonly_apply
    assert_success
    run diff "$BATS_TEST_TMPDIR/state.without" "$VPN_ONLY_STATE_FILE"
    assert_success
}

# Helper: the plumbing a full apply finds, with resolve_ip answering from a table.
stub_exempt_sources() {
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    platform_vpn_endpoints() { printf '%s\n' 162.159.195.4 vpn.example.net; }
    platform_ntp_servers() { printf '%s\n' time.google.com; }
    iftunnel_peer_endpoints() { printf '%s\n' "104.16.0.9 awg1"; }
    resolve_ip() {
        case "${*: -1}" in
            vpn.example.net) printf '%s\n' 104.16.0.5 203.0.113.5 ;;
            time.google.com)
                [[ ${NTP_DOWN:-0} == 1 ]] && return 1
                printf '%s\n' 216.239.35.0 216.239.35.4
                ;;
            *) return 1 ;;
        esac
    }
}

@test "vpnonly_exempt_refresh: writes the resolved plumbing with reasons, then reports no change" {
    load_vpnonly_module --no-config
    stub_exempt_sources

    run vpnonly_exempt_refresh
    assert_success
    # Inside the catalog only (203.0.113.5 is in no service), sorted by address.
    run cat "$VPN_ONLY_EXEMPT_FILE"
    assert_output "$(printf '%s\n' \
        '104.16.0.5 vpn endpoint vpn.example.net' \
        '104.16.0.9 awg1 peer' \
        '162.159.195.4 vpn endpoint 162.159.195.4' \
        '216.239.35.0 ntp time.google.com' \
        '216.239.35.4 ntp time.google.com')"

    run vpnonly_exempt_refresh
    assert_equal "$status" 1
}

@test "vpnonly_exempt_refresh: a name that stops resolving keeps its previous addresses" {
    load_vpnonly_module --no-config
    stub_exempt_sources
    run vpnonly_exempt_refresh
    assert_success

    NTP_DOWN=1 run vpnonly_exempt_refresh
    assert_equal "$status" 1
    run grep -c ' ntp time.google.com$' "$VPN_ONLY_EXEMPT_FILE"
    assert_output "2"
}

# ============================================================================
# Xray servers inside a service: a warning, never a carve-out
# ============================================================================

@test "vpnonly_apply: an Xray server inside a forced service is warned about and recorded, not carved" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES="cloudflare=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    XRAY_SERVERS="104.16.0.10 192.0.2.9"
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success
    run grep -c "WARN.*Xray server" "$LOG_FILE"
    assert_output "1"
    run grep -F "Xray server 104.16.0.10 is inside cloudflare: forced through ovpnc1, refused while that tunnel is down or unlisted" "$LOG_FILE"
    assert_success
    run grep -Fx "XRAY_INSIDE=104.16.0.10=cloudflare:ovpnc1" "$VPN_ONLY_STATE_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 104.16.0.10
    assert_success
}

@test "vpnonly_apply: an Xray server inside a block-only service is refused, and says so" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""
    XRAY_SERVERS="104.16.0.10"
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success
    run grep -F "Xray server 104.16.0.10 is inside cloudflare: refused (block)" "$LOG_FILE"
    assert_success
    run grep -Fx "XRAY_INSIDE=104.16.0.10=cloudflare:refused" "$VPN_ONLY_STATE_FILE"
    assert_success
}

@test "vpnonly_apply: no Xray server inside a service, no warning" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="anthropic"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""
    XRAY_SERVERS="192.0.2.9"
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success
    run grep -c "Xray server" "$LOG_FILE"
    assert_output "0"
    run grep -Fx "XRAY_INSIDE=" "$VPN_ONLY_STATE_FILE"
    assert_success
    run vpnonly_status_json
    assert_success
    assert_equal "$(jq -c '.exempt' <<< "$output")" "[]"
    assert_equal "$(jq -c '.xray_inside' <<< "$output")" "[]"
}

@test "vpnonly_status: lists the carve-outs and the Xray servers inside a service, text and JSON" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    write_exempt_file "162.159.195.4 vpn endpoint 162.159.195.4" "192.0.2.1 ntp outside every service"
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES="cloudflare=ovpnc1"
    VPN_ONLY_ROUTE_MAX=""
    XRAY_SERVERS="104.16.0.10"
    run vpnonly_apply
    assert_success

    run vpnonly_status
    assert_success
    assert_output --partial "Exempt:   162.159.195.4 (vpn endpoint 162.159.195.4) from cloudflare"
    refute_output --partial "192.0.2.1"
    assert_output --partial "WARN: Xray server 104.16.0.10 is inside cloudflare: forced through ovpnc1, refused while that tunnel is down or unlisted"

    run vpnonly_status_json
    assert_success
    assert_equal "$(jq -c '.exempt' <<< "$output")" \
        '[{"address":"162.159.195.4","reason":"vpn endpoint 162.159.195.4","service":"cloudflare"}]'
    assert_equal "$(jq -c '.xray_inside' <<< "$output")" \
        '[{"address":"104.16.0.10","service":"cloudflare","path":"ovpnc1"}]'
}

@test "vpnonly_apply: an Xray server inside a service with an invalid forced tunnel warns and records path invalid" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES="cloudflare=main"
    VPN_ONLY_ROUTE_MAX=""
    XRAY_SERVERS="104.16.0.10"
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success
    run grep -F "Xray server 104.16.0.10 is inside cloudflare: refused (no valid forced tunnel)" "$LOG_FILE"
    assert_success
    run grep -Fx "XRAY_INSIDE=104.16.0.10=cloudflare:invalid" "$VPN_ONLY_STATE_FILE"
    assert_success

    run vpnonly_status
    assert_success
    assert_output --partial "WARN: Xray server 104.16.0.10 is inside cloudflare: refused (no valid forced tunnel)"

    run vpnonly_status_json
    assert_success
    assert_equal "$(jq -c '.xray_inside' <<< "$output")" \
        '[{"address":"104.16.0.10","service":"cloudflare","path":"invalid"}]'
}

# ============================================================================
# Final review fixes: the carve-out list
# ============================================================================

@test "vpnonly_exempt_refresh: a resolver's order and addresses outside every service change nothing" {
    load_vpnonly_module --no-config
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    platform_vpn_endpoints() { :; }
    platform_ntp_servers() { printf '%s\n' time.google.com pool.example.org; }
    iftunnel_peer_endpoints() { :; }
    resolve_ip() {
        case "${*: -1}" in
            time.google.com)
                if [[ ${FLIP:-0} == 1 ]]; then printf '%s\n' 216.239.35.4 216.239.35.0
                else printf '%s\n' 216.239.35.0 216.239.35.4; fi ;;
            pool.example.org)
                if [[ ${FLIP:-0} == 1 ]]; then printf '192.0.2.77\n'; else printf '192.0.2.50\n'; fi ;;
            *) return 1 ;;
        esac
    }
    run vpnonly_exempt_refresh
    assert_success
    run cat "$VPN_ONLY_EXEMPT_FILE"
    assert_output $'216.239.35.0 ntp time.google.com\n216.239.35.4 ntp time.google.com'

    FLIP=1 run vpnonly_exempt_refresh
    assert_equal "$status" 1
}

@test "vpnonly_exempt_refresh --no-dns: carves addresses written as such and keeps the hosts' previous ones" {
    load_vpnonly_module --no-config
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' '216.239.35.0 ntp time.google.com' > "$VPN_ONLY_EXEMPT_FILE"
    platform_vpn_endpoints() { printf '%s\n' 162.159.195.4; }
    platform_ntp_servers() { printf '%s\n' time.google.com; }
    iftunnel_peer_endpoints() { :; }
    resolve_ip() { echo "resolve_ip called for $*" >> "$BATS_TEST_TMPDIR/dns"; return 1; }

    run vpnonly_exempt_refresh --no-dns
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/dns" ]
    run cat "$VPN_ONLY_EXEMPT_FILE"
    assert_output $'162.159.195.4 vpn endpoint 162.159.195.4\n216.239.35.0 ntp time.google.com'
}

@test "vpnonly_exempt_refresh: a source that cannot be listed keeps its carve-outs, an IPv6 endpoint is skipped quietly" {
    load_vpnonly_module --no-config
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' '104.16.0.9 awg1 peer' '162.159.195.4 vpn endpoint 162.159.195.4' > "$VPN_ONLY_EXEMPT_FILE"
    platform_vpn_endpoints() { printf '%s\n' '2001:db8::1'; return 1; }
    platform_ntp_servers() { :; }
    iftunnel_list() { printf '%s\n' awg1; }
    iftunnel_peer_endpoints() { :; }
    resolve_ip() { return 1; }
    : > "$LOG_FILE"

    run vpnonly_exempt_refresh
    assert_equal "$status" 1
    run cat "$VPN_ONLY_EXEMPT_FILE"
    assert_output $'104.16.0.9 awg1 peer\n162.159.195.4 vpn endpoint 162.159.195.4'
    run grep -c "2001:db8::1" "$LOG_FILE"
    assert_output "0"
}

@test "_vpnonly_exempt_list: ignores a list it does not own" {
    load_vpnonly_module --no-config
    [[ -f /etc/hosts && ! -O /etc/hosts ]] || skip "needs a readable /etc/hosts owned by another user"
    grep -qE '^127\.0\.0\.1[[:space:]]' /etc/hosts || skip "/etc/hosts holds no 127.0.0.1 line"
    VPN_ONLY_EXEMPT_FILE=/etc/hosts run _vpnonly_exempt_list
    assert_success
    refute_output
}

@test "vpnonly_status: a carve-out without a reason keeps its service in place" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    write_exempt_file "162.159.195.4"
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="cloudflare"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""
    run vpnonly_apply
    assert_success
    run vpnonly_status
    assert_output --partial "Exempt:   162.159.195.4 () from cloudflare"
}

@test "vpnonly_apply: a service whose every prefix is carved out says so, and the others stay enforced" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    local cat_file="$BATS_TEST_TMPDIR/catalog-carved.json"
    printf '{"version":2,"services":[{"id":"svca","name":"A","cidrs":["203.0.113.9/32"]},{"id":"svcb","name":"B","cidrs":["198.51.100.0/24"]}]}\n' > "$cat_file"
    VPN_ONLY_CATALOG_FILE="$cat_file"
    write_exempt_file "203.0.113.9 vpn endpoint 203.0.113.9"
    VPN_ONLY_CONFIG_PRESENT=1
    VPN_ONLY_ROUTES_PRESENT=1
    VPN_ONLY_SERVICES="svca svcb"
    VPN_ONLY_ROUTES=""
    VPN_ONLY_ROUTE_MAX=""
    : > "$LOG_FILE"

    run vpnonly_apply
    assert_success
    run grep -F "VPN-only service 'svca': every prefix of it is carved out" "$LOG_FILE"
    assert_success
    run grep -Fx "SERVICES=svcb" "$VPN_ONLY_STATE_FILE"
    assert_success
    run vpnonly_needs_repair
    assert_failure
}

# Scale: an Xray server check over a thousand subscription addresses, in a clean bash (bats' DEBUG
# trap would multiply every command's cost). Checking every server against every prefix took over a
# second; bucketed by first octet it checks a handful.
@test "scale: _vpnonly_xray_inside over a thousand Xray servers stays fast" {
    export LIB_DIR
    run bash -c '
        source "$LIB_DIR/common.sh" >/dev/null 2>&1
        source "$LIB_DIR/vpnonly.sh" --source-only
        VPN_ONLY_CONFIG_PRESENT=1 VPN_ONLY_ROUTES_PRESENT=1
        VPN_ONLY_SERVICES="anthropic telegram meta google cloudflare"
        VPN_ONLY_ROUTES="google=ovpnc1 cloudflare=ovpnc1"
        _vpnonly_resolve_config --quiet || exit 3
        s=""
        for (( i = 0; i < 1000; i++ )); do s+="104.$(( 16 + i % 8 )).$(( i / 8 )).1 "; done
        XRAY_SERVERS="$s"
        best=999999
        for r in 1 2; do
            t0=$(date +%s%N); out="$(_vpnonly_xray_inside)"; t1=$(date +%s%N)
            ms=$(( (t1 - t0) / 1000000 )); (( ms < best )) && best=$ms
        done
        echo "ms=$best n=$(wc -w <<< "$out")"
    '
    assert_success
    assert_output --partial "n=1000"
    local ms
    ms="$(sed -n 's/^ms=\([0-9]*\) .*/\1/p' <<< "$output")"
    [[ -n $ms ]] || fail "unexpected output: $output"
    echo "# _vpnonly_xray_inside: ${ms} ms" >&3
    (( ms < 600 )) || fail "_vpnonly_xray_inside took ${ms} ms over 1000 servers"
}

@test "vpnonly_status_json: handles XRAY_INSIDE past 128 KiB via stdin without E2BIG" {
    setup_vpnonly_stateful
    isolate_stopped_markers
    disable_ipv6
    local i xray_inside=""
    for (( i = 0; i < 2500; i++ )); do
        xray_inside+="104.16.$(( i / 250 )).$(( i % 250 + 1 ))=cloudflare:ovpnc1 "
    done
    xray_inside="${xray_inside% }"
    _vpnonly_state_write "cloudflare" "" "" "" "104.16.0.0/13" 1 0 "" "" 256 "XRAY_TPROXY" "" "$xray_inside"

    run vpnonly_status_json
    assert_success
    assert_equal "$(jq '.xray_inside | length' <<< "$output")" 2500
}

@test "vpnonly_exempt_refresh: drops stale peer carve-out when tool answered with no IPv4 peers, keeps when no tool answered" {
    load_vpnonly_module --no-config
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' '104.16.0.9 awg1 peer' > "$VPN_ONLY_EXEMPT_FILE"
    platform_vpn_endpoints() { :; }
    platform_ntp_servers() { :; }
    iftunnel_list() { printf '%s\n' awg1; }

    # No tool answered: keep previous line.
    iftunnel_peer_endpoints() { :; }
    run vpnonly_exempt_refresh
    assert_equal "$status" 1
    run cat "$VPN_ONLY_EXEMPT_FILE"
    assert_output '104.16.0.9 awg1 peer'

    # Tool answered with marker only (no IPv4 peers): drop stale line.
    iftunnel_peer_endpoints() { printf '%s\n' '- awg1'; }
    run vpnonly_exempt_refresh
    assert_success
    run cat "$VPN_ONLY_EXEMPT_FILE"
    refute_output
}

@test "vpnonly_exempt_refresh: an unresolvable host logs no WARN when VPN-only is inactive" {
    load_vpnonly_module --no-config
    export VPN_ONLY_STATE_FILE="$BATS_TEST_TMPDIR/vpn_only.state"
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    rm -f "$VPN_ONLY_STATE_FILE"
    platform_vpn_endpoints() { :; }
    platform_ntp_servers() { printf '%s\n' unresolvable.example.invalid; }
    iftunnel_peer_endpoints() { :; }
    resolve_ip() { return 1; }
    : > "$LOG_FILE"

    run vpnonly_exempt_refresh
    assert_equal "$status" 1
    run grep -c "WARN" "$LOG_FILE"
    assert_output "0"

    printf 'SERVICES=cloudflare\n' > "$VPN_ONLY_STATE_FILE"
    : > "$LOG_FILE"
    run vpnonly_exempt_refresh
    assert_equal "$status" 1
    run grep -c "WARN.*cannot resolve unresolvable.example.invalid" "$LOG_FILE"
    assert_output "1"
}

@test "vpnonly_exempt_refresh: returns 2 and refuses to write when the directory is a symlink" {
    load_vpnonly_module --no-config
    local real_dir="$BATS_TEST_TMPDIR/real_exempt"
    mkdir -p "$real_dir"
    ln -s "$real_dir" "$BATS_TEST_TMPDIR/sym_exempt"
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/sym_exempt/vpn_only.exempt"
    platform_vpn_endpoints() { printf '%s\n' 162.159.195.4; }
    platform_ntp_servers() { :; }
    iftunnel_peer_endpoints() { :; }
    : > "$LOG_FILE"

    run vpnonly_exempt_refresh
    assert_equal "$status" 2
    run grep -F "WARN" "$LOG_FILE"
    assert_output --partial "refusing to write the carve-out list"
    [ ! -e "$real_dir/vpn_only.exempt" ]
}

@test "vpnonly_exempt_refresh: returns 2 and keeps the previous file when mktemp fails" {
    load_vpnonly_module --no-config
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' '216.239.35.0 ntp time.google.com' > "$VPN_ONLY_EXEMPT_FILE"
    platform_vpn_endpoints() { printf '%s\n' 162.159.195.4; }
    platform_ntp_servers() { :; }
    iftunnel_peer_endpoints() { :; }
    mktemp() { return 1; }
    : > "$LOG_FILE"

    run vpnonly_exempt_refresh
    assert_equal "$status" 2
    run grep -F "WARN" "$LOG_FILE"
    assert_output --partial "failed to create a temp file"
    run cat "$VPN_ONLY_EXEMPT_FILE"
    assert_output '216.239.35.0 ntp time.google.com'
}
