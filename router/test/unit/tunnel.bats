#!/usr/bin/env bats

# The gateway test below passes a flag to `run`, which bats only guarantees
# from 1.5.0; without this the suite prints a BW02 warning for it.
bats_require_minimum_version 1.5.0

load '../test_helper'

# Note: load_tunnel_module is provided by test_helper.bash
# It loads: common.sh, config.sh, guard.sh, ipset.sh, firewall.sh, tunnel.sh

# ============================================================================
# _tunnel_table_allowed - validate routing tables
# ============================================================================

@test "_tunnel_table_allowed: accepts wgc1 as valid table" {
    load_tunnel_module
    _tunnel_init
    run _tunnel_table_allowed "wgc1"
    assert_success
}

@test "_tunnel_table_allowed: accepts ovpnc1 as valid table" {
    load_tunnel_module
    _tunnel_init
    run _tunnel_table_allowed "ovpnc1"
    assert_success
}

@test "_tunnel_table_allowed: accepts main as valid table" {
    load_tunnel_module
    _tunnel_init
    run _tunnel_table_allowed "main"
    assert_success
}

@test "_tunnel_table_allowed: rejects unknown table" {
    load_tunnel_module
    _tunnel_init
    run _tunnel_table_allowed "invalid_table"
    assert_failure
}

@test "_tunnel_table_allowed: rejects empty table" {
    load_tunnel_module
    _tunnel_init
    run _tunnel_table_allowed ""
    assert_failure
}

# ============================================================================
# tunnel_get_required_ipsets - parse tunnels JSON and return required ipsets
# ============================================================================

@test "tunnel_get_required_ipsets: returns exclude sets from config" {
    load_tunnel_module
    result=$(tunnel_get_required_ipsets)
    # From fixture: wgc1 has exclude: ["ru"]
    echo "$result" | grep -q "ru"
}

@test "tunnel_get_required_ipsets: handles empty tunnels gracefully" {
    load_common
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/guard.sh"
    export TUN_DIR_TUNNELS_JSON='{}'
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director.json"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    result=$(tunnel_get_required_ipsets)
    [ -z "$result" ]
}

# ============================================================================
# tunnel_status - display status information
# ============================================================================

@test "tunnel_status: outputs status header" {
    load_tunnel_module
    run tunnel_status
    assert_success
    assert_output --partial "Tunnel Director Status"
}

@test "tunnel_status: shows chain section with TUN_DIR name" {
    load_tunnel_module
    run tunnel_status
    assert_success
    assert_output --partial "Chain: TUN_DIR"
}

@test "tunnel_status: shows ip rules section" {
    load_tunnel_module
    run tunnel_status
    assert_success
    assert_output --partial "IP Rules"
}

@test "tunnel_status: shows configured tunnels section" {
    load_tunnel_module
    run tunnel_status
    assert_success
    assert_output --partial "Configured Tunnels"
}

# ============================================================================
# PREROUTING insert position comes from the platform
# ============================================================================

@test "tunnel_apply: inserts the PREROUTING jump at platform_prerouting_base_pos" {
    load_tunnel_module
    platform_prerouting_base_pos() { printf '4\n'; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    grep -q -- '-t mangle -I PREROUTING 4 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW' /tmp/bats_iptables_calls.log
}

# ============================================================================
# _tunnel_init - initialization function
# ============================================================================

@test "_tunnel_init: sets valid_tables variable" {
    load_tunnel_module
    _tunnel_init
    [ -n "$_tunnel_valid_tables" ]
}

@test "_tunnel_init: includes main in valid tables" {
    load_tunnel_module
    _tunnel_init
    [[ " $_tunnel_valid_tables " == *" main "* ]]
}

@test "_tunnel_init: sets mark mask value" {
    load_tunnel_module
    _tunnel_init
    [ -n "$_tunnel_mark_mask_val" ]
}

@test "_tunnel_init: sets mark shift value" {
    load_tunnel_module
    _tunnel_init
    [ -n "$_tunnel_mark_shift_val" ]
}

@test "_tunnel_init: computes mark field max" {
    load_tunnel_module
    _tunnel_init
    # With mask 0x00ff0000 and shift 16, max should be 255
    [ "$_tunnel_mark_field_max" -eq 255 ]
}

@test "_tunnel_init: sets mark mask hex" {
    load_tunnel_module
    _tunnel_init
    [ "$_tunnel_mark_mask_hex" = "0xff0000" ]
}

# ============================================================================
# tunnel_stop - remove single TUN_DIR chain and ip rules
# ============================================================================

@test "tunnel_stop: returns success when chain does not exist" {
    load_tunnel_module
    run tunnel_stop
    assert_success
}

# "ip rule del pref N" deletes a rule at N, whoever owns it: at 0 the local rule - every packet to
# the router - and at 1 the fuse's anchor. stop runs with whatever pref_base the config holds, and
# guard_layout_check, which refuses such a base, comes only with an apply.
@test "tunnel_stop: a pref_base of 0 deletes nothing at pref 0 or 1 by preference alone" {
    load_tunnel_module_with '{}'
    export TUN_DIR_PREF_BASE=0
    : > /tmp/bats_ip_calls.log
    run tunnel_stop
    assert_success
    [ ! -e /tmp/bats_test_ip_local_deleted ]
    run grep -xE 'ip rule del pref (0|1)' /tmp/bats_ip_calls.log
    refute_output
}

@test "tunnel_stop: removes single TUN_DIR chain" {
    load_tunnel_module
    run tunnel_stop
    assert_success
    assert_output --partial "Stopping Tunnel Director"
    assert_output --partial "Tunnel Director stopped"
}

# ============================================================================
# tunnel_apply - apply rules from config (idempotent)
# ============================================================================

# marks_in_place [client...] - the TUN_DIR MARK rules of these clients, of every
# client when none is named, read as installed. The iptables mock answers every
# -C with "no such rule", and the up-to-date path reads that as a chain the
# firewall emptied; a test that means to take that path says what is still there.
marks_in_place() {
    MARKED_CLIENTS="$*"
    iptables() {
        if [[ ${3:-} == -C && ${4:-} == "$TUN_DIR_CHAIN" && $* == *" -j MARK "* ]]; then
            echo "iptables $*" >> /tmp/bats_iptables_calls.log
            [[ -z $MARKED_CLIENTS || " $MARKED_CLIENTS " == *" ${6:-} "* ]]
            return
        fi
        command iptables "$@"
    }
}

@test "tunnel_apply: returns success" {
    load_tunnel_module
    run tunnel_apply
    assert_success
}

@test "tunnel_apply: creates single TUN_DIR chain" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    # Check that it references TUN_DIR chain and tunnel name in log
    assert_output --partial "wgc1"
}

@test "tunnel_apply: logs client routing info" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    # Should mention the client from fixture (192.168.50.0/24)
    assert_output --partial "192.168.50.0/24"
}

@test "tunnel_apply: PREROUTING jump includes -i br0 interface" {
    load_tunnel_module
    # Clear iptables log
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    # Verify PREROUTING rule includes -i br0 (from mock log)
    grep -q -- '-i br0.*-j TUN_DIR' /tmp/bats_iptables_calls.log
}

# ============================================================================
# Module loading
# ============================================================================

@test "tunnel.sh: can be sourced with --source-only" {
    load_common
    load_config
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    run source "$LIB_DIR/tunnel.sh" --source-only
    # Note: 'run source' doesn't work well, use direct sourcing
    source "$LIB_DIR/tunnel.sh" --source-only
    # If we get here without error, the test passes
    [ $? -eq 0 ]
}

# ============================================================================
# Edge cases - Invalid JSON structure
# ============================================================================

@test "tunnel_apply: handles string instead of object in tunnels (invalid structure)" {
    load_common
    source "$LIB_DIR/firewall.sh"
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director-invalid-string.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    run tunnel_apply
    # Should not crash
    assert_success
    # Should log warning about invalid tunnel config structure
    assert_output --partial "WARN"
    assert_output --partial "wgc1"
    assert_output --partial "invalid"
}

@test "tunnel_apply: handles clients as string instead of array" {
    load_common
    source "$LIB_DIR/firewall.sh"
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director-clients-string.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    run tunnel_apply
    # Should not crash
    assert_success
    # Should log warning about clients being wrong type
    assert_output --partial "WARN"
    assert_output --partial "wgc1"
    assert_output --partial "clients"
    # Should skip this tunnel (no MARK rules created)
    refute_output --partial "Added:"
}

@test "tunnel_apply: handles exclude as string instead of array" {
    load_common
    source "$LIB_DIR/firewall.sh"
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director-exclude-string.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    run tunnel_apply
    # Should not crash
    assert_success
    # Should log warning about exclude being wrong type
    assert_output --partial "WARN"
    assert_output --partial "exclude"
    # Should still create MARK rule for valid clients (exclusions skipped)
    assert_output --partial "Added:"
    assert_output --partial "192.168.50.0/24"
}

@test "tunnel_apply: failover snapshot clients are marked before overlapping tunnels" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-clients.json"
    jq '.tunnel_director.tunnels = {
            "main": {"clients":["192.168.1.20"],"exclude":[]},
            "ovpnc2": {"clients":["192.168.1.0/24","192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }

    run tunnel_apply
    assert_success

    local snap main_host cidr
    snap=$(printf '%s\n' "$output" | grep -n 'Added: client=192.168.1.8 tunnel=ovpnc2' | head -1 | cut -d: -f1)
    main_host=$(printf '%s\n' "$output" | grep -n 'Added: client=192.168.1.20 tunnel=main' | head -1 | cut -d: -f1)
    cidr=$(printf '%s\n' "$output" | grep -n 'Added: client=192.168.1.0/24 tunnel=ovpnc2' | head -1 | cut -d: -f1)
    [[ -n $snap && -n $main_host && -n $cidr ]]
    (( snap < main_host ))
    (( main_host < cidr ))
}

@test "tunnel_apply: failover override skips IPs no longer on the fallback tunnel" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-deleted.json"
    jq '.tunnel_director.tunnels = {
            "main": {"clients":["192.168.1.20"],"exclude":[]},
            "ovpnc2": {"clients":["192.168.1.3"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }

    run tunnel_apply
    assert_success
    refute_output --partial "Added: client=192.168.1.8 tunnel=ovpnc2"
    assert_output --partial "Added: client=192.168.1.20 tunnel=main"
}

@test "tunnel_apply: handles overlapping clients in different tunnels (first-match wins)" {
    load_common
    source "$LIB_DIR/firewall.sh"
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director-overlapping.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    # Clear iptables log
    : > /tmp/bats_iptables_calls.log

    run tunnel_apply
    assert_success

    # Both tunnels should be configured
    assert_output --partial "wgc1"
    assert_output --partial "ovpnc1"

    # Both clients should have MARK rules (first-match-wins via fwmark condition)
    assert_output --partial "192.168.50.0/24"
    assert_output --partial "192.168.50.100"
}

@test "tunnel_apply: handles non-existent exclude ipset (warns but creates MARK rule)" {
    load_common
    source "$LIB_DIR/firewall.sh"
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director-nonexistent-ipset.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    run tunnel_apply
    assert_success

    # Should warn about non-existent ipset
    assert_output --partial "WARN"
    assert_output --partial "xx"
    assert_output --partial "not found"

    # But should still create the MARK rule for the client
    assert_output --partial "192.168.50.0/24"
    assert_output --partial "mark="
}

# ============================================================================
# Tunnel tables and routes through the platform contract
# ============================================================================

@test "_tunnel_init: valid tables come from platform_tunnels" {
    load_tunnel_module
    platform_tunnels() { printf '%s\n' OpenVPN0 Wireguard0 main; }
    _tunnel_init
    [ "$_tunnel_valid_tables" = "OpenVPN0 Wireguard0 main" ]
}

@test "tunnel_apply: looks the ip rule up in the platform's table" {
    load_tunnel_module
    platform_tunnel_table() { printf '2000\n'; }
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    grep -q 'ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000' /tmp/bats_ip_calls.log
}

@test "tunnel_apply: records applied tunnels as '<idx> <id>' in TUN_DIR_TABLES" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_TABLES" ]
    run cat "$TUN_DIR_TABLES"
    assert_output "0 wgc1"
}

@test "tunnel_apply: ensures the route and still installs the ip rule when the route fails" {
    load_tunnel_module
    platform_tunnel_route_ensure() { echo "ensure $1 $2" >> "$BATS_TEST_TMPDIR/ensure.log"; return 1; }
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "route not installed"
    grep -q "ensure wgc1 0" "$BATS_TEST_TMPDIR/ensure.log"
    grep -q 'ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000' /tmp/bats_ip_calls.log
}

@test "tunnel_apply: warns when the failover tunnel is unknown to the platform" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-unknown.json"
    jq '.tunnel_director.tunnels = {
            "wgc1": {"clients":["192.168.50.0/24"],"exclude":["ru"]},
            "OpenVPN0": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"OpenVPN0","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    run tunnel_apply
    assert_success
    assert_output --partial "OpenVPN0"
    [ ! -e "${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}" ]
}

@test "tunnel_apply: warns when the failover tunnel's route cannot be installed" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-route.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 1; }
    run tunnel_apply
    assert_success
    assert_output --partial "ovpnc2"
    [ ! -e "${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}" ]
}

# Deleting the hash on a failover route failure sent every later apply down the
# rebuild path, which then began with tunnel_stop: it removed TUN_DIR, the
# PREROUTING jumps and every ip rule, so unrelated Tunnel Director clients lost
# routing until the fallback interface was up. The watch retries apply every
# 30s while pendingApply is set; hooks and Web UI Apply do the same.
@test "tunnel_apply: a failed failover route still records the hash so the next apply does not rebuild" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-route-hash.json"
    jq '.tunnel_director.tunnels = {
            "wgc1": {"clients":["192.168.50.0/24"],"exclude":[]},
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() {
        [[ $1 == ovpnc2 ]] && return 1
        return 0
    }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    [ ! -e "${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}" ]

    marks_in_place
    : > /tmp/bats_iptables_calls.log
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    refute_output --partial "Stopping Tunnel Director"
    refute grep -q -- '-t mangle -X TUN_DIR' /tmp/bats_iptables_calls.log
}

# iproute2 4.4 refuses "ip rule show pref N". A missing failover ip rule must
# not delete the hash (the up-to-date path puts the rule back) and must not
# return 1 (that would fail S99 start). The watch reads failover_ready instead.
@test "tunnel_apply: a missing failover ip rule keeps the hash and does not fail the apply" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-rule.json"
    jq '.tunnel_director.tunnels = {
            "wgc1": {"clients":["192.168.50.0/24"],"exclude":[]},
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    # Route must succeed so the up-to-date path is not already failing on
    # _tunnel_ensure_routes; this is only the missing ip rule - the slot's, not
    # the client's guard, which looks the same table up.
    platform_tunnel_route_ensure() { return 0; }
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && $* == *fwmark*lookup\ 2001* ]]; then
            echo "ip $*" >> /tmp/bats_ip_calls.log
            return 1
        fi
        command ip "$@"
    }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    [ ! -e "${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}" ]

    marks_in_place
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    refute_output --partial "Stopping Tunnel Director"
    refute grep -q -- '-t mangle -X TUN_DIR' /tmp/bats_iptables_calls.log
    [ ! -e "${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}" ]
}

# A transient ip rule add failure used to be permanent. The rebuild records the
# hash anyway, so every later apply takes the up-to-date path, which only looked
# for the rule. With one fallback tunnel the watch then waited for
# failover_ready that nothing would ever write.
@test "tunnel_apply: up-to-date path re-installs a missing failover ip rule" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-rule-retry.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && $* == *fwmark*lookup\ 2000* ]]; then
            return 1
        fi
        command ip "$@"
    }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    local ready="${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}"
    [ ! -e "$ready" ]

    # The kernel takes the rule again. This apply is the up-to-date path, and it
    # has to put the rule back rather than report it missing forever.
    unset -f ip
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    [ -f "$ready" ]
    grep -qx ovpnc2 "$ready"
}

# Re-installing means putting back what is gone. Deleting and re-adding a rule
# that is in place is a window in which marked packets fall through to main.
@test "tunnel_apply: up-to-date path leaves an installed failover ip rule alone" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-rule-keep.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success

    : > /tmp/bats_ip_calls.log
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    refute grep -q "rule add pref .* lookup 2000" /tmp/bats_ip_calls.log
}

# Another rule can sit on the failover tunnel's preference - a firmware's, a
# user's, one an older layout left. Looking at the preference alone took it for
# ours: the up-to-date path never put ours back, and failover_ready went out
# with the failover clients' marks routed by that rule or by main.
@test "tunnel_apply: up-to-date path puts the failover rule back over another rule on its preference" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-rule-foreign.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && $* == *fwmark*lookup\ 2000* ]]; then
            return 1
        fi
        command ip "$@"
    }
    run tunnel_apply
    assert_success
    printf '16384:\tfrom all fwmark 0x20000/0xff0000 lookup ovpnc1\n' >> "${BATS_IP_RULES_FILE:-/tmp/bats_test_ip_rules}"

    unset -f ip
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    refute_line --partial "lookup ovpnc1"
    local ready="${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}"
    grep -qx ovpnc2 "$ready"
}

# failover_ready is what the watch takes the clients off Xray on. A rule that
# routes other marks, or into another table, carries none of theirs.
@test "tunnel_apply: another rule on the failover preference does not make the fallback ready" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-rule-not-ours.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && $* == *fwmark*lookup\ 2000* ]]; then
            return 1
        fi
        command ip "$@"
    }
    run tunnel_apply
    assert_success
    printf '16384:\tfrom all fwmark 0x20000/0xff0000 lookup ovpnc1\n' >> "${BATS_IP_RULES_FILE:-/tmp/bats_test_ip_rules}"

    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    local ready="${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}"
    [ ! -e "$ready" ]
}

@test "tunnel_apply: records failover ready when the route and ip rule are installed" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-ready.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    local ready="${TUN_DIR_FAILOVER_READY:-$TUN_DIRECTOR_DIR/failover_ready}"
    [ -f "$ready" ]
    grep -qx ovpnc2 "$ready"
}

@test "tunnel_apply: succeeds when the failover tunnel has no effective clients" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-paused.json"
    jq '.tunnel_director.tunnels = {
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]} |
        .paused_clients = ["192.168.1.8"]' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    run tunnel_apply
    assert_success
}

# The up-to-date failover check used to `||` the TABLES membership test in
# front of _tunnel_ensure_routes, so a missing failover row skipped route
# re-install for every other tunnel too (Keenetic flaps).
@test "tunnel_apply: up-to-date path still re-ensures other tunnels when the failover row is missing" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-ensure.json"
    jq '.tunnel_director.tunnels = {
            "wgc1": {"clients":["192.168.50.0/24"],"exclude":[]},
            "ovpnc2": {"clients":["192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    grep -v ' ovpnc2$' "$TUN_DIR_TABLES" > "$TUN_DIR_TABLES.tmp"
    mv "$TUN_DIR_TABLES.tmp" "$TUN_DIR_TABLES"
    platform_tunnel_route_ensure() { echo "ensure $1 $2" >> "$BATS_TEST_TMPDIR/ensure.log"; return 0; }
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    grep -q "ensure wgc1" "$BATS_TEST_TMPDIR/ensure.log"
}

@test "tunnel_apply: up-to-date path re-ensures every recorded route" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    platform_tunnel_route_ensure() { echo "ensure $1 $2" >> "$BATS_TEST_TMPDIR/ensure.log"; return 0; }
    # The chain exists as far as the mock is concerned once the hash matches
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    grep -q "ensure wgc1 0" "$BATS_TEST_TMPDIR/ensure.log"
}

@test "tunnel_apply: a missing TUN_DIR_TABLES forces a rebuild even when the hash matches" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    rm -f "$TUN_DIR_TABLES"
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    refute_output --partial "up-to-date"
    [ -f "$TUN_DIR_TABLES" ]
}

# config.sh makes TUN_DIR_TUNNELS_JSON read-only, so a test that needs a tunnel
# list of its own sources the modules without it - the same way the teardown test
# further down does.
load_tunnel_module_with() {
    load_common
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/guard.sh"
    export TUN_DIR_CHAIN=TUN_DIR
    export TUN_DIR_PREF_BASE=16384
    export TUN_DIR_MARK_MASK=0x00ff0000
    export TUN_DIR_MARK_SHIFT=16
    export TUN_DIR_TUNNELS_JSON="$1"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
}

# A tunnel the platform does not list is not a configuration state: on Keenetic
# platform_tunnels answers only "main" while RCI does not reply, and the
# netfilter.d hook fires exactly during an NDM rebuild. Recording the hash there
# would send every later apply down the up-to-date branch and leave the routing
# torn down until the next rebuild - a silent fail-open. The fixture rt_tables
# lists wgc1, wgc2, ovpnc1 and ovpnc2, so wgc9 is unknown here.
@test "tunnel_apply: does not record a config whose only tunnel is unknown to the platform" {
    load_tunnel_module_with '{"wgc9":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    assert_output --partial "not a tunnel this platform knows"
    assert_output --partial "not recorded as up-to-date"
    [ ! -f "$TUN_DIR_HASH" ]
}

@test "tunnel_apply: retries an unknown tunnel on the next apply instead of reporting up-to-date" {
    load_tunnel_module_with '{"wgc9":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    # The chain exists as far as the mock is concerned; only a recorded hash
    # could take the second apply down the up-to-date branch.
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    # Not the bare "up-to-date": the warning above carries that phrase itself.
    refute_output --partial "Rules are applied and up-to-date"
    assert_output --partial "not a tunnel this platform knows"
}

@test "tunnel_apply: applies the known tunnel and still does not record the hash when another is unknown" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc9":{"clients":["192.168.1.6"]}}'
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    grep -q 'ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000' /tmp/bats_ip_calls.log
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 wgc9'
    grep -q 'ip rule add pref 16640 fwmark 0x20000/0xff0000 prohibit' /tmp/bats_ip_calls.log
    [ ! -f "$TUN_DIR_HASH" ]
}

# Recording the hash is skipped when a tunnel is unknown to the platform, but
# TUN_DIR_TABLES is written all the same, and a rebuild reads the slots in use
# from it, not from the hash. A slot the new layout drops is released after the
# swap - its ip rule, and on Keenetic table 2000+idx with its route. A cleanup
# keyed off the hash alone once left such a table holding the previous tunnel's
# route while its index went to another tunnel, and marked traffic left through
# the wrong tunnel while the log reported the fallback to main.
@test "tunnel_apply: releases a recorded slot the new layout drops when no hash was recorded" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc9":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    [ ! -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 wgc9'

    platform_tunnel_table_release() { echo "release $1 $2" >> "$BATS_TEST_TMPDIR/release.log"; }
    TUN_DIR_TUNNELS_JSON='{"wgc2":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    grep -q "release wgc1 0" "$BATS_TEST_TMPDIR/release.log"
}

@test "tunnel_stop: releases every recorded table and removes the state file" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    platform_tunnel_table_release() { echo "release $1 $2" >> "$BATS_TEST_TMPDIR/release.log"; }
    run tunnel_stop
    assert_success
    grep -q "release wgc1 0" "$BATS_TEST_TMPDIR/release.log"
    [ ! -e "$TUN_DIR_TABLES" ]
}

# An apply of {} (or empty) used to log "No tunnels configured" and return 0,
# leaving the chain, the PREROUTING jump, ip rule 16384 and the hash in place.
# Only `stop tunnel` removed them. Wizards write {} when the last TD client
# is gone; a leftover MARK still forces that client into the tunnel.
@test "tunnel_apply: empty tunnels tears down previously applied Tunnel Director" {
    load_common
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/guard.sh"
    export TUN_DIR_CHAIN=TUN_DIR
    export TUN_DIR_PREF_BASE=16384
    export TUN_DIR_MARK_MASK=0x00ff0000
    export TUN_DIR_MARK_SHIFT=16
    export TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.50.0/24"],"exclude":["ru"]}}'
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only

    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    [ -f "$TUN_DIR_TABLES" ]

    : > /tmp/bats_iptables_calls.log
    : > /tmp/bats_ip_calls.log
    TUN_DIR_TUNNELS_JSON='{}'
    run tunnel_apply
    assert_success
    [ ! -e "$TUN_DIR_HASH" ]
    [ ! -e "$TUN_DIR_TABLES" ]
    grep -q -- '-t mangle -X TUN_DIR' /tmp/bats_iptables_calls.log
    grep -q -- '-t mangle -S PREROUTING' /tmp/bats_iptables_calls.log
    grep -q 'ip rule del pref 16384' /tmp/bats_ip_calls.log
}

# Every Xray-only install applies with tunnels = {} (the template's default) on
# every hook and cron run. Unconditional, the teardown above cost 255
# `ip rule del` spawns, a PREROUTING purge and two syslog lines each time, with
# nothing to tear down.
@test "tunnel_apply: empty tunnels with no prior state runs no teardown" {
    load_tunnel_module_with '{}'
    fw_chain_exists() { return 1; }
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "No tunnels configured"
    refute_output --partial "Stopping Tunnel Director"
    refute grep -q 'ip rule del' /tmp/bats_ip_calls.log
}

# The state files live in /tmp; a chain that outlived them is still torn down.
@test "tunnel_apply: empty tunnels still tears down a chain left without state files" {
    load_tunnel_module_with '{}'
    fw_chain_exists() { return 0; }
    rm -f "$TUN_DIR_HASH" "$TUN_DIR_TABLES"
    run tunnel_apply
    assert_success
    assert_output --partial "Stopping Tunnel Director"
}

# An apply that died after ensuring a route but before recording TUN_DIR_TABLES
# (NDM wiping the chain mid-apply, a busy xtables lock, a signal) leaves the
# route in its table with no record, so the cleanup at the top of the rebuild
# never releases it. The next apply hands that index to whichever tunnel comes
# first now; if that tunnel's route cannot be installed (interface down), the
# ip rule installed for it resolves to the previous owner's route - the wrong
# tunnel, while the log reports the fallback to main.
@test "tunnel_apply: releases a tunnel's table before ensuring its route" {
    load_tunnel_module
    platform_tunnel_table_release() { echo "release $1 $2" >> "$BATS_TEST_TMPDIR/calls.log"; }
    platform_tunnel_route_ensure() { echo "ensure $1 $2" >> "$BATS_TEST_TMPDIR/calls.log"; return 1; }
    run tunnel_apply
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls.log"
    assert_output $'release wgc1 0\nensure wgc1 0'
}

# XRAY_TPROXY inserts from position 1 and runs before this chain by design. On
# Merlin without firmware iface-mark rules the platform's base position is 1 as
# well, so a rebuild put TUN_DIR ahead of the Xray jump and the next apply
# found that jump off its position and purged and re-inserted it - a window
# with no TPROXY jump on every apply.
@test "tunnel_apply: the jump goes behind the XRAY_TPROXY jumps already in PREROUTING" {
    load_tunnel_module
    iptables() {
        if [[ "$*" == "-t mangle -S PREROUTING" ]]; then
            echo "iptables $*" >> /tmp/bats_iptables_calls.log
            printf -- '-P PREROUTING ACCEPT\n-A PREROUTING -i br0 -j XRAY_TPROXY\n'
            return 0
        fi
        command iptables "$@"
    }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    grep -q -- '-I PREROUTING 2 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW' /tmp/bats_iptables_calls.log
}

# The jump is the whole point of the chain. A platform that cannot name its LAN
# interfaces used to run the loop zero times, leaving a fully populated chain
# with nothing jumping to it and tunnel_apply returning 0 - every client routed
# direct instead of through its tunnel. Unreachable on Merlin, where
# platform_lan_ifaces is a constant.
@test "tunnel_apply: fails and touches no firewall state when the platform names no LAN interface" {
    load_tunnel_module
    platform_lan_ifaces() { return 1; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_failure
    assert_output --partial "Cannot determine the LAN interfaces"
    refute grep -q -- "-j TUN_DIR" /tmp/bats_iptables_calls.log
    refute grep -q -- "-N TUN_DIR" /tmp/bats_iptables_calls.log
}

# An empty answer with rc 0 is the same failure: zero jumps installed.
@test "tunnel_apply: fails when the platform prints no LAN interface" {
    load_tunnel_module
    platform_lan_ifaces() { return 0; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_failure
    assert_output --partial "Cannot determine the LAN interfaces"
    refute grep -q -- "-j TUN_DIR" /tmp/bats_iptables_calls.log
}

# Unguarded, an rc 1 from platform_prerouting_base_pos tripped errexit and ended
# the whole CLI run with no log line at all - and tproxy_apply, which runs after
# tunnel_apply, never ran either.
@test "tunnel_apply: fails with an ERROR when the platform has no PREROUTING position" {
    load_tunnel_module
    platform_prerouting_base_pos() { return 1; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_failure
    assert_output --partial "Cannot determine the PREROUTING insert position"
    refute grep -q -- "-j TUN_DIR" /tmp/bats_iptables_calls.log
    # No hash written, so the next apply rebuilds instead of reporting up-to-date.
    [ ! -e "$TUN_DIR_HASH" ]
}

@test "tunnel_apply: one PREROUTING jump per platform LAN interface" {
    load_tunnel_module
    platform_prerouting_base_pos() { printf '4\n'; }
    platform_lan_ifaces() { printf 'br0\nbr1\n'; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    # Each interface asks for its own position (base_pos, base_pos + 1, ...), so
    # no jump displaces another and the next apply finds both already in place
    # instead of purging and re-inserting every one of them.
    grep -q -- '-I PREROUTING 4 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW' /tmp/bats_iptables_calls.log
    grep -q -- '-I PREROUTING 5 -i br1 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW' /tmp/bats_iptables_calls.log
}

# ============================================================================
# The configured gateway reaches the platform's route (spec 12)
# ============================================================================

@test "_tunnel_gateway: prints the configured gateway of a tunnel, nothing without one" {
    load_common
    jq '.tunnel_director.tunnels.wgc1.gateway = "10.8.0.1"' "$TEST_ROOT/fixtures/vpn-director.json" \
        > "$BATS_TEST_TMPDIR/vpn-director.json"
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/tunnel.sh" --source-only
    run _tunnel_gateway wgc1
    assert_success
    assert_output "10.8.0.1"
    run _tunnel_gateway ovpnc1
    assert_success
    refute_output
}

@test "_tunnel_gateway: drops a value that is not an IPv4 address with a WARN" {
    load_common
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/tunnel.sh" --source-only
    # Bypass config.sh: the load-time filter would strip this key before the
    # apply-time belt sees it. config.bats covers that path.
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"gateway":"gateway.example"}}'
    run --separate-stderr _tunnel_gateway wgc1
    assert_success
    refute_output
    grep -q "WARN.*invalid gateway 'gateway.example'" "$LOG_FILE"
}

# The dotted shape matches, the value is still not an address: the octet check
# is the only thing between "10.8.0.999" and ip route.
@test "_tunnel_gateway: drops an address whose octet is above 255 with a WARN" {
    load_common
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/tunnel.sh" --source-only
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"gateway":"10.8.0.999"}}'
    run --separate-stderr _tunnel_gateway wgc1
    assert_success
    refute_output
    grep -q "WARN.*invalid gateway '10.8.0.999'" "$LOG_FILE"
}

@test "tunnel_apply: hands the configured gateway to platform_tunnel_route_ensure" {
    load_common
    jq '.tunnel_director.tunnels.wgc1.gateway = "10.8.0.1"' "$TEST_ROOT/fixtures/vpn-director.json" \
        > "$BATS_TEST_TMPDIR/vpn-director.json"
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { echo "ensure $1 $2 [$3]" >> "$BATS_TEST_TMPDIR/ensure.log"; return 0; }
    run tunnel_apply
    assert_success
    grep -qF "ensure wgc1 0 [10.8.0.1]" "$BATS_TEST_TMPDIR/ensure.log"
    # The up-to-date path passes it too.
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    assert_equal "$(grep -cF 'ensure wgc1 0 [10.8.0.1]' "$BATS_TEST_TMPDIR/ensure.log")" 2
}

# ============================================================================
# The platform's fast-path opt-out
# ============================================================================

# The opt-out carries the MARK rule's match and opens the client's block, ahead
# of its exclusions: no flow of the client may be accelerated, one to an excluded
# destination included. The fast path routes a flow it took by the ip rules
# alone, and the client's guard would take such a flow into the tunnel, where it
# dies. Below the MARK, `--mark 0x0/0xff0000` would no longer match a packet
# MARK had just marked, and the rule would never fire.
@test "tunnel_apply: the platform's offload target opens the client's block, ahead of its exclusions" {
    load_tunnel_module
    platform_tunnel_offload_target() { printf 'PPE\n'; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    run grep -- '-A TUN_DIR_NEW' /tmp/bats_iptables_calls.log
    assert_line --index 0 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 -j PPE'
    assert_line --index 1 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m set --match-set ru dst -j MARK --set-xmark 0x200/0x200'
    assert_line --index 2 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m set --match-set ru dst -j RETURN'
    assert_line --index 3 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    assert_equal "${#lines[@]}" 4
}

# Merlin names no target (platform_tunnel_offload_target returns 1), and the
# chain then holds no opt-out at all - a rule naming a target the kernel does
# not have would be refused for every client.
@test "tunnel_apply: no offload rule when the platform names no target" {
    load_tunnel_module
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    run grep -- '-A TUN_DIR_NEW' /tmp/bats_iptables_calls.log
    assert_line --index 0 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m set --match-set ru dst -j MARK --set-xmark 0x200/0x200'
    assert_line --index 1 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m set --match-set ru dst -j RETURN'
    assert_line --index 2 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    assert_equal "${#lines[@]}" 3
}

# ============================================================================
# Client addresses, the PREROUTING jumps and failover_ready
# ============================================================================

# is_lan_ip looks at the prefix only, so an address iptables refuses reached
# "iptables -A TUN_DIR -s ..." - after tunnel_stop had purged the jumps and the
# ip rules - and errexit ended the apply right there: every client of every
# tunnel went out through the WAN, and so did every later apply. The failover
# copies xray.clients into a tunnel, which turns a typo that used to cost one
# ipset WARN into exactly that. Called without "run": errexit is what
# vpn-director.sh has on.
@test "tunnel_apply: a client address iptables would refuse is skipped, and the rest applies" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.1000","192.168.1.5"]}}'
    iptables() {
        if [[ $* == *"-s 192.168.1.1000 "* ]]; then
            echo "iptables $*" >> /tmp/bats_iptables_calls.log
            return 2
        fi
        command iptables "$@"
    }
    : > /tmp/bats_iptables_calls.log

    tunnel_apply

    grep -q -- '-A TUN_DIR_NEW -s 192.168.1.5 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000' /tmp/bats_iptables_calls.log
    grep -q -- '-I PREROUTING 1 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW' /tmp/bats_iptables_calls.log
    refute grep -q -- '-A TUN_DIR_NEW -s 192.168.1.1000' /tmp/bats_iptables_calls.log
    grep -q "WARN.*192.168.1.1000" "$LOG_FILE"
    # A bad address is a state of the configuration, not a failure to retry.
    [ -f "$TUN_DIR_HASH" ]
}

# One rule the kernel refused - a busy xtables lock - is one client off its
# tunnel. It used to be the whole chain, the jump and every later apply.
@test "tunnel_apply: a MARK rule that does not go in costs that client only" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]}}'
    iptables() {
        if [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.5 "*"-j MARK"* ]]; then
            echo "iptables $*" >> /tmp/bats_iptables_calls.log
            return 4
        fi
        command iptables "$@"
    }
    : > /tmp/bats_iptables_calls.log

    tunnel_apply

    grep -q -- '-A TUN_DIR_NEW -s 192.168.1.6 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000' /tmp/bats_iptables_calls.log
    grep -q -- '-I PREROUTING 1 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW' /tmp/bats_iptables_calls.log
    grep -q "ERROR.*192.168.1.5" "$LOG_FILE"
    # Not recorded as up-to-date: the next apply rebuilds and retries the rule.
    [ ! -f "$TUN_DIR_HASH" ]
}

# The watch drops Xray membership on failover_ready. A failover client TUN_DIR
# does not mark - outside RFC1918, say - then has neither TPROXY nor the tunnel,
# and leaves through the WAN.
@test "tunnel_apply: no failover_ready while a failover client is not RFC1918" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.3","100.64.0.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=100.64.0.8
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

@test "tunnel_apply: no failover_ready when a failover client's MARK rule did not go in" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    iptables() {
        [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.8 "*"-j MARK"* ]] && return 4
        command iptables "$@"
    }

    tunnel_apply

    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

# Marked, yet not carried: the fast path takes the client's flows past mangle
# after their first packets, and those leave through the WAN unmarked. On
# failover_ready the watch would commit the failover and count the client carried.
@test "tunnel_apply: no failover_ready when a failover client's offload opt-out did not go in" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    platform_tunnel_offload_target() { printf 'PPE\n'; }
    iptables() {
        [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.8 "*"-j PPE"* ]] && return 4
        command iptables "$@"
    }

    tunnel_apply

    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

# sync_fw_rule used to report an insert the kernel refused as success, so the
# marker went out for a chain nothing jumped to, and the watch dropped Xray
# membership onto it.
@test "tunnel_apply: a PREROUTING jump that did not go in withholds failover_ready" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    iptables() {
        [[ $* == *" -I PREROUTING "* ]] && return 4
        command iptables "$@"
    }

    tunnel_apply

    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
    grep -q "ERROR.*PREROUTING" "$LOG_FILE"
    [ ! -f "$TUN_DIR_HASH" ]
}

# A jump that goes missing after a recorded rebuild is put back by the
# up-to-date path, which leaves a jump that is there where it is. (A rebuild
# whose own jumps did not go in records no hash: the next apply rebuilds.)
@test "tunnel_apply: the up-to-date path puts a missing PREROUTING jump back" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]

    # The stateless mock lists no jump: the one the rebuild put in is gone.
    fw_chain_exists() { return 0; }
    marks_in_place
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "up-to-date"
    grep -q -- '-I PREROUTING 1 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR$' /tmp/bats_iptables_calls.log
    [ -f "$TUN_DIR_FAILOVER_READY" ]
}

# Merlin's firewall start runs "iptables -t mangle -F": every chain of the table
# is emptied and none is deleted, TUN_DIR included, and firewall-start applies
# again. The hash, the chain and TUN_DIR_TABLES all still read as applied, so
# the up-to-date path put the jumps back into an empty chain and wrote
# failover_ready, and the watch took the failover clients off Xray onto a MARK
# rule that was no longer there: they left through the WAN.
@test "tunnel_apply: a failover client whose MARK rule is gone is marked again before failover_ready" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]

    # The chain is still there and holds nothing: the mock finds no rule in it.
    fw_chain_exists() { return 0; }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "rebuilding"
    grep -q -- '-A TUN_DIR_NEW -s 192.168.1.8 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000' /tmp/bats_iptables_calls.log
    [ -f "$TUN_DIR_FAILOVER_READY" ]
}

# The same flush takes the MARK rule of every other client, and each of them
# left through the WAN until the configuration changed.
@test "tunnel_apply: a chain that lost a client's MARK rule is rebuilt" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]

    fw_chain_exists() { return 0; }
    marks_in_place 192.168.1.5
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "rebuilding"
    grep -q -- '-A TUN_DIR_NEW -s 192.168.1.6 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x20000/0xff0000' /tmp/bats_iptables_calls.log
}

# A chain that still holds every MARK rule is left alone: a rebuild would put
# every rule and every jump in again for nothing.
@test "tunnel_apply: the up-to-date path leaves a chain with every MARK rule alone" {
    load_tunnel_module
    run tunnel_apply
    assert_success

    fw_chain_exists() { return 0; }
    iptables() {
        if [[ $* == "-t mangle -C TUN_DIR -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000" ]]; then
            return 0
        fi
        command iptables "$@"
    }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    refute grep -q -- '-X TUN_DIR' /tmp/bats_iptables_calls.log
}

# A client the rebuild does not mark - no IPv4 address, or one outside RFC1918 -
# has no MARK rule to find. Looking for one would rebuild the chain on every
# apply.
@test "tunnel_apply: a client the rebuild skips does not rebuild the chain on every apply" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5","100.64.0.8","192.168.1.1000"]}}'
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]

    fw_chain_exists() { return 0; }
    marks_in_place 192.168.1.5
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
}

# grep -q leaves as soon as it has its line, and iproute2 writes each rule as it
# prints it: with output still to come, "ip rule show" dies of SIGPIPE, and under
# pipefail the pipeline reports that 141 instead of grep's match. A rule that
# was in place then read as missing - deleted and re-added, a window in which
# marked packets fall through to main. The listing below writes its rest after
# grep has gone; "|| return 141" stands in for SIGPIPE where the shell was
# started with the signal ignored.
ip_rule_show_cut_short() {
    if [[ $1 == rule && $2 == show ]]; then
        printf '0:\tfrom all lookup local\n16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000\n' || return 141
        sleep 0.3
        printf '32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n' || return 141
        return 0
    fi
    echo "ip $*" >> "$BATS_TEST_TMPDIR/ip_writes.log"
}

@test "_tunnel_rule_ensure: a rule that is in place stays in place when grep cuts the listing short" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    _tunnel_init
    ip() { ip_rule_show_cut_short "$@"; }
    run _tunnel_rule_ensure 0 ovpnc2
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/ip_writes.log" ]
}

@test "_tunnel_failover_rule_present: finds the rule when grep cuts the listing short" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    _tunnel_init
    export XRAY_FAILOVER_TUNNEL=ovpnc2
    mkdir -p "$(dirname "$TUN_DIR_TABLES")"
    printf '0 ovpnc2\n' > "$TUN_DIR_TABLES"
    ip() { ip_rule_show_cut_short "$@"; }
    run _tunnel_failover_rule_present
    assert_success
}

# iproute2 4.4 - Entware's ip-full on KeeneticOS - ends every rule with a space
# and prints a table rt_tables does not name by its number. A rule of ours read
# as another would be deleted and added back on every apply: a window in which
# marked packets reach main.
@test "_tunnel_rule_ensure: recognises its rule as iproute2 4.4 prints it" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    _tunnel_init
    platform_tunnel_table() { printf '2000\n'; }
    ip() {
        if [[ $1 == rule && $2 == show ]]; then
            printf '0:\tfrom all lookup local \n16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000 \n'
            return 0
        fi
        echo "ip $*" >> "$BATS_TEST_TMPDIR/ip_writes.log"
    }
    run _tunnel_rule_ensure 0 ovpnc2
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/ip_writes.log" ]
}

# iproute2 leaves a mask of all ones out of the listing - "fwmark 0x10000", not
# "fwmark 0x10000/0xffffffff" - and the rule is ours all the same.
@test "_tunnel_rule_ensure: recognises its rule under a full mark mask" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export TUN_DIR_MARK_MASK=0xffffffff
    _tunnel_init
    ip() {
        if [[ $1 == rule && $2 == show ]]; then
            printf '0:\tfrom all lookup local\n16384:\tfrom all fwmark 0x10000 lookup 2000\n'
            return 0
        fi
        echo "ip $*" >> "$BATS_TEST_TMPDIR/ip_writes.log"
    }
    run _tunnel_rule_ensure 0 ovpnc2
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/ip_writes.log" ]
}

# ============================================================================
# The rebuild in place: stable slots, make before break
# ============================================================================

@test "_tunnel_collect_applied: without a record the slots follow the JSON order from 0" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    _tunnel_init
    _tunnel_collect_applied /dev/null > "$BATS_TEST_TMPDIR/slots" 2>/dev/null
    run cat "$BATS_TEST_TMPDIR/slots"
    assert_output $'0 wgc1\n1 ovpnc2'
}

# A slot is a mark, a preference and on Keenetic a table. A tunnel that keeps its
# clients keeps its slot; a new one takes a slot neither layout holds, since the
# slot this apply frees still carries marks until the swap.
@test "_tunnel_collect_applied: a recorded tunnel keeps its idx, a new one takes the lowest idx neither layout holds" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.7"]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    _tunnel_init
    printf '0 wgc1\n1 ovpnc2\n' > "$BATS_TEST_TMPDIR/prev"
    _tunnel_collect_applied "$BATS_TEST_TMPDIR/prev" > "$BATS_TEST_TMPDIR/slots" 2>/dev/null
    run cat "$BATS_TEST_TMPDIR/slots"
    assert_output $'2 ovpnc1\n1 ovpnc2'
}

@test "_tunnel_collect_applied: a tunnel that lost its clients gives up its slot" {
    load_tunnel_module_with '{"wgc1":{"clients":[]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    _tunnel_init
    printf '0 wgc1\n1 ovpnc2\n' > "$BATS_TEST_TMPDIR/prev"
    _tunnel_collect_applied "$BATS_TEST_TMPDIR/prev" > "$BATS_TEST_TMPDIR/slots" 2>/dev/null
    run cat "$BATS_TEST_TMPDIR/slots"
    assert_output '1 ovpnc2'
}

# A rebuild used to start with tunnel_stop: every Tunnel Director client left
# through the WAN until the last rule was back - on every change of any client.
@test "tunnel_apply: a rebuild moves the jump to the rebuilt chain and never flushes the live one" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]}}'

    run tunnel_apply
    assert_success
    refute_output --partial "Stopping Tunnel Director"
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
    run iptables -t mangle -S PREROUTING
    assert_output $'-P PREROUTING ACCEPT\n-A PREROUTING -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR'
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.6 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    run iptables -t mangle -S TUN_DIR_NEW
    assert_failure
}

# The move of a client off its tunnel (Review Focus 4): the tunnel that loses
# its last client gives up its slot after the swap; the other keeps its mark,
# its rule and its table, touched by nothing.
@test "tunnel_apply: a tunnel that keeps its clients keeps its slot, its ip rule and its table" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc2'

    platform_tunnel_table_release() { echo "release $1 $2" >> "$BATS_TEST_TMPDIR/release.log"; }
    : > /tmp/bats_ip_calls.log
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":[]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success

    run cat "$TUN_DIR_TABLES"
    assert_output '1 ovpnc2'
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.6 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x20000/0xff0000'
    refute grep -q 'pref 16385' /tmp/bats_ip_calls.log
    grep -q 'ip rule del pref 16384 fwmark 0x10000/0xff0000 lookup 2000' /tmp/bats_ip_calls.log
    run cat "$BATS_TEST_TMPDIR/release.log"
    assert_output 'release wgc1 0'
    run ip rule show
    assert_line $'16385:\tfrom all fwmark 0x20000/0xff0000 lookup 2001'
    refute_line --partial '16384:'
}

# The guards change between the two: the new layout's go in once the new chain
# carries every interface, and the old ones go before the slots they route into.
@test "tunnel_apply: a new slot's ip rule goes in before the swap, a released one's goes after it" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    iptables() {
        [[ $* == *" -E "* ]] && echo "iptables $*" >> "$BATS_TEST_TMPDIR/order.log"
        command iptables "$@"
    }
    TUN_DIR_TUNNELS_JSON='{"ovpnc2":{"clients":["192.168.1.6"]}}'

    run tunnel_apply
    assert_success
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule del pref 16640'
    assert_line --index 1 'ip rule add pref 16640 fwmark 0x20000/0xff0000 prohibit'
    assert_line --index 2 'ip rule del pref 16385'
    assert_line --index 3 'ip rule add pref 16385 fwmark 0x20000/0xff0000 lookup 2001'
    assert_line --index 4 'iptables -t mangle -E TUN_DIR_NEW TUN_DIR'
    assert_line --index 5 'ip rule add pref 16896 from 192.168.1.6 iif br0 lookup 2001'
    assert_line --index 6 'ip rule add pref 16896 from 192.168.1.6 iif br0 prohibit'
    assert_line --index 7 'ip rule del pref 16895 from 192.168.1.5 iif br0 lookup 2000'
    assert_line --index 8 'ip rule del pref 16895 from 192.168.1.5 iif br0 prohibit'
    assert_line --index 9 'ip rule del pref 16384 fwmark 0x10000/0xff0000 lookup 2000'
    assert_line --index 10 'ip rule del pref 16639 fwmark 0x10000/0xff0000 prohibit'
    assert_equal "${#lines[@]}" 11
}

# Review Focus 2: an NDM rebuild deletes our chain and jumps; the ip rules,
# the routes and TUN_DIR_TABLES survive it. The rebuild puts the chain back and
# leaves every rule of a kept tunnel as it is.
@test "tunnel_apply: after NDM deleted the chain, the rebuild touches no ip rule of a kept tunnel" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    rm -rf "$BATS_IPT_DIR/mangle"
    platform_tunnel_table_release() { echo "release $1 $2" >> "$BATS_TEST_TMPDIR/release.log"; }
    : > /tmp/bats_ip_calls.log

    run tunnel_apply
    assert_success
    assert_output --partial "rebuilding"
    refute grep -qE 'ip rule (add|del)' /tmp/bats_ip_calls.log
    [ ! -e "$BATS_TEST_TMPDIR/release.log" ]
    run iptables -t mangle -S PREROUTING
    assert_output $'-P PREROUTING ACCEPT\n-A PREROUTING -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR'
    [ -f "$TUN_DIR_HASH" ]
}

# Review Focus 1: Merlin's firewall start empties TUN_DIR, deletes nothing and
# takes the jump; firewall-start applies again.
@test "tunnel_apply: after Merlin emptied mangle, the rebuild marks every client again" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    iptables -t mangle -F

    run tunnel_apply
    assert_success
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.5 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    run iptables -t mangle -S PREROUTING
    assert_output $'-P PREROUTING ACCEPT\n-A PREROUTING -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR'
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
}

# A swap that did not take over every interface leaves the old chain marking with
# the old slots: they are not released, and the hash is not recorded, so the
# next apply rebuilds, finishes the swap and releases them.
@test "tunnel_apply: a rebuild whose swap did not finish records no hash and releases no slot" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success

    eval "real_$(declare -f swap_fw_chain)"
    swap_fw_chain() { return 3; }
    platform_tunnel_table_release() { echo "release $1 $2" >> "$BATS_TEST_TMPDIR/release.log"; }
    TUN_DIR_TUNNELS_JSON='{"ovpnc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    [ ! -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc2'
    refute grep -q "release wgc1" "$BATS_TEST_TMPDIR/release.log"

    swap_fw_chain() { real_swap_fw_chain "$@"; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output '1 ovpnc2'
    grep -q "release wgc1 0" "$BATS_TEST_TMPDIR/release.log"
}

@test "tunnel_apply: TUN_DIR_FORCE_REBUILD rebuilds a chain that reads up to date" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    fw_chain_exists() { return 0; }
    marks_in_place
    export TUN_DIR_FORCE_REBUILD=1

    run tunnel_apply
    assert_success
    assert_output --partial "Rebuilding Tunnel Director in place"
    refute_output --partial "up-to-date"
}

# A firmware hook restores the chain from the snapshot of the last apply
# (fwsnap-restore.sh), which can be older than the configuration, and leaves the
# restored marker. With the chain, the record and every MARK rule in place the
# apply would read up to date; the marker makes it a rebuild, which takes the
# marker away.
@test "tunnel_apply: the restored marker makes an otherwise up-to-date apply rebuild" {
    load_tunnel_module
    use_stateful_iptables
    run tunnel_apply
    assert_success
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"

    : > "$TUN_DIR_RESTORED"
    run tunnel_apply
    assert_success
    assert_output --partial "restored from the snapshot; rebuilding in place"
    refute_output --partial "up-to-date"
    [ -f "$TUN_DIR_HASH" ]
    [ ! -e "$TUN_DIR_RESTORED" ]
}

# The restore takes no lock, and the hook's restore can land while an apply
# that started before it rebuilds. Removing the hash alone loses then: that apply
# would record its hash after the restore, and the apply the hook queued would
# take the up-to-date path over the snapshot's chain. While the marker is there
# no apply records the hash, and the next one rebuilds and records it.
@test "tunnel_apply: a restore during a rebuild leaves no hash, and the next apply rebuilds and records it" {
    load_tunnel_module
    use_stateful_iptables
    eval "real_$(declare -f guard_sync)"
    guard_sync() {
        : > "$TUN_DIR_RESTORED"
        real_guard_sync "$@"
    }
    run tunnel_apply
    assert_success
    assert_output --partial "restored from the snapshot during this rebuild"
    refute_output --partial "WARN"
    [ ! -e "$TUN_DIR_HASH" ]
    [ -e "$TUN_DIR_RESTORED" ]

    guard_sync() { real_guard_sync "$@"; }
    run tunnel_apply
    assert_success
    assert_output --partial "rebuilding"
    [ -f "$TUN_DIR_HASH" ]
    [ ! -e "$TUN_DIR_RESTORED" ]
}

@test "tunnel_stop: removes the restored marker" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    : > "$TUN_DIR_RESTORED"

    run tunnel_stop
    assert_success
    [ ! -e "$TUN_DIR_RESTORED" ]
}

@test "tunnel_stop: removes a shadow chain an interrupted swap left" {
    load_tunnel_module
    : > /tmp/bats_iptables_calls.log
    run tunnel_stop
    assert_success
    grep -q -- '-t mangle -X TUN_DIR_NEW' /tmp/bats_iptables_calls.log
}

# tunnel_stop, which every rebuild used to start with, removed failover_ready
# with the rest. The watch trusts the marker over the apply's exit status, so a
# rebuild that dies part-way must not leave an earlier apply's "ready" behind.
@test "tunnel_apply: a rebuild that dies part-way leaves no failover_ready" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]

    swap_fw_chain() { exit 1; }
    TUN_DIR_TUNNELS_JSON='{"ovpnc2":{"clients":["192.168.1.8","192.168.1.9"]}}'
    run tunnel_apply
    assert_failure
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

# A rebuild the platform refuses changes nothing, and must not leave an earlier
# apply's failover_ready either: the watch takes the marker without an apply of
# its own. After Merlin's firewall start emptied mangle, a busy xtables lock
# fails the PREROUTING listing Merlin reads the position from; the failover
# clients, off Xray, would have no MARK rule and no jump, and leave through the
# WAN.
@test "tunnel_apply: a rebuild refused for want of a PREROUTING position leaves no failover_ready" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    use_stateful_iptables
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]
    [ -f "$TUN_DIR_HASH" ]

    iptables -t mangle -F
    platform_prerouting_base_pos() { return 1; }
    run tunnel_apply
    assert_failure
    assert_output --partial "Cannot determine the PREROUTING insert position"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
    [ ! -e "$TUN_DIR_HASH" ]
}

@test "tunnel_apply: a rebuild refused for want of a LAN interface leaves no failover_ready" {
    load_tunnel_module_with '{"ovpnc2":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc2 XRAY_FAILOVER_CLIENTS=192.168.1.8
    platform_tunnel_route_ensure() { return 0; }
    use_stateful_iptables
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]
    [ -f "$TUN_DIR_HASH" ]

    iptables -t mangle -F
    platform_lan_ifaces() { return 1; }
    run tunnel_apply
    assert_failure
    assert_output --partial "Cannot determine the LAN interfaces"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
    [ ! -e "$TUN_DIR_HASH" ]
}

# With stable slots the mark field can be full while the tunnels would fit it:
# the slot this apply frees still carries marks until the swap, so it is not
# handed out before the next apply. That apply has to come - the hash is not
# recorded - or the skipped tunnel's clients would stay unrouted until the
# configuration changed again. A two-bit field holds three slots.
@test "tunnel_apply: a tunnel skipped for a slot the same apply frees gets it on the next apply" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]},"ovpnc1":{"clients":["192.168.1.7"]}}'
    export TUN_DIR_MARK_MASK=0x00030000
    use_stateful_iptables
    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 wgc2\n2 ovpnc1'

    # 192.168.1.5 moves from wgc1 to ovpnc2.
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":[]},"wgc2":{"clients":["192.168.1.6"]},"ovpnc1":{"clients":["192.168.1.7"]},"ovpnc2":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    assert_output --partial "Too many tunnels (max 3); skipping 'ovpnc2'"
    [ ! -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output $'1 wgc2\n2 ovpnc1'

    run tunnel_apply
    assert_success
    refute_output --partial "Too many tunnels"
    [ -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output $'1 wgc2\n2 ovpnc1\n0 ovpnc2'
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.5 -m mark --mark 0x0/0x30000 -j MARK --set-xmark 0x10000/0x30000'
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0x30000 lookup 2000'
}

# ============================================================================
# What tunnel_apply reports as not carried (TUNNEL_UNCARRIED)
# ============================================================================

@test "tunnel_apply: every run starts its report afresh, the no-tunnels branch included" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    TUNNEL_UNCARRIED=(192.168.1.99)
    tunnel_apply
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0

    TUNNEL_UNCARRIED=(192.168.1.99)
    TUN_DIR_TUNNELS_JSON='{}'
    tunnel_apply
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0
}

# KeeneticOS binds an established forwarded flow to a fast path that never
# returns to mangle. Without the opt-out rule only a flow's first packets are
# marked, and the rest leave through the WAN: the client is not carried.
@test "tunnel_apply: reports a client whose fast-path opt-out did not go in" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]}}'
    use_stateful_iptables
    platform_tunnel_offload_target() { printf 'PPE\n'; }
    iptables() {
        [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.5 "*"-j PPE" ]] && return 4
        command iptables "$@"
    }
    tunnel_apply
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.5"
}

# The up-to-date path re-ensures the routes, the ip rules and the jumps. A slot
# whose route does not go in routes nowhere, and a jump that does not go back in
# leaves an interface with no Tunnel Director at all.
@test "tunnel_apply: the up-to-date path reports the clients of a slot whose route does not go in" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    use_stateful_iptables
    tunnel_apply
    [ -f "$TUN_DIR_HASH" ]
    platform_tunnel_route_ensure() { [[ $1 != wgc2 ]]; }

    tunnel_apply
    grep -q "Rules are applied and up-to-date" "$LOG_FILE"
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.6"
}

@test "tunnel_apply: the up-to-date path reports every client when a missing jump does not go back in" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    use_stateful_iptables
    tunnel_apply
    [ -f "$TUN_DIR_HASH" ]
    iptables -t mangle -D PREROUTING -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR
    iptables() {
        [[ $* == *" -I PREROUTING "* ]] && return 4
        command iptables "$@"
    }

    tunnel_apply
    grep -q "Rules are applied and up-to-date" "$LOG_FILE"
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.5 192.168.1.6"
}

# M2: TUN_DIR_TABLES was written in place, emptied before the new lines went in.
# An apply killed in that instant - or a full /tmp failing the write - left an
# empty or partial record after the hash was already gone, and the next rebuild
# handed out live slots as free ones. What the file holds while a write runs is
# what such a kill leaves.
@test "tunnel_apply: TUN_DIR_TABLES holds a whole record while it is written" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"ovpnc2":{"clients":["192.168.1.6"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc2'

    awk() {
        if [[ ${1:-} == '!seen[$0]++' ]]; then
            cat "$TUN_DIR_TABLES" >> "$BATS_TEST_TMPDIR/during_write"
            printf -- '--\n' >> "$BATS_TEST_TMPDIR/during_write"
        fi
        command awk "$@"
    }
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]},"ovpnc2":{"clients":[]},"wgc2":{"clients":["192.168.1.7"]}}'
    run tunnel_apply
    assert_success
    run cat "$BATS_TEST_TMPDIR/during_write"
    assert_output $'0 wgc1\n1 ovpnc2\n--\n0 wgc1\n1 ovpnc2\n2 wgc2\n--'
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n2 wgc2'
}

# ============================================================================
# The full apply keeps on Xray what Tunnel Director did not take (C1)
# ============================================================================

# full_apply - vpn-director.sh apply: Xray adds, Tunnel Director applies, and the
# prune lets go of the clients that left Xray, except those Tunnel Director
# reported it does not carry.
full_apply() {
    tproxy_apply
    tunnel_apply
    tproxy_prune ${TUNNEL_UNCARRIED[@]+"${TUNNEL_UNCARRIED[@]}"}
}

# load_full_apply - both modules on the stateful mocks: 192.168.1.100,
# 192.168.1.101 and 100.64.0.8 on Xray, 192.168.1.5 on wgc1, applied once.
load_full_apply() {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export XRAY_TPROXY_PORT=12345 XRAY_ROUTE_TABLE=100 XRAY_RULE_PREF=200
    export XRAY_FWMARK=0x100 XRAY_FWMARK_MASK=0x100 XRAY_CHAIN=XRAY_TPROXY
    export XRAY_CLIENTS_IPSET=XRAY_CLIENTS XRAY_BYPASS_IPSET=TPROXY_BYPASS
    export XRAY_SERVERS=1.2.3.4 XRAY_EXCLUDE_IPS= XRAY_EXCLUDE_SETS=
    export XRAY_CLIENTS='192.168.1.100 192.168.1.101 100.64.0.8'
    source "$LIB_DIR/tproxy.sh" --source-only
    use_stateful_iptables
    use_stateful_ipset
    full_apply > /dev/null 2>&1
    ipset test XRAY_CLIENTS 192.168.1.100 2>/dev/null
}

# move_100_to_wgc1 - the move under test, one change of the config:
# 192.168.1.100 leaves Xray for wgc1.
move_100_to_wgc1() {
    XRAY_CLIENTS='192.168.1.101 100.64.0.8'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5","192.168.1.100"]}}'
}

@test "full apply: a client moved from Xray to a tunnel is let go once TUN_DIR marks it" {
    load_full_apply
    move_100_to_wgc1

    run full_apply
    assert_success
    refute_output --partial "Kept in XRAY_CLIENTS"
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.100 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_failure
    run ipset test XRAY_CLIENTS 192.168.1.101
    assert_success
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
}

# (A) A busy xtables lock refuses "iptables -N TUN_DIR_NEW": swap_fw_chain leaves
# the live chain, which never marked the client, and tunnel_apply returns 0. The
# prune let the client go all the same, out through the WAN until the next
# complete apply. That apply lets it go.
@test "full apply: a client moved to a tunnel stays proxied when the rebuilt chain cannot be made" {
    load_full_apply
    move_100_to_wgc1
    iptables() {
        [[ $* == "-t mangle -N TUN_DIR_NEW" ]] && return 4
        command iptables "$@"
    }

    run full_apply
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run iptables -t mangle -S TUN_DIR
    refute_output --partial '192.168.1.100'
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success

    unset -f iptables
    run full_apply
    assert_success
    refute_output --partial "Kept in XRAY_CLIENTS"
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_failure
}

# (B) One refused rule, the moved client's MARK.
@test "full apply: a client moved to a tunnel stays proxied when its MARK rule is refused" {
    load_full_apply
    move_100_to_wgc1
    iptables() {
        [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.100 "*"-j MARK"* ]] && return 4
        command iptables "$@"
    }

    run full_apply
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run iptables -t mangle -S TUN_DIR
    refute_output --partial '-s 192.168.1.100 -m mark --mark 0x0/0xff0000 -j MARK'
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success
}

# (C) The new PREROUTING jump is refused: br0 stays on the old chain. Every
# client of the layout is reported, and only the one Xray still holds is kept:
# 192.168.1.5 was never proxied and is not now.
@test "full apply: a client moved to a tunnel stays proxied when the new PREROUTING jump is refused" {
    load_full_apply
    move_100_to_wgc1
    iptables() {
        [[ $* == *"-I PREROUTING "*"-j TUN_DIR_NEW" ]] && return 4
        command iptables "$@"
    }

    run full_apply
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run iptables -t mangle -S PREROUTING
    assert_line '-A PREROUTING -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR'
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success
    run ipset test XRAY_CLIENTS 192.168.1.5
    assert_failure
}

# (D) The fixture's rt_tables has no wgc9: the tunnel is skipped.
@test "full apply: a client moved to a tunnel the platform does not list stays proxied" {
    load_full_apply
    XRAY_CLIENTS='192.168.1.101 100.64.0.8'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]},"wgc9":{"clients":["192.168.1.100"]}}'

    run full_apply
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success
}

# (E) Tunnel Director skips an address outside RFC1918, and records the hash:
# the skip is a state of the configuration. The next apply takes the up-to-date
# path, which marks no such client either.
@test "full apply: an address outside RFC1918 moved to a tunnel stays proxied, on the next apply too" {
    load_full_apply
    XRAY_CLIENTS='192.168.1.100 192.168.1.101'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5","100.64.0.8"]}}'

    run full_apply
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 100.64.0.8 - they stay proxied"
    run ipset test XRAY_CLIENTS 100.64.0.8
    assert_success

    run full_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run ipset test XRAY_CLIENTS 100.64.0.8
    assert_success
}

# (F) The new slot's ip rule is refused: the client is marked, and the mark
# goes nowhere but main. The rule goes back in on the up-to-date path, and the
# prune after it lets the client go.
@test "full apply: a client moved to a new tunnel stays proxied while the slot's ip rule is refused" {
    load_full_apply
    XRAY_CLIENTS='192.168.1.101 100.64.0.8'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.100"]}}'
    ip() {
        [[ $* == "rule add pref 16385 "* ]] && return 2
        command ip "$@"
    }

    run full_apply
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.100 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x20000/0xff0000'
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success

    unset -f ip
    run full_apply
    assert_success
    assert_output --partial "re-installed the ip rule at pref 16385"
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_failure
}

# A client that left Xray for direct - deleted, or paused, which config.sh
# subtracts the same way - is let go by the same prune that keeps the one
# Tunnel Director did not take.
@test "full apply: a client deleted from Xray is let go while one Tunnel Director did not take stays" {
    load_full_apply
    XRAY_CLIENTS='100.64.0.8'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5","192.168.1.100"]}}'
    iptables() {
        [[ $* == "-t mangle -N TUN_DIR_NEW" ]] && return 4
        command iptables "$@"
    }

    run full_apply
    assert_success
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success
    run ipset test XRAY_CLIENTS 192.168.1.101
    assert_failure
}

# While the chains are gone, a client on Xray and on a tunnel goes through the
# tunnel, as a Tunnel Director client: Tunnel Director's guards take preferences
# ahead of Xray's, and the kernel tries the rules in the order of their
# preferences (the mock lists them in the order they went in).
@test "full apply: a client on Xray and on a tunnel meets the tunnel's guard first" {
    load_full_apply
    XRAY_CLIENTS='192.168.1.100 192.168.1.101 100.64.0.8 192.168.1.5'

    run full_apply
    assert_success
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line $'16897:\tfrom 192.168.1.5 iif br0 prohibit'
}

# ============================================================================
# main is no tunnel: its clients are never reported, nor kept on Xray
# ============================================================================

# main's slot sends a mark to the main table, which an unmarked packet reaches as
# well: a client of main that Tunnel Director does not mark or route still goes
# direct, which is what main means. Kept on Xray, it would be proxied instead.

@test "tunnel_clients: prints the clients of every tunnel, main's left out" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5","192.168.1.0/28"]},"main":{"clients":["192.168.1.6"]},"ovpnc1":{"clients":["10.0.0.7"]}}'
    run tunnel_clients
    assert_success
    assert_output $'192.168.1.5\n192.168.1.0/28\n10.0.0.7'
}

@test "tunnel_apply: a swap that did not finish reports no client of main" {
    load_tunnel_module_with '{"main":{"clients":["192.168.1.6"]},"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    iptables() {
        [[ $* == *"-I PREROUTING "*"-j TUN_DIR_NEW" ]] && return 4
        command iptables "$@"
    }
    tunnel_apply
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.5"
}

@test "tunnel_apply: a client of main whose offload opt-out or MARK is refused is not reported" {
    load_tunnel_module_with '{"main":{"clients":["192.168.1.6","192.168.1.7"]},"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    platform_tunnel_offload_target() { printf 'PPE\n'; }
    iptables() {
        [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.6 "*"-j PPE" ]] && return 4
        [[ $* == *"-A TUN_DIR_NEW -s 192.168.1.7 "*"-j MARK"* ]] && return 4
        command iptables "$@"
    }
    tunnel_apply
    grep -q "Client '192.168.1.7' is not marked for tunnel 'main'" "$LOG_FILE"
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0
}

# main takes slot 0, pref 16384, in JSON order.
@test "tunnel_apply: a client of main is not reported while its slot's ip rule is refused" {
    load_tunnel_module_with '{"main":{"clients":["192.168.1.6"]},"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    ip() {
        [[ $* == "rule add pref 16384 "* ]] && return 2
        command ip "$@"
    }
    tunnel_apply
    grep -q "Failed to add ip rule: pref=16384" "$LOG_FILE"
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0

    tunnel_apply
    grep -q "Rules are applied and up-to-date" "$LOG_FILE"
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0
}

# A one-bit mark field holds one slot: wgc1 takes it, main and wgc2 get none.
@test "tunnel_apply: a client of main that gets no slot is not reported" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"main":{"clients":["192.168.1.6"]},"wgc2":{"clients":["192.168.1.7"]}}'
    export TUN_DIR_MARK_MASK=0x00010000
    use_stateful_iptables
    tunnel_apply
    grep -q "Too many tunnels (max 1); skipping 'main'" "$LOG_FILE"
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.7"
}

# The rebuild skips an address outside RFC1918 on main as on any tunnel, and it
# goes direct: main's route. It left Xray for direct, and the prune lets it go.
@test "full apply: an address outside RFC1918 moved from Xray to main is let go" {
    load_full_apply
    XRAY_CLIENTS='192.168.1.100 192.168.1.101'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]},"main":{"clients":["100.64.0.8"]}}'

    full_apply > "$BATS_TEST_TMPDIR/out" 2>&1
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0
    run cat "$BATS_TEST_TMPDIR/out"
    assert_output --partial "Client '100.64.0.8' is not RFC1918; skipping"
    refute_output --partial "Kept in"
    run ipset test XRAY_CLIENTS 100.64.0.8
    assert_failure
}

# The same move reaching a full apply through the up-to-date path: Tunnel Director
# alone ("apply tunnel") recorded the layout first, and Xray still has the
# address. That path reports the configured clients outside RFC1918 of a tunnel:
# main is none.
@test "full apply: an address outside RFC1918 moved from Xray to main is let go by an up-to-date apply" {
    load_full_apply
    XRAY_CLIENTS='192.168.1.100 192.168.1.101'
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]},"main":{"clients":["100.64.0.8"]}}'
    tunnel_apply > /dev/null 2>&1
    ipset test XRAY_CLIENTS 100.64.0.8 2>/dev/null

    full_apply > "$BATS_TEST_TMPDIR/out" 2>&1
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0
    run cat "$BATS_TEST_TMPDIR/out"
    assert_output --partial "Rules are applied and up-to-date"
    refute_output --partial "Kept in"
    run ipset test XRAY_CLIENTS 100.64.0.8
    assert_failure
}

# ============================================================================
# Merlin: an OpenVPN client out of VPN Director mode
# ============================================================================

# In "No" and "Yes (all)" the firmware routes the whole router through the
# client's table (a "from all" rule at 10000+N). These run the real Merlin
# implementation: its platform_tunnels leaves such a client out, its route
# ensure installs no default for it, and in "No" its route ensure and release
# take out a default an earlier apply left there.

# ovpn_mode <client> <rgw> - from here on, nvram answers the redirect mode of
# that OpenVPN client as given ("" for unset) and defers to the mock for every
# other key. A function, so the subshells of `run` see it as well.
ovpn_mode() {
    OVPN_MODE_KEY="get vpn_client$1_rgw"
    OVPN_MODE_VALUE="$2"
    nvram() {
        if [[ $* == "$OVPN_MODE_KEY" ]]; then
            printf '%s\n' "$OVPN_MODE_VALUE"
            return 0
        fi
        command nvram "$@"
    }
}

# tun11_addressed - tun11 carries 10.8.0.2/24, so a route ensure that is not
# refused installs "default via 10.8.0.1 dev tun11 table 2000".
tun11_addressed() {
    export BATS_IP_ADDRS_FILE="$BATS_TEST_TMPDIR/addrs"
    printf '%s\n' "br0 192.168.1.1/24" "tun11 10.8.0.2/24" > "$BATS_IP_ADDRS_FILE"
}

# The mode is switched after the apply that recorded the tunnel; the config
# stays, so the next apply takes the up-to-date branch, which ensures the
# route of every tunnel on record.
@test "tunnel_apply: the up-to-date path installs no default for a client switched out of VPN Director mode" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.5"]}}'
    tun11_addressed
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    grep -qx 'ip route replace default via 10.8.0.1 dev tun11 table 2000' /tmp/bats_ip_calls.log
    [[ -f "$TUN_DIR_HASH" ]]

    ovpn_mode 1 0
    fw_chain_exists() { return 0; }
    marks_in_place
    : > /tmp/bats_ip_calls.log
    : > "$LOG_FILE"
    # Not through `run`: TUNNEL_UNCARRIED has to outlive the call.
    tunnel_apply

    grep -q "Rules are applied and up-to-date" "$LOG_FILE"
    grep -qF "Tunnel 'ovpnc1': route not installed: OpenVPN client 1 is not in VPN Director mode (\"Redirect Internet traffic through tunnel\" is \"No\"); its clients are refused" "$LOG_FILE"
    refute grep -q 'ip route replace' /tmp/bats_ip_calls.log
    grep -qx 'ip route del default dev tun11 table ovpnc1' /tmp/bats_ip_calls.log
    run tunnel_uncarried
    assert_output "192.168.1.5"
}

@test "tunnel_apply: the up-to-date path leaves the firmware's default of a client in Yes (all) mode" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.5"]}}'
    tun11_addressed
    run tunnel_apply
    assert_success

    ovpn_mode 1 1
    fw_chain_exists() { return 0; }
    marks_in_place
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    assert_output --partial "Tunnel 'ovpnc1': route not installed: OpenVPN client 1 is not in VPN Director mode (\"Redirect Internet traffic through tunnel\" is \"Yes (all)\"); its clients are refused"
    refute grep -qE 'ip route (replace|del)' /tmp/bats_ip_calls.log
}

@test "tunnel_stop: takes out the default of a recorded client switched out of VPN Director mode" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success

    ovpn_mode 1 0
    : > /tmp/bats_ip_calls.log
    run tunnel_stop
    assert_success
    grep -qx 'ip route del default dev tun11 table ovpnc1' /tmp/bats_ip_calls.log
    [[ ! -f "$TUN_DIR_TABLES" ]]
}

@test "tunnel_apply: an OpenVPN client out of VPN Director mode keeps a slot that refuses its clients, and says why" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.5"]}}'
    ovpn_mode 1 0
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'ovpnc1' is not on the platform's list: OpenVPN client 1 is not in VPN Director mode (\"Redirect Internet traffic through tunnel\" is \"No\"); its clients are refused"
    refute_output --partial "not a tunnel this platform knows"
    assert_output --partial "not recorded as up-to-date"
    refute grep -q 'ip route replace' /tmp/bats_ip_calls.log
    grep -qx 'ip rule add pref 16639 fwmark 0x10000/0xff0000 prohibit' /tmp/bats_ip_calls.log
    grep -qx 'ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000' /tmp/bats_ip_calls.log
    [[ ! -f "$TUN_DIR_HASH" ]]
}

# DELETE /api/clients and a move leave the tunnel key with no clients, and
# config.sh empties a tunnel whose clients are all paused: listed or not, such
# a tunnel gets no slot, so there is nothing for a later apply to retry.
@test "tunnel_apply: records the hash when a tunnel out of VPN Director mode has no clients" {
    load_tunnel_module_with '{"ovpnc1":{"clients":[]},"wgc1":{"clients":["192.168.1.5"]}}'
    ovpn_mode 1 0
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'ovpnc1' is skipped: OpenVPN client 1 is not in VPN Director mode"
    refute_output --partial "not recorded as up-to-date"
    [[ -f "$TUN_DIR_HASH" ]]

    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
}

@test "tunnel_apply: records the hash when a tunnel unknown to the platform has no clients" {
    load_tunnel_module_with '{"wgc9":{"clients":[]},"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'wgc9' is not a tunnel this platform knows; skipping"
    [[ -f "$TUN_DIR_HASH" ]]
}

# `restart` and `restart tunnel` rebuild with the config unchanged
# (TUN_DIR_FORCE_REBUILD=1). The client switched out of VPN Director mode
# keeps its slot - its clients are refused, not skipped - and in "No" mode the
# default in its table goes.
@test "tunnel_apply: a rebuild keeps the slot of a client switched out of VPN Director mode, and its default goes" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output "0 ovpnc1"

    ovpn_mode 1 0
    export TUN_DIR_FORCE_REBUILD=1
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'ovpnc1' is not on the platform's list: OpenVPN client 1 is not in VPN Director mode"
    refute grep -qx 'ip rule del pref 16384 fwmark 0x10000/0xff0000 lookup 2000' /tmp/bats_ip_calls.log
    grep -qx 'ip route del default dev tun11 table ovpnc1' /tmp/bats_ip_calls.log
    run cat "$TUN_DIR_TABLES"
    assert_output "0 ovpnc1"
}

# The watch drops Xray membership on failover_ready. A failover tunnel the
# platform leaves out has no route, so no marker goes out and the Xray clients
# stay proxied. tun11 has an address: listed, the tunnel would be carried.
@test "tunnel_apply: no failover_ready for a failover tunnel out of VPN Director mode" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc1 XRAY_FAILOVER_CLIENTS=192.168.1.8
    tun11_addressed
    ovpn_mode 1 0
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'ovpnc1' is not on the platform's list: OpenVPN client 1 is not in VPN Director mode"
    run cat "$TUN_DIR_TABLES"
    assert_output "0 ovpnc1"
    [[ ! -e "$TUN_DIR_FAILOVER_READY" ]]
}

# The same case on the up-to-date branch: the mode is switched after the apply
# that recorded the failover tunnel and wrote failover_ready.
@test "tunnel_apply: the up-to-date path withholds failover_ready for a failover tunnel switched out of VPN Director mode" {
    load_tunnel_module_with '{"ovpnc1":{"clients":["192.168.1.8"]}}'
    export XRAY_FAILOVER_TUNNEL=ovpnc1 XRAY_FAILOVER_CLIENTS=192.168.1.8
    tun11_addressed
    run tunnel_apply
    assert_success
    [[ -f "$TUN_DIR_HASH" ]]
    [[ -f "$TUN_DIR_FAILOVER_READY" ]]

    ovpn_mode 1 0
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    assert_output --partial "Failover tunnel 'ovpnc1' is not carrying traffic; Xray membership stays"
    [[ ! -e "$TUN_DIR_FAILOVER_READY" ]]
}

# ============================================================================
# Interface tunnels (tunnel_director.interfaces)
# ============================================================================

# load_awg1 <tunnels JSON> - Tunnel Director with tunnel_director.interfaces =
# awg1, UP with MTU 1280, on the stateful iptables mock.
load_awg1() {
    load_tunnel_module_with "$1"
    export TUN_DIR_INTERFACES=awg1
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    use_stateful_iptables
}

@test "tunnel_apply: routes an interface tunnel through table 2000+idx, with its NAT and MSS" {
    load_awg1 '{"wgc1":{"clients":["192.168.1.5"]},"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16385:\tfrom all fwmark 0x20000/0xff0000 lookup 2001'
    run ip route show table 2001
    assert_output "default dev awg1"
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.30 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x20000/0xff0000'
    run cat "$IFTUNNEL_STATE_FILE"
    assert_output "awg1 2001"
    [ -f "$TUN_DIR_HASH" ]
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
}

@test "tunnel_apply: the hash covers tunnel_director.interfaces, and an empty list leaves it as it was" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    assert_equal "$(cat "$TUN_DIR_HASH")" "$(printf '%s\n%s\n%s' "$TUN_DIR_TUNNELS_JSON" 'direct_mark: 0x200' 'format: 3' | compute_hash)"

    export TUN_DIR_INTERFACES=awg1
    run tunnel_apply
    assert_success
    assert_output --partial "Configuration changed; rebuilding in place"
}

@test "tunnel_apply: the up-to-date path puts back the route an interface's re-creation took" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    ip route flush table 2000
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run ip route show table 2000
    assert_output "default dev awg1"
}

# Review Focus 3: Merlin's firewall start empties every mangle chain - the MSS
# clamps with the marks - and firewall-start applies again.
@test "tunnel_apply: after Merlin emptied mangle, the rebuild puts the MSS clamps back" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    iptables -t mangle -F
    run tunnel_apply
    assert_success
    run iptables -t mangle -S FORWARD
    assert_line '-A FORWARD -o awg1 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu'
    assert_line '-A FORWARD -i awg1 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240'
}

# Review Focus 3: a rebuild of nat by the firmware (a WAN coming up, a port
# forward changed) takes MASQUERADE; nat-start applies, and the up-to-date path
# puts it back.
@test "tunnel_apply: after the firmware rebuilt nat, the up-to-date path puts MASQUERADE back" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    iptables -t nat -F
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o awg1 -j MASQUERADE'
}

@test "tunnel_apply: an interface tunnel that is down gets no route, keeps its NAT and reports its clients" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    ip_links "awg1 <POINTOPOINT,NOARP> 1280"
    tunnel_apply
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.30"
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o awg1 -j MASQUERADE'
}

# A rebuild whose swap did not finish releases no slot; the next apply - a
# rebuild too, as this one records no hash - releases them. Only the last
# apply's record tells that release an id the list no longer names was an
# interface tunnel, so the record waits for it: rewritten here, it lost awg1,
# and awg1's lookup rule, route and MASQUERADE outlived the release.
@test "tunnel_apply: a rebuild whose swap did not finish keeps the record of an interface that left the list" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success

    eval "real_$(declare -f swap_fw_chain)"
    swap_fw_chain() { return 3; }
    TUN_DIR_INTERFACES=""
    run tunnel_apply
    assert_success
    run cat "$IFTUNNEL_STATE_FILE"
    assert_output "awg1 2000"

    swap_fw_chain() { real_swap_fw_chain "$@"; }
    run tunnel_apply
    assert_success
    run ip rule show
    refute_line --partial 'lookup 2000'
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    refute_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    [ ! -e "$IFTUNNEL_STATE_FILE" ]
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
}

@test "tunnel_stop: releases an interface tunnel - route, NAT, MSS - and its record" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run tunnel_stop
    assert_success
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    refute_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    [ ! -e "$IFTUNNEL_STATE_FILE" ]
}

@test "tunnel_status: lists the interface tunnels" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run tunnel_status
    assert_success
    assert_output --partial "Interface tunnels"
    assert_output --partial "awg1: table 2000, route default dev awg1, NAT yes, MSS out yes, MSS in yes"
}

# ============================================================================
# The kill switch: a mark whose table has no route is refused, never sent to main
# ============================================================================

@test "tunnel_apply: every slot but main's gets a block rule right after the lookup range" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"main":{"clients":["192.168.1.6"]},"ovpnc2":{"clients":["192.168.1.7"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    assert_line $'16641:\tfrom all fwmark 0x30000/0xff0000 prohibit'
    refute_line --partial '16640:'
}

@test "tunnel_status: lists the block rules beside the lookup rules" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    run tunnel_status
    assert_success
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

@test "tunnel_apply: a new slot's block rule goes in before its lookup rule" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    # The direct rule is in already, so the log starts with the slot's rules.
    guard_direct_ensure
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    run tunnel_apply
    assert_success
    run cat "$BATS_TEST_TMPDIR/order.log"
    assert_line --index 0 'ip rule del pref 16639'
    assert_line --index 1 'ip rule add pref 16639 fwmark 0x10000/0xff0000 prohibit'
    assert_line --index 2 'ip rule del pref 16384'
    assert_line --index 3 'ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000'
}

# The upgrade: a router an earlier version applied has its hash, its chain and
# its lookup rules, and no block rule. Its first apply takes the up-to-date path.
@test "tunnel_apply: the up-to-date path puts a missing block rule back, without a rebuild" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    ip rule del pref 16639 fwmark 0x10000/0xff0000 prohibit
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run ip rule show
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

# refuse_block_rules - for the rest of the test, the kernel refuses every block
# rule: "ip rule add ... fwmark ... prohibit" fails, every other ip call - a
# guard's prohibit among them - goes to the mock.
refuse_block_rules() {
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" fwmark "*" prohibit "* ]]; then
            return 2
        fi
        command ip "$@"
    }
}

# A slot whose block rule the kernel refused has no kill switch: a route that
# goes would send its marks to main. It carries nothing until an apply puts the
# rule in - a client that came from Xray stays proxied, a failover stays on Xray.
@test "tunnel_apply: a slot whose block rule did not go in carries nothing, and its failover is not ready" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    refuse_block_rules
    : > "$LOG_FILE"
    # Not through `run`: TUNNEL_UNCARRIED has to outlive the call.
    tunnel_apply
    grep -qF "Tunnel 'wgc1': the block rule did not go in (pref=16639 fwmark=0x10000)" "$LOG_FILE"
    run tunnel_uncarried
    assert_output "192.168.1.5"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

@test "tunnel_apply: the up-to-date path counts a slot whose block rule does not go back in as carrying nothing" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]

    ip rule del pref 16639 fwmark 0x10000/0xff0000 prohibit
    refuse_block_rules
    fw_chain_exists() { return 0; }
    marks_in_place
    : > "$LOG_FILE"
    tunnel_apply
    grep -q "Rules are applied and up-to-date" "$LOG_FILE"
    grep -qF "Tunnel 'wgc1': the block rule did not go in (pref=16639 fwmark=0x10000)" "$LOG_FILE"
    run tunnel_uncarried
    assert_output "192.168.1.5"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

@test "tunnel_apply: a slot the layout dropped loses its block rule after the swap" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    TUN_DIR_TUNNELS_JSON='{"ovpnc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    refute_line --partial '16639:'
    assert_line $'16640:\tfrom all fwmark 0x20000/0xff0000 prohibit'
}

@test "tunnel_stop: clears the block range with the lookup range" {
    load_tunnel_module
    : > /tmp/bats_ip_calls.log
    run tunnel_stop
    assert_success
    grep -qx 'ip rule del pref 16384' /tmp/bats_ip_calls.log
    grep -qx 'ip rule del pref 16639' /tmp/bats_ip_calls.log
    grep -qx 'ip rule del pref 16893' /tmp/bats_ip_calls.log
    refute grep -qx 'ip rule del pref 16894' /tmp/bats_ip_calls.log
}

# pref_base is no part of the hash: raised past the old block range with the
# tunnels as they were, the up-to-date path puts each slot's rules at the new
# preferences. What the old layout left goes - ahead of the slot's new lookup
# rule, a stale block rule would refuse its marks once the slot goes to another
# tunnel, and a stale lookup rule would route them into the old tunnel's table.
@test "tunnel_apply: the rules a former pref_base left go, on the up-to-date path" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run ip rule show
    refute_line --partial '16384:'
    refute_line --partial '16639:'
    assert_line $'20000:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'20255:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

@test "tunnel_apply: the rules a former pref_base left go, on a rebuild" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    refute_line --partial '16384:'
    refute_line --partial '16639:'
    assert_line $'20000:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'20255:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

# Make before break: what the former layout left goes only once the slot's own
# lookup and block rules are in place. Until then the old rules are all that
# route the slot's marks and refuse them when its route goes.
@test "tunnel_apply: the rules a former pref_base left stay while the slot's new block rule is refused" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    refuse_block_rules
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    assert_line $'20000:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
}

@test "tunnel_apply: the rules a former pref_base left stay while the slot's new lookup rule is refused" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" lookup "* ]]; then
            return 2
        fi
        command ip "$@"
    }
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

@test "tunnel_apply: a rebuild keeps the rules a former pref_base left while the slot's new block rule is refused" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]}}'
    refuse_block_rules
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

# A pref_base moved by one puts slot 0's new rules on slot 1's old preferences.
# Making way for them must not take slot 1's rules, which still route and refuse
# its marks: slot 0's go in beside them, and slot 1's old ones go only once its
# own new rules are in place - here never, its new rules refused.
@test "tunnel_apply: a new preference shared with another slot's old rule leaves that rule" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=16385
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && ( ${4:-} == 16386 || ${4:-} == 16641 ) ]]; then
            return 2
        fi
        command ip "$@"
    }
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16385:\tfrom all fwmark 0x20000/0xff0000 lookup 2001'
    assert_line $'16640:\tfrom all fwmark 0x20000/0xff0000 prohibit'
    assert_line $'16385:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16640:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

# With nothing refused the same move ends with every slot on its new
# preferences and nothing of the old layout left: the direct rule and the
# guards move with pref_base too, from 16894 and 16895 to 16895 and 16896.
@test "tunnel_apply: a pref_base moved by one ends with each slot on its new preferences alone" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=16385
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16385:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16640:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    assert_line $'16386:\tfrom all fwmark 0x20000/0xff0000 lookup 2001'
    assert_line $'16641:\tfrom all fwmark 0x20000/0xff0000 prohibit'
    assert_equal "$(grep -c 'fwmark 0x[0-9a-f]*/0xff0000 ' <<< "$output")" 4
    refute_line --partial '16894:'
    assert_equal "$(grep -c '^16895:' <<< "$output")" 1
    assert_line $'16895:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_equal "$(grep -c 'iif br0' <<< "$output")" 4
    run guard_list tunnel
    assert_output $'16896:\tfrom 192.168.1.5 iif br0 lookup 2000\n16896:\tfrom 192.168.1.5 iif br0 prohibit\n16896:\tfrom 192.168.1.6 iif br0 lookup 2001\n16896:\tfrom 192.168.1.6 iif br0 prohibit'
}

# The rebuild's new slot makes way the same way: ovpnc1 takes the slot wgc1
# left, and its new lookup preference is wgc2's old one.
@test "tunnel_apply: a rebuild's new slot leaves another slot's old rule on its preference" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    TUN_DIR_TUNNELS_JSON='{"wgc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=16385
    TUN_DIR_TUNNELS_JSON='{"ovpnc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && ( ${4:-} == 16386 || ${4:-} == 16641 ) ]]; then
            return 2
        fi
        command ip "$@"
    }
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16385:\tfrom all fwmark 0x20000/0xff0000 lookup 2001'
    assert_line $'16640:\tfrom all fwmark 0x20000/0xff0000 prohibit'
    assert_line $'16385:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
}

# A slot released after a change of pref_base loses the rules of the old layout
# too: nothing would take them away before the slot goes to another tunnel.
@test "tunnel_apply: a slot released after a change of pref_base loses the rules of the old layout" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    TUN_DIR_TUNNELS_JSON='{"wgc2":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    refute_line --partial 'fwmark 0x10000/0xff0000'
    assert_line $'20001:\tfrom all fwmark 0x20000/0xff0000 lookup 2001'
}

@test "tunnel_stop: clears the rules a former pref_base left" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    export TUN_DIR_PREF_BASE=20000
    run tunnel_stop
    assert_success
    run ip rule show
    refute_line --partial 'fwmark 0x10000/0xff0000'
}

# tunnel_apply refuses a layout whose block rules would reach main's rule, but
# stop runs with whatever pref_base the config holds: "ip rule del pref 32766"
# would take the router's main routing with it, and 32767 its default.
@test "tunnel_stop: never deletes main's rules, whatever pref_base" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export TUN_DIR_PREF_BASE=32300
    : > /tmp/bats_ip_calls.log
    run tunnel_stop
    assert_success
    grep -qx 'ip rule del pref 32765' /tmp/bats_ip_calls.log
    refute grep -qx 'ip rule del pref 32766' /tmp/bats_ip_calls.log
    refute grep -qx 'ip rule del pref 32767' /tmp/bats_ip_calls.log
}

@test "tunnel_apply: refuses a layout whose block rules would reach main, before touching a rule" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export TUN_DIR_PREF_BASE=32300
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_failure
    assert_output --partial "the block rules would reach main's rule (32766)"
    refute grep -q 'ip rule' /tmp/bats_ip_calls.log
}

# refuses_tunnel_name <tunnels JSON> <the name, JSON-encoded> - tunnel_apply
# refuses the configuration before it touches a rule: rc 1, the ERROR naming
# the key, no ip rule, no chain, no flush.
refuses_tunnel_name() {
    load_tunnel_module_with "$1"
    use_stateful_iptables
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_failure
    assert_output --partial "Tunnel Director: a tunnel name must not be empty or hold whitespace or a control character: $2; rules not applied"
    refute grep -q 'ip rule' /tmp/bats_ip_calls.log
    run iptables -t mangle -S
    refute_output --partial 'TUN_DIR'
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
}

# The slot lines and TUN_DIR_TABLES are whitespace-separated: "wgc1 " came back
# as wgc1, whose clients the chain builder found none of, and the clients of
# "wgc1 " got no MARK - out through the WAN, under a WARN that said refused.
@test "tunnel_apply: refuses a tunnel name with a trailing space, before touching a rule" {
    refuses_tunnel_name '{"wgc1 ":{"clients":["192.168.1.30"]}}' '"wgc1 "'
}

@test "tunnel_apply: refuses a tunnel name holding a newline, before touching a rule" {
    refuses_tunnel_name '{"wg\nc1":{"clients":["192.168.1.30"]}}' '"wg\nc1"'
}

# An empty name was skipped without a word, and its clients went unmarked.
@test "tunnel_apply: refuses an empty tunnel name, before touching a rule" {
    refuses_tunnel_name '{"":{"clients":["192.168.1.30"]}}' '""'
}

@test "tunnel_apply: a route that does not go in says its clients are refused" {
    load_tunnel_module
    platform_tunnel_route_ensure() { return 1; }
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'wgc1': route not installed (interface down or not mapped?); its clients are refused until it is"
}

# tunnel_director.interfaces rejects wgc1 listed there by mistake, but wgc1 stays
# the firmware's tunnel: a route of it that did not go in is no refusal of the list.
@test "_tunnel_route_warn: a firmware tunnel the interface list names by mistake gets the plain warning" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export TUN_DIR_INTERFACES=wgc1
    _tunnel_init
    run _tunnel_route_warn wgc1
    assert_success
    assert_output --partial "Tunnel 'wgc1': route not installed (interface down or not mapped?); its clients are refused until it is"
}

# iproute2 4.4 ends each rule with a space, as it does a lookup rule.
@test "_tunnel_block_ensure: recognises its rule as iproute2 4.4 prints it" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    _tunnel_init
    ip() {
        if [[ $1 == rule && $2 == show ]]; then
            printf '0:\tfrom all lookup local \n16639:\tfrom all fwmark 0x10000/0xff0000 prohibit \n'
            return 0
        fi
        echo "ip $*" >> "$BATS_TEST_TMPDIR/ip_writes.log"
    }
    run _tunnel_block_ensure 0 wgc1
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/ip_writes.log" ]
}

# ============================================================================
# A tunnel the platform does not know: its clients are refused
# ============================================================================

@test "tunnel_apply: a tunnel no platform knows keeps a slot, its marks and the block rule only" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"foo1":{"clients":["192.168.1.6"]}}'
    use_stateful_iptables
    # common.sh points LOG_FILE at /tmp/vpn-director.log, which every run
    # appends to; the warning has to be looked for in this test's own lines.
    LOG_FILE="$BATS_TEST_TMPDIR/vpn-director.log"
    tunnel_apply
    grep -qF "Tunnel 'foo1' is not a tunnel this platform knows; its clients are refused" "$LOG_FILE"
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 foo1'
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.6 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x20000/0xff0000'
    run ip rule show
    assert_line $'16640:\tfrom all fwmark 0x20000/0xff0000 prohibit'
    refute_line --partial '16385:'
    assert_equal "${TUNNEL_UNCARRIED[*]}" "192.168.1.6"
    [ ! -f "$TUN_DIR_HASH" ]
}

# Review Focus 5: KeeneticOS answers "main" alone while RCI is silent, and the
# netfilter.d hook applies during exactly such an NDM rebuild. Skipping every
# tunnel sent every client out through the WAN; refusing them all would cut the
# LAN off. WireguardN's table is 2000 + idx whatever RCI says, so the tunnel
# keeps its route and its lookup rule.
@test "tunnel_apply: a tunnel whose table the platform names keeps routing while the platform does not list it" {
    export VPD_PLATFORM=keenetic
    load_tunnel_module_with '{"Wireguard0":{"clients":["192.168.1.6"]}}'
    _rci_get() { return 1; }
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'Wireguard0' is not a tunnel this platform knows; its clients are refused"
    grep -qx 'ip route replace default dev nwg0 table 2000' /tmp/bats_ip_calls.log
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
}

# Review Focus 2: awg1 taken off tunnel_director.interfaces while its tunnel
# keeps clients. The platform does not know it, and its table would carry them
# on into awg1: the lookup rule and the route go, with the NAT and MSS rules,
# and the block rule refuses the clients. The refusal rests on the client's
# MARK, which stays: without it the client would leave through the WAN.
@test "tunnel_apply: an interface taken off the list stops routing and its clients are refused" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run ip route show table 2000
    assert_output "default dev awg1"
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S FORWARD
    assert_line '-A FORWARD -i awg1 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240'
    [ -f "$TUN_DIR_HASH" ]

    TUN_DIR_INTERFACES=""
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'awg1' is not a tunnel this platform knows; its clients are refused"
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.30 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    run ip rule show
    refute_line --partial '16384:'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    refute_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S FORWARD
    refute_output --partial 'awg1'
    run cat "$TUN_DIR_TABLES"
    assert_output "0 awg1"
    [ ! -e "$IFTUNNEL_STATE_FILE" ]
    [ ! -f "$TUN_DIR_HASH" ]
    [ ! -s "$BATS_IPT_DIR/live_flushes" ]
}

# awg1_routed - awg1 in slot 0 as an apply leaves it: the route of table 2000,
# MASQUERADE and the inbound MSS clamp.
awg1_routed() {
    run ip route show table 2000
    assert_output "default dev awg1"
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S FORWARD
    assert_line '-A FORWARD -i awg1 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240'
}

# awg1_refused - slot 0 once awg1 left the list with its client: no lookup rule,
# table 2000 empty, no MASQUERADE and no MSS rule of awg1, the block rule, and
# the client's MARK the refusal rests on.
awg1_refused() {
    run ip rule show
    refute_line --partial '16384:'
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    refute_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S FORWARD
    refute_output --partial 'awg1'
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.30 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
}

# The same with the record gone - removed, or a write that failed. The layer
# then names no table for awg1, and a lookup rule of its slot can point only to
# the slot's own interface table, 2000 + idx: that is what goes, with awg1's
# NAT and MSS rules.
@test "tunnel_apply: an interface taken off the list stops routing though its record is gone" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    awg1_routed
    rm -f "$IFTUNNEL_STATE_FILE"

    TUN_DIR_INTERFACES=""
    run tunnel_apply
    assert_success
    awg1_refused
}

# A first apply whose swap did not finish routed awg1 and recorded nothing: the
# record is written only once the swap is done.
@test "tunnel_apply: an interface taken off the list after a first apply whose swap did not finish stops routing" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    eval "real_$(declare -f swap_fw_chain)"
    swap_fw_chain() { return 3; }
    run tunnel_apply
    assert_success
    awg1_routed
    [ ! -e "$IFTUNNEL_STATE_FILE" ]

    swap_fw_chain() { real_swap_fw_chain "$@"; }
    TUN_DIR_INTERFACES=""
    run tunnel_apply
    assert_success
    awg1_refused
}

# Which names the check keeps can change while the list and the tunnels stay as
# they are: the platform's answers, the LAN and the WAN decide it. A name no
# longer kept has to reach the rebuild, which releases what it left; the
# up-to-date path releases no slot, and it rewrites the record without the name.
@test "tunnel_apply: an interface the check no longer keeps stops routing though the list did not change" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    awg1_routed
    [ -f "$TUN_DIR_HASH" ]

    platform_wan_if() { echo awg1; }
    run tunnel_apply
    assert_success
    assert_output --partial "tunnel_director.interfaces: 'awg1' is the WAN interface; ignored"
    awg1_refused
}

# An interface tunnel without its MASQUERADE carries nothing - the far end drops
# what its clients send - so a client that came from Xray stays proxied and a
# failover onto it stays on Xray, until an apply puts the rule in.
@test "tunnel_apply: an interface tunnel without its MASQUERADE carries nothing, and its failover is not ready" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    export XRAY_FAILOVER_TUNNEL=awg1 XRAY_FAILOVER_CLIENTS=192.168.1.30
    iptables() {
        if [[ " $* " == *" -t nat -I POSTROUTING "* ]]; then
            return 1
        fi
        command iptables "$@"
    }
    # Not through `run`: TUNNEL_UNCARRIED has to outlive the call.
    tunnel_apply
    run tunnel_uncarried
    assert_output "192.168.1.30"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

# Only a well-formed interface name goes into the NAT and MSS deletes of a slot
# the layer names no table for: the MSS pattern would read a key's * as a regex.
@test "tunnel_apply: a routeless key that is no interface name gets no NAT or MSS delete" {
    load_tunnel_module_with '{"a*b":{"clients":["192.168.1.30"]}}'
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'a*b' is not a tunnel this platform knows; its clients are refused"
    run ip rule show
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    refute grep -qF 'a*b' /tmp/bats_iptables_calls.log
}

# firmware_masquerade <iface> - the NAT rule the firmware keeps for its own
# tunnel interface (Asuswrt-Merlin's tun12 for OpenVPN client 2), in the very
# form an interface tunnel's MASQUERADE has.
firmware_masquerade() {
    iptables -t nat -A POSTROUTING -o "$1" -j MASQUERADE
}

# A key the platform does not know may name a firmware interface - tun12 instead
# of ovpnc2. It was never routed as an interface tunnel: no lookup rule of its
# slot points into the slot's own interface table, so nothing says the NAT and
# MSS rules of that name are this module's, and the firmware's stay - on the
# rebuild every apply of such a key is.
@test "tunnel_apply: a routeless key that names a firmware interface leaves its NAT alone" {
    load_tunnel_module_with '{"tun12":{"clients":["192.168.1.30"]}}'
    use_stateful_iptables
    firmware_masquerade tun12
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'tun12' is not a tunnel this platform knows; its clients are refused"
    run ip rule show
    assert_line $'16639:\tfrom all fwmark 0x10000/0xff0000 prohibit'
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o tun12 -j MASQUERADE'
}

# The same where such a key's slot goes, its client moved to another tunnel. The
# firmware's rule goes in after the first apply, so only the release of the
# dropped slot can take it.
@test "tunnel_apply: the dropped slot of a routeless key that names a firmware interface leaves its NAT alone" {
    load_tunnel_module_with '{"tun12":{"clients":["192.168.1.30"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    firmware_masquerade tun12

    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    refute_line --partial '16639:'
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o tun12 -j MASQUERADE'
}

# And on stop.
@test "tunnel_stop: leaves the NAT of a firmware interface a routeless key names alone" {
    load_tunnel_module_with '{"tun12":{"clients":["192.168.1.30"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    firmware_masquerade tun12

    run tunnel_stop
    assert_success
    run ip rule show
    refute_line --partial '16639:'
    run iptables -t nat -S POSTROUTING
    assert_line '-A POSTROUTING -o tun12 -j MASQUERADE'
}

# An interface taken off the list whose record is gone still loses its NAT and
# MSS rules where its slot goes, and on stop: its lookup rule into the slot's own
# interface table shows the slot was routed as an interface tunnel.
@test "tunnel_apply: the dropped slot of an interface whose record is gone loses its NAT and MSS" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    awg1_routed
    rm -f "$IFTUNNEL_STATE_FILE"

    TUN_DIR_INTERFACES=""
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    refute_line --partial '16384:'
    refute_line --partial '16639:'
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    refute_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S FORWARD
    refute_output --partial 'awg1'
}

@test "tunnel_stop: an interface whose record is gone loses its NAT and MSS" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    awg1_routed
    rm -f "$IFTUNNEL_STATE_FILE"

    TUN_DIR_INTERFACES=""
    run tunnel_stop
    assert_success
    run ip route show table 2000
    refute_output
    run iptables -t nat -S POSTROUTING
    refute_line '-A POSTROUTING -o awg1 -j MASQUERADE'
    run iptables -t mangle -S FORWARD
    refute_output --partial 'awg1'
}

# ============================================================================
# Addresses and CIDRs in a tunnel's exclude
# ============================================================================

@test "tunnel_apply: an address or CIDR in exclude goes direct ahead of the mark, beside the countries" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.30"],"exclude":["ru","203.0.113.7","198.51.100.0/24"]}}'
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    run grep -- '-A TUN_DIR_NEW' /tmp/bats_iptables_calls.log
    assert_line --index 0 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -m set --match-set ru dst -j MARK --set-xmark 0x200/0x200'
    assert_line --index 1 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -m set --match-set ru dst -j RETURN'
    assert_line --index 2 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -d 203.0.113.7 -j MARK --set-xmark 0x200/0x200'
    assert_line --index 3 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -d 203.0.113.7 -j RETURN'
    assert_line --index 4 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -d 198.51.100.0/24 -j MARK --set-xmark 0x200/0x200'
    assert_line --index 5 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -d 198.51.100.0/24 -j RETURN'
    assert_line --index 6 'iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.30 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    assert_equal "${#lines[@]}" 7
}

# Skipped, the entry costs the client nothing else: it is still marked.
@test "tunnel_apply: an IPv6 exclusion is skipped with a WARN" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.30"],"exclude":["2001:db8::/32"]}}'
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'wgc1': exclusion '2001:db8::/32' is IPv6; Tunnel Director routes IPv4 only, skipping it"
    assert_output --partial "Added: client=192.168.1.30 tunnel=wgc1 mark=0x10000"
    refute grep -q '2001:db8' /tmp/bats_iptables_calls.log
}

# iptables would read 203.0.113.010 as .8: what is no address as written is no
# address, and no set by that name exists either.
@test "tunnel_apply: an address with a leading zero is no address" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.30"],"exclude":["203.0.113.010"]}}'
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Exclude ipset '203.0.113.010' not found"
    refute grep -q -- '-d 203.0.113' /tmp/bats_iptables_calls.log
}

@test "tunnel_get_required_ipsets: an address in exclude asks for no ipset" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.30"],"exclude":["ru","203.0.113.7"]}}'
    run tunnel_get_required_ipsets
    assert_success
    assert_output "ru"
}

# ============================================================================
# Exclusions go direct: the direct mark, the direct rule, the rules' format
# ============================================================================

# An exclusion whose direct mark was refused returns unmarked, and never meets
# the direct rule. The up-to-date branch looks for the MARK rules alone, so only
# a rebuild puts it back: the apply is not recorded. The refusal costs that rule
# alone: the RETURN still goes in, and the client is still marked.
@test "tunnel_apply: a refused direct mark on an exclusion records no hash" {
    load_tunnel_module
    iptables() {
        if [[ $* == *"--set-xmark 0x200/0x200"* ]]; then
            echo "iptables $*" >> /tmp/bats_iptables_calls.log
            return 1
        fi
        command iptables "$@"
    }
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "a client rule did not go in"
    assert_output --partial "Added: client=192.168.50.0/24 tunnel=wgc1"
    grep -q -- '-A TUN_DIR_NEW -s 192.168.50.0/24 -m set --match-set ru dst -j RETURN' /tmp/bats_iptables_calls.log
    [ ! -f "$TUN_DIR_HASH" ]
}

# The previous version returned bare from each exclusion, and its hash covered the
# configuration alone. Unchanged, the configuration would take the first apply
# after the upgrade down the up-to-date branch, which looks for the MARK rules
# only: the bare RETURNs would stay, and the excluded traffic, unmarked, would
# meet the guards. The lines the hash input gained - the direct mark and the
# format of the rules - make that apply a rebuild.
@test "tunnel_apply: the first apply after the upgrade rebuilds in place although the configuration is the same" {
    load_tunnel_module
    # What the previous version recorded for the fixture, which names no interface
    # and no failover: the hash of the tunnels JSON alone, and wgc1 in slot 0.
    mkdir -p "$(dirname "$TUN_DIR_HASH")"
    printf '%s' "$TUN_DIR_TUNNELS_JSON" | compute_hash > "$TUN_DIR_HASH"
    printf '0 wgc1\n' > "$TUN_DIR_TABLES"
    fw_chain_exists() { return 0; }
    marks_in_place
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "rebuilding in place"
    grep -q -- '-A TUN_DIR_NEW -s 192.168.50.0/24 -m set --match-set ru dst -j MARK --set-xmark 0x200/0x200' /tmp/bats_iptables_calls.log

    # The control: the same state under the hash this version records is up to date.
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
}

# The next change of the rules works the same way: a raised _tunnel_format
# rebuilds a chain the configuration alone would leave as it is.
@test "tunnel_apply: a raised format of the rules rebuilds the chain in place" {
    load_tunnel_module
    run tunnel_apply
    assert_success
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"

    _tunnel_format=4
    run tunnel_apply
    assert_success
    assert_output --partial "rebuilding in place"
}

# An earlier version routed a Merlin firmware tunnel through the firmware's own table, which
# the firmware refills with main's routes - the default through the WAN among them - whenever
# the client starts. The first apply after the upgrade moves the slot's lookup rule and the
# client's guards to the tunnel's own table.
@test "tunnel_apply: a router applied with ovpncN tables moves its lookup rule and guards to the tunnel's own table" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-own-tables.json"
    jq '.tunnel_director.tunnels = {"ovpnc2": {"clients":["192.168.1.5"],"exclude":[]}}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    platform_tunnel_route_ensure() { return 0; }
    mkdir -p "$(dirname "$TUN_DIR_TABLES")"
    printf '0 ovpnc2\n' > "$TUN_DIR_TABLES"
    printf 'the hash of an earlier version\n' > "$TUN_DIR_HASH"
    printf '16384:\tfrom all fwmark 0x10000/0xff0000 lookup ovpnc2\n16895:\tfrom 192.168.1.5 iif br0 lookup ovpnc2\n' \
        >> "${BATS_IP_RULES_FILE:-/tmp/bats_test_ip_rules}"
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    refute_line --partial 'lookup ovpnc2'
}

# From the swap on, the chain marks every excluded destination direct, and the
# direct rule is what sends that to main ahead of the guards.
@test "tunnel_apply: puts the direct rule in before the chain" {
    load_tunnel_module
    ip() {
        [[ ${1:-} == rule && ${2:-} == add ]] && echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        command ip "$@"
    }
    iptables() {
        [[ $* == *" -N "* ]] && echo "iptables $*" >> "$BATS_TEST_TMPDIR/order.log"
        command iptables "$@"
    }
    run tunnel_apply
    assert_success
    local direct chain
    direct=$(grep -nxF 'ip rule add pref 16894 fwmark 0x200/0x200 lookup main' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1)
    chain=$(grep -nxF 'iptables -t mangle -N TUN_DIR_NEW' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1)
    [[ -n $direct && -n $chain ]]
    (( direct < chain ))
}

# Inside the mark field, a packet marked direct would read as one marked for a
# tunnel.
@test "tunnel_apply: refuses a direct mark inside its own field, before touching a rule" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["ru"]}}'
    export TUN_DIR_DIRECT_MARK=0x10000
    : > /tmp/bats_ip_calls.log
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_failure
    assert_output --partial "direct_mark 0x10000 lies in Tunnel Director's mark field"
    refute grep -q 'ip rule' /tmp/bats_ip_calls.log
    refute grep -q -- 'TUN_DIR' /tmp/bats_iptables_calls.log
}

# guard_direct_ensure takes the direct rule of a former direct_mark away, so the
# chain has to set the new bit from the same apply on: the mark is in the hash.
@test "tunnel_apply: a new direct mark rebuilds the chain in place" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["ru"]}}'
    run tunnel_apply
    assert_success
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"

    export TUN_DIR_DIRECT_MARK=0x400
    : > /tmp/bats_iptables_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Configuration changed; rebuilding in place"
    grep -q -- '-A TUN_DIR_NEW -s 192.168.1.5 -m set --match-set ru dst -j MARK --set-xmark 0x400/0x400' /tmp/bats_iptables_calls.log
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x400/0x400 lookup main'
    refute_line --partial 'fwmark 0x200/0x200'
}

# refuse_direct_rule - for the rest of the test, the kernel refuses the direct
# rule: "ip rule add pref 16894" fails, every other ip call goes to the mock.
refuse_direct_rule() {
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && ${4:-} == 16894 ]]; then
            return 2
        fi
        command ip "$@"
    }
}

# Without the direct rule, what the chain marks direct meets the guards instead
# of main. A rebuild that went without it is not recorded, so the next apply
# tries again, and the failover clients stay on Xray until it is in.
@test "tunnel_apply: a refused direct rule records no hash, and the failover is not ready" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["ru"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    refuse_direct_rule
    run tunnel_apply
    assert_success
    assert_output --partial "Guards: the direct rule did not go in"
    assert_output --partial "the direct rule did not go in; this apply is not recorded as up-to-date"
    [ ! -f "$TUN_DIR_HASH" ]
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]

    unset -f ip
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    [ -f "$TUN_DIR_FAILOVER_READY" ]
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
}

# The up-to-date path starts with the direct rule: one that is gone is put back
# there, and while the kernel refuses it the failover is not ready.
@test "tunnel_apply: the up-to-date path puts a missing direct rule back, and withholds failover_ready while it is refused" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["ru"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]

    ip rule del pref 16894 fwmark 0x200/0x200 lookup main
    refuse_direct_rule
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    assert_output --partial "Failover tunnel 'wgc1' is not carrying traffic; Xray membership stays"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]

    unset -f ip
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    [ -f "$TUN_DIR_FAILOVER_READY" ]
}

# ============================================================================
# Guards: ip rules by source that outlive the firmware's firewall rebuilds
# ============================================================================

# The firmware's rebuilds take TUN_DIR away, and until the apply puts it back a
# client's packets carry no mark: the fwmark rules never see them. ip rules
# survive the rebuilds, and the client's guards, behind the fwmark rules and the
# direct rule, send it into its tunnel instead, or nowhere.
@test "tunnel_apply: a client of a tunnel gets its guard pair after the fwmark rules" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# An address or a CIDR in exclude is an ip rule too. A country is none - no rule
# matches a set - and its traffic goes through the tunnel while the chain is gone.
@test "tunnel_apply: an address exclusion goes direct ahead of the client's guard" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["ru","192.168.100.0/24"]}}'
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 to 192.168.100.0/24 iif br0 lookup main\n16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# A client of main goes direct anyway, and a guard sending it to main would take
# it past the guard of an Xray client entry that covers it.
@test "tunnel_apply: a client of main gets no guard" {
    load_tunnel_module_with '{"main":{"clients":["192.168.1.6"]},"wgc1":{"clients":["192.168.1.0/24"]}}'
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.0/24 iif br0 lookup 2001\n16895:\tfrom 192.168.1.0/24 iif br0 prohibit'
}

# The chain marks the failover clients first, so that an earlier entry that
# covers them does not take them. In JSON order 192.168.1.7 would meet wgc2's
# /24 first while the chain is gone.
@test "tunnel_apply: guards follow the chain's order, the failover clients first" {
    load_tunnel_module_with '{"wgc2":{"clients":["192.168.1.0/24"]},"wgc1":{"clients":["192.168.1.7"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.7
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.7 iif br0 lookup 2001\n16895:\tfrom 192.168.1.7 iif br0 prohibit\n16895:\tfrom 192.168.1.0/24 iif br0 lookup 2000\n16895:\tfrom 192.168.1.0/24 iif br0 prohibit'
}

# The chain marks a failover client once, ahead of its tunnel's other clients,
# and leaves it out on the tunnel's own row: so do the guards.
@test "_tunnel_guard_lines: a failover client is listed once, ahead of its tunnel's other clients" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.0/24","192.168.1.7"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.7
    _tunnel_init
    printf '0 wgc1\n' > "$BATS_TEST_TMPDIR/slots"
    # The slot's lookup rule, which its lookup guards follow.
    ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000
    run _tunnel_guard_lines "$BATS_TEST_TMPDIR/slots"
    assert_success
    assert_output $'from 192.168.1.7 iif br0 lookup 2000\nfrom 192.168.1.7 iif br0 prohibit\nfrom 192.168.1.0/24 iif br0 lookup 2000\nfrom 192.168.1.0/24 iif br0 prohibit'
}

# One listing serves the lookup rule of every slot: each "ip rule show" is a
# process, and the up-to-date path lists the guards on every apply.
@test "_tunnel_guard_lines: lists the ip rules once for every slot" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]},"ovpnc1":{"clients":["192.168.1.7"]}}'
    _tunnel_init
    printf '0 wgc1\n1 wgc2\n2 ovpnc1\n' > "$BATS_TEST_TMPDIR/slots"
    : > /tmp/bats_ip_calls.log
    run _tunnel_guard_lines "$BATS_TEST_TMPDIR/slots"
    assert_success
    assert_equal "$(grep -c '^ip rule show$' /tmp/bats_ip_calls.log)" 1
}

# Without the listing no lookup rule could be found, and a list of refusals alone
# would replace the guards of every working tunnel.
@test "_tunnel_guard_lines: a listing that fails is an error, not a list without lookups" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    _tunnel_init
    printf '0 wgc1\n' > "$BATS_TEST_TMPDIR/slots"
    ip rule add pref 16384 fwmark 0x10000/0xff0000 lookup 2000
    ip() {
        [[ ${1:-} == rule && ${2:-} == show ]] && return 1
        command ip "$@"
    }
    run _tunnel_guard_lines "$BATS_TEST_TMPDIR/slots"
    assert_failure
    assert_output --partial "Tunnel Director: cannot list the ip rules; the guards stay as they are"
    refute_output --partial "from 192.168.1.5"
}

# An empty list would take every guard away. A rebuild does not start without
# the LAN interfaces; the up-to-date path leaves the guards as they are.
@test "tunnel_apply: the up-to-date path keeps the guards when the platform names no LAN interface" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    fw_chain_exists() { return 0; }
    marks_in_place
    platform_lan_ifaces() { return 1; }
    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel Director: cannot determine the LAN interfaces; the guards stay as they are"
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# A key the platform names no table for has the block rule alone on its slot:
# its clients get the refusing guard alone, and their exclusions still go
# direct.
@test "tunnel_apply: a tunnel with no table to route through gets the refusing guard alone" {
    load_tunnel_module_with '{"foo1":{"clients":["192.168.1.6"],"exclude":["203.0.113.7"]}}'
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.6 to 203.0.113.7 iif br0 lookup main\n16895:\tfrom 192.168.1.6 iif br0 prohibit'
}

# The layer still names the table the last apply recorded for an interface taken
# off the list, but the slot's lookup rule into it goes (_tunnel_unroute): the
# slot keeps its block rule alone, and the clients their refusing guard alone.
@test "tunnel_apply: an interface taken off the list keeps the refusing guard alone" {
    load_awg1 '{"awg1":{"clients":["192.168.1.30"]}}'
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.30 iif br0 lookup 2000\n16895:\tfrom 192.168.1.30 iif br0 prohibit'

    TUN_DIR_INTERFACES=""
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16896:\tfrom 192.168.1.30 iif br0 prohibit'
}

# refuse_lookup_wgc9 - for the rest of the test, ip refuses every rule that looks
# up 2001, the table of wgc9's slot - a lookup rule the kernel refuses; every
# other ip call goes to the mock. Merlin's naming convention accepts wgc9, so its
# slot gets a lookup rule to try.
refuse_lookup_wgc9() {
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" lookup 2001 "* ]]; then
            return 255
        fi
        command ip "$@"
    }
}

# Such a key has its lookup rule refused on every apply, and its guard follows
# that rule: the refusing guard alone, as its marks meet the block rule. A guard
# line refused on every apply would keep each sync from completing, and the list
# that guarded before would stay - with the guards of a client that has left
# another tunnel since, which then go on routing it.
@test "tunnel_apply: a slot whose lookup rule is refused gets the refusing guard alone, and the guards still sync" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]},"wgc9":{"clients":["192.168.1.20"]}}'
    refuse_lookup_wgc9
    run tunnel_apply
    assert_success
    assert_output --partial "Failed to add ip rule: pref=16385 fwmark=0x20000 lookup=2001"
    refute_output --partial "Guard of tunnel not installed"
    assert_output --partial "a configured tunnel is not in the platform list"
    [ ! -f "$TUN_DIR_HASH" ]
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit\n16895:\tfrom 192.168.1.6 iif br0 lookup 2000\n16895:\tfrom 192.168.1.6 iif br0 prohibit\n16895:\tfrom 192.168.1.20 iif br0 prohibit'

    # 192.168.1.6 leaves Tunnel Director: TUN_DIR marks it no more, and its guards go.
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]},"wgc9":{"clients":["192.168.1.20"]}}'
    run tunnel_apply
    assert_success
    refute_output --partial "Guard of tunnel not installed"
    run guard_list tunnel
    assert_output $'16896:\tfrom 192.168.1.5 iif br0 lookup 2000\n16896:\tfrom 192.168.1.5 iif br0 prohibit\n16896:\tfrom 192.168.1.20 iif br0 prohibit'
}

# The same key no longer keeps the failover of another tunnel from being ready.
@test "tunnel_apply: a slot whose lookup rule is refused leaves another tunnel's failover ready" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc9":{"clients":["192.168.1.20"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    refuse_lookup_wgc9
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]
    grep -qx wgc1 "$TUN_DIR_FAILOVER_READY"
}

# The chain skips such a client, and so do the guards.
@test "tunnel_apply: a client outside RFC1918 gets no guard" {
    load_tunnel_module_with '{"wgc1":{"clients":["100.64.0.8","192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# Review Focus: what is no address to iptables - IPv6, or 010 that it would read
# as 8 - is no address to a guard either, and costs the apply nothing.
@test "tunnel_apply: an IPv6 or misread exclusion gets no guard, and the apply succeeds" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["2001:db8::1","203.0.113.010"]}}'
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# Review Focus: config.sh takes a paused client out of every client list, so it
# gets no guard; the other client of its tunnel keeps its own.
@test "tunnel_apply: a paused client gets no guard" {
    load_common
    source "$LIB_DIR/firewall.sh"
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-paused-guard.json"
    jq '.tunnel_director.tunnels.wgc1.clients += ["192.168.50.7"] | .paused_clients = ["192.168.50.0/24"]' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    source "$LIB_DIR/guard.sh"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.50.7 iif br0 lookup 2000\n16895:\tfrom 192.168.50.7 iif br0 prohibit'
}

# Review Focus: a client CIDR may hold the router's own LAN address (br0 is
# 192.168.1.1/24 here). The router's own packets match "iif lo", never a LAN
# interface, and the local table at preference 0 answers traffic to the router
# before any guard. A guard without "iif" would take the router's own traffic
# into the tunnel.
@test "tunnel_apply: every guard names a LAN interface" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.0/24"],"exclude":["203.0.113.7"]},"wgc2":{"clients":["10.0.0.5"]}}'
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_equal "${#lines[@]}" 5
    assert_equal "$(grep -c ' iif br0 ' <<< "$output")" 5
}

# "iif" takes one name, so each LAN interface has guards of its own.
@test "tunnel_apply: a guard per LAN interface" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    platform_lan_ifaces() { printf 'br0\nbr1\n'; }
    run tunnel_apply
    assert_success
    run guard_list tunnel
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    assert_line $'16895:\tfrom 192.168.1.5 iif br1 lookup 2000'
    assert_line $'16895:\tfrom 192.168.1.5 iif br1 prohibit'
    assert_equal "${#lines[@]}" 4
}

# Make before break: the old guards route the old layout's clients until the
# new chain carries every interface.
@test "tunnel_apply: a client the layout dropped loses its guard after the swap" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5","192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    iptables() {
        [[ $* == *" -E "* ]] && echo "iptables $*" >> "$BATS_TEST_TMPDIR/order.log"
        command iptables "$@"
    }
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]}}'

    run tunnel_apply
    assert_success
    local swap del
    swap=$(grep -nxF 'iptables -t mangle -E TUN_DIR_NEW TUN_DIR' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1)
    del=$(grep -nxF 'ip rule del pref 16895 from 192.168.1.6 iif br0 lookup 2000' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1)
    [[ -n $swap && -n $del ]]
    (( swap < del ))
    run guard_list tunnel
    assert_output $'16896:\tfrom 192.168.1.5 iif br0 lookup 2000\n16896:\tfrom 192.168.1.5 iif br0 prohibit'
}

# The rebuild that put a guard in recorded the hash, and every later apply takes
# the up-to-date path: a guard that is gone goes back in there, and the one in
# place is left alone.
@test "tunnel_apply: the up-to-date path puts a missing guard back" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    ip rule del pref 16895 from 192.168.1.5 iif br0 prohibit
    fw_chain_exists() { return 0; }
    marks_in_place
    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'
    run grep -E 'ip rule (add|del) pref 1689[56] ' /tmp/bats_ip_calls.log
    assert_output 'ip rule add pref 16895 from 192.168.1.5 iif br0 prohibit'
}

# The watch takes the failover clients off Xray on failover_ready, and a client
# moved without its guard would leave through the WAN in the next rebuild of the
# firewall. A refused guard is retried by the next apply, a rebuild. While the
# chain is in place the client is carried all the same, and not reported.
@test "tunnel_apply: a refused guard records no hash and withholds failover_ready" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" iif br0 "* ]]; then
            return 2
        fi
        command ip "$@"
    }
    : > "$LOG_FILE"
    # Not through `run`: TUNNEL_UNCARRIED has to outlive the call.
    tunnel_apply
    grep -qF "Guard of tunnel not installed at pref 16895: from 192.168.1.5 iif br0 lookup 2000" "$LOG_FILE"
    grep -qF "Tunnel Director: a guard did not go in; this apply is not recorded as up-to-date" "$LOG_FILE"
    [ ! -f "$TUN_DIR_HASH" ]
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
    assert_equal "${#TUNNEL_UNCARRIED[@]}" 0

    unset -f ip
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    [ -f "$TUN_DIR_FAILOVER_READY" ]
    run guard_list tunnel
    assert_output $'16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit'
}

# The same on the up-to-date path, which tries the guard again on every apply.
@test "tunnel_apply: the up-to-date path withholds failover_ready while a missing guard is refused" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    export XRAY_FAILOVER_TUNNEL=wgc1 XRAY_FAILOVER_CLIENTS=192.168.1.5
    platform_tunnel_route_ensure() { return 0; }
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_FAILOVER_READY" ]

    ip rule del pref 16895 from 192.168.1.5 iif br0 prohibit
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" iif br0 "* ]]; then
            return 2
        fi
        command ip "$@"
    }
    fw_chain_exists() { return 0; }
    marks_in_place
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
    assert_output --partial "Guard of tunnel not installed at pref 16895: from 192.168.1.5 iif br0 prohibit"
    assert_output --partial "Failover tunnel 'wgc1' is not carrying traffic; Xray membership stays"
    [ ! -e "$TUN_DIR_FAILOVER_READY" ]
}

# With TUN_DIR gone and no XRAY_TPROXY, nothing marks a packet direct any more:
# the direct rule goes with the guards.
@test "tunnel_stop: removes the guards and, with no chain left, the direct rule" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["203.0.113.7"]}}'
    use_stateful_iptables
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'

    run tunnel_stop
    assert_success
    run ip rule show
    refute_line --regexp '^1689[4-6]:'
}

# "stop tunnel" with Xray still running: XRAY_TPROXY marks what Xray lets
# through direct, and the direct rule stays for it.
@test "tunnel_stop: leaves the direct rule while XRAY_TPROXY is in place" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    export XRAY_CHAIN=XRAY_TPROXY
    iptables -t mangle -N XRAY_TPROXY
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'

    run tunnel_stop
    assert_success
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    refute_line --regexp '^1689[56]:'
}

# The guards and the direct rule follow the block range: with this pref_base
# the direct rule would sit on main's rule at 32766 and the guards on the
# default's at 32767. tunnel_apply refuses such a layout (guard_layout_check),
# and stop, which runs with whatever pref_base the config holds, leaves both
# alone.
@test "tunnel_stop: leaves main's rules alone where the guards' preferences would reach them" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    use_stateful_iptables
    printf '32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n' >> "${BATS_IP_RULES_FILE:-/tmp/bats_test_ip_rules}"
    export TUN_DIR_PREF_BASE=32256
    run tunnel_stop
    assert_success
    run ip rule show
    assert_line $'32766:\tfrom all lookup main'
    assert_line $'32767:\tfrom all lookup default'
}

@test "tunnel_status: lists the guards" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    run tunnel_status
    assert_success
    local section
    section=$(sed -n '/^--- Guards (ip rules by source) ---$/,/^$/p' <<< "$output")
    assert_equal "$section" $'--- Guards (ip rules by source) ---\n16894:\tfrom all fwmark 0x200/0x200 lookup main\n16895:\tfrom 192.168.1.5 iif br0 lookup 2000\n16895:\tfrom 192.168.1.5 iif br0 prohibit\nFuse: on (0 pairs)'
}

# ============================================================================
# The rules tunnel_apply holds, which the fuse's commit checks the listing against
# ============================================================================

@test "tunnel_apply: holds the lookup and block rule of every slot, on a rebuild and on the up-to-date path" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"wgc2":{"clients":["192.168.1.6"]}}'
    # Not through `run`: the held rules have to outlive the call.
    tunnel_apply > /dev/null
    run guard_held tunnel.slots
    assert_line '16384: from all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line '16639: from all fwmark 0x10000/0xff0000 prohibit'
    assert_line '16385: from all fwmark 0x20000/0xff0000 lookup 2001'
    assert_line '16640: from all fwmark 0x20000/0xff0000 prohibit'
    assert_equal "${#lines[@]}" 4

    fw_chain_exists() { return 0; }
    marks_in_place
    tunnel_apply > /dev/null
    grep -q "Rules are applied and up-to-date" "$LOG_FILE"
    run guard_held tunnel.slots
    assert_line '16384: from all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line '16639: from all fwmark 0x10000/0xff0000 prohibit'
    assert_line '16385: from all fwmark 0x20000/0xff0000 lookup 2001'
    assert_line '16640: from all fwmark 0x20000/0xff0000 prohibit'
    assert_equal "${#lines[@]}" 4
}

@test "tunnel_apply: a lookup rule the kernel refuses is not held" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && " $* " == *" lookup 2000 "* ]]; then
            return 2
        fi
        command ip "$@"
    }
    tunnel_apply > /dev/null
    run guard_held tunnel.slots
    assert_output '16639: from all fwmark 0x10000/0xff0000 prohibit'
}

# ============================================================================
# The record of the firmware tunnels' routes, for the minute check (vpd_routes_missing)
# ============================================================================

@test "tunnel_apply: records the interface and table of every routed firmware tunnel" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"main":{"clients":["192.168.1.6"]}}'
    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_ROUTES"
    assert_output 'wgc1 2000'
}

@test "tunnel_apply: a Merlin tunnel in No mode is not in the routes record" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]},"ovpnc1":{"clients":["192.168.1.7"]}}'
    ovpn_mode 1 0
    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_ROUTES"
    assert_output 'wgc1 2000'
}

@test "tunnel_stop: removes the routes record" {
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    [ -s "$TUN_DIR_ROUTES" ]
    run tunnel_stop
    assert_success
    [ ! -e "$TUN_DIR_ROUTES" ]
}

# ============================================================================
# VPN-Only Services forced-tunnel route-only slots & _tunnel_svcroute_sync
# ============================================================================

# load_tunnel_with_vpnonly <tunnels_json> [services] [routes] - loads tunnel.sh
# with vpnonly.sh and explicit VPN_ONLY_* config variables.
load_tunnel_with_vpnonly() {
    local tunnels_json="$1"
    local svcs="${2:-}"
    local routes="${3:-}"
    load_common
    source "$LIB_DIR/firewall.sh"
    source "$LIB_DIR/guard.sh"
    export TUN_DIR_CHAIN=TUN_DIR
    export TUN_DIR_PREF_BASE=16384
    export TUN_DIR_MARK_MASK=0x00ff0000
    export TUN_DIR_MARK_SHIFT=16
    export TUN_DIR_TUNNELS_JSON="$tunnels_json"
    export VPN_ONLY_CONFIG_PRESENT=1
    export VPN_ONLY_ROUTES_PRESENT=1
    export VPN_ONLY_SERVICES="$svcs"
    export VPN_ONLY_ROUTES="$routes"
    source "$LIB_DIR/ipset.sh" --source-only
    source "$LIB_DIR/vpnonly.sh" --source-only
    source "$LIB_DIR/tunnel.sh" --source-only
}

# tun11_and_tun12_addressed - tun11 and tun12 carry IPv4 addresses so Merlin's
# platform_tunnel_route_ensure installs default routes into their slot tables.
tun11_and_tun12_addressed() {
    export BATS_IP_ADDRS_FILE="$BATS_TEST_TMPDIR/addrs"
    printf '%s\n' "br0 192.168.1.1/24" "tun11 10.8.0.2/24" "tun12 10.9.0.2/24" > "$BATS_IP_ADDRS_FILE"
}

@test "tunnel_apply: route-only slot on 0-client router installs table, route, svcroute rules, and no TUN_DIR chain" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    # Not through `run`: inspect TUNNEL_SVCROUTE_OK in the current shell.
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1

    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    run cat "$TUN_DIR_ROUTES"
    assert_output 'tun11 2000'
    [ -f "$TUN_DIR_HASH" ]

    run ip route show table 2000
    assert_line --partial 'default via 10.8.0.1 dev tun11'

    # No TUN_DIR mangle chain or PREROUTING jump created on a 0-client router.
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run iptables -t mangle -S PREROUTING
    refute_line --partial '-j TUN_DIR'

    # 6 svcroute rules at pref 16382 (3 Anthropic CIDRs x lookup + prohibit).
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line --index 1 $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    assert_line --index 2 $'16382:\tfrom all to 160.79.104.0/21 lookup 2000'
    assert_line --index 3 $'16382:\tfrom all to 160.79.104.0/21 prohibit'
    assert_line --index 4 $'16382:\tfrom all to 216.73.216.0/22 lookup 2000'
    assert_line --index 5 $'16382:\tfrom all to 216.73.216.0/22 prohibit'

    # svcroute.tables recorded atomically with 644 permissions.
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'
    run stat -c %a "$GUARD_STATE_DIR/svcroute.tables"
    assert_output '644'

    # Second apply takes the up-to-date path cleanly.
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"

    # Flushing ip rules triggers repair on the next apply even with unchanged hash.
    ip rule flush
    run guard_list_svcroute
    refute_output
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6

    # tunnel_status displays live Service Routes (vpn-only).
    run tunnel_status
    assert_success
    assert_output --partial "--- Service Routes (vpn-only) ---"
    assert_output --partial "153.61.0.0/16 lookup 2000"
}

@test "tunnel_apply: existing tunnel_director.tunnels.OpenVPN0 with empty clients and gateway allocates route-only slot without no-clients WARN" {
    export VPD_PLATFORM=keenetic
    load_tunnel_with_vpnonly '{"OpenVPN0":{"clients":[],"gateway":"10.73.149.1"}}' 'anthropic' 'anthropic=OpenVPN0'
    use_stateful_iptables
    platform_tunnels() { printf '%s\n' OpenVPN0 main; }
    platform_tunnels_inventory() { printf '%s\n' OpenVPN0 main; }

    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    refute_output --partial "has no clients; skipping"
    refute_output --partial "WARN"

    run cat "$TUN_DIR_TABLES"
    assert_output '0 OpenVPN0'
    grep -qx 'ip route replace default via 10.73.149.1 dev ovpn_br0 table 2000' /tmp/bats_ip_calls.log
    run iptables -t mangle -S TUN_DIR
    assert_failure

    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic OpenVPN0 2000'
}

@test "tunnel_apply: dropping last regular client while keeping forced route cleans up TUN_DIR chain and guards" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.5"]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    run tunnel_apply
    assert_success
    run iptables -t mangle -S TUN_DIR
    assert_success
    run guard_list tunnel
    assert_line $'16895:\tfrom 192.168.1.5 iif br0 prohibit'

    TUN_DIR_TUNNELS_JSON='{}'
    run tunnel_apply
    assert_success
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run iptables -t mangle -S PREROUTING
    refute_line --partial '-j TUN_DIR'
    run guard_list tunnel
    refute_output
    run ip rule show
    refute_line --regexp '^16894:'
    run cat "$TUN_DIR_TABLES"
    assert_output '1 ovpnc1'
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
}

@test "tunnel_apply: live switch ovpnc1 -> ovpnc2 (both route-only) installs new table and 16383 rules before releasing 16382 and table 2000" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }

    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    run guard_list_svcroute
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'

    ip() {
        if [[ ${1:-} == route && ( ${2:-} == replace || ${2:-} == flush ) ]] ||
           [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/order.log"
        fi
        command ip "$@"
    }
    export VPN_ONLY_ROUTES='anthropic=ovpnc2'

    run tunnel_apply
    assert_success

    local new_route new_svc old_svc old_flush
    new_route=$(grep -nxF 'ip route replace default via 10.9.0.1 dev tun12 table 2001' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1 | head -n 1)
    new_svc=$(grep -nxF 'ip rule add pref 16383 from all to 153.61.0.0/16 lookup 2001' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1 | head -n 1)
    old_svc=$(grep -nxF 'ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1 | head -n 1)
    old_flush=$(grep -nxF 'ip route flush table 2000' "$BATS_TEST_TMPDIR/order.log" | cut -d: -f1 | head -n 1)
    [[ -n $new_route && -n $new_svc && -n $old_svc && -n $old_flush ]]
    (( new_route < new_svc ))
    (( new_svc < old_svc ))
    (( old_svc < old_flush ))

    run cat "$TUN_DIR_TABLES"
    assert_output '1 ovpnc2'
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    refute_line --regexp '^16382:'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc2 2001'
}

@test "tunnel_apply: out-of-policy Merlin ovpnc1 emits prohibit-only svcroute rules and '-' in svcroute.tables" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 0

    run tunnel_apply
    assert_success
    assert_output --partial "not in VPN Director mode"
    [ ! -f "$TUN_DIR_HASH" ]

    run guard_list_svcroute
    assert_equal "${#lines[@]}" 3
    assert_line --index 0 $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    assert_line --index 1 $'16382:\tfrom all to 160.79.104.0/21 prohibit'
    assert_line --index 2 $'16382:\tfrom all to 216.73.216.0/22 prohibit'
    refute_line --partial 'lookup'

    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 -'
}

@test "tunnel_apply: invalid forced targets (xray, main, empty) emit prohibit-only svcroute rules and '-' in svcroute.tables" {
    # Case 1: xray on 0-client router
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=xray'
    use_stateful_iptables
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 3
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    refute_line --partial 'lookup'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic xray -'

    # Case 2: empty hand-edited target ("anthropic=" -> "?" in column 2)
    export VPN_ONLY_ROUTES='anthropic='
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 3
    refute_line --partial 'lookup'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ? -'

    # Case 3: main target even while main has a regular TD slot
    TUN_DIR_TUNNELS_JSON='{"main":{"clients":["192.168.1.9"]}}'
    export VPN_ONLY_ROUTES='anthropic=main'
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 3
    refute_line --partial 'lookup main'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic main -'
}

@test "tunnel_apply: overlapping CIDRs deduplicate (first service wins) and 256-prefix cap bounds svcroute at 512 rules with ERROR" {
    load_tunnel_with_vpnonly '{}' 'svc1 svc2' 'svc1=ovpnc1 svc2=ovpnc2'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }

    # Build a synthetic catalog: svc1 has 254 CIDRs, svc2 has 2 overlapping with svc1 + 3 unique = 257 unique total.
    local cat_file="$BATS_TEST_TMPDIR/catalog-cap.json"
    local c1="" c2="" i
    for (( i = 0; i < 254; i++ )); do
        c1+="${c1:+,}\"198.51.${i}.0/24\""
    done
    c2="\"198.51.0.0/24\",\"198.51.1.0/24\",\"203.0.113.0/24\",\"203.0.114.0/24\",\"203.0.115.0/24\""
    printf '{"version":1,"services":[{"id":"svc1","name":"S1","cidrs":[%s]},{"id":"svc2","name":"S2","cidrs":[%s]}]}\n' \
        "$c1" "$c2" > "$cat_file"
    export VPN_ONLY_CATALOG_FILE="$cat_file"

    : > "$LOG_FILE"
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]
    grep -q "ERROR.*exceed.*cap" "$LOG_FILE"
    grep -q "ERROR.*excess prefix(es) of svc2 from" "$LOG_FILE"

    # Exactly 256 prefixes x 2 rules = 512 ip rules; overlapping 198.51.0.0/24 routes only to svc1 (table 2000);
    # 257th prefix (203.0.115.0/24) emits 0 ip rules.
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 512
    assert_line $'16382:\tfrom all to 198.51.0.0/24 lookup 2000'
    refute_line $'16382:\tfrom all to 198.51.0.0/24 lookup 2001'
    assert_line $'16382:\tfrom all to 203.0.113.0/24 lookup 2001'
    assert_line $'16382:\tfrom all to 203.0.114.0/24 lookup 2001'
    refute_line --partial '203.0.115.0/24'

    # svc1 succeeded in full (2000); svc2 had a CIDR dropped by cap -> '-' so status reports degraded.
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output $'svc1 ovpnc1 2000\nsvc2 ovpnc2 -'
}

@test "tunnel_apply: 256-prefix cap ERROR names the costliest carve-outs when exempt addresses split prefixes" {
    load_tunnel_with_vpnonly '{}' 'svc1 svc2' 'svc1=ovpnc1 svc2=ovpnc2'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }

    local cat_file="$BATS_TEST_TMPDIR/catalog-cap-exempt.json"
    local c1="" c2="" i
    for (( i = 0; i < 254; i++ )); do
        c1+="${c1:+,}\"198.51.${i}.0/24\""
    done
    c2="\"198.51.0.0/24\",\"198.51.1.0/24\",\"203.0.113.0/24\",\"203.0.114.0/24\",\"203.0.115.0/24\""
    printf '{"version":1,"services":[{"id":"svc1","name":"S1","cidrs":[%s]},{"id":"svc2","name":"S2","cidrs":[%s]}]}\n' \
        "$c1" "$c2" > "$cat_file"
    export VPN_ONLY_CATALOG_FILE="$cat_file"
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' "198.51.7.9 wgc1 endpoint" > "$VPN_ONLY_EXEMPT_FILE"

    : > "$LOG_FILE"
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    grep -qF "the carve-outs that cost the most: 198.51.7.9 (wgc1 endpoint, +7) (status vpn-only lists every carve-out)" "$LOG_FILE"
}

@test "tunnel_apply: pref_base shift by +1, +2, -2, -1 moves svcroute cleanly and cleans old prefs" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.5"]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    # Start at pref_base=16384 -> svcroute at 16382, slot 0 (wgc1) at 16384, slot 1 (ovpnc1) at 16385.
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    # Shift +1: pref_base=16385 -> svcroute moves to 16383 (pref_base - 2); old 16382 cleared.
    export TUN_DIR_PREF_BASE=16385
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    run ip rule show
    refute_line --regexp '^16382:'
    assert_line $'16385:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'

    # Shift +2: pref_base=16387 -> svcroute moves to 16385 (pref_base - 2); old 16383 cleared.
    export TUN_DIR_PREF_BASE=16387
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16385:\tfrom all to 153.61.0.0/16 lookup 2001'
    run ip rule show
    refute_line --regexp '^16383:'
    assert_line $'16387:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'

    # Shift -2: pref_base=16385 -> slot 0 takes 16385, svcroute moves to 16383 (pref_base - 2);
    # old svcroute rules at 16385 are cleared make-before-break (added at 16383 before any delete at 16385)
    # without touching slot 0's new fwmark rule at 16385.
    local shift_log="$BATS_TEST_TMPDIR/shift_neg2.log"
    : > "$shift_log"
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$shift_log"
        fi
        command ip "$@"
    }
    export TUN_DIR_PREF_BASE=16385
    run tunnel_apply
    assert_success
    unset -f ip
    local last_new_add first_old_del
    last_new_add=$(grep -n '^ip rule add pref 16383 from all to ' "$shift_log" | tail -n 1 | cut -d: -f1)
    first_old_del=$(grep -n '^ip rule del pref 16385' "$shift_log" | head -n 1 | cut -d: -f1)
    [[ -n $last_new_add && -n $first_old_del ]]
    (( last_new_add < first_old_del ))
    refute grep -qx 'ip rule del pref 16385' "$shift_log"

    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    run ip rule show
    assert_line $'16385:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    refute_line --regexp '^16385:.*to 153\.61\.0\.0/16'
    refute_line --regexp '^16387:'

    # Shift -1 when active svcroute is on p1 (16384): trigger swap to 16384 first, then shift -1 to 16384
    # so old 16384 collides with new slot 0 at 16384 and svcroute moves to 16382 (pref_base - 2).
    # First shift -1 from 16385 -> 16384: 16383 is already p1 (16384-1), kept cleanly with zero churn.
    export TUN_DIR_PREF_BASE=16384
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    refute_line --regexp '^16385:.*fwmark 0x10000'

    # Shift -1 again (16384 -> 16383): old svcroute was on 16383 (now slot 0's pref!),
    # so svcroute moves to 16381 (pref_base - 2) make-before-break and old svcroute at 16383 is cleared.
    local shift_neg1_log="$BATS_TEST_TMPDIR/shift_neg1.log"
    : > "$shift_neg1_log"
    ip() {
        if [[ ${1:-} == rule && ( ${2:-} == add || ${2:-} == del ) ]]; then
            echo "ip $*" >> "$shift_neg1_log"
        fi
        command ip "$@"
    }
    export TUN_DIR_PREF_BASE=16383
    run tunnel_apply
    assert_success
    unset -f ip
    last_new_add=$(grep -n '^ip rule add pref 16381 from all to ' "$shift_neg1_log" | tail -n 1 | cut -d: -f1)
    first_old_del=$(grep -n '^ip rule del pref 16383' "$shift_neg1_log" | head -n 1 | cut -d: -f1)
    [[ -n $last_new_add && -n $first_old_del ]]
    (( last_new_add < first_old_del ))
    refute grep -qx 'ip rule del pref 16383' "$shift_neg1_log"

    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line --index 0 $'16381:\tfrom all to 153.61.0.0/16 lookup 2001'
    run ip rule show
    assert_line $'16383:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    refute_line --regexp '^16383:.*to 153\.61\.0\.0/16'
}

@test "tunnel_apply: resolver failure (rc 1) preserves live svcroute rules, records, and route-only slots" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'

    # Corrupt catalog so vpnonly_route_tunnels / vpnonly_forced_entries return rc 1.
    local bad_cat="$BATS_TEST_TMPDIR/bad-catalog.json"
    printf '{broken\n' > "$bad_cat"
    export VPN_ONLY_CATALOG_FILE="$bad_cat"

    : > "$LOG_FILE"
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]
    grep -q "ERROR.*failed to resolve VPN-only forced routes" "$LOG_FILE"

    # Existing svcroute rules, records, and route-only slot are preserved intact.
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    run ip route show table 2000
    assert_line --partial 'default via 10.8.0.1 dev tun11'
}

@test "tunnel_apply: TUN_DIR_OFFLINE_APPLY=1 omits hash on missing valid country ipset but records hash on invalid typo" {
    # Missing valid 2-letter country ipset 'ru' under TUN_DIR_OFFLINE_APPLY=1 -> omits TUN_DIR_HASH.
    load_tunnel_module_with '{"wgc1":{"clients":["192.168.1.5"],"exclude":["ru"]}}'
    use_stateful_iptables
    _ipset_exists() { return 1; }
    TUN_DIR_OFFLINE_APPLY=1 run tunnel_apply
    assert_success
    assert_output --partial "Exclude ipset 'ru' not found"
    [ ! -f "$TUN_DIR_HASH" ]

    # Without TUN_DIR_OFFLINE_APPLY (default 0), existing behavior records TUN_DIR_HASH.
    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]

    # Typo '203.0.113.010' (not a valid 2-letter country code) under TUN_DIR_OFFLINE_APPLY=1 -> still records hash.
    rm -f "$TUN_DIR_HASH"
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"],"exclude":["203.0.113.010"]}}'
    TUN_DIR_OFFLINE_APPLY=1 run tunnel_apply
    assert_success
    assert_output --partial "Exclude ipset '203.0.113.010' not found"
    [ -f "$TUN_DIR_HASH" ]
}

@test "tunnel_stop: clears svcroute rules and records before releasing route-only slots" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    run tunnel_apply
    assert_success
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
    [ -f "$GUARD_STATE_DIR/svcroute.tables" ]
    [ -f "$TUN_DIR_TABLES" ]
    [ -f "$TUN_DIR_ROUTES" ]

    ip() {
        if [[ ( ${1:-} == rule && ${2:-} == del ) || ( ${1:-} == route && ${2:-} == flush ) ]]; then
            echo "ip $*" >> "$BATS_TEST_TMPDIR/stop_order.log"
        fi
        command ip "$@"
    }
    run tunnel_stop
    assert_success

    local svc_del tbl_flush
    svc_del=$(grep -nxF 'ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000' "$BATS_TEST_TMPDIR/stop_order.log" | cut -d: -f1 | head -n 1)
    tbl_flush=$(grep -nxF 'ip route flush table 2000' "$BATS_TEST_TMPDIR/stop_order.log" | cut -d: -f1 | head -n 1)
    [[ -n $svc_del && -n $tbl_flush ]]
    (( svc_del < tbl_flush ))

    run guard_list_svcroute
    refute_output
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
    [ ! -e "$TUN_DIR_TABLES" ]
    [ ! -e "$TUN_DIR_ROUTES" ]
    [ ! -e "$TUN_DIR_HASH" ]
}

@test "tunnel_apply: disabling forced routes on 0-client router tears down route-only slot and svcroute" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6

    export VPN_ONLY_SERVICES=""
    export VPN_ONLY_ROUTES=""
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    refute_output
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
    [ ! -e "$TUN_DIR_TABLES" ]
    [ ! -e "$TUN_DIR_ROUTES" ]
}

@test "tunnel_apply: Keenetic RCI-silent Wireguard0 forced route keeps table 2000, route, and lookup+prohibit svcroute" {
    export VPD_PLATFORM=keenetic
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=Wireguard0'
    use_stateful_iptables
    _rci_get() { return 1; }

    : > /tmp/bats_ip_calls.log
    run tunnel_apply
    assert_success
    [ ! -f "$TUN_DIR_HASH" ]
    grep -qx 'ip route replace default dev nwg0 table 2000' /tmp/bats_ip_calls.log

    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic Wireguard0 2000'
}

@test "tunnel_apply: guard_sync_svcroute failure sets TUNNEL_SVCROUTE_OK=0, omits hash, and keeps previous svcroute.tables" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'

    # Fail ip rule add on the alternate svcroute pref (16383) during live switch.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == add && ${4:-} == 16383 ]]; then
            return 2
        fi
        command ip "$@"
    }
    export VPN_ONLY_ROUTES='anthropic=ovpnc2'
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]

    # Previous svcroute rules, svcroute.tables, live table 2000 route, and slot 0 stay intact
    # so rolled-back 16382 rules are never blackholed.
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'
    run ip route show table 2000
    assert_line --partial 'default via 10.8.0.1 dev tun11'
    run cat "$TUN_DIR_TABLES"
    assert_line '0 ovpnc1'

    # Once ip rule add succeeds again, the next apply finishes the switch and releases slot 0.
    unset -f ip
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    [ -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output '1 ovpnc2'
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc2 2001'
}

@test "tunnel_apply: malformed TUN_DIR_TUNNELS_JSON entries for forced targets allocate route-only slots without crashing" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.5"]},"ovpnc1":"bad","ovpnc2":{"clients":"bad"}}' 'svc1 svc2' 'svc1=ovpnc1 svc2=ovpnc2'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }
    local cat_file="$BATS_TEST_TMPDIR/catalog-malformed.json"
    printf '{"version":1,"services":[{"id":"svc1","name":"S1","cidrs":["198.51.100.0/24"]},{"id":"svc2","name":"S2","cidrs":["203.0.113.0/24"]}]}\n' > "$cat_file"
    export VPN_ONLY_CATALOG_FILE="$cat_file"

    run tunnel_apply
    assert_success
    assert_output --partial "Tunnel 'ovpnc1' has invalid config (expected object, got string); allocating route-only slot"
    assert_output --partial "Tunnel 'ovpnc2' has invalid clients (expected array, got string); allocating route-only slot"
    refute_output --partial "Tunnel 'ovpnc1' has invalid config (expected object, got string); skipping"
    refute_output --partial "Tunnel 'ovpnc2' has invalid clients (expected array, got string); skipping"
    [ -f "$TUN_DIR_HASH" ]

    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc1\n2 ovpnc2'
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 4
    assert_line $'16382:\tfrom all to 198.51.100.0/24 lookup 2001'
    assert_line $'16382:\tfrom all to 203.0.113.0/24 lookup 2002'

    # Second apply exercises _tunnel_marks_present on the malformed entries and stays up-to-date.
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
}

@test "tunnel_apply: split resolver failure (route_tunnels ok, forced_entries rc 1) allocates no half-resolved slots" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }

    run tunnel_apply
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'

    # Simulate split failure: vpnonly_route_tunnels succeeds with a new tunnel while vpnonly_forced_entries fails.
    vpnonly_route_tunnels() { printf 'ovpnc2\n'; return 0; }
    vpnonly_forced_entries() { return 1; }

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
}

@test "tunnel_apply: VPN_ONLY_FORCED_MAX_PREFIXES=0 logs ERROR, sets TUNNEL_SVCROUTE_OK=0, and omits hash" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    export VPN_ONLY_FORCED_MAX_PREFIXES=0

    : > "$LOG_FILE"
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]
    grep -q "ERROR.*exceed safety cap (0)" "$LOG_FILE"
    run guard_list_svcroute
    refute_output
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 -'
}

@test "_tunnel_svcroute_target_valid: rejects case-insensitive xray/main, dot segments, and unsafe chars" {
    load_tunnel_module
    local bad
    for bad in "" "xray" "XRAY" "Xray" "main" "MAIN" "Main" "." ".." "wg:0" "ovpn/1" "a=b" "wg 0"; do
        run _tunnel_svcroute_target_valid "$bad"
        assert_failure
    done
    local good
    for good in "ovpnc1" "wgc1" "wg0.5" "OpenVPN0" "my-tun_1"; do
        run _tunnel_svcroute_target_valid "$good"
        assert_success
    done
}

@test "_tunnel_svcroute_present: detects deleted svcroute rules and triggers repair while config hash is unchanged" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    run tunnel_apply
    assert_success
    [ -f "$TUN_DIR_HASH" ]
    local orig_hash
    orig_hash="$(cat "$TUN_DIR_HASH")"

    # Intact -> _tunnel_svcroute_present returns 0, second tunnel_apply stays up-to-date.
    run _tunnel_svcroute_present
    assert_success
    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"

    # Delete a single svcroute ip rule while TUN_DIR_HASH is unchanged -> _tunnel_svcroute_present fails.
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000
    run _tunnel_svcroute_present
    assert_failure

    # tunnel_apply repairs the deleted svcroute rule even though the config hash has not changed.
    run tunnel_apply
    assert_success
    refute_output --partial "Rules are applied and up-to-date"
    assert_equal "$(cat "$TUN_DIR_HASH")" "$orig_hash"
    run _tunnel_svcroute_present
    assert_success
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16383:\tfrom all to 153.61.0.0/16 prohibit'

    # Missing svcroute.tables -> _tunnel_svcroute_present fails and tunnel_apply recreates it.
    rm -f "$GUARD_STATE_DIR/svcroute.tables"
    run _tunnel_svcroute_present
    assert_failure
    run tunnel_apply
    assert_success
    [ -s "$GUARD_STATE_DIR/svcroute.tables" ]
    run _tunnel_svcroute_present
    assert_success
}

@test "tunnel_apply: leaves foreign svcroute-shaped rule at 16382 untouched when no svcroute state files or forced routes exist" {
    # 1. Zero tunnels configured (Xray-only install) + foreign rule at 16382.
    load_tunnel_with_vpnonly '{}' '' ''
    use_stateful_iptables
    ip rule add pref 16382 from all to 10.20.0.0/16 lookup 50

    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 10.20.0.0/16 lookup 50'

    # 2. Regular tunnels configured with no forced VPN-only routes -> foreign rule still stays untouched.
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.5"]}}'
    run tunnel_apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 10.20.0.0/16 lookup 50'
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
}

@test "tunnel_apply: failing to clear old 16382 svcroute during tunnel switch sets TUNNEL_SVCROUTE_OK=0, withholds hash, keeps old slot, and finishes on retry" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_and_tun12_addressed
    nvram() {
        case "$*" in
            "get vpn_client1_rgw"|"get vpn_client2_rgw") printf '2\n' ;;
            *) command nvram "$@" ;;
        esac
    }

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    [ -f "$TUN_DIR_HASH" ]
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'

    # Switch to ovpnc2 while deleting old 16382 rules fails: 16383 rules go in, old 16382 lingers.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16382 ]]; then
            return 2
        fi
        command ip "$@"
    }
    export VPN_ONLY_ROUTES='anthropic=ovpnc2'
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]

    # Old slot 0 (table 2000) and svcroute.tables MUST NOT be released while 16382 lingers.
    run cat "$TUN_DIR_TABLES"
    assert_line '0 ovpnc1'
    assert_line '1 ovpnc2'
    run ip route show table 2000
    assert_line --partial 'default via 10.8.0.1 dev tun11'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'
    run guard_list_svcroute
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'

    # Once ip rule del succeeds, next tunnel_apply clears 16382, updates svcroute.tables, writes hash, and releases slot 0.
    unset -f ip
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    [ -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output '1 ovpnc2'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc2 2001'
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 6
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    refute_line --partial '16382:'
}

@test "_tunnel_svcroute_present: fails when lookup appears after prohibit on active pref and tunnel_apply restores order" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run _tunnel_svcroute_present
    assert_success

    # Invert order on active pref 16382: delete lookup and re-add it AFTER prohibit.
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000
    ip rule add pref 16382 from all to 153.61.0.0/16 lookup 2000

    # _tunnel_svcroute_present must reject the inverted order even though both rules exist.
    run _tunnel_svcroute_present
    assert_failure

    # Next tunnel_apply rebuilds svcroute in the correct lookup-before-prohibit order.
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run _tunnel_svcroute_present
    assert_success
}

@test "_tunnel_svcroute_sync: propagates guard_clear_svcroute failure (sets TUNNEL_SVCROUTE_OK=0, withholds hash, keeps records)" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    [ -f "$TUN_DIR_HASH" ]

    # Switch anthropic to block-only while ip rule del on 16382 fails.
    VPN_ONLY_ROUTES=""
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16382 ]]; then
            return 2
        fi
        command ip "$@"
    }
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    [ ! -f "$TUN_DIR_HASH" ]
    [ -f "$GUARD_STATE_DIR/svcroute" ]
    [ -f "$GUARD_STATE_DIR/svcroute.lines" ]
    [ -f "$GUARD_STATE_DIR/svcroute.tables" ]

    # Retry once ip rule del succeeds -> clears svcroute and writes hash.
    unset -f ip
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    [ -f "$TUN_DIR_HASH" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
}

@test "tunnel_apply: keeps old route-only slot and table in TUN_DIR_TABLES when guard_clear_svcroute fails on tunnel -> block" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run grep -E '^[0-9]+ ovpnc1$' "$TUN_DIR_TABLES"
    assert_success
    local ovpn_idx="${output%% *}"
    local ovpn_tbl
    ovpn_tbl="$(vpd_tunnel_table ovpnc1 "$ovpn_idx")"

    # Switch anthropic to block-only while ip rule del on 16382 fails (wgc1 stays as regular tunnel).
    VPN_ONLY_ROUTES=""
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16382 ]]; then
            return 2
        fi
        command ip "$@"
    }
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 0
    # Old route-only slot ovpnc1 MUST remain in TUN_DIR_TABLES while live svcroute rules still reference it.
    run grep -qxF "$ovpn_idx ovpnc1" "$TUN_DIR_TABLES"
    assert_success
    run ip route show table "$ovpn_tbl"
    assert_line --partial "default"

    # Once ip rule del succeeds, next tunnel_apply clears svcroute and releases ovpnc1 slot.
    unset -f ip
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run grep -qxF "$ovpn_idx ovpnc1" "$TUN_DIR_TABLES"
    assert_failure
}

@test "tunnel_stop: returns 1 and preserves svcroute-referenced slot table bindings when guard_clear_svcroute fails" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run grep -E '^[0-9]+ ovpnc1$' "$TUN_DIR_TABLES"
    assert_success
    local ovpn_idx="${output%% *}"
    local ovpn_tbl
    ovpn_tbl="$(vpd_tunnel_table ovpnc1 "$ovpn_idx")"

    # Fail ip rule del on 16382 during tunnel_stop.
    ip() {
        if [[ ${1:-} == rule && ${2:-} == del && ${4:-} == 16382 ]]; then
            return 2
        fi
        command ip "$@"
    }
    run tunnel_stop
    assert_failure 1

    # Slot referenced by live svcroute rules stays recorded in TUN_DIR_TABLES and its table is NOT flushed;
    # unreferenced wgc1 slot is released.
    unset -f ip
    [ -f "$TUN_DIR_TABLES" ]
    run grep -qxF "$ovpn_idx ovpnc1" "$TUN_DIR_TABLES"
    assert_success
    run grep -E '^[0-9]+ wgc1$' "$TUN_DIR_TABLES"
    assert_failure
    run ip route show table "$ovpn_tbl"
    assert_line --partial "default"
    [ -f "$GUARD_STATE_DIR/svcroute" ]

    # Retry succeeds and cleans up remaining slot and records.
    run tunnel_stop
    assert_success
    [ ! -e "$TUN_DIR_TABLES" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
}

@test "_tunnel_routes_write: records Keenetic firmware tunnel slot when RCI was silent so ensure-routes retries once UP" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=OpenVPN0'
    use_stateful_iptables

    # Simulate Keenetic with silent RCI: platform_tunnels_inventory fails with only main,
    # vpd_tunnel_unlisted_reason fails (not Merlin out-of-policy),
    # vpd_tunnel_iface returns convention name ovpn_br0, vpd_tunnel_table returns 2000+idx.
    platform_name() { printf 'keenetic\n'; }
    platform_tunnels() { printf 'main\n'; }
    platform_tunnels_inventory() { printf 'main\n'; return 1; }
    platform_tunnel_unlisted_reason() { return 1; }
    platform_tunnel_iface() {
        [[ $1 == OpenVPN0 ]] && { printf 'ovpn_br0\n'; return 0; }
        return 1
    }
    platform_tunnel_table() {
        case "$1" in
            main) printf 'main\n' ;;
            OpenVPN0) printf '%d\n' $((2000 + $2)) ;;
            *) return 1 ;;
        esac
    }
    platform_tunnel_route() { return 1; }

    tunnel_apply > /dev/null
    [ -s "$TUN_DIR_ROUTES" ]
    run cat "$TUN_DIR_ROUTES"
    assert_line 'ovpn_br0 2000'

    # Once ovpn_br0 comes UP with no default route in table 2000, vpd_routes_missing detects it.
    ip_links "ovpn_br0 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
    run vpd_routes_missing
    assert_success
    assert_line 'ovpn_br0'
}

@test "tunnel_stop: reports failure when delete_fw_chain fails even under || stop_rc=\$? (errexit disabled)" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' '' ''
    use_stateful_iptables
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    [ -f "$TUN_DIR_HASH" ]

    delete_fw_chain() { return 1; }
    local stop_rc=0
    local out
    out="$(tunnel_stop 2>&1)" || stop_rc=$?
    assert_equal "$stop_rc" 1
    [[ $out != *"Removed chain: $TUN_DIR_CHAIN"* ]]
    [[ $out != *"Tunnel Director stopped"* ]]
}

@test "tunnel_apply: excludes clientless route-only VPN-only slots from fuse tunnel.slots on rebuild and up-to-date paths" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    # 1. Rebuild path: wgc1 (slot 0, has client) is in tunnel.slots; ovpnc1 (slot 1, route-only) is NOT.
    tunnel_apply > /dev/null
    local ovpn_idx ovpn_mark wgc_idx wgc_mark
    wgc_idx="$(awk '$2 == "wgc1" { print $1; exit }' "$TUN_DIR_TABLES")"
    ovpn_idx="$(awk '$2 == "ovpnc1" { print $1; exit }' "$TUN_DIR_TABLES")"
    wgc_mark="$(_tunnel_mark_hex "$wgc_idx")"
    ovpn_mark="$(_tunnel_mark_hex "$ovpn_idx")"

    run guard_held tunnel.slots
    assert_line --partial "fwmark ${wgc_mark}/"
    refute_line --partial "fwmark ${ovpn_mark}/"

    # 2. Up-to-date path: still excludes route-only ovpnc1 from tunnel.slots.
    tunnel_apply > /dev/null
    run guard_held tunnel.slots
    assert_line --partial "fwmark ${wgc_mark}/"
    refute_line --partial "fwmark ${ovpn_mark}/"
}

@test "tunnel_apply: retries forced-tunnel slot allocation after releasing old slot under 1-slot mark mask" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    export BATS_IP_ADDRS_FILE="$BATS_TEST_TMPDIR/addrs"
    printf '%s\n' "br0 192.168.1.1/24" "tun11 10.8.0.2/24" "tun12 10.8.2.2/24" > "$BATS_IP_ADDRS_FILE"
    ovpn_mode 1 2
    ovpn_mode 2 2
    # 1-bit mark field -> _tunnel_mark_field_max=1 (only slot 0 exists).
    TUN_DIR_MARK_MASK="0x00010000"
    TUN_DIR_MARK_SHIFT=16

    # 1. Initial apply: anthropic -> ovpnc1 occupies slot 0 (table 2000).
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc1 2000'

    # 2. Switch anthropic -> ovpnc2: old slot 0 (ovpnc1) occupies the only slot during first pass,
    #    gets released in Step 3, and retry allocates slot 0 to ovpnc2 with lookup 2000 (NOT prohibit-only).
    export VPN_ONLY_ROUTES='anthropic=ovpnc2'
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1
    [ -f "$TUN_DIR_HASH" ]
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc2'
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic ovpnc2 2000'
    run guard_list_svcroute
    assert_line --partial 'from all to 153.61.0.0/16 lookup 2000'
}

@test "tunnel_apply: prioritizes client-carrying tunnels over clientless forced VPN-only tunnels on cold start under 1-slot mask" {
    # ovpnc1 (clients: []) appears BEFORE wgc1 (clients: [192.168.1.50]) in JSON,
    # and vpn_only.routes points to ovpnc1 under a 1-slot mark mask.
    load_tunnel_with_vpnonly '{"ovpnc1":{"clients":[],"exclude":[]},"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"
    TUN_DIR_MARK_MASK="0x00010000"
    TUN_DIR_MARK_SHIFT=16

    tunnel_apply > /dev/null

    # Client-carrying wgc1 MUST get the single slot 0; route-only ovpnc1 must not displace it.
    run cat "$TUN_DIR_TABLES"
    assert_output '0 wgc1'
    run iptables -t mangle -S TUN_DIR
    assert_line --partial '192.168.1.50'
}

@test "_tunnel_svcroute_resolve_table: rejects unlisted wgc1 on Merlin when rt_tables is validly empty (rc 0)" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=wgc1'
    use_stateful_iptables
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    # Merlin successfully reads rt_tables with 0 VPN tunnels (rc 0, prints only main).
    platform_name() { printf 'merlin\n'; }
    platform_tunnels() { printf 'main\n'; return 0; }
    platform_tunnel_unlisted_reason() { return 1; }
    platform_tunnel_iface() {
        [[ $1 == wgc1 ]] && { printf 'wgc1\n'; return 0; }
        return 1
    }
    platform_tunnel_table() {
        case "$1" in
            main) printf 'main\n' ;;
            wgc1) printf '%d\n' $((2000 + $2)) ;;
            *) return 1 ;;
        esac
    }

    tunnel_apply > /dev/null
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic wgc1 -'
    run guard_list_svcroute
    refute_line --partial 'lookup 2000'
    assert_line --partial 'from all to 153.61.0.0/16 prohibit'
}

@test "tunnel_apply_svcroute_only: preserves slot marked by live TUN_DIR_NEW after interrupted rename when saved config has no clients for it" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc1'

    # Simulate interrupted swap rename: PREROUTING jumps to TUN_DIR_NEW while TUN_DIR is gone.
    iptables -t mangle -E TUN_DIR TUN_DIR_NEW

    # Saved config no longer lists clients for wgc1, but TUN_DIR_NEW is still marking 0x10000.
    TUN_DIR_TUNNELS_JSON='{}'
    run tunnel_apply_svcroute_only
    assert_success

    run cat "$TUN_DIR_TABLES"
    assert_line '0 wgc1'
    assert_line '1 ovpnc1'
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    run ip route show table 2000
    assert_line --partial 'default dev wgc1'
}

# advanced.tunnel_director.chain saved under a new name, wgc1's clients taken off, nothing applied
# yet: PREROUTING still jumps to the chain the last apply named, which marks them for slot 0. The
# configured name finds no chain, but the slot those marks reach stays until a full apply.
@test "tunnel_apply_svcroute_only: preserves a slot the live chain marks under the name the last apply gave it" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc1'

    TUN_DIR_CHAIN=TD2
    TUN_DIR_TUNNELS_JSON='{}'
    run tunnel_apply_svcroute_only
    assert_success

    run cat "$TUN_DIR_TABLES"
    assert_line '0 wgc1'
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    run ip route show table 2000
    assert_line --partial 'default dev wgc1'
}

@test "tunnel_apply_svcroute_only: preserves all previous slots when mangle cannot be listed" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    TUN_DIR_TUNNELS_JSON='{}'

    # iptables -t mangle -S fails -> must preserve 0 wgc1, which no client of the config holds.
    iptables() {
        if [[ $* == "-t mangle -S" ]]; then
            return 1
        fi
        command iptables "$@"
    }
    run tunnel_apply_svcroute_only
    assert_success
    unset -f iptables

    run cat "$TUN_DIR_TABLES"
    assert_line '0 wgc1'
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    run ip route show table 2000
    assert_line --partial 'default dev wgc1'
}

# The full apply that allocated a route-only slot on a router without clients recorded its hash.
# Released by apply vpn-only, the last slot takes the hash with it while no TUN_DIR chain is in
# mangle: kept, it would make the next full apply with no tunnels tear down what is already gone
# (tunnel_stop). While a chain is there the hash stays: that apply tears the chain down anyway.
@test "tunnel_apply_svcroute_only: releasing the last route-only slot drops TUN_DIR_HASH only while no TUN_DIR chain is in mangle" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2

    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    [ -f "$TUN_DIR_HASH" ]

    # 1. A TUN_DIR chain is in mangle: the hash stays.
    iptables -t mangle -N TUN_DIR
    VPN_ONLY_ROUTES=""
    run tunnel_apply_svcroute_only
    assert_success
    [ ! -e "$TUN_DIR_TABLES" ]
    [ -f "$TUN_DIR_HASH" ]

    # 2. No chain: the hash goes with the last slot, and the next full apply has nothing to stop.
    iptables -t mangle -X TUN_DIR
    VPN_ONLY_ROUTES="anthropic=ovpnc1"
    run tunnel_apply_svcroute_only
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    VPN_ONLY_ROUTES=""
    run tunnel_apply_svcroute_only
    assert_success
    [ ! -e "$TUN_DIR_TABLES" ]
    [ ! -e "$TUN_DIR_HASH" ]

    run tunnel_apply
    assert_success
    assert_output --partial "No tunnels configured"
    refute_output --partial "Tunnel Director stopped"
}

# The hash covers the configuration, not the slots apply vpn-only moves. A full apply whose
# configuration is again the one the hash was recorded for - the forced tunnel switched by apply
# vpn-only, then back by hand - took the up-to-date path over the slots apply vpn-only left: the
# service's tunnel had none, and its routes were prohibit alone while the tunnel was up.
@test "tunnel_apply_svcroute_only: a full apply after it moved a forced slot routes the service through its tunnel again" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_and_tun12_addressed
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 wgc1\n1 ovpnc1'

    VPN_ONLY_ROUTES='anthropic=ovpnc2'
    run tunnel_apply_svcroute_only
    assert_success
    run cat "$TUN_DIR_TABLES"
    refute_line --partial 'ovpnc1'

    VPN_ONLY_ROUTES='anthropic=ovpnc1'
    run tunnel_apply
    assert_success
    run guard_list_svcroute
    assert_line --regexp 'from all to 153\.61\.0\.0/16 lookup [0-9]+'
}

# Not on every apply vpn-only, though: one that leaves the slots as they were leaves the hash, and
# the next full apply finds its rules up to date instead of rebuilding them.
@test "tunnel_apply_svcroute_only: keeps TUN_DIR_HASH while the slots stay as they were" {
    load_tunnel_with_vpnonly '{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    run tunnel_apply_svcroute_only
    assert_success

    run tunnel_apply
    assert_success
    assert_output --partial "Rules are applied and up-to-date"
}

# A tunnel id is a name, and a name can be digits alone: the interfaces "01" and "1" are two
# tunnels. awk compares two numeric strings as numbers, and the service forced through "1" took the
# slot of "01", which carries clients: its route went into their table, and they followed it.
@test "tunnel_apply_svcroute_only: gives a tunnel named 1 a slot of its own beside one named 01" {
    load_tunnel_with_vpnonly '{"01":{"clients":["192.168.1.50"],"exclude":[]}}' 'anthropic' ''
    use_stateful_iptables
    export TUN_DIR_INTERFACES="01 1"
    ip_links "01 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420" "1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output '0 01'

    VPN_ONLY_ROUTES='anthropic=1'
    run tunnel_apply_svcroute_only
    assert_success
    run cat "$TUN_DIR_TABLES"
    assert_line '0 01'
    assert_line --regexp '^[1-9][0-9]* 1$'
    run ip route show table 2000
    assert_line --partial 'default dev 01'
    run guard_list_svcroute
    assert_line --partial 'from all to 153.61.0.0/16 lookup'
    refute_line --partial 'lookup 2000'
}

# The same in a full apply's rebuild: each tunnel keeps the slot the last apply gave it, by its own
# name, not by the number its name reads as.
@test "tunnel_apply: keeps the slots of tunnels named 01 and 1 apart across a rebuild" {
    load_tunnel_with_vpnonly '{"01":{"clients":["192.168.1.50"],"exclude":[]},"1":{"clients":["192.168.1.51"],"exclude":[]}}' '' ''
    use_stateful_iptables
    export TUN_DIR_INTERFACES="01 1"
    ip_links "01 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420" "1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"

    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 01\n1 1'

    TUN_DIR_FORCE_REBUILD=1 tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output $'0 01\n1 1'
    run ip route show table 2000
    assert_line --partial 'default dev 01'
    run ip route show table 2001
    assert_line --partial 'default dev 1'
}

@test "tunnel_apply: evicts previously allocated route-only VPN-only slot to give a newly added client tunnel priority on a 1-slot mask" {
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=ovpnc1'
    use_stateful_iptables
    tun11_addressed
    ovpn_mode 1 2
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"
    TUN_DIR_MARK_MASK="0x00010000"
    TUN_DIR_MARK_SHIFT=16

    # 1. Initial apply: route-only ovpnc1 takes the single slot 0 (table 2000).
    tunnel_apply > /dev/null
    run cat "$TUN_DIR_TABLES"
    assert_output '0 ovpnc1'
    run guard_list_svcroute
    assert_line --partial 'from all to 153.61.0.0/16 lookup 2000'

    # 2. Add client-carrying tunnel wgc1 while keeping anthropic -> ovpnc1.
    #    Client tunnel MUST take slot 0 on this apply (matching cold-start priority),
    #    after switching svcroute to prohibit-only and releasing the old route-only slot.
    TUN_DIR_TUNNELS_JSON='{"wgc1":{"clients":["192.168.1.50"],"exclude":[]}}'
    : > /tmp/bats_ip_calls.log
    tunnel_apply > /dev/null

    run cat "$TUN_DIR_TABLES"
    assert_output '0 wgc1'
    run iptables -t mangle -S TUN_DIR
    assert_line --partial '-s 192.168.1.50'
    assert_line --partial '--set-xmark 0x10000/0x10000'
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0x10000 lookup 2000'
    run ip route show table 2000
    assert_line --partial 'default dev wgc1'
    run guard_list_svcroute
    refute_line --partial 'lookup 2000'
    assert_line --partial 'from all to 153.61.0.0/16 prohibit'

    # Verify ordering: old svcroute lookup 2000 was removed before flushing table 2000.
    local del_line flush_line
    del_line="$(grep -n 'ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2000' /tmp/bats_ip_calls.log | head -n 1 | cut -d: -f1)"
    flush_line="$(grep -n 'ip route flush table 2000' /tmp/bats_ip_calls.log | head -n 1 | cut -d: -f1)"
    [[ -n $del_line && -n $flush_line && $del_line -lt $flush_line ]]
}

@test "tunnel_apply: Keenetic authoritative empty RCI fails closed for Wireguard0 in svcroute even when nwg0 is UP" {
    export VPD_PLATFORM=keenetic
    load_tunnel_with_vpnonly '{}' 'anthropic' 'anthropic=Wireguard0'
    use_stateful_iptables
    ip_links "nwg0 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"
    _rci_get() {
        case "${1:-}" in
            show/interface) printf '{}\n'; return 0 ;;
            *) return 1 ;;
        esac
    }

    tunnel_apply > /dev/null
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output 'anthropic Wireguard0 -'
    run guard_list_svcroute
    refute_line --partial 'lookup 2000'
    assert_line --partial 'from all to 153.61.0.0/16 prohibit'
}

@test "tunnel_apply: svcroute rules skip an exempt address and the minute check stays quiet" {
    load_tunnel_with_vpnonly '{}' 'svc1' 'svc1=ovpnc1'
    use_stateful_iptables
    use_stateful_ipset
    tun11_addressed
    ovpn_mode 1 2
    local cat_file="$BATS_TEST_TMPDIR/catalog-exempt.json"
    printf '{"version":2,"services":[{"id":"svc1","name":"S1","cidrs":["198.51.100.0/24","203.0.113.0/24"]}]}\n' > "$cat_file"
    export VPN_ONLY_CATALOG_FILE="$cat_file"
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    printf '%s\n' "198.51.100.7 vpn endpoint 198.51.100.7" > "$VPN_ONLY_EXEMPT_FILE"

    vpnonly_apply > /dev/null
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1

    # 198.51.100.0/24 around .7 is 8 pieces, plus the untouched /24: 9 prefixes, 18 rules.
    run guard_list_svcroute
    assert_equal "${#lines[@]}" 18
    refute_line --partial "198.51.100.0/24"
    refute_line --partial "198.51.100.7"
    assert_line $'16382:\tfrom all to 198.51.100.128/25 lookup 2000'
    assert_line $'16382:\tfrom all to 203.0.113.0/24 lookup 2000'

    run vpnonly_routes_needs_repair
    assert_failure
}

@test "vpnonly_routes_needs_repair: detects stale svcroute destinations after a carve-out changes FORCED_CIDRS" {
    load_tunnel_with_vpnonly '{}' 'svc1' 'svc1=ovpnc1'
    use_stateful_iptables
    use_stateful_ipset
    tun11_addressed
    ovpn_mode 1 2
    local cat_file="$BATS_TEST_TMPDIR/catalog-exempt-drift.json"
    printf '{"version":2,"services":[{"id":"svc1","name":"S1","cidrs":["198.51.100.0/24","203.0.113.0/24"]}]}\n' > "$cat_file"
    export VPN_ONLY_CATALOG_FILE="$cat_file"
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"

    vpnonly_apply > /dev/null
    tunnel_apply > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1

    run vpnonly_routes_needs_repair
    assert_failure

    printf '%s\n' "198.51.100.7 vpn endpoint 198.51.100.7" > "$VPN_ONLY_EXEMPT_FILE"
    vpnonly_apply > /dev/null

    run vpnonly_routes_needs_repair
    assert_success

    tunnel_apply_svcroute_only > /dev/null
    assert_equal "$TUNNEL_SVCROUTE_OK" 1

    run vpnonly_routes_needs_repair
    assert_failure
}

# Scale: all five catalog services forced (171 prefixes, 342 svcroute rules). The checks run in a
# clean bash, since bats' DEBUG trap multiplies the cost of every command; each takes the faster of
# two runs. Before the listings were indexed once, the forced filter check read the whole filter
# listing once per prefix and status re-read the rules per prefix: 3.4 s and 8.2 s here.
@test "scale: the minute check and status stay fast with all five catalog services forced" {
    load_tunnel_with_vpnonly '{}' 'anthropic telegram meta google cloudflare' \
        'anthropic=ovpnc1 telegram=ovpnc1 meta=ovpnc1 google=ovpnc1 cloudflare=ovpnc1'
    use_stateful_iptables
    use_stateful_ipset
    tun11_addressed
    ovpn_mode 1 2
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    vpnonly_apply > /dev/null 2>&1
    tunnel_apply > /dev/null 2>&1
    assert_equal "$(guard_list_svcroute | wc -l)" 342

    export LIB_DIR
    run bash -c '
        source "$LIB_DIR/common.sh" >/dev/null 2>&1
        source "$LIB_DIR/firewall.sh"
        source "$LIB_DIR/guard.sh"
        source "$LIB_DIR/ipset.sh" --source-only
        source "$LIB_DIR/vpnonly.sh" --source-only
        source "$LIB_DIR/tunnel.sh" --source-only
        nvram() { case "$*" in "get vpn_client1_rgw") printf "2\n" ;; *) command nvram "$@" ;; esac; }
        set +e
        best() {
            local t0 t1 ms best_ms=999999 i rc
            for i in 1 2; do
                t0=$(date +%s%N); rc=0; "$@" >/dev/null 2>&1 || rc=$?; t1=$(date +%s%N)
                ms=$(( (t1 - t0) / 1000000 ))
                (( ms < best_ms )) && best_ms=$ms
            done
            printf "%s rc=%s ms=%s\n" "$1" "$rc" "$best_ms"
        }
        best vpnonly_needs_repair
        best vpnonly_routes_needs_repair
        best vpnonly_status_json
    '
    assert_success
    local needs_ms routes_ms status_ms
    needs_ms="$(sed -n 's/^vpnonly_needs_repair rc=1 ms=//p' <<< "$output")"
    routes_ms="$(sed -n 's/^vpnonly_routes_needs_repair rc=1 ms=//p' <<< "$output")"
    status_ms="$(sed -n 's/^vpnonly_status_json rc=0 ms=//p' <<< "$output")"
    [[ -n $needs_ms && -n $routes_ms && -n $status_ms ]] || fail "unexpected output: $output"
    (( needs_ms < 1500 )) || fail "vpnonly_needs_repair took ${needs_ms} ms (healthy, five services forced)"
    (( routes_ms < 1500 )) || fail "vpnonly_routes_needs_repair took ${routes_ms} ms (healthy, five services forced)"
    (( status_ms < 3000 )) || fail "vpnonly_status_json took ${status_ms} ms (five services forced)"
}
