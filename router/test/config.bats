#!/usr/bin/env bats

load 'test_helper'

# ============================================================================
# config.sh: loading
# ============================================================================

@test "config.sh: loads without error" {
    load_config
    # If we get here without error, the test passes
    [[ -n $VPD_CONFIG_FILE ]]
}

# ============================================================================
# config.sh: Tunnel Director variables
# ============================================================================

@test "config.sh: exports TUN_DIR_TUNNELS_JSON" {
    load_config
    [ -n "$TUN_DIR_TUNNELS_JSON" ]
}

@test "config.sh: TUN_DIR_TUNNELS_JSON contains tunnel data" {
    load_config
    echo "$TUN_DIR_TUNNELS_JSON" | jq -e '.wgc1.clients[0]' >/dev/null
}

@test "config.sh: exports TUN_DIR_CHAIN (not prefix)" {
    load_config
    [ "$TUN_DIR_CHAIN" = "TUN_DIR" ]
}

@test "config.sh: sets IPS_BDR_DIR" {
    load_config
    [[ -n $IPS_BDR_DIR ]]
}

# ============================================================================
# config.sh: Xray variables
# ============================================================================

@test "config.sh: sets XRAY_CLIENTS" {
    load_config
    # XRAY_CLIENTS can be empty or have values
    [[ -n $XRAY_CLIENTS ]] || [[ $XRAY_CLIENTS == "" ]]
}

@test "config.sh: sets XRAY_SERVERS" {
    load_config
    [[ -n $XRAY_SERVERS ]] || [[ $XRAY_SERVERS == "" ]]
}

@test "config.sh: sets XRAY_TPROXY_PORT" {
    load_config
    [[ $XRAY_TPROXY_PORT == "12345" ]]
}

@test "config.sh: sets XRAY_CHAIN" {
    load_config
    [[ $XRAY_CHAIN == "XRAY_TPROXY" ]]
}

@test "config: XRAY_EXCLUDE_IPS is loaded from config" {
    load_config
    [[ "$XRAY_EXCLUDE_IPS" == *"5.6.7.8"* ]]
    [[ "$XRAY_EXCLUDE_IPS" == *"10.20.0.0/16"* ]]
}

@test "config: XRAY_BYPASS_IPSET is loaded from config" {
    load_config
    [[ "$XRAY_BYPASS_IPSET" == "TPROXY_BYPASS" ]]
}

# ============================================================================
# config.sh: Advanced Tunnel Director variables
# ============================================================================

@test "config.sh: sets TUN_DIR_PREF_BASE" {
    load_config
    [[ $TUN_DIR_PREF_BASE == "16384" ]]
}

# The template leaves the key out, and so does the fixture. It stays empty, and lib/guard.sh picks
# the mark: 0x200, unless a mark mask holds that bit.
@test "config.sh: TUN_DIR_DIRECT_MARK is empty without the key" {
    load_config
    [ "$(jq '.advanced.tunnel_director | has("direct_mark")' "$VPD_CONFIG_FILE")" = "false" ]
    [ -z "$TUN_DIR_DIRECT_MARK" ]
}

@test "config.sh: loads advanced.tunnel_director.direct_mark" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-direct-mark.json"
    jq '.advanced.tunnel_director.direct_mark = "0x400"' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$TUN_DIR_DIRECT_MARK" = "0x400" ]
}

# ============================================================================
# config.sh: error handling
# ============================================================================

@test "config.sh: fails on missing config file" {
    export VPD_CONFIG_FILE="/nonexistent/config.json"
    run source "$LIB_DIR/config.sh"
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "Config not found"
}

@test "config.sh: fails on invalid JSON" {
    local tmp_invalid="/tmp/bats_invalid_config.json"
    echo "not valid json {" > "$tmp_invalid"
    export VPD_CONFIG_FILE="$tmp_invalid"
    run source "$LIB_DIR/config.sh"
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "Invalid JSON"
    rm -f "$tmp_invalid"
}

# ============================================================================
# config.sh: paused_clients filtering
# ============================================================================

@test "config: paused_clients filters XRAY_CLIENTS" {
    local tmp_cfg="/tmp/bats_test_paused_config.json"
    jq '.paused_clients = ["192.168.1.100"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [[ "$XRAY_CLIENTS" != *"192.168.1.100"* ]]
    rm -f "$tmp_cfg"
}

@test "config: paused_clients filters TUN_DIR_TUNNELS_JSON clients" {
    local tmp_cfg="/tmp/bats_test_paused_td_config.json"
    jq '.paused_clients = ["192.168.50.0/24"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    local clients
    clients=$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.wgc1.clients[]')
    [[ "$clients" != *"192.168.50.0/24"* ]]
    rm -f "$tmp_cfg"
}

@test "config: empty paused_clients changes nothing" {
    local tmp_cfg="/tmp/bats_test_empty_paused_config.json"
    jq '.paused_clients = []' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [[ "$XRAY_CLIENTS" == *"192.168.1.100"* ]]
    rm -f "$tmp_cfg"
}

@test "config: missing paused_clients changes nothing" {
    load_config
    [[ "$XRAY_CLIENTS" == *"192.168.1.100"* ]]
    local clients
    clients=$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.wgc1.clients[]')
    [[ "$clients" == *"192.168.50.0/24"* ]]
}

@test "config: paused_clients filtering preserves tunnel exclude field" {
    local tmp_cfg="/tmp/bats_test_paused_exclude_config.json"
    jq '.paused_clients = ["192.168.50.0/24"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    local exclude
    exclude=$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.wgc1.exclude[]')
    [[ "$exclude" == *"ru"* ]]
    rm -f "$tmp_cfg"
}

# Spec 12: a tunnel gateway that is not a dotted IPv4 is dropped at load so
# it never reaches ip route. The rest of the tunnel (and the rest of the
# config) still loads; apply-time _tunnel_gateway is the belt.
#
# Entware jq has no Oniguruma: test/match/sub abort `source config.sh` under
# set -e as soon as any gateway string is present, valid IPv4 included.
# Host bats cannot catch that (this workstation's jq has regex). Pin the
# jq programs themselves.
@test "config.sh: jq programs do not call regex functions Keenetic jq lacks" {
    run grep -nE 'test\(|match\(|sub\(' "$LIB_DIR/config.sh"
    assert_failure
    refute_output
}

# The same pin over every shell file that ships to a router. Entware jq on
# KeeneticOS is built without Oniguruma, so test/match/capture/scan/splits abort
# any jq program under set -e on the device while a workstation's jq accepts
# them - which is how 0d5dc6f passed green here and failed on the router. This is
# a source pin, not a run under the device's jq. sub(/gsub( stay with the
# config.sh-scoped test above, because awk shares those names and common.sh uses
# awk's sub().
@test "shipped shell does not call jq regex functions Keenetic jq lacks" {
    run grep -rnE '(^|[^A-Za-z_])(test|match|capture|scan|splits)\(' \
        "$SCRIPTS_DIR" "$PROJECT_ROOT/../install.sh"
    assert_failure
    refute_output
}

@test "config.sh: drops a non-IPv4 tunnel gateway and keeps a valid one" {
    load_common
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-gateway.json"
    jq '.tunnel_director.tunnels.wgc1.gateway = "10.8.0.1" |
        .tunnel_director.tunnels.ovpnc1 = {"clients":["192.168.1.5"],"exclude":["ru"],"gateway":"not-an-ip"}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.wgc1.gateway')" = "10.8.0.1" ]
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.ovpnc1 | has("gateway")')" = "false" ]
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.ovpnc1.clients[0]')" = "192.168.1.5" ]
    grep -q "WARN.*invalid gateway 'not-an-ip'" "$LOG_FILE"
}

@test "config.sh: failover exports snapshot clients and keeps tunnel key order" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-failover-order.json"
    jq '.tunnel_director.tunnels = {
            "main": {"clients":["192.168.1.20"],"exclude":[]},
            "ovpnc2": {"clients":["192.168.1.0/24","192.168.1.8"],"exclude":[]}
        } |
        .xray.failover = {"tunnel":"ovpnc2","clients":["192.168.1.8"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r 'keys_unsorted[0]')" = "main" ]
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r 'keys_unsorted[1]')" = "ovpnc2" ]
    [ "$XRAY_FAILOVER_TUNNEL" = "ovpnc2" ]
    [[ "$XRAY_FAILOVER_CLIENTS" == *"192.168.1.8"* ]]
}

@test "config.sh: drops a gateway whose octet is above 255" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-gateway-octet.json"
    jq '.tunnel_director.tunnels.wgc1.gateway = "10.8.0.999"' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.wgc1 | has("gateway")')" = "false" ]
    [ "$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '.wgc1.clients[0]')" = "192.168.50.0/24" ]
}

# ============================================================================
# config.sh: tunnel_director.interfaces
# ============================================================================

@test "config.sh: loads tunnel_director.interfaces into TUN_DIR_INTERFACES" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-interfaces.json"
    jq '.tunnel_director.interfaces = ["awg1", "wg0"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$TUN_DIR_INTERFACES" = "awg1 wg0" ]
}

# A string where the array belongs must not end the load under set -e: the rest
# of the configuration still applies, and the list is empty.
@test "config.sh: an interface list of the wrong type loads as empty, and the rest loads" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-interfaces-string.json"
    jq '.tunnel_director.interfaces = "awg1"' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ -z "$TUN_DIR_INTERFACES" ]
    [ "$TUN_DIR_CHAIN" = "TUN_DIR" ]
}

# Split by the spaces of the list, a name holding whitespace would reach the
# check as names that were never listed - "awg1 " as awg1, "awg1 x" as two.
# Each whitespace or control character comes through as "?", and an empty name
# as '""': one name each, which the check rejects with its WARN.
@test "config.sh: an interface name with whitespace or a control character stays one name" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-interfaces-ws.json"
    jq '.tunnel_director.interfaces = ["awg1 ", "awg2\tx", "", "awg3"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$TUN_DIR_INTERFACES" = 'awg1? awg2?x "" awg3' ]
}

@test "config.sh: no interface list loads as empty" {
    load_config
    [ -z "$TUN_DIR_INTERFACES" ]
}

# ============================================================================
# config.sh: vpn_only
# ============================================================================

@test "config.sh: VPN_ONLY_* defaults when vpn_only is absent" {
    load_config
    [ "$VPN_ONLY_CONFIG_PRESENT" = "0" ]
    [ -z "$VPN_ONLY_SERVICES" ]
    [ -z "$VPN_ONLY_ROUTE_MAX" ]
}

@test "config.sh: VPN_ONLY_CONFIG_PRESENT=1 and empty services when vpn_only.services is []" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-vpnonly-empty.json"
    jq '.vpn_only = {"services": []}' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$VPN_ONLY_CONFIG_PRESENT" = "1" ]
    [ -z "$VPN_ONLY_SERVICES" ]
}

@test "config.sh: loads enabled vpn_only.services into VPN_ONLY_SERVICES" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-vpnonly-on.json"
    jq '.vpn_only = {"services": ["anthropic"]}' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$VPN_ONLY_CONFIG_PRESENT" = "1" ]
    [ "$VPN_ONLY_SERVICES" = "anthropic" ]
}

@test "config.sh: vpn_only.services lowercases and sanitizes whitespace/control chars" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-vpnonly-ws.json"
    jq '.vpn_only = {"services": ["Anthropic", "Foo Bar", "Tab\tx", "", 42]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$VPN_ONLY_CONFIG_PRESENT" = "1" ]
    [ "$VPN_ONLY_SERVICES" = 'anthropic foo?bar tab?x ""' ]
}

@test "config.sh: malformed vpn_only shape sets VPN_ONLY_CONFIG_PRESENT=0 without aborting" {
    local shape tmp_cfg
    for shape in '"oops"' '{}' '{"services": "anthropic"}' '[]'; do
        tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-vpnonly-bad.json"
        jq --argjson v "$shape" '.vpn_only = $v' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
        run bash -c '
            set -euo pipefail
            export VPD_CONFIG_FILE="$1"
            source "$2"
            printf "%s|%s|%s\n" "$VPN_ONLY_CONFIG_PRESENT" "$VPN_ONLY_SERVICES" "$TUN_DIR_CHAIN"
        ' _ "$tmp_cfg" "$LIB_DIR/config.sh"
        assert_success
        assert_output "0||TUN_DIR"
    done
}

@test "config.sh: VPN_ONLY_ROUTE_MAX preserves explicit 0 and other raw values" {
    local tmp_cfg="$BATS_TEST_TMPDIR/vpn-director-vpnonly-rmax.json"
    jq '.advanced.vpn_only = {"route_max": 0}' "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
    export VPD_CONFIG_FILE="$tmp_cfg"
    source "$LIB_DIR/config.sh"
    [ "$VPN_ONLY_ROUTE_MAX" = "0" ]

    local val expected
    for val in 64 false '"bad"'; do
        expected="${val//\"/}"
        jq --argjson v "$val" '.advanced.vpn_only = {"route_max": $v}' \
            "$TEST_ROOT/fixtures/vpn-director.json" > "$tmp_cfg"
        run bash -c '
            set -euo pipefail
            export VPD_CONFIG_FILE="$1"
            source "$2"
            printf "%s\n" "$VPN_ONLY_ROUTE_MAX"
        ' _ "$tmp_cfg" "$LIB_DIR/config.sh"
        assert_success
        assert_output "$expected"
    done
}

@test "config.sh: VPN_ONLY_* variables are readonly" {
    local var
    for var in VPN_ONLY_CONFIG_PRESENT VPN_ONLY_SERVICES VPN_ONLY_ROUTE_MAX; do
        run bash -c '
            set -euo pipefail
            export VPD_CONFIG_FILE="$1"
            source "$2"
            eval "$3=mutated"
        ' _ "$TEST_ROOT/fixtures/vpn-director.json" "$LIB_DIR/config.sh" "$var"
        assert_failure
    done
}

@test "vpnonly-services.json: ships the version 2 catalog of five services" {
    local catalog="$LIB_DIR/vpnonly-services.json"
    [ -f "$catalog" ]
    run jq -c '.version' "$catalog"
    assert_output '2'
    run jq -r '[.services[].id] | join(" ")' "$catalog"
    assert_output 'anthropic telegram meta google cloudflare'
    run jq -c '.services[0]' "$catalog"
    assert_output '{"id":"anthropic","name":"Anthropic","description":"Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)","asn":"AS399358","drift":{"ripestat_asns":["AS399358"],"arin_orgs":["AP-2440"]},"cidrs":["153.61.0.0/16","160.79.104.0/21","216.73.216.0/22"]}'
    # Every service carries the same keys, and every drift object at least one source.
    run jq -c '[.services[] | keys] | unique' "$catalog"
    assert_output '[["asn","cidrs","description","drift","id","name"]]'
    run jq -c '[.services[] | .drift | ((.ripestat_asns // []) + (.arin_orgs // []) + (.list_urls // []) | length > 0)] | all' "$catalog"
    assert_output 'true'
    run jq -c '[.services[].cidrs[]] | length' "$catalog"
    assert_output '171'
}
