#!/usr/bin/env bash

###################################################################################################
# config.sh - load vpn-director.json and export variables
###################################################################################################

# shellcheck disable=SC2034

set -euo pipefail

# -------------------------------------------------------------------------------------------------
# Debug mode: set DEBUG=1 to enable tracing
# -------------------------------------------------------------------------------------------------
if [[ ${DEBUG:-0} == 1 ]]; then
    set -x
    PS4='+${BASH_SOURCE[0]##*/}:${LINENO}:${FUNCNAME[0]:-main}: '
fi

###################################################################################################
# 1. Configuration file path (can be overridden via environment)
###################################################################################################
VPD_CONFIG_FILE="${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json}"

###################################################################################################
# 2. Validate config exists and is valid JSON
###################################################################################################
if [[ ! -f $VPD_CONFIG_FILE ]]; then
    echo "ERROR: Config not found: $VPD_CONFIG_FILE" >&2
    exit 1
fi

if ! jq empty "$VPD_CONFIG_FILE" 2>/dev/null; then
    echo "ERROR: Invalid JSON: $VPD_CONFIG_FILE" >&2
    exit 1
fi

###################################################################################################
# 3. Helper functions
###################################################################################################
_cfg() { jq -r "$1 // empty" "$VPD_CONFIG_FILE"; }
_cfg_arr() { jq -r "$1 // [] | .[]" "$VPD_CONFIG_FILE" | tr '\n' ' ' | sed 's/ $//'; }

# Paused clients mask: filtered from all clients arrays
_PAUSED_CLIENTS_JSON=$(jq -c '.paused_clients // []' "$VPD_CONFIG_FILE")

# Array loader that subtracts paused_clients
_cfg_arr_active() {
    jq -r --argjson p "$_PAUSED_CLIENTS_JSON" \
        "($1 // []) | if type == \"array\" then (. - \$p)[] else empty end" \
        "$VPD_CONFIG_FILE" | tr '\n' ' ' | sed 's/ $//';
}

# Dotted IPv4, octets 0-255. Same check as _tunnel_gateway; this file cannot
# call that (tunnel.sh is not sourced here) and cannot use jq regex (Entware
# jq has none).
_cfg_is_ipv4() {
    local gw="${1:-}" o
    [[ $gw =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do
        [[ $((10#$o)) -le 255 ]] || return 1
    done
    return 0
}

###################################################################################################
# 4. Tunnel Director variables
###################################################################################################
# Subtract paused_clients only from tunnels whose clients is a real array; pass
# malformed (e.g. string-valued) clients through untouched so tunnel_apply can
# validate and warn. Without the array guard, "string - $p" is a jq type error
# that, under set -e, aborts sourcing this file.
TUN_DIR_TUNNELS_JSON=$(jq --argjson p "$_PAUSED_CLIENTS_JSON" \
    '(.tunnel_director.tunnels // {})
     | to_entries
     | map(if (.value | type) == "object" and ((.value.clients // []) | type) == "array"
           then .value.clients = ((.value.clients // []) - $p)
           else . end)
     | from_entries' "$VPD_CONFIG_FILE")

# Snapshot clients only: tunnel.sh emits their MARK first so a covering
# earlier rule (often main) does not send them to WAN, without reordering
# the other tunnels' clients.
XRAY_FAILOVER_TUNNEL=$(_cfg '.xray.failover.tunnel')
XRAY_FAILOVER_CLIENTS=$(_cfg_arr_active '.xray.failover.clients')

# Spec 12: drop a tunnel.gateway that is not a dotted IPv4. Validate in bash
# (jq on Keenetic has no regex). Do not abort the load; _tunnel_gateway is
# the apply-time belt for callers that skip this file.
while IFS=$'\t' read -r _tid _gw; do
    [[ -n ${_tid:-} ]] || continue
    _cfg_is_ipv4 "${_gw:-}" && continue
    if declare -F log >/dev/null 2>&1; then
        log -l WARN "Tunnel '${_tid}': invalid gateway '${_gw}' ignored (expected an IPv4 address)"
    fi
    TUN_DIR_TUNNELS_JSON=$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq --arg t "$_tid" 'del(.[$t].gateway)')
done < <(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '
    to_entries[]
    | select(.value | type == "object" and has("gateway"))
    | "\(.key)\t\(.value.gateway | tostring)"
')
unset _tid _gw

# tunnel_director.interfaces, space-separated as written: lib/iftunnel.sh checks
# the names (it asks the platform, which this file cannot) and tunnel.sh hashes
# the list as written. A name holding whitespace or a control character comes
# through with "?" for each such character, and an empty one as '""': split by
# the spaces, it would reach the check as names that were never listed - "awg1 "
# as awg1 - so it stays one name, which the check rejects with its WARN. The jq
# program is iftunnel_read_config's; a list that is no array loads as no list
# and an entry that is no string is dropped, never an error that ends the load.
TUN_DIR_INTERFACES=$(jq -r '.tunnel_director.interfaces // [] | if type == "array" then (.[] | select(type == "string") | if . == "" then "\"\"" else (explode | map(if . <= 32 or . == 127 then 63 else . end) | implode) end) else empty end' "$VPD_CONFIG_FILE" | tr '\n' ' ' | sed 's/ $//')

IPS_BDR_DIR=$(_cfg '.data_dir')

###################################################################################################
# 5. Xray variables
###################################################################################################
XRAY_CLIENTS=$(_cfg_arr_active '.xray.clients')
XRAY_SERVERS=$(_cfg_arr '.xray.servers')
XRAY_EXCLUDE_IPS=$(_cfg_arr '.xray.exclude_ips')
XRAY_EXCLUDE_SETS=$(_cfg_arr '.xray.exclude_sets')

###################################################################################################
# 6. Advanced: Xray
###################################################################################################
XRAY_TPROXY_PORT=$(_cfg '.advanced.xray.tproxy_port')
XRAY_ROUTE_TABLE=$(_cfg '.advanced.xray.route_table')
XRAY_RULE_PREF=$(_cfg '.advanced.xray.rule_pref')
XRAY_FWMARK=$(_cfg '.advanced.xray.fwmark')
XRAY_FWMARK_MASK=$(_cfg '.advanced.xray.fwmark_mask')
XRAY_CHAIN=$(_cfg '.advanced.xray.chain')
XRAY_CLIENTS_IPSET=$(_cfg '.advanced.xray.clients_ipset')
XRAY_BYPASS_IPSET=$(_cfg '.advanced.xray.bypass_ipset')

###################################################################################################
# 7. Advanced: Tunnel Director
###################################################################################################
TUN_DIR_CHAIN=$(_cfg '.advanced.tunnel_director.chain')
TUN_DIR_PREF_BASE=$(_cfg '.advanced.tunnel_director.pref_base')
TUN_DIR_MARK_MASK=$(_cfg '.advanced.tunnel_director.mark_mask')
TUN_DIR_MARK_SHIFT=$(_cfg '.advanced.tunnel_director.mark_shift')

# The direct mark (lib/guard.sh): the bit both chains set on what they let go direct. The
# template leaves the key out, so a configuration has it only where the user set it; without it
# this stays empty, and guard.sh picks the bit - 0x200, unless Tunnel Director's or Xray's mark
# mask holds it.
TUN_DIR_DIRECT_MARK=$(_cfg '.advanced.tunnel_director.direct_mark')

###################################################################################################
# 8. Advanced: Boot
###################################################################################################
MIN_BOOT_TIME=$(_cfg '.advanced.boot.min_time')
BOOT_WAIT_DELAY=$(_cfg '.advanced.boot.wait_delay')

###################################################################################################
# 9. VPN-Only Services
###################################################################################################
# Explicit-disable-only contract: 1 only when .vpn_only is an object with an array .services, so
# an older daemon that omits .vpn_only on save cannot disarm an active direct-WAN block.
VPN_ONLY_CONFIG_PRESENT=$(jq -r 'if (.vpn_only | type) == "object" and (.vpn_only.services | type) == "array" then "1" else "0" end' "$VPD_CONFIG_FILE")

# 1 only when .vpn_only is an object with an object .routes (including {}), so a v0.27.0 daemon
# save that preserves .services without .routes cannot silently downgrade forced routes to block.
VPN_ONLY_ROUTES_PRESENT=$(jq -r 'if (.vpn_only | type) == "object" and (.vpn_only.routes | type) == "object" then "1" else "0" end' "$VPD_CONFIG_FILE")

# Space-separated lowercased service ids from .vpn_only.services, sanitizing whitespace/control
# chars the same way as TUN_DIR_INTERFACES so malformed names stay single tokens for lib/vpnonly.sh.
# Explicit ASCII tr range: POSIX [:upper:]/[:lower:] corrupts characters on router BusyBox/glibc tr.
# shellcheck disable=SC2018,SC2019
VPN_ONLY_SERVICES=$(jq -r 'if (.vpn_only | type) == "object" and (.vpn_only.services | type) == "array" then (.vpn_only.services[] | select(type == "string") | if . == "" then "\"\"" else (explode | map(if . <= 32 or . == 127 then 63 else . end) | implode) end) else empty end' "$VPD_CONFIG_FILE" | tr 'A-Z' 'a-z' | tr '\n' ' ' | sed 's/ $//')

# Space-separated <service>=<tunnel> pairs from .vpn_only.routes (zero jq regex builtins).
# Service IDs are ASCII-lowercased and sanitized; tunnel IDs preserve case and are sanitized;
# empty string values are preserved as <svc>=; non-string values become "?". On case-variant
# duplicate keys, an exact canonical lowercase key wins; otherwise the lexicographically first
# raw key in byte order wins (matching Go).
VPN_ONLY_ROUTES=$(jq -r '
    if (.vpn_only | type) == "object" and (.vpn_only.routes | type) == "object" then
        .vpn_only.routes
        | to_entries
        | map(
            (.key) as $raw
            | (.key | if . == "" then "\"\"" else (explode | map(if . <= 32 or . == 61 or . == 127 then 63 else . end) | implode) end) as $ksan
            | ($ksan | explode | map(if . >= 65 and . <= 90 then . + 32 else . end) | implode) as $klow
            | (if (.value | type) == "string"
               then (.value | explode | map(if . <= 32 or . == 127 then 63 else . end) | implode)
               else "?" end) as $val
            | {raw: $raw, low: $klow, exact: (if $raw == $klow then 0 else 1 end), val: $val}
          )
        | group_by(.low)
        | map(sort_by([.exact, .raw]) | .[0] | "\(.low)=\(.val)")
        | join(" ")
    else
        ""
    end
' "$VPD_CONFIG_FILE")

# Raw value of .advanced.vpn_only.route_max (empty when unset); explicit JSON 0 and invalid
# literals like false are preserved as strings instead of being dropped by jq's "// empty".
VPN_ONLY_ROUTE_MAX=$(jq -r 'if (.advanced | type) == "object" and (.advanced.vpn_only | type) == "object" and (.advanced.vpn_only | has("route_max")) then (.advanced.vpn_only.route_max | tostring) else "" end' "$VPD_CONFIG_FILE")

###################################################################################################
# 10. Make all variables read-only
###################################################################################################
readonly \
    VPD_CONFIG_FILE \
    TUN_DIR_TUNNELS_JSON TUN_DIR_INTERFACES IPS_BDR_DIR \
    XRAY_FAILOVER_TUNNEL XRAY_FAILOVER_CLIENTS \
    XRAY_CLIENTS XRAY_SERVERS XRAY_EXCLUDE_IPS XRAY_EXCLUDE_SETS \
    XRAY_TPROXY_PORT XRAY_ROUTE_TABLE XRAY_RULE_PREF \
    XRAY_FWMARK XRAY_FWMARK_MASK XRAY_CHAIN \
    XRAY_CLIENTS_IPSET XRAY_BYPASS_IPSET \
    TUN_DIR_CHAIN TUN_DIR_PREF_BASE \
    TUN_DIR_MARK_MASK TUN_DIR_MARK_SHIFT TUN_DIR_DIRECT_MARK \
    MIN_BOOT_TIME BOOT_WAIT_DELAY \
    VPN_ONLY_CONFIG_PRESENT VPN_ONLY_ROUTES_PRESENT \
    VPN_ONLY_SERVICES VPN_ONLY_ROUTES VPN_ONLY_ROUTE_MAX
