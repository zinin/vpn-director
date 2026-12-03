#!/usr/bin/env bash

###################################################################################################
# vpnonly.sh - VPN-Only Services (direct-WAN IPv4 block) module for VPN Director
# -------------------------------------------------------------------------------------------------
# Purpose:
#   Prevents IPv4 traffic destined for configured VPN-only services (loaded from the static catalog
#   lib/vpnonly-services.json; zero network calls) from egressing directly through the ISP WAN —
#   both forwarded LAN traffic (filter FORWARD) and router-originated traffic (filter OUTPUT).
#   Traffic leaving via allowed VPN tunnel interfaces (platform_vpn_iface_patterns plus kept
#   tunnel_director.interfaces) or intercepted by Xray TPROXY is permitted normally.
#
#   Defense-in-depth enforcement:
#     Layer 1 (primary wall): hash:net ipset VPD_VPN_ONLY + iptables filter chain VPD_VPN_ONLY
#       jumped to at position 1 of FORWARD and OUTPUT (atomic make-before-break swap via _NEW).
#     Layer 2 (main-table guard): ip route prohibit <cidr> proto 199 in table main when prefix
#       count is within advanced.vpn_only.route_max (default 64, 0 disables Layer 2), table main's
#       default route is not a VPN interface, and no foreign route already exists for that CIDR.
#
#   Explicit-disable-only contract:
#     If VPN_ONLY_CONFIG_PRESENT != 1 while VPN_ONLY_STATE_FILE is active, live enforcement is
#     preserved with a WARN (protecting against older daemons that omit .vpn_only on save).
#     Only VPN_ONLY_CONFIG_PRESENT=1 with no valid services or an explicit vpnonly_stop tears down.
#
# Dependencies:
#   - common.sh (log, ensure_owned_dir, is_ipv4_net, platform_vpn_iface_patterns,
#                platform_lan_ifaces, platform_ipv6_enabled)
#   - iftunnel.sh (iftunnel_init, iftunnel_list)
#   - firewall.sh (fw_chain_exists, delete_fw_chain, find_fw_rules, purge_fw_rules)
#   - config.sh (VPN_ONLY_CONFIG_PRESENT, VPN_ONLY_SERVICES, VPN_ONLY_ROUTE_MAX,
#                TUN_DIR_INTERFACES) — optional for vpnonly_stop, vpnonly_active,
#                vpnonly_needs_repair, vpnonly_status, vpnonly_status_json
#   - fwsnap.sh (fwsnap_remove_filter, invoked if declared)
#
# Public API:
#   vpnonly_apply()        - apply enabled services (Layer 1 + Layer 2 + state file)
#   vpnonly_stop()         - config-independent teardown using fixed identifiers (always rc 0)
#   vpnonly_active()       - rc 0 if VPN_ONLY_STATE_FILE exists and is non-empty, else rc 1
#   vpnonly_needs_repair() - fast check (no jq, no config.sh): rc 0 if active and drifted, else 1
#   vpnonly_status()       - human-readable status (VPN_ONLY_STATUS_BRIEF=1 for 1-2 lines)
#   vpnonly_status_json()  - single-line JSON document reporting live kernel state
#
# Usage:
#   source lib/vpnonly.sh
#   source lib/vpnonly.sh --source-only
###################################################################################################

# -------------------------------------------------------------------------------------------------
# Abort script on any error
# -------------------------------------------------------------------------------------------------
set -euo pipefail

# -------------------------------------------------------------------------------------------------
# Debug mode: set DEBUG=1 to enable tracing
# -------------------------------------------------------------------------------------------------
if [[ ${DEBUG:-0} == 1 ]]; then
    set -x
    PS4='+${BASH_SOURCE[0]##*/}:${LINENO}:${FUNCNAME[0]:-main}: '
fi

###################################################################################################
# Public constants (fixed kernel identifiers)
###################################################################################################
VPN_ONLY_CHAIN="VPD_VPN_ONLY"
VPN_ONLY_IPSET="VPD_VPN_ONLY"
VPN_ONLY_ROUTE_PROTO=199
VPN_ONLY_DEFAULT_ROUTE_MAX=64
VPN_ONLY_STATE_FILE="${VPN_ONLY_STATE_FILE:-/tmp/vpn-director/vpn_only.state}"
VPN_ONLY_CATALOG_FILE="${VPN_ONLY_CATALOG_FILE:-${BASH_SOURCE[0]%/*}/vpnonly-services.json}"

# Module-internal Layer 2 sync result (populated by _vpnonly_routes_sync)
_VPNONLY_L2_ACTIVE=0
_VPNONLY_L2_CIDRS=""

###################################################################################################
# Internal helper functions
###################################################################################################

# _vpnonly_state_get <key> - read a single KEY=VALUE line from VPN_ONLY_STATE_FILE without jq
# or sourcing. Refuses symlinks and files owned by another user.
_vpnonly_state_get() {
    local key="${1:-}" file="$VPN_ONLY_STATE_FILE" line
    [[ -n $key && -f $file && ! -L $file && -O $file && -s $file ]] || return 1
    while IFS= read -r line; do
        if [[ $line == "${key}="* ]]; then
            printf '%s\n' "${line#"${key}="}"
            return 0
        fi
    done < "$file"
    return 1
}

# _vpnonly_state_write <services> <prefixes> <l1_ok> <l2_active> <l2_cidrs> <last_err> [route_max]
# Atomically writes VPN_ONLY_STATE_FILE (mktemp + chmod 644 + mv) inside an ensure_owned_dir-vetted
# directory, refusing symlinks for both the directory and the state file itself.
_vpnonly_state_write() {
    local services="$1" prefixes="$2" l1_ok="$3" l2_active="$4" l2_cidrs="$5" last_err="$6"
    local route_max="${7:-}"
    local file="$VPN_ONLY_STATE_FILE" dir tmp

    dir="${file%/*}"
    if [[ -z $dir || $dir == "$file" ]]; then
        log -l WARN "VPN-only state: invalid state file path '$file'"
        return 1
    fi
    if [[ -L $file ]]; then
        log -l WARN "VPN-only state: refusing to write through symlink '$file'"
        return 1
    fi
    if ! ensure_owned_dir "$dir"; then
        log -l WARN "VPN-only state: refusing to write '$file': directory '$dir' is a symlink, not a directory, or not owned by current user"
        return 1
    fi

    tmp="$( ( umask 077; mktemp "$dir/.vpn_only.state.XXXXXX" ) 2>/dev/null )" || {
        log -l WARN "VPN-only state: failed to create temp file in '$dir'"
        return 1
    }

    # Keep every KEY=VALUE entry strictly single-line.
    last_err="${last_err//$'\n'/ }"
    last_err="${last_err//$'\r'/ }"

    if ! {
        printf 'SERVICES=%s\nPREFIXES=%s\nROUTE_MAX=%s\nLAYER1_OK=%s\nLAYER2_ACTIVE=%s\nLAYER2_CIDRS=%s\nLAST_ERROR=%s\n' \
            "$services" "$prefixes" "$route_max" "$l1_ok" "$l2_active" "$l2_cidrs" "$last_err" > "$tmp" &&
        chmod 644 "$tmp" &&
        mv -f "$tmp" "$file"
    } 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null || true
        log -l WARN "VPN-only state: failed to write '$file'"
        return 1
    fi
    return 0
}

# _vpnonly_catalog_cidrs <service_id> - print validated IPv4 CIDRs for <service_id> from
# VPN_ONLY_CATALOG_FILE (one per line). Uses no jq regex builtins. Returns 1 if unknown/empty.
_vpnonly_catalog_cidrs() {
    local id="${1:-}" raw cidr found=0
    [[ -n $id && -f $VPN_ONLY_CATALOG_FILE ]] || return 1

    raw="$(jq -r --arg id "$id" '.services[]? | select(.id == $id) | .cidrs[]?' "$VPN_ONLY_CATALOG_FILE" 2>/dev/null)" || return 1
    [[ -n $raw ]] || return 1

    while IFS= read -r cidr; do
        [[ -n $cidr ]] || continue
        if ! is_ipv4_net "$cidr"; then
            log -l WARN "VPN-only catalog: ignoring invalid IPv4 CIDR '$cidr' for service '$id'"
            continue
        fi
        printf '%s\n' "$cidr"
        found=1
    done <<< "$raw"

    (( found == 1 ))
}

# _vpnonly_route_max [raw] - validate VPN_ONLY_ROUTE_MAX (or explicit [raw]) in 0..1024;
# logs ERROR and falls back to VPN_ONLY_DEFAULT_ROUTE_MAX (64) on invalid values.
_vpnonly_route_max() {
    local raw="${1-${VPN_ONLY_ROUTE_MAX:-}}" val
    if [[ -z $raw ]]; then
        printf '%d\n' "$VPN_ONLY_DEFAULT_ROUTE_MAX"
        return 0
    fi
    if [[ $raw =~ ^(0|[1-9][0-9]{0,3})$ ]]; then
        val=$((10#$raw))
        if (( val >= 0 && val <= 1024 )); then
            printf '%d\n' "$val"
            return 0
        fi
    fi
    log -l ERROR "Invalid advanced.vpn_only.route_max '$raw' (expected integer 0..1024); falling back to $VPN_ONLY_DEFAULT_ROUTE_MAX"
    printf '%d\n' "$VPN_ONLY_DEFAULT_ROUTE_MAX"
    return 0
}

# _vpnonly_allowed_ifaces - print allowed iptables -o interface patterns/names, one per line:
# platform_vpn_iface_patterns plus kept interface tunnels from iftunnel_list, excluding main, lo,
# and platform_lan_ifaces, deduplicated in order.
_vpnonly_allowed_ifaces() {
    local lan_raw lan_list iface seen=" "
    lan_raw="$(platform_lan_ifaces 2>/dev/null || true)"
    lan_list=" ${lan_raw//$'\n'/ } "

    while IFS= read -r iface; do
        [[ -n $iface ]] || continue
        [[ $iface != main && $iface != lo ]] || continue
        [[ $lan_list != *" $iface "* ]] || continue
        [[ $seen != *" $iface "* ]] || continue
        seen+="$iface "
        printf '%s\n' "$iface"
    done <<< "$(platform_vpn_iface_patterns 2>/dev/null || true)"

    while IFS= read -r iface; do
        [[ -n $iface ]] || continue
        [[ $iface != main && $iface != lo ]] || continue
        [[ $lan_list != *" $iface "* ]] || continue
        [[ $seen != *" $iface "* ]] || continue
        seen+="$iface "
        printf '%s\n' "$iface"
    done <<< "$(iftunnel_list 2>/dev/null || true)"
}

# _vpnonly_match_pattern <dev> <pattern> - pure bash interface match matching iptables -o rules:
# trailing '+' in <pattern> performs a prefix match, otherwise exact match.
_vpnonly_match_pattern() {
    local dev="${1:-}" pattern="${2:-}"
    [[ -n $dev && -n $pattern ]] || return 1
    if [[ $pattern == *+ ]]; then
        local prefix="${pattern%+}"
        [[ -n $prefix && $dev == "$prefix"* ]]
    else
        [[ $dev == "$pattern" ]]
    fi
}

# _vpnonly_ipset_sync <cidr>... - ensure VPD_VPN_ONLY hash:net ipset holds exactly the given CIDRs.
# Uses atomic shadow swap via VPD_VPN_ONLY_NEW when VPD_VPN_ONLY already exists; direct create
# (destroying on partial failure) when absent.
_vpnonly_ipset_sync() {
    local name="$VPN_ONLY_IPSET" shadow="${VPN_ONLY_IPSET}_NEW" cidr

    if ipset list -n "$name" >/dev/null 2>&1; then
        if ipset list -n "$shadow" >/dev/null 2>&1; then
            if ! ipset flush "$shadow" 2>/dev/null; then
                log -l ERROR "Failed to flush shadow ipset $shadow"
                return 1
            fi
        else
            if ! ipset create "$shadow" hash:net family inet 2>/dev/null; then
                log -l ERROR "Failed to create shadow ipset $shadow"
                return 1
            fi
        fi

        for cidr in "$@"; do
            if ! ipset add -exist "$shadow" "$cidr" 2>/dev/null; then
                log -l ERROR "Failed to add $cidr to ipset $shadow"
                ipset destroy "$shadow" 2>/dev/null || true
                return 1
            fi
        done

        if ! ipset swap "$shadow" "$name" 2>/dev/null; then
            log -l ERROR "Failed to swap ipset $shadow into $name"
            ipset destroy "$shadow" 2>/dev/null || true
            return 1
        fi
        ipset destroy "$shadow" 2>/dev/null || true
        return 0
    fi

    # Clean up any leftover shadow from an interrupted run before fresh creation.
    ipset destroy "$shadow" 2>/dev/null || true

    if ! ipset create "$name" hash:net family inet 2>/dev/null; then
        log -l ERROR "Failed to create ipset $name"
        return 1
    fi
    for cidr in "$@"; do
        if ! ipset add -exist "$name" "$cidr" 2>/dev/null; then
            log -l ERROR "Failed to add $cidr to ipset $name"
            ipset destroy "$name" 2>/dev/null || true
            return 1
        fi
    done
    return 0
}

# _vpnonly_build_chain <chain> <allowed_ifaces> - populate a newly created empty filter chain.
_vpnonly_build_chain() {
    local chain="$1" allowed_ifaces="$2" iface

    if ! iptables -t filter -A "$chain" -m set ! --match-set "$VPN_ONLY_IPSET" dst -j RETURN 2>/dev/null; then
        log -l ERROR "Failed to add ipset match rule to filter chain $chain"
        return 1
    fi

    while IFS= read -r iface; do
        [[ -n $iface ]] || continue
        if ! iptables -t filter -A "$chain" -o "$iface" -j RETURN 2>/dev/null; then
            log -l ERROR "Failed to add VPN allow rule (-o $iface) to filter chain $chain"
            return 1
        fi
    done <<< "$allowed_ifaces"

    if ! iptables -t filter -A "$chain" -j REJECT --reject-with icmp-admin-prohibited 2>/dev/null; then
        log -l WARN "iptables REJECT target unavailable for filter $chain; falling back to DROP"
        if ! iptables -t filter -A "$chain" -j DROP 2>/dev/null; then
            log -l ERROR "Failed to add fallback DROP rule to filter chain $chain"
            return 1
        fi
    fi
    return 0
}

# _vpnonly_chain_cutover - move filter FORWARD and OUTPUT pos-1 jumps to VPD_VPN_ONLY_NEW,
# remove old jumps to VPD_VPN_ONLY, delete old VPD_VPN_ONLY, and rename _NEW -> VPD_VPN_ONLY.
_vpnonly_chain_cutover() {
    local chain="$VPN_ONLY_CHAIN" shadow="${VPN_ONLY_CHAIN}_NEW"
    local fwd_ok=0 out_ok=0

    if iptables -t filter -C FORWARD -j "$shadow" 2>/dev/null ||
       iptables -t filter -I FORWARD 1 -j "$shadow" 2>/dev/null; then
        fwd_ok=1
    else
        log -l ERROR "Failed to insert filter FORWARD jump to $shadow"
    fi

    if iptables -t filter -C OUTPUT -j "$shadow" 2>/dev/null ||
       iptables -t filter -I OUTPUT 1 -j "$shadow" 2>/dev/null; then
        out_ok=1
    else
        log -l ERROR "Failed to insert filter OUTPUT jump to $shadow"
    fi

    if (( fwd_ok == 0 || out_ok == 0 )); then
        # Only hooks that moved to shadow drop their old jump; the other keeps the live chain.
        if (( fwd_ok == 1 )); then
            purge_fw_rules -q "filter FORWARD" "^-A FORWARD -j ${chain}\$" 2>/dev/null || true
        fi
        if (( out_ok == 1 )); then
            purge_fw_rules -q "filter OUTPUT" "^-A OUTPUT -j ${chain}\$" 2>/dev/null || true
        fi
        return 1
    fi

    purge_fw_rules -q "filter FORWARD" "-j ${chain}\$" 2>/dev/null || true
    purge_fw_rules -q "filter OUTPUT" "-j ${chain}\$" 2>/dev/null || true

    if [[ -n $(find_fw_rules "filter FORWARD" "-j ${chain}\$") ]] ||
       [[ -n $(find_fw_rules "filter OUTPUT" "-j ${chain}\$") ]]; then
        log -l ERROR "Old jump to $chain remained in filter FORWARD/OUTPUT; deferring swap finish to next apply"
        return 1
    fi

    if fw_chain_exists filter "$chain"; then
        delete_fw_chain -q filter "$chain" || return 1
    fi

    if ! iptables -t filter -E "$shadow" "$chain" 2>/dev/null; then
        log -l ERROR "Failed to rename filter $shadow to $chain"
        return 1
    fi
    return 0
}

# _vpnonly_swap_chain <allowed_ifaces> - make-before-break rebuild and swap of filter VPD_VPN_ONLY
# for both FORWARD pos 1 and OUTPUT pos 1. Never flushes a live chain.
_vpnonly_swap_chain() {
    local allowed_ifaces="$1"
    local chain="$VPN_ONLY_CHAIN" shadow="${VPN_ONLY_CHAIN}_NEW"
    local fwd_rules out_rules

    # Recover any leftover VPD_VPN_ONLY_NEW from an interrupted swap before building anew.
    if fw_chain_exists filter "$shadow"; then
        if ! fwd_rules="$(iptables -t filter -S FORWARD 2>/dev/null)" ||
           ! out_rules="$(iptables -t filter -S OUTPUT 2>/dev/null)"; then
            log -l ERROR "Cannot list filter FORWARD/OUTPUT to inspect $shadow; live chain untouched"
            return 1
        fi
        if [[ $fwd_rules$'\n' == *" -j ${shadow}"$'\n'* || $out_rules$'\n' == *" -j ${shadow}"$'\n'* ]]; then
            log -l WARN "Finishing an interrupted swap of filter $chain"
            _vpnonly_chain_cutover || return 1
        else
            delete_fw_chain -q filter "$shadow" || return 1
        fi
    fi

    # Bare -N refuses an existing chain so a live shadow is never flushed.
    if ! iptables -t filter -N "$shadow" 2>/dev/null; then
        log -l ERROR "Failed to create filter chain $shadow; live chain untouched"
        return 1
    fi

    if ! _vpnonly_build_chain "$shadow" "$allowed_ifaces"; then
        delete_fw_chain -q filter "$shadow" 2>/dev/null || true
        return 1
    fi

    _vpnonly_chain_cutover
}

# _vpnonly_routes_list_ours - print CIDRs of existing prohibit proto 199 routes in table main,
# one per line. Real iproute2 and mocks/ip omit "proto 199" when filtered by "proto 199".
_vpnonly_routes_list_ours() {
    local routes line w1 w2 _rest
    routes="$(ip -4 route show table main proto "$VPN_ONLY_ROUTE_PROTO" 2>/dev/null)" || return 1
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        read -r w1 w2 _rest <<< "$line"
        [[ $w1 == prohibit && -n $w2 ]] || continue
        printf '%s\n' "$w2"
    done <<< "$routes"
    return 0
}

# _vpnonly_routes_clear - delete all prohibit proto 199 routes from table main.
_vpnonly_routes_clear() {
    local ours cidr
    ours="$(_vpnonly_routes_list_ours 2>/dev/null)" || ours=""
    while IFS= read -r cidr; do
        [[ -n $cidr ]] || continue
        ip -4 route del prohibit "$cidr" proto "$VPN_ONLY_ROUTE_PROTO" table main 2>/dev/null || true
    done <<< "$ours"
    return 0
}

# _vpnonly_route_dev <route_line> - print the interface name following 'dev', or rc 1.
_vpnonly_route_dev() {
    local -a toks=()
    local i
    read -ra toks <<< "${1:-}" || return 1
    for (( i = 0; i < ${#toks[@]} - 1; i++ )); do
        if [[ ${toks[i]} == "dev" && -n ${toks[i+1]} ]]; then
            printf '%s\n' "${toks[i+1]}"
            return 0
        fi
    done
    return 1
}

# _vpnonly_dev_is_allowed <dev> <allowed_ifaces> - returns 0 if <dev> matches any pattern in
# newline-separated <allowed_ifaces>, printing the first matched pattern.
_vpnonly_dev_is_allowed() {
    local dev="${1:-}" allowed_ifaces="${2:-}" pat
    [[ -n $dev ]] || return 1
    while IFS= read -r pat; do
        [[ -n $pat ]] || continue
        if _vpnonly_match_pattern "$dev" "$pat"; then
            printf '%s\n' "$pat"
            return 0
        fi
    done <<< "$allowed_ifaces"
    return 1
}

# _vpnonly_cidr_parse <dst> - parse 'default', 'A.B.C.D/P', or 'A.B.C.D' into "<u32> <plen>".
# Returns 1 for non-IPv4 destinations.
_vpnonly_cidr_parse() {
    local dst="${1:-}" ip plen a b c d u32
    if [[ $dst == "default" ]]; then
        printf '0 0\n'
        return 0
    fi
    is_ipv4_net "$dst" || return 1
    if [[ $dst == */* ]]; then
        ip="${dst%/*}"
        plen="${dst#*/}"
    else
        ip="$dst"
        plen="32"
    fi
    IFS=. read -r a b c d <<< "$ip"
    u32=$(( ((10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d) & 0xFFFFFFFF ))
    printf '%d %d\n' "$u32" "$((10#$plen))"
    return 0
}

# _vpnonly_cidr_covers <route_u32> <route_plen> <target_u32> <target_plen> - returns 0 iff the
# route prefix contains the target prefix (route_plen <= target_plen and high route_plen bits match).
_vpnonly_cidr_covers() {
    local r_u32="$1" r_plen="$2" c_u32="$3" c_plen="$4" mask
    if (( r_plen > c_plen )); then
        return 1
    fi
    if (( r_plen == 0 )); then
        return 0
    fi
    mask=$(( (0xFFFFFFFF << (32 - r_plen)) & 0xFFFFFFFF ))
    (( (r_u32 & mask) == (c_u32 & mask) ))
}

# _vpnonly_routes_sync <route_max> <allowed_ifaces> <cidr>... - synchronize guarded Layer 2
# prohibit proto 199 routes in table main. Sets _VPNONLY_L2_ACTIVE and _VPNONLY_L2_CIDRS.
_vpnonly_routes_sync() {
    local route_max="$1" allowed_ifaces="$2"
    shift 2
    local -a cidrs=("$@")
    local -a installed=()
    local installed_norms=" "

    _VPNONLY_L2_ACTIVE=0
    _VPNONLY_L2_CIDRS=""

    # Guard 1: route_max=0 disables Layer 2; N > route_max skips with WARN.
    if (( route_max == 0 )); then
        _vpnonly_routes_clear
        log "VPN-only Layer 2 main-table routes disabled (route_max=0)"
        return 0
    fi
    if (( ${#cidrs[@]} == 0 )); then
        _vpnonly_routes_clear
        return 0
    fi
    if (( ${#cidrs[@]} > route_max )); then
        _vpnonly_routes_clear
        log -l WARN "VPN-only prefix count (${#cidrs[@]}) exceeds route_max ($route_max); skipping Layer 2 prohibit routes (Layer 1 remains active)"
        return 0
    fi

    # Guard 2: skip Layer 2 if table main's default route uses an allowed VPN interface.
    local default_routes dline def_dev matched_pat
    default_routes="$(ip -4 route show table main default 2>/dev/null)" || default_routes=""
    while IFS= read -r dline; do
        [[ -n $dline ]] || continue
        def_dev="$(_vpnonly_route_dev "$dline" || true)"
        [[ -n $def_dev ]] || continue
        if matched_pat="$(_vpnonly_dev_is_allowed "$def_dev" "$allowed_ifaces")"; then
            _vpnonly_routes_clear
            log -l WARN "Default route in table main uses VPN interface '$def_dev' (matches '$matched_pat'); skipping Layer 2 prohibit routes (Layer 1 remains active)"
            return 0
        fi
    done <<< "$default_routes"

    # Guard 3: inspect table main to distinguish our proto 199 prohibit routes from foreign routes
    # and to collect unicast routes (including broader VPN paths such as 0.0.0.0/1, 128.0.0.0/1, or
    # split VPN subnets) so Layer 2 prohibit routes never shadow an active VPN route in table main.
    local main_routes ours_list line w1 w2 _rest dst norm rdev parsed r_u32 r_plen r_vpn
    local ours_norms=" " foreign_norms=" "
    local cur_unicast=0 cur_dst="" cur_u32=0 cur_plen=0
    local -a r_u32s=() r_plens=() r_vpns=() r_dsts=() r_devs=()
    if ! main_routes="$(ip -4 route show table main 2>/dev/null)"; then
        log -l WARN "Cannot list table main routes; skipping Layer 2 prohibit routes"
        return 0
    fi
    ours_list="$(_vpnonly_routes_list_ours 2>/dev/null)" || ours_list=""

    while IFS= read -r line; do
        [[ -n $line ]] || continue
        # Multipath continuation lines ("    nexthop via ... dev <iface> ...") inherit the prior header.
        if [[ $line == [[:space:]]* ]]; then
            if (( cur_unicast == 1 )); then
                rdev="$(_vpnonly_route_dev "$line" || true)"
                if [[ -n $rdev ]]; then
                    r_vpn=0
                    if _vpnonly_dev_is_allowed "$rdev" "$allowed_ifaces" >/dev/null; then
                        r_vpn=1
                    fi
                    r_u32s+=("$cur_u32")
                    r_plens+=("$cur_plen")
                    r_vpns+=("$r_vpn")
                    r_dsts+=("$cur_dst")
                    r_devs+=("$rdev")
                fi
            fi
            continue
        fi

        cur_unicast=0
        cur_dst=""
        read -r w1 w2 _rest <<< "$line"
        case "$w1" in
            prohibit|blackhole|unreachable|throw|local|broadcast|anycast|multicast|nat)
                dst="$w2"
                ;;
            *)
                dst="$w1"
                cur_unicast=1
                ;;
        esac
        [[ -n $dst ]] || continue
        norm="${dst%/32}"
        if [[ $w1 == prohibit && " $line " == *" proto ${VPN_ONLY_ROUTE_PROTO} "* ]]; then
            ours_norms+="$norm "
        else
            foreign_norms+="$norm "
            if (( cur_unicast == 1 )); then
                if parsed="$(_vpnonly_cidr_parse "$dst")"; then
                    read -r cur_u32 cur_plen <<< "$parsed"
                    cur_dst="$dst"
                    rdev="$(_vpnonly_route_dev "$line" || true)"
                    if [[ -n $rdev ]]; then
                        r_vpn=0
                        if _vpnonly_dev_is_allowed "$rdev" "$allowed_ifaces" >/dev/null; then
                            r_vpn=1
                        fi
                        r_u32s+=("$cur_u32")
                        r_plens+=("$cur_plen")
                        r_vpns+=("$r_vpn")
                        r_dsts+=("$cur_dst")
                        r_devs+=("$rdev")
                    fi
                else
                    cur_unicast=0
                fi
            fi
        fi
    done <<< "$main_routes"

    local cidr c_u32 c_plen i best_len best_vpn best_dst best_dev
    for cidr in "${cidrs[@]}"; do
        norm="${cidr%/32}"
        if [[ $foreign_norms == *" $norm "* ]]; then
            log -l WARN "Foreign route already exists in table main for $cidr; skipping Layer 2 prohibit route to avoid clobbering it"
            continue
        fi

        # Check the longest-prefix covering route(s) in table main; if any winning route uses an
        # allowed VPN interface (e.g. 0.0.0.0/1 + 128.0.0.0/1 via tun11 or 160.79.0.0/16 via wgc1),
        # skip Layer 2 for this prefix so the VPN path is preserved (Layer 1 still blocks WAN).
        if (( ${#r_u32s[@]} > 0 )) && parsed="$(_vpnonly_cidr_parse "$cidr")"; then
            read -r c_u32 c_plen <<< "$parsed"
            best_len=-1
            best_vpn=0
            best_dst=""
            best_dev=""
            for (( i = 0; i < ${#r_u32s[@]}; i++ )); do
                if _vpnonly_cidr_covers "${r_u32s[i]}" "${r_plens[i]}" "$c_u32" "$c_plen"; then
                    if (( r_plens[i] > best_len )); then
                        best_len="${r_plens[i]}"
                        best_vpn="${r_vpns[i]}"
                        best_dst="${r_dsts[i]}"
                        best_dev="${r_devs[i]}"
                    elif (( r_plens[i] == best_len && r_vpns[i] == 1 )); then
                        best_vpn=1
                        best_dst="${r_dsts[i]}"
                        best_dev="${r_devs[i]}"
                    fi
                fi
            done
            if (( best_vpn == 1 )); then
                log -l WARN "Covering VPN route '$best_dst' via '$best_dev' exists in table main for $cidr; skipping Layer 2 prohibit route (Layer 1 remains active)"
                continue
            fi
        fi

        if [[ $ours_norms == *" $norm "* ]]; then
            installed+=("$cidr")
            installed_norms+="$norm "
            continue
        fi
        if ip -4 route add prohibit "$cidr" proto "$VPN_ONLY_ROUTE_PROTO" table main 2>/dev/null; then
            installed+=("$cidr")
            installed_norms+="$norm "
        else
            log -l WARN "Failed to add Layer 2 prohibit route for $cidr in table main; skipping"
        fi
    done

    # Guard 4: prune stale proto 199 prohibit routes no longer in the installed set.
    while IFS= read -r cidr; do
        [[ -n $cidr ]] || continue
        norm="${cidr%/32}"
        if [[ $installed_norms != *" $norm "* ]]; then
            if ip -4 route del prohibit "$cidr" proto "$VPN_ONLY_ROUTE_PROTO" table main 2>/dev/null; then
                log "Pruned stale VPN-only prohibit route: $cidr"
            fi
        fi
    done <<< "$ours_list"

    if (( ${#installed[@]} > 0 )); then
        _VPNONLY_L2_ACTIVE=1
        _VPNONLY_L2_CIDRS="${installed[*]}"
    fi
    return 0
}

# _vpnonly_first_rule <iptables_S_output> <chain> - print the first "-A <chain> ..." line, or rc 1.
_vpnonly_first_rule() {
    local listing="$1" chain="$2" line
    while IFS= read -r line; do
        if [[ $line == "-A $chain "* ]]; then
            printf '%s\n' "$line"
            return 0
        fi
    done <<< "$listing"
    return 1
}

# _vpnonly_layer1_ok - live kernel check (no jq, no config.sh): filter FORWARD pos 1 is
# -j VPD_VPN_ONLY, filter OUTPUT pos 1 is -j VPD_VPN_ONLY, and VPD_VPN_ONLY chain is non-empty.
_vpnonly_layer1_ok() {
    local fwd_out out_out chain_out first

    fwd_out="$(iptables -t filter -S FORWARD 2>/dev/null)" || return 1
    first="$(_vpnonly_first_rule "$fwd_out" FORWARD)" || return 1
    [[ $first == "-A FORWARD -j $VPN_ONLY_CHAIN" ]] || return 1

    out_out="$(iptables -t filter -S OUTPUT 2>/dev/null)" || return 1
    first="$(_vpnonly_first_rule "$out_out" OUTPUT)" || return 1
    [[ $first == "-A OUTPUT -j $VPN_ONLY_CHAIN" ]] || return 1

    chain_out="$(iptables -t filter -S "$VPN_ONLY_CHAIN" 2>/dev/null)" || return 1
    _vpnonly_first_rule "$chain_out" "$VPN_ONLY_CHAIN" >/dev/null || return 1

    return 0
}

# _vpnonly_words_to_json_array <space_separated_words> - render words as a compact JSON array.
_vpnonly_words_to_json_array() {
    local words="${1:-}"
    local -a arr=()
    if [[ -z $words ]]; then
        printf '[]\n'
        return 0
    fi
    read -ra arr <<< "$words" || true
    if (( ${#arr[@]} == 0 )); then
        printf '[]\n'
        return 0
    fi
    printf '%s\n' "${arr[@]}" | jq -R . | jq -cs .
}

# _vpnonly_has_state - returns 0 if any VPN-only kernel artifact, snapshot, or state file exists.
_vpnonly_has_state() {
    local shadow="${VPN_ONLY_CHAIN}_NEW"
    local ipset_shadow="${VPN_ONLY_IPSET}_NEW"
    vpnonly_active && return 0
    fw_chain_exists filter "$VPN_ONLY_CHAIN" && return 0
    fw_chain_exists filter "$shadow" && return 0
    ipset list -n "$VPN_ONLY_IPSET" >/dev/null 2>&1 && return 0
    ipset list -n "$ipset_shadow" >/dev/null 2>&1 && return 0
    [[ -n $(_vpnonly_routes_list_ours 2>/dev/null || true) ]] && return 0
    [[ -e ${FWSNAP_DIR:-/tmp/vpn-director/fwsnap}/filter.rules ]] && return 0
    return 1
}

###################################################################################################
# Public API
###################################################################################################

# -------------------------------------------------------------------------------------------------
# vpnonly_active - returns 0 if VPN_ONLY_STATE_FILE exists and is non-empty, else 1
# -------------------------------------------------------------------------------------------------
vpnonly_active() {
    [[ -f $VPN_ONLY_STATE_FILE && ! -L $VPN_ONLY_STATE_FILE && -O $VPN_ONLY_STATE_FILE && -s $VPN_ONLY_STATE_FILE ]]
}

# -------------------------------------------------------------------------------------------------
# vpnonly_stop - config-independent teardown using fixed kernel identifiers; always returns 0
# -------------------------------------------------------------------------------------------------
vpnonly_stop() {
    local shadow="${VPN_ONLY_CHAIN}_NEW" hook

    # Remove filter snapshot first so a firmware firewall rebuild during teardown cannot restore it.
    if declare -F fwsnap_remove_filter >/dev/null 2>&1; then
        fwsnap_remove_filter || true
    fi

    for hook in FORWARD OUTPUT; do
        purge_fw_rules -q "filter $hook" "-j ${VPN_ONLY_CHAIN}\$" 2>/dev/null || true
        purge_fw_rules -q "filter $hook" "-j ${shadow}\$" 2>/dev/null || true
    done

    delete_fw_chain -q filter "$VPN_ONLY_CHAIN" 2>/dev/null || true
    delete_fw_chain -q filter "$shadow" 2>/dev/null || true

    _vpnonly_routes_clear || true

    ipset destroy "$VPN_ONLY_IPSET" 2>/dev/null || true
    ipset destroy "${VPN_ONLY_IPSET}_NEW" 2>/dev/null || true

    local dir="${VPN_ONLY_STATE_FILE%/*}"
    if [[ -n $dir && $dir != "$VPN_ONLY_STATE_FILE" && ! -L $dir && -d $dir && -O $dir &&
          -f $VPN_ONLY_STATE_FILE && ! -L $VPN_ONLY_STATE_FILE && -O $VPN_ONLY_STATE_FILE ]]; then
        rm -f "$VPN_ONLY_STATE_FILE" 2>/dev/null || true
    fi

    log "VPN-only direct block stopped"
    return 0
}

# -------------------------------------------------------------------------------------------------
# vpnonly_apply - apply configured VPN-only services (Layer 1 + Layer 2 + state file)
# -------------------------------------------------------------------------------------------------
# Honors the explicit-disable-only contract: missing vpn_only section (VPN_ONLY_CONFIG_PRESENT != 1)
# preserves any active live block with a WARN. Returns 0 when healthy or cleanly disabled; returns 1
# on Layer 1 runtime failure after still syncing Layer 2 and recording LAST_ERROR in state file.
# -------------------------------------------------------------------------------------------------
vpnonly_apply() {
    local config_present="${VPN_ONLY_CONFIG_PRESENT:-0}"
    local effective_services="${VPN_ONLY_SERVICES:-}"
    local recovering_from_state=0

    if [[ $config_present != "1" ]]; then
        if ! vpnonly_active; then
            return 0
        fi
        log -l WARN "vpn_only section is missing from config while VPN-only direct block is active; preserving and repairing enforcement from active state (an older daemon may have saved the config — disable explicitly via Web UI, /vpnonly, or 'vpn-director.sh stop vpn-only')"
        effective_services="$(_vpnonly_state_get SERVICES || true)"
        if [[ -z $effective_services ]]; then
            log -l ERROR "VPN-only state file has no SERVICES while vpn_only section is missing from config; leaving live enforcement and snapshot untouched"
            return 1
        fi
        recovering_from_state=1
    fi

    if (( recovering_from_state == 0 )) && [[ -z $effective_services ]]; then
        if _vpnonly_has_state; then
            vpnonly_stop
        fi
        return 0
    fi

    if [[ ! -f $VPN_ONLY_CATALOG_FILE ]] ||
       ! jq -e 'type == "object" and (.services | type) == "array" and (.services | length) > 0' "$VPN_ONLY_CATALOG_FILE" >/dev/null 2>&1; then
        log -l ERROR "VPN-only service catalog missing or invalid: $VPN_ONLY_CATALOG_FILE; leaving current enforcement untouched"
        return 1
    fi

    local -a raw_services=() valid_services=() cidrs=()
    local tok svc svc_cidrs cidr seen_svcs=" " seen_cidrs=" "
    read -ra raw_services <<< "$effective_services" || true

    for tok in "${raw_services[@]}"; do
        [[ -n $tok ]] || continue
        # Explicit ASCII range: POSIX [:upper:]/[:lower:] corrupts characters on router BusyBox tr.
        # shellcheck disable=SC2018,SC2019
        svc="$(printf '%s' "$tok" | tr 'A-Z' 'a-z')"
        [[ $seen_svcs != *" $svc "* ]] || continue
        if ! svc_cidrs="$(_vpnonly_catalog_cidrs "$svc")"; then
            log -l WARN "Unknown VPN-only service '$svc'; ignoring"
            continue
        fi
        seen_svcs+="$svc "
        valid_services+=("$svc")
        while IFS= read -r cidr; do
            [[ -n $cidr ]] || continue
            [[ $seen_cidrs != *" $cidr "* ]] || continue
            seen_cidrs+="$cidr "
            cidrs+=("$cidr")
        done <<< "$svc_cidrs"
    done

    if (( ${#valid_services[@]} == 0 || ${#cidrs[@]} == 0 )); then
        if (( recovering_from_state == 1 )); then
            log -l ERROR "No valid VPN-only services could be recovered from active state while vpn_only section is missing from config; leaving live enforcement and snapshot untouched"
            return 1
        fi
        if _vpnonly_has_state; then
            vpnonly_stop
        fi
        return 0
    fi

    local route_max_raw="${VPN_ONLY_ROUTE_MAX:-}"
    if (( recovering_from_state == 1 )) && [[ -z $route_max_raw ]]; then
        route_max_raw="$(_vpnonly_state_get ROUTE_MAX || true)"
    fi
    local route_max
    route_max="$(_vpnonly_route_max "$route_max_raw")"

    if [[ $(platform_ipv6_enabled 2>/dev/null || printf '0') == "1" ]]; then
        log -l WARN "Router IPv6 is enabled; VPN-only direct block protects IPv4 only"
    fi

    # Validate TUN_DIR_INTERFACES once in the current shell before collecting allowed interfaces.
    iftunnel_init
    local allowed_ifaces
    allowed_ifaces="$(_vpnonly_allowed_ifaces)"

    # Layer 1: ipset + filter chain atomic swap. On runtime failure, still sync Layer 2 and record error.
    local l1_ok=1 last_err=""
    if ! _vpnonly_ipset_sync "${cidrs[@]}"; then
        l1_ok=0
        last_err="Failed to sync ipset $VPN_ONLY_IPSET"
    elif ! _vpnonly_swap_chain "$allowed_ifaces"; then
        l1_ok=0
        last_err="Failed to install filter chain $VPN_ONLY_CHAIN"
    fi

    # Layer 2: guarded prohibit proto 199 routes in table main.
    _vpnonly_routes_sync "$route_max" "$allowed_ifaces" "${cidrs[@]}"

    _vpnonly_state_write \
        "${valid_services[*]}" \
        "${cidrs[*]}" \
        "$l1_ok" \
        "$_VPNONLY_L2_ACTIVE" \
        "$_VPNONLY_L2_CIDRS" \
        "$last_err" \
        "$route_max" || true

    local -a l2_arr=()
    [[ -z $_VPNONLY_L2_CIDRS ]] || read -ra l2_arr <<< "$_VPNONLY_L2_CIDRS" || true

    if (( l1_ok == 1 )); then
        log "VPN-only direct block applied: services=${valid_services[*]} prefixes=${#cidrs[@]} layer2_routes=${#l2_arr[@]}"
        return 0
    fi

    log -l ERROR "VPN-only direct block Layer 1 failed ($last_err); Layer 2 routes=${#l2_arr[@]}"
    return 1
}

# -------------------------------------------------------------------------------------------------
# vpnonly_needs_repair - fast drift check (no jq, no config.sh) for cmd_ensure_routes
# -------------------------------------------------------------------------------------------------
# Returns 0 (needs repair) if VPN_ONLY_STATE_FILE is active AND either Layer 1 (FORWARD pos 1,
# OUTPUT pos 1, non-empty VPD_VPN_ONLY) or any recorded Layer 2 route (when LAYER2_ACTIVE=1) is
# missing/displaced. Returns 1 when healthy or inactive.
# -------------------------------------------------------------------------------------------------
vpnonly_needs_repair() {
    vpnonly_active || return 1

    if ! _vpnonly_layer1_ok; then
        return 0
    fi

    local l2_active l2_cidrs ours_raw ours_set=" " cidr norm
    local -a expected=()
    l2_active="$(_vpnonly_state_get LAYER2_ACTIVE || true)"
    if [[ $l2_active == "1" ]]; then
        l2_cidrs="$(_vpnonly_state_get LAYER2_CIDRS || true)"
        if [[ -n $l2_cidrs ]]; then
            ours_raw="$(_vpnonly_routes_list_ours 2>/dev/null)" || return 0
            while IFS= read -r cidr; do
                [[ -n $cidr ]] || continue
                ours_set+="${cidr%/32} "
            done <<< "$ours_raw"

            read -ra expected <<< "$l2_cidrs" || true
            for cidr in "${expected[@]}"; do
                [[ -n $cidr ]] || continue
                norm="${cidr%/32}"
                if [[ $ours_set != *" $norm "* ]]; then
                    return 0
                fi
            done
        fi
    fi

    return 1
}

# -------------------------------------------------------------------------------------------------
# vpnonly_status_json - single-line JSON document reporting live kernel enforcement state
# -------------------------------------------------------------------------------------------------
vpnonly_status_json() {
    local l1_ok=0 l2_count=0
    local l2_routes_raw line services_str="" prefixes_str="" last_error=""
    local active_json="false" l1_json="false" l2_json="false" ipv6_json="false"
    local services_json prefixes_json

    if _vpnonly_layer1_ok; then
        l1_ok=1
        l1_json="true"
    fi

    l2_routes_raw="$(_vpnonly_routes_list_ours 2>/dev/null)" || l2_routes_raw=""
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        l2_count=$((l2_count + 1))
    done <<< "$l2_routes_raw"

    if (( l2_count > 0 )); then
        l2_json="true"
    fi
    if (( l1_ok == 1 || l2_count > 0 )); then
        active_json="true"
    fi
    if [[ $(platform_ipv6_enabled 2>/dev/null || printf '0') == "1" ]]; then
        ipv6_json="true"
    fi

    if vpnonly_active; then
        services_str="$(_vpnonly_state_get SERVICES || true)"
        prefixes_str="$(_vpnonly_state_get PREFIXES || true)"
        last_error="$(_vpnonly_state_get LAST_ERROR || true)"
    fi

    services_json="$(_vpnonly_words_to_json_array "$services_str")"
    prefixes_json="$(_vpnonly_words_to_json_array "$prefixes_str")"

    jq -cn \
        --argjson active "$active_json" \
        --argjson services "$services_json" \
        --argjson prefixes "$prefixes_json" \
        --argjson layer1_ok "$l1_json" \
        --argjson layer2_active "$l2_json" \
        --argjson layer2_routes "$l2_count" \
        --argjson ipv6_enabled "$ipv6_json" \
        --arg last_error "$last_error" \
        '{active:$active,services:$services,prefixes:$prefixes,layer1_ok:$layer1_ok,layer2_active:$layer2_active,layer2_routes:$layer2_routes,ipv6_enabled:$ipv6_enabled,last_error:$last_error}'
}

# -------------------------------------------------------------------------------------------------
# vpnonly_status - human-readable status (honors VPN_ONLY_STATUS_BRIEF=1 for 1-2 compact lines)
# -------------------------------------------------------------------------------------------------
vpnonly_status() {
    local l1_ok=0 fwd_ok=0 out_ok=0 chain_rules=0 l2_count=0 ipv6_enabled=0
    local fwd_out out_out chain_out first l2_routes_raw line
    local services_str="" prefixes_str="" last_error="" state_label="Inactive"
    local -a prefix_arr=() l2_arr=()

    fwd_out="$(iptables -t filter -S FORWARD 2>/dev/null)" || fwd_out=""
    if first="$(_vpnonly_first_rule "$fwd_out" FORWARD)" && [[ $first == "-A FORWARD -j $VPN_ONLY_CHAIN" ]]; then
        fwd_ok=1
    fi
    out_out="$(iptables -t filter -S OUTPUT 2>/dev/null)" || out_out=""
    if first="$(_vpnonly_first_rule "$out_out" OUTPUT)" && [[ $first == "-A OUTPUT -j $VPN_ONLY_CHAIN" ]]; then
        out_ok=1
    fi
    if chain_out="$(iptables -t filter -S "$VPN_ONLY_CHAIN" 2>/dev/null)"; then
        while IFS= read -r line; do
            [[ $line == "-A $VPN_ONLY_CHAIN "* ]] && chain_rules=$((chain_rules + 1))
        done <<< "$chain_out"
    fi
    if (( fwd_ok == 1 && out_ok == 1 && chain_rules > 0 )); then
        l1_ok=1
    fi

    l2_routes_raw="$(_vpnonly_routes_list_ours 2>/dev/null)" || l2_routes_raw=""
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        l2_arr+=("$line")
    done <<< "$l2_routes_raw"
    l2_count=${#l2_arr[@]}

    if [[ $(platform_ipv6_enabled 2>/dev/null || printf '0') == "1" ]]; then
        ipv6_enabled=1
    fi

    if vpnonly_active; then
        services_str="$(_vpnonly_state_get SERVICES || true)"
        prefixes_str="$(_vpnonly_state_get PREFIXES || true)"
        last_error="$(_vpnonly_state_get LAST_ERROR || true)"
    fi
    [[ -z $prefixes_str ]] || read -ra prefix_arr <<< "$prefixes_str" || true

    if (( l1_ok == 1 )); then
        state_label="Active"
    elif (( l2_count > 0 )) || vpnonly_active; then
        state_label="Degraded"
    fi

    if [[ ${VPN_ONLY_STATUS_BRIEF:-0} == 1 ]]; then
        if [[ $state_label == "Inactive" ]]; then
            printf 'Inactive (no VPN-only services enabled)\n'
            return 0
        fi
        local filter_label="broken"
        (( l1_ok == 1 )) && filter_label="ok"
        printf '%s: %s (%d prefixes; filter: %s, routes: %d)\n' \
            "$state_label" "${services_str:-unknown}" "${#prefix_arr[@]}" "$filter_label" "$l2_count"
        if (( ipv6_enabled == 1 )); then
            printf 'WARN: router IPv6 is enabled (IPv6 traffic is not blocked)\n'
        fi
        return 0
    fi

    printf '%s\n' "=== VPN-Only Direct Block ==="
    printf 'State:    %s\n' "$state_label"
    printf 'Services: %s\n' "${services_str:-none}"
    if (( ${#prefix_arr[@]} > 0 )); then
        printf 'Prefixes: %s (%d)\n' "$prefixes_str" "${#prefix_arr[@]}"
    else
        printf 'Prefixes: none\n'
    fi

    local l1_label="broken" fwd_label="missing" out_label="missing"
    (( l1_ok == 1 )) && l1_label="ok"
    (( fwd_ok == 1 )) && fwd_label="ok"
    (( out_ok == 1 )) && out_label="ok"
    if [[ $state_label == "Inactive" && $chain_rules -eq 0 ]]; then
        l1_label="absent"
    fi
    printf 'Layer 1:  filter %s: %s (FORWARD #1: %s, OUTPUT #1: %s, rules: %d)\n' \
        "$VPN_ONLY_CHAIN" "$l1_label" "$fwd_label" "$out_label" "$chain_rules"

    printf 'Layer 2:  table main proto %d: %d routes\n' "$VPN_ONLY_ROUTE_PROTO" "$l2_count"
    if (( l2_count > 0 )); then
        for line in "${l2_arr[@]}"; do
            printf '  prohibit %s\n' "$line"
        done
    fi

    if (( ipv6_enabled == 1 )); then
        printf 'IPv6:     WARN: router IPv6 is enabled (IPv6 traffic is not blocked)\n'
    else
        printf 'IPv6:     disabled\n'
    fi

    if [[ -n $last_error ]]; then
        printf 'Last error: %s\n' "$last_error"
    fi
    return 0
}

###################################################################################################
# Allow sourcing for testing
###################################################################################################
if [[ ${1:-} == "--source-only" ]]; then
    # shellcheck disable=SC2317
    return 0 2>/dev/null || exit 0
fi
