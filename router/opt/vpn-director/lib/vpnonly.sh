#!/usr/bin/env bash

###################################################################################################
# vpnonly.sh - VPN-Only Services (direct-WAN IPv4 block & forced tunnel routing) for VPN Director
# -------------------------------------------------------------------------------------------------
# Purpose:
#   Prevents IPv4 traffic destined for configured VPN-only services (loaded from the static catalog
#   lib/vpnonly-services.json; zero network calls) from egressing directly through the ISP WAN —
#   both forwarded LAN traffic (filter FORWARD) and router-originated traffic (filter OUTPUT).
#   Per service, policy is either:
#     - block (any VPN): permits egress through allowed VPN interfaces (platform_vpn_iface_patterns
#       plus kept tunnel_director.interfaces) or Xray TPROXY.
#     - forced tunnel (<service>=<tunnel>): strictly permits egress only via the target tunnel's
#       resolved interface (blocking WAN and every other VPN), adds the service's CIDRs to
#       VPD_VPN_ONLY_FORCED so XRAY_TPROXY bypasses Xray, and coordinates with tunnel.sh/guard.sh
#       for destination-based svcroute ip rules.
#
#   Defense-in-depth enforcement:
#     Layer 1 (primary wall): hash:net ipset VPD_VPN_ONLY + iptables filter chain VPD_VPN_ONLY
#       jumped to at position 1 of FORWARD and OUTPUT (atomic make-before-break swap via _NEW),
#       plus hash:net ipset VPD_VPN_ONLY_FORCED (flushed, never destroyed at runtime).
#     Layer 2 (main-table guard): ip route prohibit <cidr> proto 199 in table main when prefix
#       count is within advanced.vpn_only.route_max (default 256, 0 disables Layer 2), table main's
#       default route is not a VPN interface, and no foreign route already exists for that CIDR.
#
#   Explicit-disable-only contract (§5.1):
#     Missing .vpn_only or missing .vpn_only.routes while active never silently disarms or
#     downgrades live enforcement; only an explicit disable tears down.
#
# Dependencies:
#   - common.sh (log, ensure_owned_dir, is_ipv4_net, rt_table_label, platform_vpn_iface_patterns,
#                platform_lan_ifaces, platform_wan_if, platform_ipv6_enabled)
#   - iftunnel.sh (iftunnel_init, iftunnel_list, iftunnel_name_ok, vpd_tunnels, vpd_tunnel_iface,
#                  vpd_tunnel_unlisted_reason, vpd_tunnel_retired)
#   - guard.sh (guard_clear_svcroute, guard_list_svcroute, guard_svcroute_prefs,
#               _guard_listing_norm, GUARD_STATE_DIR)
#   - firewall.sh (fw_chain_exists, delete_fw_chain, find_fw_rules, purge_fw_rules)
#   - config.sh (VPN_ONLY_CONFIG_PRESENT, VPN_ONLY_SERVICES, VPN_ONLY_ROUTES_PRESENT,
#                VPN_ONLY_ROUTES, VPN_ONLY_ROUTE_MAX, TUN_DIR_INTERFACES) — optional for
#                vpnonly_stop, vpnonly_active, vpnonly_needs_repair, vpnonly_routes_needs_repair,
#                vpnonly_status, vpnonly_status_json
#   - fwsnap.sh (fwsnap_remove_filter, invoked if declared)
#
# Public API:
#   vpnonly_apply()              - apply enabled services (Layer 1 + VPD_VPN_ONLY_FORCED + Layer 2)
#   vpnonly_stop()               - config-independent teardown using fixed identifiers (rc 1 on flush/svcroute error)
#   vpnonly_active()             - rc 0 if VPN_ONLY_STATE_FILE exists and is non-empty, else rc 1
#   vpnonly_route_tunnels()      - print unique valid forced tunnel IDs, one per line
#   vpnonly_forced_entries()     - print "<service> <tunnel> <cidr>" in catalog order, deduplicated
#   vpnonly_forced_cidrs()       - print unique IPv4 CIDRs of all forced-routed services
#   vpnonly_exempt_refresh()     - full apply and update: resolve the router's plumbing into VPN_ONLY_EXEMPT_FILE (--no-dns: addresses only)
#   vpnonly_needs_repair()       - fast check (no jq, no config.sh): rc 0 if L1/L2/forced-bypass drifted, else 1
#   vpnonly_routes_needs_repair()- fast check (no jq, no config.sh): rc 0 if forced routes drifted
#   vpnonly_status()             - human-readable status (VPN_ONLY_STATUS_BRIEF=1 for 1-2 lines)
#   vpnonly_status_json()        - single-line JSON document reporting live kernel state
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
VPN_ONLY_FORCED_IPSET="VPD_VPN_ONLY_FORCED"
# Public safety cap for svcroute ip rules (consumed by lib/tunnel.sh; 512 ip rules max)
# shellcheck disable=SC2034
VPN_ONLY_FORCED_MAX_PREFIXES=256
VPN_ONLY_ROUTE_PROTO=199
VPN_ONLY_DEFAULT_ROUTE_MAX=256
VPN_ONLY_STATE_FILE="${VPN_ONLY_STATE_FILE:-/tmp/vpn-director/vpn_only.state}"
# The router's dedicated plumbing a full apply found inside services: "<ipv4> <reason>" per line
# (vpnonly_exempt_refresh). Every layer leaves these addresses out (_vpnonly_service_cidrs).
VPN_ONLY_EXEMPT_FILE="${VPN_ONLY_EXEMPT_FILE:-/tmp/vpn-director/vpn_only.exempt}"
VPN_ONLY_CATALOG_FILE="${VPN_ONLY_CATALOG_FILE:-${BASH_SOURCE[0]%/*}/vpnonly-services.json}"

# Module-internal Layer 2 sync result (populated by _vpnonly_routes_sync)
_VPNONLY_L2_ACTIVE=0
_VPNONLY_L2_CIDRS=""

# Module-internal policy resolver outputs (populated by _vpnonly_resolve_config)
_VPNONLY_RES_ACTION=""
_VPNONLY_RES_RECOVERED=0
_VPNONLY_RES_WARN=""
_VPNONLY_RES_SERVICES=()
_VPNONLY_RES_ROUTES=()
_VPNONLY_RES_BLOCK_ONLY=()
_VPNONLY_RES_ALL_CIDRS=()
_VPNONLY_RES_FORCED_ENTRIES=()
_VPNONLY_RES_FORCED_CIDRS=()

# Module-internal route-string parser outputs (populated by _vpnonly_parse_routes_str)
_VPNONLY_PR_KEYS=()
_VPNONLY_PR_VALS=()

# Module-internal target iface resolver outputs (populated by _vpnonly_resolve_target_iface)
_VPNONLY_RESOLVED_IFACE=""
_VPNONLY_RESOLVE_ERR=""

# Module-internal REJECT fallback tracker (used during _vpnonly_build_chain)
_VPNONLY_REJECT_OK=1
# Module-internal last filter VPD_VPN_ONLY listing captured by _vpnonly_layer1_ok
_VPNONLY_LAST_CHAIN_OUT=""

# Module-internal live route status arrays (populated by _vpnonly_collect_route_statuses)
_VPNONLY_ST_SVCS=()
_VPNONLY_ST_TUNNELS=()
_VPNONLY_ST_IFACES=()
_VPNONLY_ST_STATES=()
_VPNONLY_ST_RULES_OK=()
_VPNONLY_ST_ROUTE_OK=()
_VPNONLY_ST_BYPASS_OK=()
_VPNONLY_ST_ERRORS=()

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

# _vpnonly_state_write <services> <routes> <route_ifaces> <forced_cidrs> <prefixes> \
#                      <l1_ok> <l2_active> <l2_cidrs> <last_err> [route_max] [xray_chain] [forced_filter] \
#                      [xray_inside]
# Atomically writes VPN_ONLY_STATE_FILE (mktemp + chmod 644 + mv) inside an ensure_owned_dir-vetted
# directory, refusing symlinks for both the directory and the state file itself.
_vpnonly_state_write() {
    local services="$1" routes="$2" route_ifaces="$3" forced_cidrs="$4" prefixes="$5"
    local l1_ok="$6" l2_active="$7" l2_cidrs="$8" last_err="$9"
    local route_max="${10:-}" xray_chain="${11:-}" forced_filter="${12:-}" xray_inside="${13:-}"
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
    routes="${routes//$'\n'/ }"
    routes="${routes//$'\r'/ }"
    route_ifaces="${route_ifaces//$'\n'/ }"
    route_ifaces="${route_ifaces//$'\r'/ }"
    xray_chain="${xray_chain//$'\n'/ }"
    xray_chain="${xray_chain//$'\r'/ }"
    forced_filter="${forced_filter//$'\n'/ }"
    forced_filter="${forced_filter//$'\r'/ }"
    xray_inside="${xray_inside//$'\n'/ }"
    xray_inside="${xray_inside//$'\r'/ }"

    if ! {
        printf 'SERVICES=%s\nROUTES=%s\nROUTE_IFACES=%s\nFORCED_CIDRS=%s\nFORCED_FILTER=%s\nPREFIXES=%s\nROUTE_MAX=%s\nXRAY_CHAIN=%s\nLAYER1_OK=%s\nLAYER2_ACTIVE=%s\nLAYER2_CIDRS=%s\nLAST_ERROR=%s\nXRAY_INSIDE=%s\n' \
            "$services" "$routes" "$route_ifaces" "$forced_cidrs" "$forced_filter" "$prefixes" \
            "$route_max" "$xray_chain" "$l1_ok" "$l2_active" "$l2_cidrs" "$last_err" "$xray_inside" > "$tmp" &&
        chmod 644 "$tmp" &&
        mv -f "$tmp" "$file"
    } 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null || true
        log -l WARN "VPN-only state: failed to write '$file'"
        return 1
    fi
    return 0
}

# _vpnonly_kv_get <pairs_str> <key> - look up <key>=<val> in space-separated <pairs_str>.
# Prints <val> (possibly empty) and returns 0 when found, else returns 1.
_vpnonly_kv_get() {
    local pairs="${1:-}" key="${2:-}" tok
    local -a arr=()
    [[ -n $pairs && -n $key ]] || return 1
    read -ra arr <<< "$pairs" || true
    for tok in ${arr[@]+"${arr[@]}"}; do
        if [[ $tok == "${key}="* ]]; then
            printf '%s\n' "${tok#"${key}="}"
            return 0
        fi
    done
    return 1
}

# _vpnonly_byte_lt <a> <b> - byte-order (C locale) string less-than comparison.
_vpnonly_byte_lt() {
    local LC_ALL=C
    [[ $1 < $2 ]]
}

# _vpnonly_catalog_valid - returns 0 iff VPN_ONLY_CATALOG_FILE exists and has a non-empty .services array.
_vpnonly_catalog_valid() {
    [[ -f $VPN_ONLY_CATALOG_FILE ]] &&
        jq -e 'type == "object" and (.services | type) == "array" and (.services | length) > 0' "$VPN_ONLY_CATALOG_FILE" >/dev/null 2>&1
}

# _vpnonly_catalog_ids - print catalog service IDs in catalog order (one per line).
_vpnonly_catalog_ids() {
    [[ -f $VPN_ONLY_CATALOG_FILE ]] || return 1
    jq -r '.services[]? | .id // empty' "$VPN_ONLY_CATALOG_FILE" 2>/dev/null
}

# _vpnonly_valid_catalog_cidr <cidr> - returns 0 iff <cidr> is a valid IPv4 host or canonical
# non-default network prefix (/1../32): requires is_ipv4_net, rejects /0, and verifies that all
# host bits below /N are zero (e.g. rejects 0.0.0.0/0 and 10.1.2.3/24).
_vpnonly_valid_catalog_cidr() {
    local cidr="${1:-}" ip plen a b c d ip_u32 host_mask
    is_ipv4_net "$cidr" || return 1
    if [[ $cidr == */* ]]; then
        ip="${cidr%/*}"
        plen=$((10#${cidr#*/}))
    else
        ip="$cidr"
        plen=32
    fi
    (( plen >= 1 && plen <= 32 )) || return 1
    if (( plen < 32 )); then
        IFS=. read -r a b c d <<< "$ip"
        ip_u32=$(( ((10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d) & 0xFFFFFFFF ))
        host_mask=$(( (~(0xFFFFFFFF << (32 - plen))) & 0xFFFFFFFF ))
        (( (ip_u32 & host_mask) == 0 )) || return 1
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
        if ! _vpnonly_valid_catalog_cidr "$cidr"; then
            log -l WARN "VPN-only catalog: ignoring invalid IPv4 CIDR '$cidr' for service '$id'"
            continue
        fi
        printf '%s\n' "$cidr"
        found=1
    done <<< "$raw"

    (( found == 1 ))
}

# _vpnonly_cidr_u32 <cidr|ipv4> - parse into _VPNONLY_U32 and _VPNONLY_PLEN without a fork (a bare
# address is a /32). Returns 1 for anything that is not an IPv4 address or CIDR.
_vpnonly_cidr_u32() {
    local v="${1:-}" ip plen a b c d
    is_ipv4_net "$v" || return 1
    if [[ $v == */* ]]; then
        ip="${v%/*}"
        plen="${v#*/}"
    else
        ip="$v"
        plen=32
    fi
    IFS=. read -r a b c d <<< "$ip"
    _VPNONLY_U32=$(( ((10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d) & 0xFFFFFFFF ))
    _VPNONLY_PLEN=$(( 10#$plen ))
    return 0
}

# _vpnonly_cidr_carve <cidr> <ipv4>... - print <cidr> minus each address inside it as the fewest
# CIDRs, sorted by address, a /32 piece with its /32: walking from the prefix to the address, the
# sibling half of each step stays (a /p around one address becomes 32 - p pieces). Prints <cidr>
# itself when no address falls inside it and nothing when an address is the whole of it. No fork.
_vpnonly_cidr_carve() {
    local cidr="${1:-}" addr x pb pl half i j n tmp
    shift || true
    _vpnonly_cidr_u32 "$cidr" || return 1
    local -a bases=("$(( _VPNONLY_U32 & ~((1 << (32 - _VPNONLY_PLEN)) - 1) & 0xFFFFFFFF ))") plens=("$_VPNONLY_PLEN")
    local -a nb=() np=()
    for addr in "$@"; do
        _vpnonly_cidr_u32 "$addr" || continue
        (( _VPNONLY_PLEN == 32 )) || continue
        x=$_VPNONLY_U32
        nb=()
        np=()
        for (( i = 0; i < ${#bases[@]}; i++ )); do
            pb=${bases[i]}
            pl=${plens[i]}
            if ! _vpnonly_cidr_covers "$pb" "$pl" "$x" 32; then
                nb+=("$pb")
                np+=("$pl")
                continue
            fi
            while (( pl < 32 )); do
                pl=$(( pl + 1 ))
                half=$(( 1 << (32 - pl) ))
                if (( x >= pb + half )); then
                    nb+=("$pb")
                    pb=$(( pb + half ))
                else
                    nb+=("$(( pb + half ))")
                fi
                np+=("$pl")
            done
        done
        bases=(${nb[@]+"${nb[@]}"})
        plens=(${np[@]+"${np[@]}"})
    done

    # Insertion sort by address: the pieces never overlap, and there are few of them.
    n=${#bases[@]}
    for (( i = 1; i < n; i++ )); do
        j=$i
        while (( j > 0 && bases[j - 1] > bases[j] )); do
            tmp=${bases[j]}
            bases[j]=${bases[j - 1]}
            bases[j - 1]=$tmp
            tmp=${plens[j]}
            plens[j]=${plens[j - 1]}
            plens[j - 1]=$tmp
            j=$(( j - 1 ))
        done
    done
    for (( i = 0; i < n; i++ )); do
        pb=${bases[i]}
        printf '%d.%d.%d.%d/%d\n' "$(( (pb >> 24) & 255 ))" "$(( (pb >> 16) & 255 ))" \
            "$(( (pb >> 8) & 255 ))" "$(( pb & 255 ))" "${plens[i]}"
    done
    return 0
}

# _vpnonly_exempt_list - print "<ipv4> <reason>" for each valid line of VPN_ONLY_EXEMPT_FILE: a bare
# IPv4 address first (a CIDR, an IPv6 address or garbage is skipped), the reason after it. A missing
# file or a symlink prints nothing.
_vpnonly_exempt_list() {
    local file="${VPN_ONLY_EXEMPT_FILE:-}" ip reason
    [[ -n $file && -f $file && ! -L $file && -O $file ]] || return 0
    while read -r ip reason || [[ -n ${ip:-} ]]; do
        [[ -n ${ip:-} && $ip != */* ]] || continue
        is_ipv4_net "$ip" || continue
        printf '%s %s\n' "$ip" "${reason:-}"
    done < "$file"
    return 0
}

# _vpnonly_service_cidrs <service_id> - the service's effective IPv4 CIDRs, one per line: its catalog
# CIDRs minus every address of VPN_ONLY_EXEMPT_FILE inside them (_vpnonly_cidr_carve). Apply, status
# and every drift check take their prefixes from here, so they always agree. Returns 1 if the
# service is unknown or nothing of it remains.
_vpnonly_service_cidrs() {
    local id="${1:-}" raw cidr ip _reason found=0 base plen pieces k
    local -a ex_ips=() ex_u32=() inside=()
    raw="$(_vpnonly_catalog_cidrs "$id")" || return 1
    while read -r ip _reason; do
        [[ -n ${ip:-} ]] || continue
        _vpnonly_cidr_u32 "$ip" || continue
        ex_ips+=("$ip")
        ex_u32+=("$_VPNONLY_U32")
    done <<< "$(_vpnonly_exempt_list)"

    while IFS= read -r cidr; do
        [[ -n $cidr ]] || continue
        inside=()
        if (( ${#ex_ips[@]} > 0 )) && _vpnonly_cidr_u32 "$cidr"; then
            base=$_VPNONLY_U32
            plen=$_VPNONLY_PLEN
            for (( k = 0; k < ${#ex_ips[@]}; k++ )); do
                if _vpnonly_cidr_covers "$base" "$plen" "${ex_u32[k]}" 32; then
                    inside+=("${ex_ips[k]}")
                fi
            done
        fi
        if (( ${#inside[@]} == 0 )); then
            printf '%s\n' "$cidr"
            found=1
            continue
        fi
        pieces="$(_vpnonly_cidr_carve "$cidr" "${inside[@]}")" || continue
        if [[ -n $pieces ]]; then
            printf '%s\n' "$pieces"
            found=1
        fi
    done <<< "$raw"

    (( found == 1 ))
}

# _vpnonly_xray_inside - one line of space-separated "<ip>=<svc>:<path>": each Xray server
# (XRAY_SERVERS, addresses) inside an enabled service's effective prefixes, <path> the service's
# forced tunnel, "invalid" when that tunnel id is no valid forced target, or "refused" for a
# block-only service. Needs _vpnonly_resolve_config's arrays.
# Xray servers are never carved out (vpnonly_exempt_refresh says why); this is the warning instead.
_vpnonly_xray_inside() {
    local entry e_svc e_path e_cidr svc cidr ip out="" k x
    local -a servers=() p_svc=() p_path=() p_base=() p_plen=()
    [[ -n ${XRAY_SERVERS:-} ]] || return 0
    read -ra servers <<< "$XRAY_SERVERS" || true

    for entry in ${_VPNONLY_RES_FORCED_ENTRIES[@]+"${_VPNONLY_RES_FORCED_ENTRIES[@]}"}; do
        read -r e_svc e_path e_cidr <<< "$entry"
        _vpnonly_cidr_u32 "$e_cidr" || continue
        _vpnonly_tunnel_id_valid "$e_path" || e_path="invalid"
        p_svc+=("$e_svc")
        p_path+=("$e_path")
        p_base+=("$_VPNONLY_U32")
        p_plen+=("$_VPNONLY_PLEN")
    done
    for svc in ${_VPNONLY_RES_BLOCK_ONLY[@]+"${_VPNONLY_RES_BLOCK_ONLY[@]}"}; do
        while IFS= read -r cidr; do
            [[ -n $cidr ]] || continue
            _vpnonly_cidr_u32 "$cidr" || continue
            p_svc+=("$svc")
            p_path+=("refused")
            p_base+=("$_VPNONLY_U32")
            p_plen+=("$_VPNONLY_PLEN")
        done <<< "$(_vpnonly_service_cidrs "$svc" 2>/dev/null || true)"
    done

    # Bucket the prefixes by first octet, so each of hundreds of servers checks only a handful.
    local -A bucket=()
    local o o_first o_last
    for (( k = 0; k < ${#p_svc[@]}; k++ )); do
        o_first=$(( p_base[k] >> 24 ))
        o_last=$(( (p_base[k] + (1 << (32 - p_plen[k])) - 1) >> 24 ))
        for (( o = o_first; o <= o_last; o++ )); do
            bucket[$o]+=" $k"
        done
    done
    for ip in ${servers[@]+"${servers[@]}"}; do
        [[ $ip != */* ]] || continue
        _vpnonly_cidr_u32 "$ip" || continue
        x=$_VPNONLY_U32
        for k in ${bucket[$(( x >> 24 ))]:-}; do
            if _vpnonly_cidr_covers "${p_base[k]}" "${p_plen[k]}" "$x" 32; then
                out+="${out:+ }${ip}=${p_svc[k]}:${p_path[k]}"
                break
            fi
        done
    done
    printf '%s\n' "$out"
}

# _vpnonly_exempt_in_services <services_str> - "<ip>\x1f<reason>\x1f<svc>" for each address of
# VPN_ONLY_EXEMPT_FILE that a listed service's catalog prefixes hold, that is, each carve-out in
# force. Config-independent: reads the catalog and the exempt file only.
_vpnonly_exempt_in_services() {
    local services_str="${1:-}" svc raw cidr ip reason k
    local -a svcs=() ex_ip=() ex_reason=() ex_u32=()
    [[ -n $services_str ]] || return 0
    read -ra svcs <<< "$services_str" || true
    while read -r ip reason; do
        [[ -n ${ip:-} ]] || continue
        _vpnonly_cidr_u32 "$ip" || continue
        ex_ip+=("$ip")
        ex_reason+=("${reason:-}")
        ex_u32+=("$_VPNONLY_U32")
    done <<< "$(_vpnonly_exempt_list)"
    (( ${#ex_ip[@]} > 0 )) || return 0

    local -a done_ip=()
    for svc in ${svcs[@]+"${svcs[@]}"}; do
        raw="$(_vpnonly_catalog_cidrs "$svc" 2>/dev/null)" || continue
        while IFS= read -r cidr; do
            [[ -n $cidr ]] || continue
            _vpnonly_cidr_u32 "$cidr" || continue
            for (( k = 0; k < ${#ex_ip[@]}; k++ )); do
                [[ -z ${done_ip[k]:-} ]] || continue
                if _vpnonly_cidr_covers "$_VPNONLY_U32" "$_VPNONLY_PLEN" "${ex_u32[k]}" 32; then
                    printf '%s\x1f%s\x1f%s\n' "${ex_ip[k]}" "${ex_reason[k]}" "$svc"
                    done_ip[k]=1
                fi
            done
        done <<< "$raw"
    done
    return 0
}

# _vpnonly_tunnel_id_valid <tunnel> - returns 0 iff <tunnel> is a syntactically valid forced target
# (non-empty, not case-insensitive main/xray, not ./.., ASCII safe characters only).
_vpnonly_tunnel_id_valid() {
    local LC_ALL=C t="${1:-}" re='^[A-Za-z0-9_.-]+$'
    [[ -n $t && $t != [Mm][Aa][Ii][Nn] && $t != [Xx][Rr][Aa][Yy] && $t != . && $t != .. && $t =~ $re ]]
}

# _vpnonly_parse_routes_str <routes_str> <quiet> - parse space-separated <svc>=<tunnel> tokens
# into _VPNONLY_PR_KEYS and _VPNONLY_PR_VALS with ASCII lowercasing on keys and deterministic
# case-variant dedup (exact lowercase wins, else lexicographically first raw key in C byte order).
_vpnonly_parse_routes_str() {
    local raw_str="${1:-}" quiet="${2:-0}" tok raw_key val low_key exact idx found
    local -a toks=() raws=() exacts=()

    _VPNONLY_PR_KEYS=()
    _VPNONLY_PR_VALS=()
    [[ -n $raw_str ]] || return 0

    read -ra toks <<< "$raw_str" || true
    for tok in ${toks[@]+"${toks[@]}"}; do
        [[ -n $tok ]] || continue
        if [[ $tok != *=* ]]; then
            (( quiet )) || log -l WARN "Malformed vpn_only.routes entry '$tok'; ignoring"
            continue
        fi
        raw_key="${tok%%=*}"
        val="${tok#*=}"
        # Explicit ASCII range: POSIX [:upper:]/[:lower:] corrupts characters on router BusyBox tr.
        # shellcheck disable=SC2018,SC2019
        low_key="$(printf '%s' "$raw_key" | tr 'A-Z' 'a-z')"
        exact=1
        [[ $raw_key == "$low_key" ]] && exact=0

        found=-1
        for (( idx = 0; idx < ${#_VPNONLY_PR_KEYS[@]}; idx++ )); do
            if [[ ${_VPNONLY_PR_KEYS[idx]} == "$low_key" ]]; then
                found=$idx
                break
            fi
        done

        if (( found >= 0 )); then
            if (( exact < exacts[found] )) ||
               { (( exact == exacts[found] )) && _vpnonly_byte_lt "$raw_key" "${raws[found]}"; }; then
                _VPNONLY_PR_VALS[found]="$val"
                raws[found]="$raw_key"
                exacts[found]="$exact"
            fi
        else
            _VPNONLY_PR_KEYS+=("$low_key")
            _VPNONLY_PR_VALS+=("$val")
            raws+=("$raw_key")
            exacts+=("$exact")
        fi
    done
    return 0
}

# _vpnonly_resolve_config [--quiet] - single shared policy resolver implementing the §5.1 4-case
# config/state recovery matrix. Populates _VPNONLY_RES_* globals so vpnonly_apply,
# vpnonly_route_tunnels, vpnonly_forced_entries, and vpnonly_forced_cidrs always agree.
_vpnonly_resolve_config() {
    local quiet=0
    [[ ${1:-} == "--quiet" ]] && quiet=1

    _VPNONLY_RES_ACTION=""
    _VPNONLY_RES_RECOVERED=0
    _VPNONLY_RES_WARN=""
    _VPNONLY_RES_SERVICES=()
    _VPNONLY_RES_ROUTES=()
    _VPNONLY_RES_BLOCK_ONLY=()
    _VPNONLY_RES_ALL_CIDRS=()
    _VPNONLY_RES_FORCED_ENTRIES=()
    _VPNONLY_RES_FORCED_CIDRS=()

    local config_present="${VPN_ONLY_CONFIG_PRESENT:-0}"
    local routes_present="${VPN_ONLY_ROUTES_PRESENT:-0}"
    local eff_services="${VPN_ONLY_SERVICES:-}"
    local eff_routes="${VPN_ONLY_ROUTES:-}"
    local case_mode=0 preserve_state_routes=0

    if [[ $config_present != "1" && $routes_present != "1" ]]; then
        # Case 1: .vpn_only missing/malformed
        case_mode=1
        if ! vpnonly_active; then
            _VPNONLY_RES_ACTION="noop"
            return 0
        fi
        (( quiet )) || log -l WARN "vpn_only section is missing from config while VPN-only direct block is active; preserving and repairing enforcement from active state (an older daemon may have saved the config — disable explicitly via Web UI, /vpnonly, or 'vpn-director.sh stop vpn-only')"
        eff_services="$(_vpnonly_state_get SERVICES || true)"
        eff_routes="$(_vpnonly_state_get ROUTES || true)"
        _VPNONLY_RES_RECOVERED=1
        if [[ -z $eff_services && -z $eff_routes ]]; then
            (( quiet )) || log -l ERROR "VPN-only state file has no SERVICES while vpn_only section is missing from config; leaving live enforcement and snapshot untouched"
            _VPNONLY_RES_ACTION="error"
            return 1
        fi
    elif [[ $config_present != "1" && $routes_present == "1" ]]; then
        # Case 2: hand-edited routes-only object without services array
        case_mode=2
        eff_services=""
        if [[ -z $eff_routes ]]; then
            if vpnonly_active; then
                (( quiet )) || log -l ERROR "vpn_only.routes has no entries and vpn_only.services is missing while VPN-only direct block is active; refusing to disarm and leaving live enforcement untouched"
                _VPNONLY_RES_ACTION="error"
                return 1
            fi
            _VPNONLY_RES_ACTION="noop"
            return 0
        fi
    elif [[ $config_present == "1" && $routes_present != "1" ]]; then
        # Case 3: services present, routes absent (v0.27.0 config or v0.27.0 daemon save)
        case_mode=3
        eff_routes=""
        if [[ -z $eff_services ]]; then
            _VPNONLY_RES_ACTION="disable"
            return 0
        fi
        preserve_state_routes=1
    else
        # Case 4: authoritative config (both services array and routes object present)
        case_mode=4
        if [[ -z $eff_services && -z $eff_routes ]]; then
            _VPNONLY_RES_ACTION="disable"
            return 0
        fi
    fi

    if ! _vpnonly_catalog_valid; then
        (( quiet )) || log -l ERROR "VPN-only service catalog missing or invalid: $VPN_ONLY_CATALOG_FILE; leaving current enforcement untouched"
        _VPNONLY_RES_ACTION="error"
        return 1
    fi

    local -a catalog_ids=()
    local cid catalog_set=" "
    while IFS= read -r cid; do
        [[ -n $cid ]] || continue
        if [[ $catalog_set != *" $cid "* ]]; then
            catalog_set+="$cid "
            catalog_ids+=("$cid")
        fi
    done <<< "$(_vpnonly_catalog_ids || true)"

    local -a raw_svcs=() valid_rt_keys=() valid_rt_vals=() preserved_pairs=()
    local tok svc enabled_set=" " seen_unknown=" " idx rkey rval state_routes
    [[ -z $eff_services ]] || read -ra raw_svcs <<< "$eff_services" || true
    for tok in ${raw_svcs[@]+"${raw_svcs[@]}"}; do
        [[ -n $tok ]] || continue
        # Explicit ASCII range: POSIX [:upper:]/[:lower:] corrupts characters on router BusyBox tr.
        # shellcheck disable=SC2018,SC2019
        svc="$(printf '%s' "$tok" | tr 'A-Z' 'a-z')"
        if [[ $catalog_set != *" $svc "* ]]; then
            if [[ $seen_unknown != *" $svc "* ]]; then
                seen_unknown+="$svc "
                (( quiet )) || log -l WARN "Unknown VPN-only service '$svc'; ignoring"
            fi
            continue
        fi
        if [[ $enabled_set != *" $svc "* ]]; then
            enabled_set+="$svc "
        fi
    done

    if (( preserve_state_routes == 1 )); then
        if vpnonly_active; then
            state_routes="$(_vpnonly_state_get ROUTES || true)"
            if [[ -n $state_routes ]]; then
                _vpnonly_parse_routes_str "$state_routes" 1
                for (( idx = 0; idx < ${#_VPNONLY_PR_KEYS[@]}; idx++ )); do
                    rkey="${_VPNONLY_PR_KEYS[idx]}"
                    rval="${_VPNONLY_PR_VALS[idx]}"
                    if [[ $enabled_set == *" $rkey "* ]]; then
                        valid_rt_keys+=("$rkey")
                        valid_rt_vals+=("$rval")
                        preserved_pairs+=("${rkey}=${rval}")
                    fi
                done
                if (( ${#preserved_pairs[@]} > 0 )); then
                    _VPNONLY_RES_WARN="vpn_only.routes missing from config; preserved active forced routes from state (${preserved_pairs[*]})"
                    (( quiet )) || log -l WARN "${_VPNONLY_RES_WARN} (a v0.27.0 daemon may have saved config without vpn_only.routes — upgrade daemons or save policy explicitly)"
                fi
            fi
        fi
    else
        _vpnonly_parse_routes_str "$eff_routes" "$quiet"
        for (( idx = 0; idx < ${#_VPNONLY_PR_KEYS[@]}; idx++ )); do
            rkey="${_VPNONLY_PR_KEYS[idx]}"
            rval="${_VPNONLY_PR_VALS[idx]}"
            if [[ $catalog_set != *" $rkey "* ]]; then
                if [[ $seen_unknown != *" $rkey "* ]]; then
                    seen_unknown+="$rkey "
                    (( quiet )) || log -l WARN "Unknown VPN-only service '$rkey' in vpn_only.routes; ignoring"
                fi
                continue
            fi
            valid_rt_keys+=("$rkey")
            valid_rt_vals+=("$rval")
            if [[ $enabled_set != *" $rkey "* ]]; then
                enabled_set+="$rkey "
            fi
        done
    fi

    local all_seen_cidrs=" " forced_seen_cidrs=" "
    local svc_cidrs cidr has_route rt_tun rt_tun_tok
    for cid in ${catalog_ids[@]+"${catalog_ids[@]}"}; do
        [[ $enabled_set == *" $cid "* ]] || continue
        if ! svc_cidrs="$(_vpnonly_service_cidrs "$cid")"; then
            if _vpnonly_catalog_cidrs "$cid" >/dev/null 2>&1; then
                (( quiet )) || log -l WARN "VPN-only service '$cid': every prefix of it is carved out for the router's own plumbing (vpn_only.exempt); nothing to enforce for it"
            else
                (( quiet )) || log -l WARN "VPN-only service '$cid' has no valid IPv4 CIDRs in catalog; ignoring"
            fi
            continue
        fi
        _VPNONLY_RES_SERVICES+=("$cid")

        has_route=0
        rt_tun=""
        for (( idx = 0; idx < ${#valid_rt_keys[@]}; idx++ )); do
            if [[ ${valid_rt_keys[idx]} == "$cid" ]]; then
                has_route=1
                rt_tun="${valid_rt_vals[idx]}"
                break
            fi
        done

        if (( has_route == 1 )); then
            _VPNONLY_RES_ROUTES+=("${cid}=${rt_tun}")
            rt_tun_tok="${rt_tun:-?}"
        else
            _VPNONLY_RES_BLOCK_ONLY+=("$cid")
        fi

        while IFS= read -r cidr; do
            [[ -n $cidr ]] || continue
            if [[ $all_seen_cidrs != *" $cidr "* ]]; then
                all_seen_cidrs+="$cidr "
                _VPNONLY_RES_ALL_CIDRS+=("$cidr")
            fi
            if (( has_route == 1 )) && [[ $forced_seen_cidrs != *" $cidr "* ]]; then
                forced_seen_cidrs+="$cidr "
                _VPNONLY_RES_FORCED_CIDRS+=("$cidr")
                _VPNONLY_RES_FORCED_ENTRIES+=("${cid} ${rt_tun_tok} ${cidr}")
            fi
        done <<< "$svc_cidrs"
    done

    if (( ${#_VPNONLY_RES_SERVICES[@]} == 0 || ${#_VPNONLY_RES_ALL_CIDRS[@]} == 0 )); then
        case "$case_mode" in
            1)
                (( quiet )) || log -l ERROR "No valid VPN-only services could be recovered from active state while vpn_only section is missing from config; leaving live enforcement and snapshot untouched"
                _VPNONLY_RES_ACTION="error"
                return 1
                ;;
            2)
                if vpnonly_active; then
                    (( quiet )) || log -l ERROR "vpn_only.routes resolved zero valid catalog services while VPN-only direct block is active and vpn_only.services is missing; refusing to disarm and leaving live enforcement untouched"
                    _VPNONLY_RES_ACTION="error"
                    return 1
                fi
                _VPNONLY_RES_ACTION="noop"
                return 0
                ;;
            3|4)
                _VPNONLY_RES_ACTION="disable"
                return 0
                ;;
        esac
    fi

    _VPNONLY_RES_ACTION="apply"
    return 0
}

# _vpnonly_route_max [raw] - validate VPN_ONLY_ROUTE_MAX (or explicit [raw]) in 0..1024;
# logs ERROR and falls back to VPN_ONLY_DEFAULT_ROUTE_MAX (256) on invalid values.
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

# _vpnonly_iface_safe <iface> <lan_list> <wan_if> [fw_vpn_patterns] - returns 0 iff <iface> is a
# valid single kernel interface name (no wildcards/spaces) and is not main, lo, a LAN interface,
# or the physical WAN. When <fw_vpn_patterns> is supplied (for a firmware-managed VPN tunnel,
# never for arbitrary interface tunnels), <iface> == <wan_if> is permitted ONLY if <iface> matches
# <fw_vpn_patterns> (supporting KeeneticOS VPN-as-default where platform_wan_if returns e.g. nwg0).
_vpnonly_iface_safe() {
    local iface="${1:-}" lan_list="${2:- }" wan_if="${3:-}" fw_vpn_patterns="${4:-}"
    [[ -n $iface ]] || return 1
    iftunnel_name_ok "$iface" || return 1
    [[ $iface != main && $iface != lo ]] || return 1
    [[ $lan_list != *" $iface "* ]] || return 1
    if [[ -n $wan_if && $iface == "$wan_if" ]]; then
        [[ -n $fw_vpn_patterns ]] && _vpnonly_dev_is_allowed "$iface" "$fw_vpn_patterns" >/dev/null || return 1
    fi
    return 0
}

# _vpnonly_fw_inventory_unavailable <vpd_rc> - returns 0 iff firmware tunnel inventory failed
# (vpd_tunnels_inventory returned non-zero rc: unreadable Merlin rt_tables or silent/invalid
# Keenetic RCI). An authoritative empty list on either platform (rc 0) returns 1.
_vpnonly_fw_inventory_unavailable() {
    (( ${1:-0} != 0 ))
}

# _vpnonly_resolve_target_iface <svc> <tunnel> <vpd_set> <fw_inv_unavail> <lan_list> <wan_if> [fw_vpn_patterns] [quiet]
# Resolves the strict egress interface strictly through the vpd_* layer. Sets
# _VPNONLY_RESOLVED_IFACE and _VPNONLY_RESOLVE_ERR in the caller's shell (no subshell).
# Returns 0 when valid & routable; returns 1 (with empty _VPNONLY_RESOLVED_IFACE) when fail-closed.
_vpnonly_resolve_target_iface() {
    local svc="$1" tunnel="$2" vpd_set="$3" fw_inv_unavail="$4" lan_list="$5" wan_if="$6"
    local fw_vpn_patterns="" quiet="${8:-0}"
    local reason="" iface="" safe_fw_patterns=""

    if (( $# >= 7 )); then
        fw_vpn_patterns="$7"
    else
        fw_vpn_patterns="$(platform_vpn_iface_patterns 2>/dev/null || true)"
    fi
    if ! iftunnel_is "$tunnel"; then
        safe_fw_patterns="$fw_vpn_patterns"
    fi

    _VPNONLY_RESOLVED_IFACE=""
    _VPNONLY_RESOLVE_ERR=""

    if ! _vpnonly_tunnel_id_valid "$tunnel"; then
        _VPNONLY_RESOLVE_ERR="Invalid forced tunnel target '${tunnel}' for VPN-only service '${svc}' (failing closed)"
        (( quiet )) || log -l ERROR "$_VPNONLY_RESOLVE_ERR"
        return 1
    fi

    if vpd_tunnel_retired "$tunnel" 2>/dev/null; then
        _VPNONLY_RESOLVE_ERR="Forced tunnel '${tunnel}' for VPN-only service '${svc}' is a retired interface (failing closed)"
        (( quiet )) || log -l ERROR "$_VPNONLY_RESOLVE_ERR"
        return 1
    fi

    if [[ $vpd_set == *" $tunnel "* ]]; then
        if iface="$(vpd_tunnel_iface "$tunnel" 2>/dev/null)" && _vpnonly_iface_safe "$iface" "$lan_list" "$wan_if" "$safe_fw_patterns"; then
            _VPNONLY_RESOLVED_IFACE="$iface"
            return 0
        fi
        _VPNONLY_RESOLVE_ERR="Forced tunnel '${tunnel}' for VPN-only service '${svc}' has no valid egress interface (failing closed)"
        (( quiet )) || log -l ERROR "$_VPNONLY_RESOLVE_ERR"
        return 1
    fi

    if reason="$(vpd_tunnel_unlisted_reason "$tunnel" 2>/dev/null)"; then
        _VPNONLY_RESOLVE_ERR="Forced tunnel '${tunnel}' for VPN-only service '${svc}' is unavailable: ${reason:-unlisted} (failing closed)"
        (( quiet )) || log -l ERROR "$_VPNONLY_RESOLVE_ERR"
        return 1
    fi

    # Only when firmware tunnel inventory itself failed or is silent (Keenetic RCI silent or
    # unreadable Merlin rt_tables) tolerate convention interface resolution via vpd_*. An
    # authoritative empty Merlin list (fw_inv_unavail == 0) fails closed.
    if (( fw_inv_unavail == 1 )); then
        if iface="$(vpd_tunnel_iface "$tunnel" 2>/dev/null)" && _vpnonly_iface_safe "$iface" "$lan_list" "$wan_if" "$safe_fw_patterns"; then
            _VPNONLY_RESOLVED_IFACE="$iface"
            return 0
        fi
    fi

    _VPNONLY_RESOLVE_ERR="Forced tunnel '${tunnel}' for VPN-only service '${svc}' is not listed by platform (failing closed)"
    (( quiet )) || log -l ERROR "$_VPNONLY_RESOLVE_ERR"
    return 1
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

# _vpnonly_ipset_members <set_name> - print members of <set_name> (normalized without /32), one
# per line, reading ipset list output whole. Returns 1 if the set does not exist or cannot be listed.
_vpnonly_ipset_members() {
    local name="${1:-}" raw line in_members=0 member _rest
    [[ -n $name ]] || return 1
    raw="$(ipset list "$name" 2>/dev/null)" || return 1
    while IFS= read -r line; do
        if (( in_members == 0 )); then
            [[ $line == "Members:" ]] && in_members=1
            continue
        fi
        read -r member _rest <<< "$line"
        [[ -n $member ]] || continue
        printf '%s\n' "${member%/32}"
    done <<< "$raw"
    return 0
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

# _vpnonly_forced_ipset_flush_if_exists - flush (NEVER destroy!) VPD_VPN_ONLY_FORCED if present.
# Lists all ipset names via `ipset list -n` so an ipset/kernel error is never mistaken for an
# absent set. Returns 0 when flushed or confirmed absent; returns 1 on list or flush failure.
_vpnonly_forced_ipset_flush_if_exists() {
    local name="$VPN_ONLY_FORCED_IPSET" sets
    if ! sets="$(ipset list -n 2>/dev/null)"; then
        return 1
    fi
    if [[ $'\n'$sets$'\n' == *$'\n'"$name"$'\n'* ]]; then
        ipset flush "$name" 2>/dev/null || return 1
    fi
    return 0
}

# _vpnonly_forced_ipset_sync [cidr]... - sync VPD_VPN_ONLY_FORCED atomically via _NEW shadow swap
# when CIDRs are given, or flush (NEVER destroy!) VPD_VPN_ONLY_FORCED when empty so fwsnap's
# mangle snapshot referencing Rule 4b always remains restorable.
_vpnonly_forced_ipset_sync() {
    local name="$VPN_ONLY_FORCED_IPSET" shadow="${VPN_ONLY_FORCED_IPSET}_NEW" cidr

    if (( $# == 0 )); then
        ipset destroy "$shadow" 2>/dev/null || true
        if ! _vpnonly_forced_ipset_flush_if_exists; then
            log -l ERROR "Failed to verify or flush ipset $name"
            return 1
        fi
        return 0
    fi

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

    if ! ipset create -exist "$name" hash:net family inet 2>/dev/null; then
        log -l ERROR "Failed to ensure ipset $name"
        ipset destroy "$shadow" 2>/dev/null || true
        return 1
    fi

    if ! ipset swap "$shadow" "$name" 2>/dev/null; then
        log -l ERROR "Failed to swap ipset $shadow into $name"
        ipset destroy "$shadow" 2>/dev/null || true
        return 1
    fi
    ipset destroy "$shadow" 2>/dev/null || true
    return 0
}

# _vpnonly_append_reject <chain> [cidr] - append REJECT (--reject-with icmp-admin-prohibited)
# with one-time fallback to DROP if REJECT is unsupported on this kernel.
_vpnonly_append_reject() {
    local chain="$1" cidr="${2:-}"
    if (( _VPNONLY_REJECT_OK == 1 )); then
        if [[ -n $cidr ]]; then
            if iptables -t filter -A "$chain" -d "$cidr" -j REJECT --reject-with icmp-admin-prohibited 2>/dev/null; then
                return 0
            fi
        else
            if iptables -t filter -A "$chain" -j REJECT --reject-with icmp-admin-prohibited 2>/dev/null; then
                return 0
            fi
        fi
        _VPNONLY_REJECT_OK=0
        log -l WARN "iptables REJECT target unavailable for filter $chain; falling back to DROP"
    fi

    if [[ -n $cidr ]]; then
        if ! iptables -t filter -A "$chain" -d "$cidr" -j DROP 2>/dev/null; then
            log -l ERROR "Failed to add fallback DROP rule (-d $cidr) to filter chain $chain"
            return 1
        fi
    else
        if ! iptables -t filter -A "$chain" -j DROP 2>/dev/null; then
            log -l ERROR "Failed to add fallback DROP rule to filter chain $chain"
            return 1
        fi
    fi
    return 0
}

# _vpnonly_build_chain <chain> <forced_rules> <has_block_only> <allowed_ifaces>
# Populate a newly created empty filter chain:
#   1. -m set ! --match-set VPD_VPN_ONLY dst -j RETURN
#   2. Per forced CIDR (<cidr>=<iface> lines): -d <cidr> -o <iface> -j RETURN (when iface non-empty)
#      followed by -d <cidr> -j REJECT/DROP
#   3. When has_block_only == 1: general -o <vpn_pattern_or_iface> -j RETURN rules
#   4. Final catch-all -j REJECT/DROP
_vpnonly_build_chain() {
    local chain="$1" forced_rules="$2" has_block_only="$3" allowed_ifaces="$4"
    local entry cidr iface

    _VPNONLY_REJECT_OK=1

    if ! iptables -t filter -A "$chain" -m set ! --match-set "$VPN_ONLY_IPSET" dst -j RETURN 2>/dev/null; then
        log -l ERROR "Failed to add ipset match rule to filter chain $chain"
        return 1
    fi

    if [[ -n $forced_rules ]]; then
        while IFS= read -r entry; do
            [[ -n $entry ]] || continue
            cidr="${entry%%=*}"
            iface="${entry#*=}"
            if [[ -n $iface ]]; then
                if ! iptables -t filter -A "$chain" -d "$cidr" -o "$iface" -j RETURN 2>/dev/null; then
                    log -l ERROR "Failed to add forced VPN allow rule (-d $cidr -o $iface) to filter chain $chain"
                    return 1
                fi
            fi
            _vpnonly_append_reject "$chain" "$cidr" || return 1
        done <<< "$forced_rules"
    fi

    if (( has_block_only == 1 )); then
        while IFS= read -r iface; do
            [[ -n $iface ]] || continue
            if ! iptables -t filter -A "$chain" -o "$iface" -j RETURN 2>/dev/null; then
                log -l ERROR "Failed to add VPN allow rule (-o $iface) to filter chain $chain"
                return 1
            fi
        done <<< "$allowed_ifaces"
    fi

    _vpnonly_append_reject "$chain" || return 1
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

# _vpnonly_swap_chain <forced_rules> <has_block_only> <allowed_ifaces>
# Make-before-break rebuild and swap of filter VPD_VPN_ONLY for both FORWARD pos 1 and OUTPUT
# pos 1. Never flushes a live chain.
_vpnonly_swap_chain() {
    local forced_rules="$1" has_block_only="$2" allowed_ifaces="$3"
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

    if ! _vpnonly_build_chain "$shadow" "$forced_rules" "$has_block_only" "$allowed_ifaces"; then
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

# _vpnonly_filter_ipset_ok - returns 0 iff live VPD_VPN_ONLY ipset contains every CIDR recorded
# in PREFIXES in vpn_only.state (when vpn_only.state is active and PREFIXES is non-empty).
# Zero jq, zero config.sh.
_vpnonly_filter_ipset_ok() {
    vpnonly_active || return 0
    local prefixes_str members_raw members_set=" " m cidr norm
    local -a expected=()
    prefixes_str="$(_vpnonly_state_get PREFIXES || true)"
    [[ -n $prefixes_str ]] || return 0
    members_raw="$(_vpnonly_ipset_members "$VPN_ONLY_IPSET" 2>/dev/null)" || return 1
    while IFS= read -r m; do
        [[ -n $m ]] || continue
        members_set+="$m "
    done <<< "$members_raw"
    read -ra expected <<< "$prefixes_str" || true
    for cidr in ${expected[@]+"${expected[@]}"}; do
        [[ -n $cidr ]] || continue
        norm="${cidr%/32}"
        if [[ $members_set != *" $norm "* ]]; then
            return 1
        fi
    done
    return 0
}

# _vpnonly_layer1_ok - live kernel check (no jq, no config.sh): filter FORWARD pos 1 is
# -j VPD_VPN_ONLY, filter OUTPUT pos 1 is -j VPD_VPN_ONLY, VPD_VPN_ONLY chain is non-empty,
# and live VPD_VPN_ONLY ipset contains all PREFIXES recorded in vpn_only.state.
# Populates _VPNONLY_LAST_CHAIN_OUT with the filter VPD_VPN_ONLY listing on success.
_vpnonly_layer1_ok() {
    local fwd_out out_out chain_out first
    _VPNONLY_LAST_CHAIN_OUT=""

    fwd_out="$(iptables -t filter -S FORWARD 2>/dev/null)" || return 1
    first="$(_vpnonly_first_rule "$fwd_out" FORWARD)" || return 1
    [[ $first == "-A FORWARD -j $VPN_ONLY_CHAIN" ]] || return 1

    out_out="$(iptables -t filter -S OUTPUT 2>/dev/null)" || return 1
    first="$(_vpnonly_first_rule "$out_out" OUTPUT)" || return 1
    [[ $first == "-A OUTPUT -j $VPN_ONLY_CHAIN" ]] || return 1

    chain_out="$(iptables -t filter -S "$VPN_ONLY_CHAIN" 2>/dev/null)" || return 1
    _vpnonly_first_rule "$chain_out" "$VPN_ONLY_CHAIN" >/dev/null || return 1

    _vpnonly_filter_ipset_ok || return 1

    _VPNONLY_LAST_CHAIN_OUT="$chain_out"
    return 0
}

# _vpnonly_table_has_default <table> [expected_iface] - returns 0 iff IPv4 routing table <table>
# holds a default route (and, when expected_iface is given, its egress dev matches expected_iface).
_vpnonly_table_has_default() {
    local tbl="${1:-}" want_iface="${2:-}" routes line in_default=0 rdev
    [[ -n $tbl && $tbl != "-" ]] || return 1
    if [[ $tbl == "main" ]]; then
        routes="$(ip -4 route show table main default 2>/dev/null)" || return 1
    else
        routes="$(ip -4 route show table "$tbl" 2>/dev/null)" || return 1
    fi
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        if [[ $line == [[:space:]]* ]]; then
            if (( in_default == 1 )) && [[ -n $want_iface ]]; then
                rdev="$(_vpnonly_route_dev "$line" || true)"
                [[ $rdev == "$want_iface" ]] && return 0
            fi
            continue
        fi
        if [[ $line == "default" || $line == "default "* ]]; then
            if [[ -z $want_iface ]]; then
                return 0
            fi
            in_default=1
            rdev="$(_vpnonly_route_dev "$line" || true)"
            [[ $rdev == "$want_iface" ]] && return 0
        else
            in_default=0
        fi
    done <<< "$routes"
    return 1
}

# _vpnonly_iface_is_up <iface> - returns 0 when Linux interface <iface> exists and carries the UP
# flag ("<...,UP,...>", not LOWER_UP alone).
_vpnonly_iface_is_up() {
    local iface="${1:-}" link re='<([^>]*,)?UP[,>]'
    [[ -n $iface ]] || return 1
    link="$(ip -o link show dev "$iface" 2>/dev/null)" || return 1
    [[ $link =~ $re ]]
}

# _vpnonly_tunnel_director_stopped - returns 0 when Tunnel Director is stopped (either
# TUN_DIR_STOPPED_FILE is present, or VPD_STOPPED_FILE is present without TUN_DIR_STARTED_FILE).
_vpnonly_tunnel_director_stopped() {
    local vpd_stopped="${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}"
    local tun_stopped="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"
    local tun_started="${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"
    [[ -e $tun_stopped ]] && return 0
    if [[ -e $vpd_stopped ]] && ! [[ -f $tun_started && ! -L $tun_started && -O $tun_started ]]; then
        return 0
    fi
    return 1
}

# _vpnonly_tproxy_rule_matches <tgt_out> <port> <mark> - returns 0 iff any -j TPROXY rule in
# <tgt_out> matches VPN Director's configured (or default 12345 / 0x100/0x100) TPROXY port+mark.
_vpnonly_tproxy_rule_matches() {
    local tgt_out="$1" port="$2" mark="$3" tline
    while IFS= read -r tline; do
        [[ "$tline " == *" -j TPROXY "* ]] || continue
        if [[ -n $port && -n $mark ]] &&
           [[ "$tline " == *" --on-port ${port} "* && "$tline " == *" --tproxy-mark ${mark} "* ]]; then
            return 0
        fi
        if [[ "$tline " == *" --on-port 12345 "* && "$tline " == *" --tproxy-mark 0x100/0x100 "* ]]; then
            return 0
        fi
    done <<< "$tgt_out"
    return 1
}

# _vpnonly_live_xray_chains [chain] - print active mangle chains owned by VPN Director Xray (one
# per line):
#   1. <chain> when it exists or mangle PREROUTING jumps to it,
#   2. <chain>_NEW when mangle PREROUTING jumps to it,
#   3. any prior Xray chain recorded in vpn_only.state (XRAY_CHAIN / XRAY_CHAIN_NEW) still jumped
#      to from mangle PREROUTING,
#   4. any other user chain jumped to from mangle PREROUTING that carries -j TPROXY AND matches
#      VPN Director ownership (previously snapshotted in mangle.rules, carries a VPN Director
#      ipset signature, or uses VPN Director's TPROXY port+mark), so a renamed chain is caught
#      even if chain, clients_ipset, and bypass_ipset all changed together while unrelated
#      third-party TPROXY chains stay untouched.
# Returns 1 (fail-closed) when mangle PREROUTING cannot be inspected.
_vpnonly_live_xray_chains() {
    local chain="${1:-}" shadow="" state_chain="" state_shadow="" prerouting="" line tgt tgt_out seen=" "
    local clients_set="${XRAY_CLIENTS_IPSET:-XRAY_CLIENTS}"
    local bypass_set="${XRAY_BYPASS_IPSET:-TPROXY_BYPASS}"
    local forced_set="${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED}"
    local tproxy_port="${XRAY_TPROXY_PORT:-12345}"
    local fwmark_raw="${XRAY_FWMARK:-0x100}" fwmask_raw="${XRAY_FWMARK_MASK:-0x100}" tproxy_mark=""
    local snap_chains=" " snap_file="${FWSNAP_DIR:-/tmp/vpn-director/fwsnap}/mangle.rules" sline sc
    local -a targets=() words=()
    local j t
    if [[ $fwmark_raw =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ && $fwmask_raw =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]]; then
        tproxy_mark="$(printf '0x%x/0x%x' "$((fwmark_raw))" "$((fwmask_raw))")"
    fi
    if [[ -f $snap_file && ! -L $snap_file && -O $snap_file ]]; then
        while IFS= read -r sline; do
            [[ $sline == "-A "* && "$sline " == *" -j TPROXY "* ]] || continue
            sc="${sline#-A }"
            sc="${sc%% *}"
            [[ -z $sc || $snap_chains == *" $sc "* ]] || snap_chains+="$sc "
        done < "$snap_file"
    fi
    [[ -n $chain ]] && shadow="${chain}_NEW"
    state_chain="$(_vpnonly_state_get XRAY_CHAIN 2>/dev/null || true)"
    [[ -n $state_chain ]] && state_shadow="${state_chain}_NEW"

    if [[ -n $chain ]] && fw_chain_exists mangle "$chain"; then
        seen+="$chain "
        targets+=("$chain")
    fi

    if ! prerouting="$(iptables -t mangle -S PREROUTING 2>/dev/null)"; then
        return 1
    fi

    while IFS= read -r line; do
        [[ $line == "-A PREROUTING "* ]] || continue
        read -ra words <<< "$line"
        tgt=""
        for (( j = 0; j < ${#words[@]} - 1; j++ )); do
            if [[ ${words[j]} == "-j" || ${words[j]} == "--jump" ]]; then
                tgt="${words[j + 1]}"
                break
            fi
        done
        [[ -n $tgt && $seen != *" $tgt "* ]] || continue
        if [[ -n $chain && ( $tgt == "$chain" || $tgt == "$shadow" ) ]]; then
            seen+="$tgt "
            targets+=("$tgt")
            continue
        fi
        if [[ -n $state_chain && ( $tgt == "$state_chain" || $tgt == "$state_shadow" ) ]]; then
            seen+="$tgt "
            targets+=("$tgt")
            continue
        fi
        case "$tgt" in
            ACCEPT|DROP|RETURN|REJECT|MARK|CONNMARK|TPROXY|TEE|TOS|DSCP|TTL|CLASSIFY|SECMARK|CONNSECMARK|TCPMSS|LOG|NFLOG|AUDIT|NOTRACK|PPE|IDLETIMER|HMARK|CHECKSUM|MASQUERADE|SNAT|DNAT)
                continue ;;
            "${TUN_DIR_CHAIN:-TUN_DIR}"|"${TUN_DIR_CHAIN:-TUN_DIR}_NEW")
                continue ;;
        esac
        if tgt_out="$(iptables -t mangle -S "$tgt" 2>/dev/null)"; then
            if [[ $tgt_out$'\n' == *" -j TPROXY "* || $tgt_out$'\n' == *" -j TPROXY"$'\n'* ]]; then
                if [[ $snap_chains == *" $tgt "* ||
                      $tgt_out$'\n' == *" -m set ! --match-set ${clients_set} src -j RETURN"$'\n'* ||
                      $tgt_out$'\n' == *" -m set ! --match-set XRAY_CLIENTS src -j RETURN"$'\n'* ||
                      $tgt_out$'\n' == *" -m set --match-set ${bypass_set} dst -j RETURN"$'\n'* ||
                      $tgt_out$'\n' == *" -m set --match-set TPROXY_BYPASS dst -j RETURN"$'\n'* ||
                      $tgt_out$'\n' == *" -m set --match-set ${forced_set} dst -j RETURN"$'\n'* ]] ||
                   _vpnonly_tproxy_rule_matches "$tgt_out" "$tproxy_port" "$tproxy_mark"; then
                    seen+="$tgt "
                    targets+=("$tgt")
                fi
            fi
        fi
    done <<< "$prerouting"

    for t in ${targets[@]+"${targets[@]}"}; do
        printf '%s\n' "$t"
    done
    return 0
}

# _vpnonly_is_forced_bypass_rule <chain> <line> [forced_set] - returns 0 iff <line> is the exact
# unconditional Rule 4b specification (-A <chain> -m set --match-set <forced_set> dst -j RETURN).
_vpnonly_is_forced_bypass_rule() {
    local chain="$1" line="$2" forced_set="${3:-$VPN_ONLY_FORCED_IPSET}"
    [[ $line == "-A ${chain} -m set --match-set ${forced_set} dst -j RETURN" ]]
}

# _vpnonly_xray_has_forced_bypass <chain> - returns 0 iff mangle <chain> contains exact Rule 4b
# (-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN) before any -j TPROXY rule.
_vpnonly_xray_has_forced_bypass() {
    local chain="${1:-}" out line
    [[ -n $chain ]] || return 1
    out="$(iptables -t mangle -S "$chain" 2>/dev/null)" || return 1
    while IFS= read -r line; do
        [[ $line == "-A $chain "* ]] || continue
        if [[ $line == *" -j TPROXY "* || $line == *" -j TPROXY" ]]; then
            return 1
        fi
        if _vpnonly_is_forced_bypass_rule "$chain" "$line"; then
            return 0
        fi
    done <<< "$out"
    return 1
}

# The index of one filter VPD_VPN_ONLY listing (_vpnonly_filter_index), so a check of N CIDRs reads
# the listing once instead of N times (each read of a here-string goes byte by byte): line numbers
# of the first "-d <cidr> -o <iface> -j RETURN" per CIDR and interface (key "<cidr><TAB><iface>",
# whatever stands between -o and -j as the interface), the interfaces seen per CIDR (newline-
# separated), the first allow of any interface per CIDR, the first "-d <cidr> -j REJECT..." or
# "-d <cidr> -j DROP" per CIDR, and the first broad "-o ... -j RETURN". CIDRs are keyed without /32.
declare -gA _VPNONLY_FIDX_ALLOW=() _VPNONLY_FIDX_IFACES=() _VPNONLY_FIDX_ANY=() _VPNONLY_FIDX_DENY=()
_VPNONLY_FIDX_BROAD=-1
_VPNONLY_FIDX_SRC=""
_VPNONLY_FIDX_BUILT=0

# _vpnonly_filter_index <chain_out> - (re)build the index above unless it already holds <chain_out>.
_vpnonly_filter_index() {
    local chain_out="${1:-}" line idx=0 rest c after mid
    if (( _VPNONLY_FIDX_BUILT == 1 )) && [[ $chain_out == "$_VPNONLY_FIDX_SRC" ]]; then
        return 0
    fi
    _VPNONLY_FIDX_ALLOW=()
    _VPNONLY_FIDX_IFACES=()
    _VPNONLY_FIDX_ANY=()
    _VPNONLY_FIDX_DENY=()
    _VPNONLY_FIDX_BROAD=-1
    while IFS= read -r line; do
        idx=$((idx + 1))
        if [[ $line == "-A $VPN_ONLY_CHAIN -o "*" -j RETURN" ]]; then
            (( _VPNONLY_FIDX_BROAD < 0 )) && _VPNONLY_FIDX_BROAD=$idx
            continue
        fi
        [[ $line == "-A $VPN_ONLY_CHAIN -d "* ]] || continue
        rest="${line#"-A $VPN_ONLY_CHAIN -d "}"
        c="${rest%% *}"
        [[ $c != "$rest" ]] || continue
        after="${rest#* }"
        c="${c%/32}"
        if [[ $after == "-o "*" -j RETURN" ]]; then
            mid="${after#-o }"
            mid="${mid% -j RETURN}"
            if [[ -z ${_VPNONLY_FIDX_ALLOW["$c"$'\t'"$mid"]+x} ]]; then
                _VPNONLY_FIDX_ALLOW["$c"$'\t'"$mid"]=$idx
                _VPNONLY_FIDX_IFACES[$c]+="$mid"$'\n'
            fi
            [[ -n ${_VPNONLY_FIDX_ANY[$c]+x} ]] || _VPNONLY_FIDX_ANY[$c]=$idx
        elif [[ $after == "-j REJECT"* || $after == "-j DROP" ]]; then
            [[ -n ${_VPNONLY_FIDX_DENY[$c]+x} ]] || _VPNONLY_FIDX_DENY[$c]=$idx
        fi
    done <<< "$chain_out"
    _VPNONLY_FIDX_SRC="$chain_out"
    _VPNONLY_FIDX_BUILT=1
    return 0
}

# _vpnonly_filter_route_ok <chain_out> <iface> <cidr>... - returns 0 iff filter VPD_VPN_ONLY
# contains -d <cidr> -o <iface> -j RETURN followed by -d <cidr> -j REJECT|DROP before any broad
# -o ... -j RETURN rule AND with no stray -d <cidr> -o <other_iface> -j RETURN rule before deny
# for every CIDR.
_vpnonly_filter_route_ok() {
    local chain_out="$1" iface="$2"
    shift 2
    local cidr c allow deny other v i
    [[ -n $iface && $# -gt 0 ]] || return 1
    _vpnonly_filter_index "$chain_out"
    for cidr in "$@"; do
        c="${cidr%/32}"
        allow="${_VPNONLY_FIDX_ALLOW["$c"$'\t'"$iface"]:--1}"
        deny="${_VPNONLY_FIDX_DENY[$c]:--1}"
        other=-1
        while IFS= read -r i; do
            [[ -n $i && $i != "$iface" ]] || continue
            v="${_VPNONLY_FIDX_ALLOW["$c"$'\t'"$i"]}"
            (( other < 0 || v < other )) && other=$v
        done <<< "${_VPNONLY_FIDX_IFACES[$c]:-}"
        (( allow > 0 && deny > allow )) || return 1
        (( other < 0 || other > deny )) || return 1
        (( _VPNONLY_FIDX_BROAD < 0 || _VPNONLY_FIDX_BROAD > deny )) || return 1
    done
    return 0
}

# _vpnonly_filter_route_deny_ok <chain_out> <cidr>... - returns 0 iff filter VPD_VPN_ONLY
# contains -d <cidr> -j REJECT|DROP before any -d <cidr> -o ... -j RETURN or broad -o ... -j RETURN
# rule for every CIDR (the fail-closed filter layout for an unavailable forced target).
_vpnonly_filter_route_deny_ok() {
    local chain_out="$1"
    shift
    local cidr c deny allow any
    [[ $# -gt 0 ]] || return 1
    _vpnonly_filter_index "$chain_out"
    for cidr in "$@"; do
        c="${cidr%/32}"
        deny="${_VPNONLY_FIDX_DENY[$c]:--1}"
        allow=$_VPNONLY_FIDX_BROAD
        any="${_VPNONLY_FIDX_ANY[$c]:--1}"
        if (( any > 0 && (allow < 0 || any < allow) )); then
            allow=$any
        fi
        (( deny > 0 )) || return 1
        (( allow < 0 || allow > deny )) || return 1
    done
    return 0
}

# _vpnonly_preempting_rule <norm_rules> <active_pref> <svc_table> [cidr...]
# Scans normalized ip rules for any catch-all "from all lookup <T>" rule (no fwmark, no to)
# whose table <T> differs from <svc_table> and actually holds a default route (skipping empty
# tables like Merlin "No"-mode ovpncN) that evaluates BEFORE our service route rule:
#   - any pref strictly between 1 and active_pref, OR
#   - the same active_pref when listed BEFORE any of our service route rules at active_pref.
# Prints "pref <P>: from all lookup <T>" and returns 0 when found; returns 1 when none pre-empts.
_vpnonly_preempting_rule() {
    local norm_rules="${1:-}" active_pref="${2:-}" svc_table="${3:-}"
    shift 3 2>/dev/null || true
    local -a cidrs=("$@")
    local svc_table_label="" line pref sel tbl catchall_re='^from all lookup ([^ ]+)$'
    local ln=0 last_svc_ln=0 c dst
    local -A ours=()
    [[ -n $norm_rules && $active_pref =~ ^[0-9]+$ ]] || return 1
    if [[ -n $svc_table && $svc_table != "-" ]]; then
        svc_table_label="$(rt_table_label "$svc_table" 2>/dev/null || printf '%s' "$svc_table")"
    fi

    for c in ${cidrs[@]+"${cidrs[@]}"}; do
        ours[${c%/32}]=1
    done

    # Find the latest listing line of our service rules at active_pref so catch-all rules listed
    # earlier on the same priority are detected while catch-all rules listed after them are ignored.
    while IFS= read -r line; do
        ln=$((ln + 1))
        [[ $line == "${active_pref}: "* ]] || continue
        sel="${line#*: }"
        [[ $sel == "from all to "*" lookup "* || $sel == "from all to "*" prohibit" ]] || continue
        if (( ${#cidrs[@]} > 0 )); then
            dst="${sel#from all to }"
            dst="${dst%% *}"
            [[ -n ${ours[$dst]:-} ]] || continue
        fi
        last_svc_ln=$ln
    done <<< "$norm_rules"

    ln=0
    while IFS= read -r line; do
        ln=$((ln + 1))
        [[ -n $line ]] || continue
        pref="${line%%:*}"
        [[ $pref =~ ^[0-9]+$ ]] || continue
        if (( 10#$pref <= 1 || 10#$pref > 10#$active_pref )); then
            continue
        fi
        if (( 10#$pref == 10#$active_pref )) && (( last_svc_ln == 0 || ln >= last_svc_ln )); then
            continue
        fi
        sel="${line#*: }"
        [[ $sel =~ $catchall_re ]] || continue
        tbl="${BASH_REMATCH[1]}"
        [[ -z $svc_table_label || $tbl != "$svc_table_label" ]] || continue
        if _vpnonly_table_has_default "$tbl"; then
            printf 'pref %s: from all lookup %s\n' "$pref" "$tbl"
            return 0
        fi
    done <<< "$norm_rules"
    return 1
}

# _vpnonly_svcroute_stale_prefs <norm_rules> <active_pref> - check all owned prefs recorded in
# _guard_record svcroute (without mixing in default guard_svcroute_prefs, since config-free callers
# like status vpn-only and ensure-routes do not know custom pref_base) that differ from
# <active_pref>. Prints space-separated prefs that still hold a live svcroute-shaped rule and
# returns 0; returns 1 when none linger.
_vpnonly_svcroute_stale_prefs() {
    local norm_rules="${1:-}" active_pref="${2:-}"
    [[ -n $norm_rules && -n $active_pref ]] || return 1

    local rec_prefs="" p seen=" " line stale=""
    if declare -F _guard_record >/dev/null 2>&1; then
        rec_prefs="$(_guard_record svcroute 2>/dev/null || true)"
    fi
    [[ -n $rec_prefs ]] || return 1

    local -a prefs_arr=()
    read -ra prefs_arr <<< "$rec_prefs" || true
    for p in ${prefs_arr[@]+"${prefs_arr[@]}"}; do
        [[ $p =~ ^[0-9]+$ ]] || continue
        [[ $p != "$active_pref" ]] || continue
        [[ $seen != *" $p "* ]] || continue
        seen+="$p "
        while IFS= read -r line; do
            [[ $line == "${p}: "* ]] || continue
            if declare -F _guard_is >/dev/null 2>&1; then
                if _guard_is svcroute "${line#*: }"; then
                    stale+="${stale:+ }$p"
                    break
                fi
            elif [[ ${line#*: } == "from all to "*" lookup "* || ${line#*: } == "from all to "*" prohibit" ]]; then
                stale+="${stale:+ }$p"
                break
            fi
        done <<< "$norm_rules"
    done

    [[ -n $stale ]] || return 1
    printf '%s\n' "$stale"
    return 0
}

# _vpnonly_svcroute_table_for <tables_content> <svc> - look up "<tunnel> <table>" for <svc> from
# $GUARD_STATE_DIR/svcroute.tables ("<service> <tunnel> <table>" per line). Prints "- -" if absent.
_vpnonly_svcroute_table_for() {
    local content="${1:-}" svc="${2:-}" r_svc r_tun r_tbl _rest
    while read -r r_svc r_tun r_tbl _rest; do
        if [[ $r_svc == "$svc" && -n $r_tbl ]]; then
            printf '%s %s\n' "${r_tun:--}" "$r_tbl"
            return 0
        fi
    done <<< "$content"
    printf -- '- -\n'
    return 0
}

# _vpnonly_svcroute_rules_match <table_label> <lines_content> <norm_rules> <fallback_pref> <cidr>...
# Verifies that <lines_content> records exact ordered rules at one active_pref with
# "from all to <cidr> lookup <table_label>" before "prohibit" for every CIDR, that live
# <norm_rules> at active_pref match those rules, and that no stale svcroute prefs linger.
# Populates _VPNONLY_MATCH_ACTIVE_PREF, _VPNONLY_MATCH_STALE_PREFS, _VPNONLY_MATCH_RULES_MISSING.
# Returns 0 when completely healthy, 1 otherwise.
_vpnonly_svcroute_rules_match() {
    local table_label="$1" lines_content="$2" norm_rules="$3" fallback_pref="$4"
    shift 4
    local ok=1 active_pref="" stale_prefs="" cidr cnorm want_cidr live_cidr
    local rline rpref rsel rc nline nsel
    # svcroute.lines and the live rules grouped by destination in one pass each: a check of N CIDRs
    # must not read either listing N times.
    local -A want=() prefs=() has_lookup=() guarded=() seen_prohibit=() live=()

    _VPNONLY_MATCH_ACTIVE_PREF=""
    _VPNONLY_MATCH_STALE_PREFS=""
    _VPNONLY_MATCH_RULES_MISSING=0

    if [[ -z $table_label || -z $lines_content || $# -eq 0 ]]; then
        _VPNONLY_MATCH_ACTIVE_PREF="$fallback_pref"
        _VPNONLY_MATCH_RULES_MISSING=1
        if [[ -n $fallback_pref ]] && stale_prefs="$(_vpnonly_svcroute_stale_prefs "$norm_rules" "$fallback_pref")"; then
            _VPNONLY_MATCH_STALE_PREFS="$stale_prefs"
        fi
        return 1
    fi

    while IFS= read -r rline; do
        [[ $rline == *": from all to "*" "* ]] || continue
        rsel="${rline#*: from all to }"
        rc="${rsel%% *}"
        rpref="${rline%%:*}"
        want[$rc]+="$rline"$'\n'
        [[ " ${prefs[$rc]:-} " == *" $rpref "* ]] || prefs[$rc]+=" $rpref"
        if [[ $rline == *": from all to ${rc} lookup ${table_label}" ]]; then
            [[ -n ${seen_prohibit[$rc]:-} ]] || has_lookup[$rc]=1
        elif [[ $rline == *": from all to ${rc} prohibit" ]]; then
            seen_prohibit[$rc]=1
            [[ -z ${has_lookup[$rc]:-} ]] || guarded[$rc]=1
        fi
    done <<< "$lines_content"

    # The pref of the first CIDR, in the order given, that svcroute.lines lists is the active one.
    for cidr in "$@"; do
        cnorm="${cidr%/32}"
        if [[ -n ${want[$cnorm]:-} ]]; then
            rpref="${want[$cnorm]%%:*}"
            active_pref="$rpref"
            break
        fi
    done

    if [[ -n $active_pref ]]; then
        while IFS= read -r nline; do
            [[ $nline == "${active_pref}: from all to "* ]] || continue
            nsel="${nline#*: }"
            rc="${nsel#from all to }"
            rc="${rc%% *}"
            if declare -F _guard_is >/dev/null 2>&1; then
                _guard_is svcroute "$nsel" || continue
            elif [[ $nsel != "from all to ${rc} lookup "* && $nsel != "from all to ${rc} prohibit" ]]; then
                continue
            fi
            live[$rc]+="$nline"$'\n'
        done <<< "$norm_rules"
    fi

    for cidr in "$@"; do
        cnorm="${cidr%/32}"
        want_cidr="${want[$cnorm]:-}"
        # The lookup alone is no forced route: a clear that took the prohibit rules and left the
        # lookups (guard_clear_svcroute keeps those in the journal) sends the service on to the next
        # table once its tunnel loses the route.
        if [[ -z $want_cidr || -z ${has_lookup[$cnorm]:-} || -z ${guarded[$cnorm]:-} ]]; then
            ok=0
            continue
        fi
        if [[ ${prefs[$cnorm]} != " $active_pref" ]]; then
            ok=0
        fi
        live_cidr="${live[$cnorm]:-}"
        if [[ $live_cidr != "$want_cidr" ]]; then
            ok=0
        fi
    done

    [[ -n $active_pref ]] || active_pref="$fallback_pref"
    _VPNONLY_MATCH_ACTIVE_PREF="$active_pref"
    (( ok == 0 )) && _VPNONLY_MATCH_RULES_MISSING=1
    if [[ -n $active_pref ]] && stale_prefs="$(_vpnonly_svcroute_stale_prefs "$norm_rules" "$active_pref")"; then
        _VPNONLY_MATCH_STALE_PREFS="$stale_prefs"
        ok=0
    fi

    (( ok == 1 ))
}

# _vpnonly_collect_route_statuses <l1_ok> <chain_out> <td_stopped>
# Inspects live kernel state for every forced route recorded in vpn_only.state (zero config.sh,
# zero ipset.sh), as well as any leftover svcroute.tables entries whose svcroute ip rules remain
# live after switching to block-only. Populates _VPNONLY_ST_* module arrays for vpnonly_status_json
# and vpnonly_status.
_vpnonly_collect_route_statuses() {
    local l1_ok="$1" chain_out="$2" td_stopped="$3"

    _VPNONLY_ST_SVCS=()
    _VPNONLY_ST_TUNNELS=()
    _VPNONLY_ST_CONFIRMED_TUNNELS=()
    _VPNONLY_ST_IFACES=()
    _VPNONLY_ST_STATES=()
    _VPNONLY_ST_RULES_OK=()
    _VPNONLY_ST_ROUTE_OK=()
    _VPNONLY_ST_BYPASS_OK=()
    _VPNONLY_ST_ERRORS=()

    local routes_str="" ifaces_str="" forced_cidrs_str=""
    if vpnonly_active; then
        routes_str="$(_vpnonly_state_get ROUTES || true)"
        ifaces_str="$(_vpnonly_state_get ROUTE_IFACES || true)"
        forced_cidrs_str="$(_vpnonly_state_get FORCED_CIDRS || true)"
    fi

    local -a route_toks=()
    [[ -z $routes_str ]] || read -ra route_toks <<< "$routes_str" || true

    local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
    local lines_file="$gdir/svcroute.lines"
    local tables_file="$gdir/svcroute.tables"
    local svcroute_lines_exists=0 svcroute_lines_content="" svcroute_tables_content=""

    if [[ -f $lines_file && ! -L $lines_file && -O $lines_file && -s $lines_file ]]; then
        svcroute_lines_content="$(cat "$lines_file" 2>/dev/null || true)"
        [[ -n $svcroute_lines_content ]] && svcroute_lines_exists=1
    fi
    if [[ -f $tables_file && ! -L $tables_file && -O $tables_file && -s $tables_file ]]; then
        svcroute_tables_content="$(cat "$tables_file" 2>/dev/null || true)"
    fi

    if (( ${#route_toks[@]} == 0 )) && [[ -z $svcroute_tables_content ]]; then
        return 0
    fi

    local live_rules="" norm_rules=""
    if live_rules="$(ip rule show 2>/dev/null)"; then
        if declare -F _guard_listing_norm >/dev/null 2>&1; then
            norm_rules="$(_guard_listing_norm "$live_rules")"
        fi
    fi

    local claimed_cidrs=" " seen_route_svcs=" "
    local cat_cidrs cidr cnorm rline
    local -a svc_cidrs=()

    if (( ${#route_toks[@]} > 0 )); then
        local forced_ipset_ok=0 forced_members_raw="" forced_members_set=" " m
        if forced_members_raw="$(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null)"; then
            forced_ipset_ok=1
            while IFS= read -r m; do
                [[ -n $m ]] || continue
                forced_members_set+="$m "
            done <<< "$forced_members_raw"
        fi

        local xray_chain="${XRAY_CHAIN:-$(_vpnonly_state_get XRAY_CHAIN 2>/dev/null || true)}" xray_rule_ok=1
        local xray_chains_raw="" xc xray_missing_chain=""
        xray_chain="${xray_chain:-XRAY_TPROXY}"
        if ! xray_chains_raw="$(_vpnonly_live_xray_chains "$xray_chain")"; then
            xray_rule_ok=0
            xray_missing_chain="${xray_chain}_NEW"
        else
            while IFS= read -r xc; do
                [[ -n $xc ]] || continue
                if ! _vpnonly_xray_has_forced_bypass "$xc"; then
                    xray_rule_ok=0
                    [[ -n $xray_missing_chain ]] || xray_missing_chain="$xc"
                fi
            done <<< "$xray_chains_raw"
        fi
        [[ -n $xray_missing_chain ]] || xray_missing_chain="$xray_chain"

        local fallback_pref="" _p1=""
        if declare -F _guard_record >/dev/null 2>&1; then
            read -r fallback_pref _p1 <<< "$(_guard_record svcroute 2>/dev/null || true)" || true
        fi

        local tok svc tunnel confirmed_tunnel iface svc_rec_tun svc_table orig_svc_table svc_table_label orig_table_label svc_tun_mismatch svc_no_table
        local active_pref preempt_info stale_prefs rules_missing
        local rules_ok route_ok bypass_ok filter_route_ok preempt_ok r_state r_error sep ep
        local -a err_parts=()

        for tok in "${route_toks[@]}"; do
            [[ $tok == *=* ]] || continue
            svc="${tok%%=*}"
            tunnel="${tok#*=}"
            confirmed_tunnel=""
            seen_route_svcs+="$svc "
            iface="$(_vpnonly_kv_get "$ifaces_str" "$svc" || true)"
            read -r svc_rec_tun svc_table <<< "$(_vpnonly_svcroute_table_for "$svcroute_tables_content" "$svc")"
            orig_svc_table="$svc_table"
            svc_tun_mismatch=0
            svc_no_table=0
            if [[ -n $tunnel && $svc_rec_tun != "-" && $svc_rec_tun != "$tunnel" ]]; then
                svc_tun_mismatch=1
                svc_table="-"
            elif [[ $svc_table == "-" ]]; then
                svc_no_table=1
            fi

            svc_cidrs=()
            if cat_cidrs="$(_vpnonly_service_cidrs "$svc" 2>/dev/null)"; then
                while IFS= read -r cidr; do
                    [[ -n $cidr ]] || continue
                    [[ $claimed_cidrs != *" $cidr "* ]] || continue
                    claimed_cidrs+="$cidr "
                    svc_cidrs+=("$cidr")
                done <<< "$cat_cidrs"
            elif (( ${#route_toks[@]} == 1 )) && [[ -n $forced_cidrs_str ]]; then
                read -ra svc_cidrs <<< "$forced_cidrs_str" || true
            fi

            # 1. svcroute ip rules check: require an assigned lookup table and exact ordered live
            #    rules at active_pref with lookup preceding prohibit for every CIDR.
            rules_ok=0
            active_pref=""
            stale_prefs=""
            rules_missing=1
            svc_table_label=""
            if [[ $svc_table != "-" ]]; then
                svc_table_label="$(rt_table_label "$svc_table" 2>/dev/null || printf '%s' "$svc_table")"
            fi
            if (( svc_tun_mismatch == 0 && svc_no_table == 0 && svcroute_lines_exists == 1 && ${#svc_cidrs[@]} > 0 )); then
                if _vpnonly_svcroute_rules_match "$svc_table_label" "$svcroute_lines_content" "$norm_rules" "$fallback_pref" "${svc_cidrs[@]}"; then
                    rules_ok=1
                fi
                active_pref="$_VPNONLY_MATCH_ACTIVE_PREF"
                stale_prefs="$_VPNONLY_MATCH_STALE_PREFS"
                rules_missing="$_VPNONLY_MATCH_RULES_MISSING"
            else
                active_pref="$fallback_pref"
                if [[ -n $active_pref ]] && stale_prefs="$(_vpnonly_svcroute_stale_prefs "$norm_rules" "$active_pref")"; then
                    :
                fi
            fi

            # Separate requested tunnel (vpn_only.state) from the tunnel actually confirmed by
            # live kernel svcroute rules. After a failed switch A -> B, vpn_only.state holds B
            # while live svcroute rules may still enforce A: only A is confirmed and restorable.
            if (( td_stopped == 0 )); then
                if (( rules_ok == 1 )); then
                    confirmed_tunnel="$tunnel"
                elif (( svc_tun_mismatch == 1 && svcroute_lines_exists == 1 && ${#svc_cidrs[@]} > 0 )) &&
                     [[ -n $svc_rec_tun && $svc_rec_tun != "-" && -n $orig_svc_table && $orig_svc_table != "-" ]]; then
                    orig_table_label="$(rt_table_label "$orig_svc_table" 2>/dev/null || printf '%s' "$orig_svc_table")"
                    if _vpnonly_svcroute_rules_match "$orig_table_label" "$svcroute_lines_content" "$norm_rules" "$fallback_pref" "${svc_cidrs[@]}"; then
                        confirmed_tunnel="$svc_rec_tun"
                    fi
                fi
            fi

            # 2. tunnel default route check (must egress via the resolved target iface)
            route_ok=0
            if [[ -n $iface ]] && _vpnonly_table_has_default "$svc_table" "$iface"; then
                route_ok=1
            fi

            # 3. Xray bypass check (VPD_VPN_ONLY_FORCED membership + active Xray chain(s) Rule 4b)
            bypass_ok=0
            if (( forced_ipset_ok == 1 && xray_rule_ok == 1 && ${#svc_cidrs[@]} > 0 )); then
                bypass_ok=1
                for cidr in "${svc_cidrs[@]}"; do
                    cnorm="${cidr%/32}"
                    if [[ $forced_members_set != *" $cnorm "* ]]; then
                        bypass_ok=0
                        break
                    fi
                done
            fi

            # 4. strict Layer 1 filter rules check (per-CIDR allow+deny for resolved iface, or
            #    fail-closed per-CIDR deny-only when the target tunnel is unavailable)
            filter_route_ok=0
            if [[ -n $chain_out ]] && (( ${#svc_cidrs[@]} > 0 )); then
                if [[ -n $iface ]]; then
                    if _vpnonly_filter_route_ok "$chain_out" "$iface" "${svc_cidrs[@]}"; then
                        filter_route_ok=1
                    fi
                else
                    if _vpnonly_filter_route_deny_ok "$chain_out" "${svc_cidrs[@]}"; then
                        filter_route_ok=1
                    fi
                fi
            fi

            # 5. pre-empting catch-all firmware ip rule check
            preempt_ok=1
            preempt_info=""
            if [[ -n $active_pref ]] && preempt_info="$(_vpnonly_preempting_rule "$norm_rules" "$active_pref" "$svc_table" "${svc_cidrs[@]}")"; then
                preempt_ok=0
            fi

            # Compute route state & diagnostic error
            r_state=""
            r_error=""
            err_parts=()
            if (( td_stopped == 1 )); then
                local lingering_svcroute=0
                if (( svcroute_lines_exists == 1 )) || [[ -e $gdir/svcroute || -e $gdir/svcroute.tables ]]; then
                    if [[ -z $live_rules ]] && ! ip rule show >/dev/null 2>&1; then
                        lingering_svcroute=1
                    elif (( svcroute_lines_exists == 1 )); then
                        if (( ${#svc_cidrs[@]} > 0 )); then
                            for cidr in "${svc_cidrs[@]}"; do
                                cnorm="${cidr%/32}"
                                while IFS= read -r rline; do
                                    [[ $rline == *": from all to ${cnorm} "* ]] || continue
                                    if [[ $'\n'$norm_rules$'\n' == *$'\n'"$rline"$'\n'* ]]; then
                                        lingering_svcroute=1
                                        break 2
                                    fi
                                done <<< "$svcroute_lines_content"
                            done
                        else
                            while IFS= read -r rline; do
                                [[ -n $rline ]] || continue
                                if [[ $'\n'$norm_rules$'\n' == *$'\n'"$rline"$'\n'* ]]; then
                                    lingering_svcroute=1
                                    break
                                fi
                            done <<< "$svcroute_lines_content"
                        fi
                    else
                        # Exact svcroute.lines journal is missing/empty while svcroute metadata
                        # remains: check recorded svcroute prefs for any live svcroute-shaped rule.
                        local rec_prefs_chk="" chk_p nline nsel
                        if declare -F _guard_record >/dev/null 2>&1; then
                            rec_prefs_chk="$(_guard_record svcroute 2>/dev/null || true)"
                        fi
                        for chk_p in $rec_prefs_chk; do
                            [[ $chk_p =~ ^[0-9]+$ ]] || continue
                            while IFS= read -r nline; do
                                [[ $nline == "${chk_p}: "* ]] || continue
                                nsel="${nline#*: }"
                                if declare -F _guard_is >/dev/null 2>&1; then
                                    if _guard_is svcroute "$nsel"; then
                                        lingering_svcroute=1
                                        break 2
                                    fi
                                elif [[ $nsel == "from all to "*" lookup "* || $nsel == "from all to "*" prohibit" ]]; then
                                    lingering_svcroute=1
                                    break 2
                                fi
                            done <<< "$norm_rules"
                        done
                    fi
                fi
                if (( l1_ok == 1 && bypass_ok == 1 && filter_route_ok == 1 && lingering_svcroute == 0 )); then
                    r_state="stopped"
                else
                    if [[ -n $chain_out ]] && (( filter_route_ok == 0 )); then
                        err_parts+=("Filter chain $VPN_ONLY_CHAIN is missing strict egress rules for $svc (${iface:-fail-closed})")
                    elif (( l1_ok == 0 )); then
                        err_parts+=("Layer 1 filter chain $VPN_ONLY_CHAIN or ipset $VPN_ONLY_IPSET is missing or drifted")
                    fi
                    if (( bypass_ok == 0 )); then
                        if (( xray_rule_ok == 0 )); then
                            err_parts+=("$xray_missing_chain is missing $VPN_ONLY_FORCED_IPSET bypass rule")
                        else
                            err_parts+=("ipset $VPN_ONLY_FORCED_IPSET is missing forced CIDRs for $svc")
                        fi
                    fi
                    if (( lingering_svcroute == 1 )); then
                        err_parts+=("Service route ip rules (svcroute) remain active while Tunnel Director is stopped")
                    fi
                    r_state="degraded"
                    sep=""
                    for ep in "${err_parts[@]}"; do
                        r_error+="${sep}${ep}"
                        sep="; "
                    done
                fi
            else
                if (( l1_ok == 0 )); then
                    err_parts+=("Layer 1 filter chain $VPN_ONLY_CHAIN is missing or displaced")
                fi
                if [[ -z $iface ]]; then
                    err_parts+=("Forced tunnel '${tunnel}' is unavailable or has no valid egress interface")
                    if (( l1_ok == 1 && filter_route_ok == 0 )); then
                        err_parts+=("Filter chain $VPN_ONLY_CHAIN is missing strict egress rules for $svc (fail-closed)")
                    fi
                elif (( l1_ok == 1 && filter_route_ok == 0 )); then
                    err_parts+=("Filter chain $VPN_ONLY_CHAIN is missing strict egress rules for $svc ($iface)")
                fi
                if (( bypass_ok == 0 )); then
                    if (( xray_rule_ok == 0 )); then
                        err_parts+=("$xray_missing_chain is missing $VPN_ONLY_FORCED_IPSET bypass rule")
                    else
                        err_parts+=("ipset $VPN_ONLY_FORCED_IPSET is missing forced CIDRs for $svc")
                    fi
                fi
                if (( rules_ok == 0 )); then
                    if (( svc_tun_mismatch == 1 )); then
                        err_parts+=("Service route ip rules point to tunnel '$svc_rec_tun' instead of '$tunnel' for $svc")
                    elif (( svc_no_table == 1 )); then
                        err_parts+=("No routing table assigned in svcroute.tables for $svc ($tunnel)")
                    elif (( rules_missing == 1 )); then
                        err_parts+=("Service route ip rules (svcroute) are missing or drifted for $svc")
                    fi
                    if [[ -n $stale_prefs ]]; then
                        err_parts+=("Stale svcroute ip rules remain at pref ${stale_prefs} alongside active pref ${active_pref}")
                    fi
                fi
                if (( preempt_ok == 0 )); then
                    err_parts+=("Pre-empted by ip rule $preempt_info (table has default route)")
                fi

                if (( ${#err_parts[@]} > 0 )); then
                    r_state="degraded"
                    sep=""
                    for ep in "${err_parts[@]}"; do
                        r_error+="${sep}${ep}"
                        sep="; "
                    done
                elif (( route_ok == 0 )); then
                    r_state="tunnel_down"
                else
                    r_state="active"
                fi
            fi

            _VPNONLY_ST_SVCS+=("$svc")
            _VPNONLY_ST_TUNNELS+=("$tunnel")
            _VPNONLY_ST_CONFIRMED_TUNNELS+=("$confirmed_tunnel")
            _VPNONLY_ST_IFACES+=("$iface")
            _VPNONLY_ST_STATES+=("$r_state")
            _VPNONLY_ST_RULES_OK+=("$rules_ok")
            _VPNONLY_ST_ROUTE_OK+=("$route_ok")
            _VPNONLY_ST_BYPASS_OK+=("$bypass_ok")
            _VPNONLY_ST_ERRORS+=("$r_error")
        done
    fi

    # Detect leftover svcroute.tables entries not in ROUTES when live svcroute ip rules remain.
    if [[ -n $svcroute_tables_content && -n $norm_rules ]]; then
        local stale_svc stale_tun stale_tbl _stale_rest stale_live stale_confirmed stale_tbl_label nline nsel
        local stale_fb_pref="" _stale_p1=""
        if declare -F _guard_record >/dev/null 2>&1; then
            read -r stale_fb_pref _stale_p1 <<< "$(_guard_record svcroute 2>/dev/null || true)" || true
        fi
        while read -r stale_svc stale_tun stale_tbl _stale_rest; do
            [[ -n $stale_svc ]] || continue
            [[ $seen_route_svcs != *" $stale_svc "* ]] || continue
            seen_route_svcs+="$stale_svc "
            [[ $stale_tun == "-" ]] && stale_tun=""

            svc_cidrs=()
            if cat_cidrs="$(_vpnonly_service_cidrs "$stale_svc" 2>/dev/null)"; then
                while IFS= read -r cidr; do
                    [[ -n $cidr ]] || continue
                    [[ $claimed_cidrs != *" $cidr "* ]] || continue
                    svc_cidrs+=("$cidr")
                done <<< "$cat_cidrs"
            fi

            stale_live=0
            if (( ${#svc_cidrs[@]} > 0 )); then
                for cidr in "${svc_cidrs[@]}"; do
                    cnorm="${cidr%/32}"
                    while IFS= read -r nline; do
                        [[ -n $nline ]] || continue
                        if [[ $nline == *": from all to ${cnorm} "* ]]; then
                            nsel="${nline#*: }"
                            if declare -F _guard_is >/dev/null 2>&1; then
                                if _guard_is svcroute "$nsel"; then
                                    stale_live=1
                                    break
                                fi
                            elif [[ $nsel == "from all to ${cnorm} lookup "* || $nsel == "from all to ${cnorm} prohibit" ]]; then
                                stale_live=1
                                break
                            fi
                        fi
                    done <<< "$norm_rules"
                    (( stale_live == 1 )) && break
                done
            elif (( ${#route_toks[@]} == 0 && svcroute_lines_exists == 1 )); then
                while IFS= read -r rline; do
                    [[ -n $rline ]] || continue
                    if [[ $'\n'$norm_rules$'\n' == *$'\n'"$rline"$'\n'* ]]; then
                        stale_live=1
                        break
                    fi
                done <<< "$svcroute_lines_content"
            fi

            if (( stale_live == 1 )); then
                stale_confirmed=""
                if (( td_stopped == 0 && svcroute_lines_exists == 1 && ${#svc_cidrs[@]} > 0 )) &&
                   [[ -n $stale_tun && -n $stale_tbl && $stale_tbl != "-" ]]; then
                    stale_tbl_label="$(rt_table_label "$stale_tbl" 2>/dev/null || printf '%s' "$stale_tbl")"
                    if _vpnonly_svcroute_rules_match "$stale_tbl_label" "$svcroute_lines_content" "$norm_rules" "$stale_fb_pref" "${svc_cidrs[@]}"; then
                        stale_confirmed="$stale_tun"
                    fi
                fi
                _VPNONLY_ST_SVCS+=("$stale_svc")
                _VPNONLY_ST_TUNNELS+=("$stale_tun")
                _VPNONLY_ST_CONFIRMED_TUNNELS+=("$stale_confirmed")
                _VPNONLY_ST_IFACES+=("")
                _VPNONLY_ST_STATES+=("degraded")
                _VPNONLY_ST_RULES_OK+=(0)
                _VPNONLY_ST_ROUTE_OK+=(0)
                _VPNONLY_ST_BYPASS_OK+=(0)
                _VPNONLY_ST_ERRORS+=("Stale service route ip rules (svcroute) remain active for $stale_svc (${stale_tun:-unknown tunnel})")
            fi
        done <<< "$svcroute_tables_content"
    fi
    return 0
}

# _vpnonly_words_to_json_array <space_separated_words> - render words as a compact JSON array.
_vpnonly_words_to_json_array() {
    local raw_words="${1:-}"
    local -a arr=()
    if [[ -z $raw_words ]]; then
        printf '[]\n'
        return 0
    fi
    read -ra arr <<< "$raw_words" || true
    if (( ${#arr[@]} == 0 )); then
        printf '[]\n'
        return 0
    fi
    printf '%s\n' "${arr[@]}" | jq -R . | jq -cs .
}

# _vpnonly_has_state - returns 0 if any VPN-only kernel artifact, snapshot, forced-route state,
# or state file exists. An empty VPD_VPN_ONLY_FORCED set is intentional and does not count as state.
_vpnonly_has_state() {
    local shadow="${VPN_ONLY_CHAIN}_NEW"
    local ipset_shadow="${VPN_ONLY_IPSET}_NEW"
    local forced_shadow="${VPN_ONLY_FORCED_IPSET}_NEW"
    local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
    vpnonly_active && return 0
    fw_chain_exists filter "$VPN_ONLY_CHAIN" && return 0
    fw_chain_exists filter "$shadow" && return 0
    ipset list -n "$VPN_ONLY_IPSET" >/dev/null 2>&1 && return 0
    ipset list -n "$ipset_shadow" >/dev/null 2>&1 && return 0
    ipset list -n "$forced_shadow" >/dev/null 2>&1 && return 0
    [[ -n $(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null || true) ]] && return 0
    [[ -e $gdir/svcroute || -e $gdir/svcroute.lines || -e $gdir/svcroute.tables ]] && return 0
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
# vpnonly_route_tunnels - print unique valid forced tunnel IDs (one per line)
# -------------------------------------------------------------------------------------------------
vpnonly_route_tunnels() {
    local entry tunnel seen=" "
    _vpnonly_resolve_config --quiet || return 1
    [[ $_VPNONLY_RES_ACTION == "apply" ]] || return 0
    for entry in ${_VPNONLY_RES_ROUTES[@]+"${_VPNONLY_RES_ROUTES[@]}"}; do
        tunnel="${entry#*=}"
        _vpnonly_tunnel_id_valid "$tunnel" || continue
        [[ $seen != *" $tunnel "* ]] || continue
        seen+="$tunnel "
        printf '%s\n' "$tunnel"
    done
    return 0
}

# -------------------------------------------------------------------------------------------------
# vpnonly_forced_entries - print "<service> <tunnel> <cidr>" in catalog order, deduplicated per CIDR
# -------------------------------------------------------------------------------------------------
vpnonly_forced_entries() {
    local entry
    _vpnonly_resolve_config --quiet || return 1
    [[ $_VPNONLY_RES_ACTION == "apply" ]] || return 0
    for entry in ${_VPNONLY_RES_FORCED_ENTRIES[@]+"${_VPNONLY_RES_FORCED_ENTRIES[@]}"}; do
        printf '%s\n' "$entry"
    done
    return 0
}

# -------------------------------------------------------------------------------------------------
# vpnonly_forced_cidrs - print unique IPv4 CIDRs of all forced-routed services, one per line
# -------------------------------------------------------------------------------------------------
vpnonly_forced_cidrs() {
    local cidr
    _vpnonly_resolve_config --quiet || return 1
    [[ $_VPNONLY_RES_ACTION == "apply" ]] || return 0
    for cidr in ${_VPNONLY_RES_FORCED_CIDRS[@]+"${_VPNONLY_RES_FORCED_CIDRS[@]}"}; do
        printf '%s\n' "$cidr"
    done
    return 0
}

# -------------------------------------------------------------------------------------------------
# vpnonly_exempt_refresh [--no-dns] - find the router's dedicated plumbing and write VPN_ONLY_EXEMPT_FILE
# -------------------------------------------------------------------------------------------------
# Resolves to IPv4 the firmware VPN clients' servers (platform_vpn_endpoints), the time servers
# (platform_ntp_servers) and the interface tunnels' peers (iftunnel_peer_endpoints), keeps the
# addresses some catalog service holds, and writes them atomically as "<ipv4> <reason>" lines sorted
# by address, which _vpnonly_service_cidrs carves out of every service. Sorted and kept to the
# catalog, the file changes only when the carve-outs do: a resolver's order or a pool server outside
# every service changes nothing.
#
# A full apply and the daily update call it, whether VPN-only is on or not, so a service enabled
# later by apply vpn-only finds the file. --no-dns, before their early VPN-only apply, resolves
# nothing: addresses written as such count, and a host keeps the addresses the file held for it.
# A host that does not resolve, and a source that cannot be listed (RCI silent, an interface tunnel
# down), keep their previous addresses too. Xray servers are not plumbing here: they are many,
# change every few minutes, and often share a CDN address with every site behind it (vpnonly_apply
# warns about them instead). Returns 0 when the file changed, 1 when it is unchanged, 2 when it
# could not be written.
# -------------------------------------------------------------------------------------------------
vpnonly_exempt_refresh() {
    local no_dns=0
    [[ ${1:-} == "--no-dns" ]] && no_dns=1
    local file="$VPN_ONLY_EXEMPT_FILE" dir tmp prev="" new="" entry addr reason resolved ip
    local prev_ip prev_reason line cidr k u32 keep_all=0 ifname dns_warn_level="DEBUG"
    local -a sources=() carry=() cat_base=() cat_plen=() lines=()
    local -A seen=() listed_if=()

    if vpnonly_active; then
        dns_warn_level="WARN"
    fi

    if [[ -f $file && ! -L $file && -O $file ]]; then
        prev="$(cat "$file" 2>/dev/null || true)"
    fi

    # Sources; one that cannot be listed carries the previous lines of its reasons over.
    local vpn_out ntp_out peer_out rc
    rc=0; vpn_out="$(platform_vpn_endpoints 2>/dev/null)" || rc=$?
    if (( rc != 0 )); then
        carry+=("vpn endpoint ")
    fi
    while IFS= read -r addr; do
        if [[ -n $addr ]]; then
            sources+=("$addr"$'\t'"vpn endpoint $addr")
        fi
    done <<< "$vpn_out"
    rc=0; ntp_out="$(platform_ntp_servers 2>/dev/null)" || rc=$?
    if (( rc != 0 )); then
        carry+=("ntp ")
    fi
    while IFS= read -r addr; do
        if [[ -n $addr ]]; then
            sources+=("$addr"$'\t'"ntp $addr")
        fi
    done <<< "$ntp_out"
    if declare -F iftunnel_peer_endpoints >/dev/null 2>&1; then
        peer_out="$(iftunnel_peer_endpoints 2>/dev/null || true)"
        while read -r addr ifname; do
            [[ -n ${addr:-} && -n ${ifname:-} ]] || continue
            listed_if[$ifname]=1
            if [[ $addr != "-" ]]; then
                sources+=("$addr"$'\t'"$ifname peer")
            fi
        done <<< "$peer_out"
        if declare -F iftunnel_list >/dev/null 2>&1; then
            while IFS= read -r ifname; do
                [[ -n $ifname && -z ${listed_if[$ifname]:-} ]] || continue
                carry+=("$ifname peer")
            done <<< "$(iftunnel_list 2>/dev/null || true)"
        fi
    fi

    # The catalog's prefixes: only addresses inside one of them are kept.
    if _vpnonly_catalog_valid; then
        while IFS= read -r cidr; do
            [[ -n $cidr ]] || continue
            _vpnonly_cidr_u32 "$cidr" || continue
            cat_base+=("$_VPNONLY_U32")
            cat_plen+=("$_VPNONLY_PLEN")
        done <<< "$(jq -r '.services[]?.cidrs[]?' "$VPN_ONLY_CATALOG_FILE" 2>/dev/null || true)"
    fi
    (( ${#cat_base[@]} > 0 )) || keep_all=1

    _vpnonly_exempt_keep() {
        local _ip="$1" _reason="$2" _k
        [[ -n $_ip && $_ip != */* ]] || return 0
        is_ipv4_net "$_ip" || return 0
        [[ -z ${seen[$_ip]:-} ]] || return 0
        _vpnonly_cidr_u32 "$_ip" || return 0
        if (( keep_all == 0 )); then
            for (( _k = 0; _k < ${#cat_base[@]}; _k++ )); do
                if _vpnonly_cidr_covers "${cat_base[_k]}" "${cat_plen[_k]}" "$_VPNONLY_U32" 32; then
                    break
                fi
            done
            (( _k < ${#cat_base[@]} )) || return 0
        fi
        seen[$_ip]=1
        lines+=("$_VPNONLY_U32 $_ip $_reason")
    }

    for entry in ${sources[@]+"${sources[@]}"}; do
        addr="${entry%%$'\t'*}"
        reason="${entry#*$'\t'}"
        resolved=""
        if [[ $addr == *:* ]]; then
            continue    # an IPv6 endpoint: nothing of IPv4 to carve
        elif [[ $addr != */* ]] && is_ipv4_net "$addr"; then
            resolved="$addr"
        elif (( no_dns == 0 )); then
            resolved="$(resolve_ip -a -q "$addr" 2>/dev/null)" || resolved=""
        fi
        if [[ -z $resolved ]]; then
            while read -r prev_ip prev_reason; do
                if [[ -n ${prev_ip:-} && ${prev_reason:-} == "$reason" ]]; then
                    resolved+="$prev_ip"$'\n'
                fi
            done <<< "$prev"
            if (( no_dns == 0 )); then
                if [[ -n $resolved ]]; then
                    log -l "$dns_warn_level" "VPN-only: cannot resolve $addr; its carve-out keeps the addresses it had"
                else
                    log -l "$dns_warn_level" "VPN-only: cannot resolve $addr; nothing of it is carved out of the services"
                fi
            fi
        fi
        while IFS= read -r ip; do
            _vpnonly_exempt_keep "$ip" "$reason"
        done <<< "$resolved"
    done
    # The sources that could not be listed keep what they had.
    for entry in ${carry[@]+"${carry[@]}"}; do
        while read -r prev_ip prev_reason; do
            [[ -n ${prev_ip:-} ]] || continue
            case "$entry" in
                *" ") [[ ${prev_reason:-} == "$entry"* ]] || continue ;;
                *) [[ ${prev_reason:-} == "$entry" ]] || continue ;;
            esac
            _vpnonly_exempt_keep "$prev_ip" "$prev_reason"
        done <<< "$prev"
    done
    unset -f _vpnonly_exempt_keep

    if (( ${#lines[@]} > 0 )); then
        new="$(printf '%s\n' "${lines[@]}" | sort -n -k1,1 | while read -r u32 ip line; do
            printf '%s %s\n' "$ip" "$line"
        done)"
        new+=$'\n'
    fi

    if [[ ${new%$'\n'} == "$prev" ]]; then
        return 1
    fi

    dir="${file%/*}"
    if [[ -z $dir || $dir == "$file" || -L $file ]] || ! ensure_owned_dir "$dir"; then
        log -l WARN "VPN-only: refusing to write the carve-out list '$file'"
        return 2
    fi
    tmp="$( ( umask 077; mktemp "$dir/.vpn_only.exempt.XXXXXX" ) 2>/dev/null )" || {
        log -l WARN "VPN-only: failed to create a temp file in '$dir'"
        return 2
    }
    if ! { printf '%s' "$new" > "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$file"; } 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null || true
        log -l WARN "VPN-only: failed to write the carve-out list '$file'"
        return 2
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# vpnonly_stop - config-independent teardown using fixed kernel identifiers
# -------------------------------------------------------------------------------------------------
# Flushes (never destroys) VPD_VPN_ONLY_FORCED and clears owned svcroute ip rules BEFORE removing
# filter.rules, VPD_VPN_ONLY, Layer 2, or vpn_only.state. Returns 1 if flushing VPD_VPN_ONLY_FORCED
# or clearing svcroute fails so protection and records remain intact for retry; returns 0 on clean
# teardown.
# -------------------------------------------------------------------------------------------------
vpnonly_stop() {
    local shadow="${VPN_ONLY_CHAIN}_NEW" hook sets forced_raw m
    local -a saved_forced=()

    # Verify VPD_VPN_ONLY_FORCED via `ipset list -n` (all sets) and snapshot its current members
    # before flushing so an ipset error never causes teardown, AND if guard_clear_svcroute fails
    # below we can restore VPD_VPN_ONLY_FORCED so Xray does not re-intercept the service.
    if ! sets="$(ipset list -n 2>/dev/null)"; then
        log -l ERROR "Failed to verify ipset $VPN_ONLY_FORCED_IPSET; keeping VPN-only protection intact to prevent WAN leak"
        return 1
    fi
    if [[ $'\n'$sets$'\n' == *$'\n'"$VPN_ONLY_FORCED_IPSET"$'\n'* ]]; then
        if ! forced_raw="$(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null)"; then
            log -l ERROR "Failed to read ipset $VPN_ONLY_FORCED_IPSET members; keeping VPN-only protection intact"
            return 1
        fi
        while IFS= read -r m; do
            [[ -n $m ]] || continue
            saved_forced+=("$m")
        done <<< "$forced_raw"
        if ! ipset flush "$VPN_ONLY_FORCED_IPSET" 2>/dev/null; then
            log -l ERROR "Failed to flush ipset $VPN_ONLY_FORCED_IPSET; keeping VPN-only protection intact to prevent WAN leak"
            return 1
        fi
    fi
    ipset destroy "${VPN_ONLY_FORCED_IPSET}_NEW" 2>/dev/null || true

    # Clear owned forced-service ip rules and records (config-independent). Preserve protection and
    # restore VPD_VPN_ONLY_FORCED if clearing svcroute fails so Xray bypass remains intact.
    if declare -F guard_clear_svcroute >/dev/null 2>&1; then
        if ! guard_clear_svcroute; then
            if (( ${#saved_forced[@]} > 0 )); then
                if ! _vpnonly_forced_ipset_sync "${saved_forced[@]}"; then
                    log -l ERROR "Failed to restore ipset $VPN_ONLY_FORCED_IPSET after svcroute clear failure"
                fi
            fi
            log -l ERROR "Failed to clear VPN-only svcroute ip rules; keeping protection and records for retry"
            return 1
        fi
    fi

    # Remove filter snapshot right before tearing down the filter chain so a firmware firewall
    # rebuild during teardown cannot restore it.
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
# vpnonly_apply - apply configured VPN-only services (Layer 1 + VPD_VPN_ONLY_FORCED + Layer 2)
# -------------------------------------------------------------------------------------------------
# Honors the §5.1 4-case explicit-disable-only matrix via _vpnonly_resolve_config. Returns 0 when
# healthy or cleanly disabled; returns 1 on unrecoverable config/catalog error or Layer 1 /
# VPD_VPN_ONLY_FORCED runtime failure after still syncing Layer 2 and recording LAST_ERROR.
# -------------------------------------------------------------------------------------------------
vpnonly_apply() {
    if ! _vpnonly_resolve_config; then
        return 1
    fi

    case "$_VPNONLY_RES_ACTION" in
        noop)
            return 0
            ;;
        disable)
            if _vpnonly_has_state; then
                vpnonly_stop || return 1
            fi
            return 0
            ;;
        error)
            return 1
            ;;
    esac

    local route_max_raw="${VPN_ONLY_ROUTE_MAX:-}"
    if (( _VPNONLY_RES_RECOVERED == 1 )) && [[ -z $route_max_raw ]]; then
        route_max_raw="$(_vpnonly_state_get ROUTE_MAX || true)"
    fi
    local route_max
    route_max="$(_vpnonly_route_max "$route_max_raw")"

    local xray_chain_val="${XRAY_CHAIN:-}" prev_xray_chain=""
    prev_xray_chain="$(_vpnonly_state_get XRAY_CHAIN 2>/dev/null || true)"
    if (( _VPNONLY_RES_RECOVERED == 1 )) && [[ -z $xray_chain_val ]]; then
        xray_chain_val="$prev_xray_chain"
    fi
    xray_chain_val="${xray_chain_val:-XRAY_TPROXY}"
    if [[ -n $prev_xray_chain && $prev_xray_chain != "$xray_chain_val" ]]; then
        local pre_out=""
        if pre_out="$(iptables -t mangle -S PREROUTING 2>/dev/null)"; then
            if [[ $'\n'$pre_out$'\n' == *" -j ${prev_xray_chain}"$'\n'* ||
                  $'\n'$pre_out$'\n' == *" -j ${prev_xray_chain}_NEW"$'\n'* ]] &&
               [[ $'\n'$pre_out$'\n' != *" -j ${xray_chain_val}"$'\n'* &&
                  $'\n'$pre_out$'\n' != *" -j ${xray_chain_val}_NEW"$'\n'* ]]; then
                xray_chain_val="$prev_xray_chain"
            fi
        fi
    fi

    if [[ $(platform_ipv6_enabled 2>/dev/null || printf '0') == "1" ]]; then
        log -l WARN "Router IPv6 is enabled; VPN-only direct block protects IPv4 only"
    fi

    # Validate TUN_DIR_INTERFACES once in the current shell before collecting allowed/target ifaces.
    iftunnel_init
    local allowed_ifaces
    allowed_ifaces="$(_vpnonly_allowed_ifaces)"

    # Resolve target interfaces for forced-routed services strictly via vpd_* layer.
    local -a route_ifaces_arr=() err_msgs=() forced_filter_arr=()
    local forced_rules=""
    [[ -z $_VPNONLY_RES_WARN ]] || err_msgs+=("$_VPNONLY_RES_WARN")

    if (( ${#_VPNONLY_RES_ROUTES[@]} > 0 )); then
        local vpd_raw tid vpd_set=" " vpd_rc=0 fw_inv_unavail=0
        local lan_raw lan_list wan_if fw_vpn_patterns

        vpd_raw="$(vpd_tunnels_inventory 2>/dev/null)" || vpd_rc=$?
        while IFS= read -r tid; do
            [[ -n $tid ]] || continue
            vpd_set+="$tid "
        done <<< "$vpd_raw"
        _vpnonly_fw_inventory_unavailable "$vpd_rc" && fw_inv_unavail=1

        lan_raw="$(platform_lan_ifaces 2>/dev/null || true)"
        lan_list=" ${lan_raw//$'\n'/ } "
        wan_if="$(platform_wan_if 2>/dev/null || true)"
        fw_vpn_patterns="$(platform_vpn_iface_patterns 2>/dev/null || true)"

        local entry svc tunnel iface f_svc _f_tun f_cidr
        for entry in "${_VPNONLY_RES_ROUTES[@]}"; do
            svc="${entry%%=*}"
            tunnel="${entry#*=}"
            if _vpnonly_resolve_target_iface "$svc" "$tunnel" "$vpd_set" "$fw_inv_unavail" "$lan_list" "$wan_if" "$fw_vpn_patterns"; then
                iface="$_VPNONLY_RESOLVED_IFACE"
            else
                iface=""
                [[ -z $_VPNONLY_RESOLVE_ERR ]] || err_msgs+=("$_VPNONLY_RESOLVE_ERR")
            fi
            route_ifaces_arr+=("${svc}=${iface}")
        done

        local route_ifaces_lookup="${route_ifaces_arr[*]}"
        for entry in ${_VPNONLY_RES_FORCED_ENTRIES[@]+"${_VPNONLY_RES_FORCED_ENTRIES[@]}"}; do
            read -r f_svc _f_tun f_cidr <<< "$entry"
            iface="$(_vpnonly_kv_get "$route_ifaces_lookup" "$f_svc" || true)"
            forced_rules+="${f_cidr}=${iface}"$'\n'
            forced_filter_arr+=("${f_cidr}=${iface}")
        done
    fi

    local has_block_only=0
    (( ${#_VPNONLY_RES_BLOCK_ONLY[@]} > 0 )) && has_block_only=1

    # Layer 1: VPD_VPN_ONLY ipset + strict filter chain atomic swap FIRST, and publish/flush
    # VPD_VPN_ONLY_FORCED only after the strict filter is in place so off -> tunnel never exposes
    # Xray clients to WAN between Rule 4b bypass and filter installation.
    # On runtime failure, still sync Layer 2 and record error in state file.
    local l1_ok=1 forced_ipset_ok=1
    if ! _vpnonly_ipset_sync "${_VPNONLY_RES_ALL_CIDRS[@]}"; then
        l1_ok=0
        err_msgs=("Failed to sync ipset $VPN_ONLY_IPSET" ${err_msgs[@]+"${err_msgs[@]}"})
    fi

    if (( l1_ok == 1 )); then
        if ! _vpnonly_swap_chain "$forced_rules" "$has_block_only" "$allowed_ifaces"; then
            l1_ok=0
            err_msgs=("Failed to install filter chain $VPN_ONLY_CHAIN" ${err_msgs[@]+"${err_msgs[@]}"})
        fi
    fi

    if (( l1_ok == 1 )); then
        if (( ${#_VPNONLY_RES_FORCED_CIDRS[@]} > 0 )); then
            if ! _vpnonly_forced_ipset_sync "${_VPNONLY_RES_FORCED_CIDRS[@]}"; then
                forced_ipset_ok=0
                err_msgs=("Failed to sync ipset $VPN_ONLY_FORCED_IPSET" ${err_msgs[@]+"${err_msgs[@]}"})
            fi
        else
            if ! _vpnonly_forced_ipset_sync; then
                forced_ipset_ok=0
                err_msgs=("Failed to flush ipset $VPN_ONLY_FORCED_IPSET" ${err_msgs[@]+"${err_msgs[@]}"})
            fi
        fi
    fi

    # When no forced routes remain and Layer 1 + forced-ipset flush succeeded cleanly, immediately
    # clear any live svcroute ip rules/records so they cannot linger if tunnel_apply later aborts.
    local svcroute_clear_ok=1
    if (( ${#_VPNONLY_RES_FORCED_CIDRS[@]} == 0 && l1_ok == 1 && forced_ipset_ok == 1 )); then
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        if [[ -e $gdir/svcroute || -e $gdir/svcroute.lines || -e $gdir/svcroute.tables ]] &&
           declare -F guard_clear_svcroute >/dev/null 2>&1; then
            if ! guard_clear_svcroute; then
                svcroute_clear_ok=0
                err_msgs=("Failed to clear stale svcroute ip rules" ${err_msgs[@]+"${err_msgs[@]}"})
            fi
        fi
    fi

    # Layer 2: guarded prohibit proto 199 routes in table main.
    _vpnonly_routes_sync "$route_max" "$allowed_ifaces" "${_VPNONLY_RES_ALL_CIDRS[@]}"

    local last_err="" sep="" em
    for em in ${err_msgs[@]+"${err_msgs[@]}"}; do
        [[ -n $em ]] || continue
        last_err+="${sep}${em}"
        sep="; "
    done

    local routes_str="" route_ifaces_str="" forced_cidrs_str="" forced_filter_str=""
    (( ${#_VPNONLY_RES_ROUTES[@]} > 0 )) && routes_str="${_VPNONLY_RES_ROUTES[*]}"
    (( ${#route_ifaces_arr[@]} > 0 )) && route_ifaces_str="${route_ifaces_arr[*]}"
    (( ${#_VPNONLY_RES_FORCED_CIDRS[@]} > 0 )) && forced_cidrs_str="${_VPNONLY_RES_FORCED_CIDRS[*]}"
    (( ${#forced_filter_arr[@]} > 0 )) && forced_filter_str="${forced_filter_arr[*]}"

    # Xray servers inside a service stay inside it: warned about, never carved out.
    local xray_inside_str="" xi xi_ip xi_svc xi_path
    local -a xi_arr=()
    xray_inside_str="$(_vpnonly_xray_inside 2>/dev/null || true)"
    [[ -z $xray_inside_str ]] || read -ra xi_arr <<< "$xray_inside_str" || true
    for xi in ${xi_arr[@]+"${xi_arr[@]}"}; do
        xi_ip="${xi%%=*}"
        xi_svc="${xi#*=}"
        xi_path="${xi_svc#*:}"
        xi_svc="${xi_svc%%:*}"
        case "$xi_path" in
            refused)
                log -l WARN "Xray server $xi_ip is inside $xi_svc: refused (block)"
                ;;
            invalid)
                log -l WARN "Xray server $xi_ip is inside $xi_svc: refused (no valid forced tunnel)"
                ;;
            *)
                log -l WARN "Xray server $xi_ip is inside $xi_svc: forced through $xi_path, refused while that tunnel is down or unlisted"
                ;;
        esac
    done

    _vpnonly_state_write \
        "${_VPNONLY_RES_SERVICES[*]}" \
        "$routes_str" \
        "$route_ifaces_str" \
        "$forced_cidrs_str" \
        "${_VPNONLY_RES_ALL_CIDRS[*]}" \
        "$l1_ok" \
        "$_VPNONLY_L2_ACTIVE" \
        "$_VPNONLY_L2_CIDRS" \
        "$last_err" \
        "$route_max" \
        "$xray_chain_val" \
        "$forced_filter_str" \
        "$xray_inside_str" || true

    local -a l2_arr=()
    [[ -z $_VPNONLY_L2_CIDRS ]] || read -ra l2_arr <<< "$_VPNONLY_L2_CIDRS" || true

    if (( l1_ok == 1 && forced_ipset_ok == 1 && svcroute_clear_ok == 1 )); then
        log "VPN-only direct block applied: services=${_VPNONLY_RES_SERVICES[*]} forced=${routes_str:-none} prefixes=${#_VPNONLY_RES_ALL_CIDRS[@]} layer2_routes=${#l2_arr[@]}"
        return 0
    fi

    log -l ERROR "VPN-only direct block apply incomplete ($last_err); Layer 2 routes=${#l2_arr[@]}"
    return 1
}

# -------------------------------------------------------------------------------------------------
# vpnonly_filter_ifaces_stale - check whether forced-route egress interfaces changed since apply
# -------------------------------------------------------------------------------------------------
# Runs in a subshell with fresh iftunnel_init / vpd_tunnels / vpd_tunnel_iface so full apply and
# update can keep the early fail-closed filter ahead of _ipset_boot_wait and then refresh VPD_VPN_ONLY
# once interfaces finish coming up by the end of tunnel_apply. Returns 0 if any service's resolved
# egress interface differs from ROUTE_IFACES in vpn_only.state; returns 1 when up-to-date or inactive.
# -------------------------------------------------------------------------------------------------
vpnonly_filter_ifaces_stale() {
    vpnonly_active || return 1
    local routes_str ifaces_str
    routes_str="$(_vpnonly_state_get ROUTES || true)"
    [[ -n $routes_str ]] || return 1
    ifaces_str="$(_vpnonly_state_get ROUTE_IFACES || true)"

    (
        _iftunnel_checked_once=0
        iftunnel_init
        local vpd_raw tid vpd_set=" " vpd_rc=0 fw_inv_unavail=0
        local lan_raw lan_list wan_if fw_vpn_patterns

        vpd_raw="$(vpd_tunnels_inventory 2>/dev/null)" || vpd_rc=$?
        while IFS= read -r tid; do
            [[ -n $tid ]] || continue
            vpd_set+="$tid "
        done <<< "$vpd_raw"
        _vpnonly_fw_inventory_unavailable "$vpd_rc" && fw_inv_unavail=1

        lan_raw="$(platform_lan_ifaces 2>/dev/null || true)"
        lan_list=" ${lan_raw//$'\n'/ } "
        wan_if="$(platform_wan_if 2>/dev/null || true)"
        fw_vpn_patterns="$(platform_vpn_iface_patterns 2>/dev/null || true)"

        local -a route_toks=()
        local tok svc tunnel rec_iface cur_iface
        read -ra route_toks <<< "$routes_str" || true
        for tok in ${route_toks[@]+"${route_toks[@]}"}; do
            [[ $tok == *=* ]] || continue
            svc="${tok%%=*}"
            tunnel="${tok#*=}"
            rec_iface="$(_vpnonly_kv_get "$ifaces_str" "$svc" || true)"
            if _vpnonly_resolve_target_iface "$svc" "$tunnel" "$vpd_set" "$fw_inv_unavail" "$lan_list" "$wan_if" "$fw_vpn_patterns" 1; then
                cur_iface="$_VPNONLY_RESOLVED_IFACE"
            else
                cur_iface=""
            fi
            if [[ $cur_iface != "$rec_iface" ]]; then
                exit 0
            fi
        done
        exit 1
    )
}

# -------------------------------------------------------------------------------------------------
# _vpnonly_forced_filter_needs_repair <chain_out> - config-independent check for strict per-CIDR
# rules inside filter VPD_VPN_ONLY (no jq when FORCED_FILTER is recorded in vpn_only.state).
# Returns 0 (needs repair) if any forced CIDR's strict allow+deny (or fail-closed deny-only) rule
# is missing or displaced behind a broad -o ... -j RETURN rule; returns 1 when healthy.
# -------------------------------------------------------------------------------------------------
_vpnonly_forced_filter_needs_repair() {
    local chain_out="${1:-}" forced_filter forced_cidrs routes_str ifaces_str tok cidr iface
    local -a toks=() route_toks=() cidrs_arr=()

    forced_filter="$(_vpnonly_state_get FORCED_FILTER || true)"
    if [[ -n $forced_filter ]]; then
        read -ra toks <<< "$forced_filter" || true
        for tok in ${toks[@]+"${toks[@]}"}; do
            [[ $tok == *=* ]] || continue
            cidr="${tok%%=*}"
            iface="${tok#*=}"
            if [[ -n $iface ]]; then
                _vpnonly_filter_route_ok "$chain_out" "$iface" "$cidr" || return 0
            else
                _vpnonly_filter_route_deny_ok "$chain_out" "$cidr" || return 0
            fi
        done
        return 1
    fi

    routes_str="$(_vpnonly_state_get ROUTES || true)"
    forced_cidrs="$(_vpnonly_state_get FORCED_CIDRS || true)"
    [[ -n $routes_str && -n $forced_cidrs ]] || return 1
    ifaces_str="$(_vpnonly_state_get ROUTE_IFACES || true)"
    read -ra route_toks <<< "$routes_str" || true
    if (( ${#route_toks[@]} == 1 )); then
        local svc="${route_toks[0]%%=*}"
        iface="$(_vpnonly_kv_get "$ifaces_str" "$svc" || true)"
        read -ra cidrs_arr <<< "$forced_cidrs" || true
        if [[ -n $iface ]]; then
            _vpnonly_filter_route_ok "$chain_out" "$iface" "${cidrs_arr[@]}" || return 0
        else
            _vpnonly_filter_route_deny_ok "$chain_out" "${cidrs_arr[@]}" || return 0
        fi
        return 1
    fi

    local svc cat_cidrs claimed=" "
    for tok in ${route_toks[@]+"${route_toks[@]}"}; do
        [[ $tok == *=* ]] || continue
        svc="${tok%%=*}"
        iface="$(_vpnonly_kv_get "$ifaces_str" "$svc" || true)"
        cidrs_arr=()
        if cat_cidrs="$(_vpnonly_service_cidrs "$svc" 2>/dev/null)"; then
            while IFS= read -r cidr; do
                [[ -n $cidr ]] || continue
                [[ $claimed != *" $cidr "* ]] || continue
                claimed+="$cidr "
                cidrs_arr+=("$cidr")
            done <<< "$cat_cidrs"
        fi
        (( ${#cidrs_arr[@]} > 0 )) || continue
        if [[ -n $iface ]]; then
            _vpnonly_filter_route_ok "$chain_out" "$iface" "${cidrs_arr[@]}" || return 0
        else
            _vpnonly_filter_route_deny_ok "$chain_out" "${cidrs_arr[@]}" || return 0
        fi
    done
    return 1
}

# -------------------------------------------------------------------------------------------------
# _vpnonly_forced_bypass_needs_repair - config-independent check for VPD_VPN_ONLY_FORCED + Rule 4b
# -------------------------------------------------------------------------------------------------
# Returns 0 (needs repair) when:
#   - FORCED_CIDRS is empty (block mode) yet VPD_VPN_ONLY_FORCED still contains members (e.g. a
#     prior tunnel -> block ipset flush failed) or `ipset list -n` fails, OR
#   - FORCED_CIDRS is non-empty and VPD_VPN_ONLY_FORCED members do not match FORCED_CIDRS exactly
#     (missing or extra members), OR any live mangle Xray chain (XRAY_CHAIN or PREROUTING-referenced
#     XRAY_CHAIN_NEW) is missing Rule 4b before -j TPROXY.
# Returns 1 when healthy.
# Always-on: intentionally does NOT check VPD_STOPPED_FILE or TUN_DIR_STOPPED_FILE because
# VPD_VPN_ONLY_FORCED (and Rule 4b whenever Xray stays running, e.g. after stop tunnel) must stay
# intact to keep forced services fail-closed against Xray proxying.
# -------------------------------------------------------------------------------------------------
_vpnonly_forced_bypass_needs_repair() {
    local forced_cidrs sets members_raw members_set=" " expected_set=" " m cidr norm
    forced_cidrs="$(_vpnonly_state_get FORCED_CIDRS || true)"
    if [[ -z $forced_cidrs ]]; then
        sets="$(ipset list -n 2>/dev/null)" || return 0
        if [[ $'\n'$sets$'\n' == *$'\n'"$VPN_ONLY_FORCED_IPSET"$'\n'* ]]; then
            members_raw="$(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null)" || return 0
            [[ -z $members_raw ]] || return 0
        fi
        return 1
    fi

    members_raw="$(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null)" || return 0
    while IFS= read -r m; do
        [[ -n $m ]] || continue
        members_set+="$m "
    done <<< "$members_raw"

    local -a expected=()
    read -ra expected <<< "$forced_cidrs" || true
    for cidr in ${expected[@]+"${expected[@]}"}; do
        [[ -n $cidr ]] || continue
        norm="${cidr%/32}"
        expected_set+="$norm "
        if [[ $members_set != *" $norm "* ]]; then
            return 0
        fi
    done
    while IFS= read -r m; do
        [[ -n $m ]] || continue
        if [[ $expected_set != *" $m "* ]]; then
            return 0
        fi
    done <<< "$members_raw"

    local xray_chain="${XRAY_CHAIN:-$(_vpnonly_state_get XRAY_CHAIN 2>/dev/null || true)}"
    local xray_chains_raw="" xc
    xray_chain="${xray_chain:-XRAY_TPROXY}"
    if ! xray_chains_raw="$(_vpnonly_live_xray_chains "$xray_chain")"; then
        return 0
    fi
    while IFS= read -r xc; do
        [[ -n $xc ]] || continue
        if ! _vpnonly_xray_has_forced_bypass "$xc"; then
            return 0
        fi
    done <<< "$xray_chains_raw"

    return 1
}

# _vpnonly_block_mode_drifted <chain_out> - config-independent check ensuring live kernel filter
# and VPD_VPN_ONLY_FORCED actually reflect block ("any VPN") mode when vpn_only.state has block-only
# services (or no forced routes). Catches e.g. a failed tunnel -> block filter rebuild after stop
# tunnel where svcroute.tables is already absent, ROUTES is empty in state, yet VPD_VPN_ONLY still
# holds strict forced rules without broad -o allow rules and/or VPD_VPN_ONLY_FORCED is still non-empty.
# Returns 0 (drifted) when block mode is not actually enforced in the kernel; returns 1 when healthy.
_vpnonly_block_mode_drifted() {
    local chain_out="${1:-}" services_str routes_str forced_cidrs sets members_raw
    local has_block_only=0 svc line idx broad_allow_idx=-1 final_deny_idx=-1 has_per_cidr_deny=0
    local -a svc_arr=()

    vpnonly_active || return 1
    services_str="$(_vpnonly_state_get SERVICES || true)"
    routes_str="$(_vpnonly_state_get ROUTES || true)"
    forced_cidrs="$(_vpnonly_state_get FORCED_CIDRS || true)"

    if [[ -z $forced_cidrs ]]; then
        sets="$(ipset list -n 2>/dev/null)" || return 0
        if [[ $'\n'$sets$'\n' == *$'\n'"$VPN_ONLY_FORCED_IPSET"$'\n'* ]]; then
            members_raw="$(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null)" || return 0
            [[ -z $members_raw ]] || return 0
        fi
    fi

    [[ -z $services_str ]] || read -ra svc_arr <<< "$services_str" || true
    for svc in ${svc_arr[@]+"${svc_arr[@]}"}; do
        [[ -n $svc ]] || continue
        if [[ " $routes_str " != *" ${svc}="* ]]; then
            has_block_only=1
            break
        fi
    done

    if (( has_block_only == 1 )); then
        idx=0
        while IFS= read -r line; do
            idx=$((idx + 1))
            if [[ $line == "-A $VPN_ONLY_CHAIN -o "*" -j RETURN" ]]; then
                (( broad_allow_idx < 0 )) && broad_allow_idx=$idx
            elif [[ $line == "-A $VPN_ONLY_CHAIN -j REJECT"* || $line == "-A $VPN_ONLY_CHAIN -j DROP" ]]; then
                (( final_deny_idx < 0 )) && final_deny_idx=$idx
            elif [[ $line == "-A $VPN_ONLY_CHAIN -d "*" -j REJECT"* || $line == "-A $VPN_ONLY_CHAIN -d "*" -j DROP" ]]; then
                has_per_cidr_deny=1
            fi
        done <<< "$chain_out"
        # Block-only services require at least one broad VPN -o allow rule before final REJECT/DROP.
        if (( broad_allow_idx < 0 )) || { (( final_deny_idx > 0 )) && (( broad_allow_idx > final_deny_idx )); }; then
            return 0
        fi
        # When no forced routes exist at all, stray per-CIDR REJECT/DROP rules indicate stale forced filter.
        if [[ -z $routes_str && $has_per_cidr_deny -eq 1 ]]; then
            return 0
        fi
    fi
    return 1
}

# -------------------------------------------------------------------------------------------------
# vpnonly_needs_repair - fast drift check (no jq, no config.sh) for cmd_ensure_routes
# -------------------------------------------------------------------------------------------------
# Returns 0 (needs repair) if VPN_ONLY_STATE_FILE is active AND any always-on protection drifted:
#   - Layer 1 (LAYER1_OK=0, FORWARD pos 1, OUTPUT pos 1, non-empty VPD_VPN_ONLY, strict per-CIDR
#     allow/deny filter rules matching FORCED_FILTER),
#   - Layer 2 (any recorded proto 199 route missing when LAYER2_ACTIVE=1),
#   - Forced-service Xray bypass (VPD_VPN_ONLY_FORCED non-empty in block mode, missing/extra members
#     in tunnel mode, or active Xray chain missing Rule 4b before -j TPROXY, including while
#     TUN_DIR_STOPPED_FILE or VPD_STOPPED_FILE is set), OR
#   - Uncleaned svcroute records lingering after switching to block-only (FORCED_CIDRS empty).
# Returns 1 when healthy or inactive.
# -------------------------------------------------------------------------------------------------
vpnonly_needs_repair() {
    vpnonly_active || return 1

    if [[ $(_vpnonly_state_get LAYER1_OK || true) == "0" ]]; then
        return 0
    fi

    if ! _vpnonly_layer1_ok; then
        return 0
    fi

    if _vpnonly_forced_filter_needs_repair "$_VPNONLY_LAST_CHAIN_OUT"; then
        return 0
    fi

    if _vpnonly_block_mode_drifted "$_VPNONLY_LAST_CHAIN_OUT"; then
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

    if _vpnonly_forced_bypass_needs_repair; then
        return 0
    fi

    local forced_cidrs gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
    forced_cidrs="$(_vpnonly_state_get FORCED_CIDRS || true)"
    if [[ -z $forced_cidrs ]] &&
       [[ -e $gdir/svcroute || -e $gdir/svcroute.lines || -e $gdir/svcroute.tables ]]; then
        return 0
    fi

    return 1
}

# _vpnonly_target_iface_up_now <service> <tunnel> - does <tunnel> resolve now, as vpnonly_apply
# resolves ROUTE_IFACES (_vpnonly_resolve_target_iface over a fresh inventory), to an interface that
# is UP? In a subshell: the inventory it reads stays out of the caller's shell.
_vpnonly_target_iface_up_now() {
    local svc="$1" tunnel="$2"
    (
        local vpd_raw tid vpd_set=" " vpd_rc=0 fw_inv_unavail=0 lan_raw lan_list wan_if fw_vpn_patterns
        if [[ -z ${TUN_DIR_INTERFACES:-} && -f ${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json} ]]; then
            TUN_DIR_INTERFACES="$(iftunnel_read_config "${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json}" 2>/dev/null || true)"
        fi
        _iftunnel_checked_once=0
        iftunnel_init
        vpd_raw="$(vpd_tunnels_inventory 2>/dev/null)" || vpd_rc=$?
        while IFS= read -r tid; do
            [[ -n $tid ]] || continue
            vpd_set+="$tid "
        done <<< "$vpd_raw"
        _vpnonly_fw_inventory_unavailable "$vpd_rc" && fw_inv_unavail=1
        lan_raw="$(platform_lan_ifaces 2>/dev/null || true)"
        lan_list=" ${lan_raw//$'\n'/ } "
        wan_if="$(platform_wan_if 2>/dev/null || true)"
        fw_vpn_patterns="$(platform_vpn_iface_patterns 2>/dev/null || true)"
        _vpnonly_resolve_target_iface "$svc" "$tunnel" "$vpd_set" "$fw_inv_unavail" "$lan_list" "$wan_if" "$fw_vpn_patterns" 1 &&
            _vpnonly_iface_is_up "$_VPNONLY_RESOLVED_IFACE"
    )
}

# -------------------------------------------------------------------------------------------------
# vpnonly_routes_needs_repair - config-independent fast drift check for forced-tunnel routing
# -------------------------------------------------------------------------------------------------
# Returns 0 (needs repair) when Tunnel Director is not stopped, vpn_only.state is active, and any of:
#   1. FORCED_CIDRS is empty yet stale svcroute records remain (failed tunnel -> block cleanup),
#   2. any CIDR in FORCED_CIDRS is missing from VPD_VPN_ONLY_FORCED or any active Xray chain lacks
#      Rule 4b before -j TPROXY,
#   3. ROUTES in vpn_only.state disagrees with $GUARD_STATE_DIR/svcroute.tables (e.g. tunnel switch
#      rolled back in guard_sync_svcroute),
#   4. a forced service recorded with table "-" in svcroute.tables (prohibit-only rules: its tunnel
#      was not listed) has its ROUTE_IFACES interface UP while its tunnel holds a slot in
#      TUN_DIR_TABLES whose table (vpd_tunnel_slot_table) has no default route; or one recorded
#      with a table that has no default route has its tunnel's interface UP - the one ROUTE_IFACES
#      or the routes files name, or, with none recorded, the one the platform names now, OR
#   5. $GUARD_STATE_DIR/svcroute.lines is missing/untrusted, the ordered sequence of live svcroute
#      rules at active_pref differs from svcroute.lines, a lookup in it is not followed by its
#      prohibit, its destinations differ from FORCED_CIDRS (capped at VPN_ONLY_FORCED_MAX_PREFIXES),
#      or stale svcroute prefs linger.
# Returns 1 when healthy, inactive, or Tunnel Director is stopped.
# -------------------------------------------------------------------------------------------------
vpnonly_routes_needs_repair() {
    if _vpnonly_tunnel_director_stopped; then
        return 1
    fi

    vpnonly_active || return 1

    local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
    local forced_cidrs
    forced_cidrs="$(_vpnonly_state_get FORCED_CIDRS || true)"
    if [[ -z $forced_cidrs ]]; then
        if [[ -e $gdir/svcroute || -e $gdir/svcroute.lines || -e $gdir/svcroute.tables ]]; then
            return 0
        fi
        return 1
    fi

    if _vpnonly_forced_bypass_needs_repair; then
        return 0
    fi

    # Cross-check ROUTES recorded in vpn_only.state against svcroute.tables so a rolled-back
    # tunnel switch (A -> B where live rules/records stayed on A) is retried by ensure-routes.
    local tables_file="$gdir/svcroute.tables"
    if ! [[ -f $tables_file && ! -L $tables_file && -O $tables_file && -s $tables_file ]]; then
        return 0
    fi
    local routes_str route_ifaces_str tables_content tok svc tun rec_tun rec_tbl rec_iface r_svc _r_rest
    local inv_checked=0 inv_set=" " inv_lan=" " inv_wan="" inv_fw_pat=""
    local -a route_toks=()
    routes_str="$(_vpnonly_state_get ROUTES || true)"
    route_ifaces_str="$(_vpnonly_state_get ROUTE_IFACES || true)"
    tables_content="$(cat "$tables_file" 2>/dev/null || true)"
    [[ -n $routes_str && -n $tables_content ]] || return 0
    read -ra route_toks <<< "$routes_str" || true
    for tok in ${route_toks[@]+"${route_toks[@]}"}; do
        [[ $tok == *=* ]] || continue
        svc="${tok%%=*}"
        tun="${tok#*=}"
        read -r rec_tun rec_tbl <<< "$(_vpnonly_svcroute_table_for "$tables_content" "$svc")"
        if [[ -z $tun ]]; then
            [[ ( $rec_tun == "?" || $rec_tun == "-" ) && $rec_tbl == "-" ]] || return 0
        elif [[ $rec_tun != "$tun" ]]; then
            return 0
        fi
        rec_iface="$(_vpnonly_kv_get "$route_ifaces_str" "$svc" || true)"
        if [[ -n $rec_tbl && $rec_tbl != "-" ]]; then
            if _vpnonly_table_has_default "$rec_tbl"; then
                # If the tunnel's routing table already carries a default route, verify that
                # ROUTE_IFACES matches its egress dev (catches early boot applies that recorded
                # an empty iface before the tunnel interface finished coming up).
                if [[ -z $rec_iface ]] || ! _vpnonly_table_has_default "$rec_tbl" "$rec_iface"; then
                    return 0
                fi
            elif [[ -n $rec_iface ]]; then
                # Interface is UP while its forced routing table has no default route (e.g.
                # tunnel interface came back up or MASQUERADE retry): route repair through
                # offline `apply vpn-only` so another tunnel's missing country ipset cannot
                # block VPN-only route recovery.
                if _vpnonly_iface_is_up "$rec_iface"; then
                    return 0
                fi
            else
                local rfile r_if r_tb
                for rfile in "${IFTUNNEL_STATE_FILE:-/tmp/tunnel_director/iftunnels}" "${TUN_DIR_ROUTES:-/tmp/tunnel_director/routes}"; do
                    [[ -s $rfile ]] || continue
                    while read -r r_if r_tb _; do
                        if [[ $r_tb == "$rec_tbl" && -n $r_if ]] && _vpnonly_iface_is_up "$r_if"; then
                            return 0
                        fi
                    done < "$rfile"
                done
                # Recorded nowhere: the platform named no interface for the tunnel when it was
                # applied (KeeneticOS lists one before its Linux interface carries the address RCI
                # reports). Once it names one that is UP, the route that apply could not install
                # comes back offline.
                if _vpnonly_target_iface_up_now "$svc" "$tun"; then
                    return 0
                fi
            fi
        fi
        if [[ -n $tun && $rec_tbl == "-" ]] && _vpnonly_tunnel_id_valid "$tun"; then
            local td_tables="${TUN_DIR_TABLES:-/tmp/tunnel_director/tun_dir_tables}" s_idx s_id s_tbl slot_found=0
            if [[ -f $td_tables && ! -L $td_tables ]]; then
                while read -r s_idx s_id _; do
                    [[ $s_id == "$rec_tun" && $s_idx =~ ^[0-9]+$ ]] || continue
                    slot_found=1
                    break
                done < "$td_tables"
            fi
            if [[ -n $rec_iface ]]; then
                # Recorded with table "-" (prohibit-only) while its ROUTE_IFACES interface is UP:
                # a slot whose table holds no default route is repaired offline; no slot
                # (slot-starved), a default in place (prefix-capped), or interface down stays quiet.
                if (( slot_found == 1 )) && _vpnonly_iface_is_up "$rec_iface"; then
                    if s_tbl="$(vpd_tunnel_slot_table "$rec_tun" "$s_idx" 2>/dev/null)" &&
                       ! _vpnonly_table_has_default "$s_tbl"; then
                        return 0
                    fi
                fi
            elif (( slot_found == 1 )); then
                # Recorded with table "-" AND empty ROUTE_IFACES (tunnel was unlisted on prior
                # apply): lazily re-check live tunnel inventory so if the tunnel has since appeared
                # and resolves to a safe interface, ensure-routes repairs via offline apply vpn-only
                # without waiting for a manual apply.
                if (( inv_checked == 0 )); then
                    inv_checked=1
                    inv_set=" $(
                        if [[ -z ${TUN_DIR_INTERFACES:-} && -f ${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json} ]]; then
                            TUN_DIR_INTERFACES="$(iftunnel_read_config "${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json}" 2>/dev/null || true)"
                        fi
                        _iftunnel_checked_once=0
                        iftunnel_init
                        vpd_tunnels_inventory 2>/dev/null | grep -vxF main | tr '\n' ' ' || true
                    ) "
                    inv_lan=" $(platform_lan_ifaces 2>/dev/null | tr '\n' ' ') "
                    inv_wan="$(platform_wan_if 2>/dev/null || true)"
                    inv_fw_pat="$(platform_vpn_iface_patterns 2>/dev/null || true)"
                fi
                if [[ $inv_set == *" $tun "* ]]; then
                    if (
                        if [[ -z ${TUN_DIR_INTERFACES:-} && -f ${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json} ]]; then
                            TUN_DIR_INTERFACES="$(iftunnel_read_config "${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json}" 2>/dev/null || true)"
                        fi
                        _iftunnel_checked_once=0
                        iftunnel_init
                        cand_safe_pat=""
                        iftunnel_is "$tun" || cand_safe_pat="$inv_fw_pat"
                        cand_iface="$(vpd_tunnel_iface "$tun" 2>/dev/null)" &&
                            _vpnonly_iface_safe "$cand_iface" "$inv_lan" "$inv_wan" "$cand_safe_pat"
                    ); then
                        return 0
                    fi
                fi
            fi
        fi
    done
    while read -r r_svc _r_rest; do
        [[ -n $r_svc ]] || continue
        if [[ " $routes_str " != *" ${r_svc}="* ]]; then
            return 0
        fi
    done <<< "$tables_content"

    local lines_file="$gdir/svcroute.lines"
    if ! [[ -f $lines_file && ! -L $lines_file && -O $lines_file && -s $lines_file ]]; then
        return 0
    fi

    local rules norm_rules rec_line rec_pref active_pref="" want_seq="" live_seq="" nline
    declare -F _guard_listing_norm >/dev/null 2>&1 || return 0
    declare -F _guard_is >/dev/null 2>&1 || return 0
    while IFS= read -r rec_line; do
        [[ -n $rec_line ]] || continue
        rec_pref="${rec_line%%:*}"
        if [[ -z $active_pref ]]; then
            active_pref="$rec_pref"
        elif [[ $rec_pref != "$active_pref" ]]; then
            return 0
        fi
        want_seq+="$rec_line"$'\n'
    done < "$lines_file"
    [[ -n $active_pref && -n $want_seq ]] || return 0

    rules="$(ip rule show 2>/dev/null)" || return 0
    norm_rules="$(_guard_listing_norm "$rules")"
    while IFS= read -r nline; do
        [[ $nline == "${active_pref}: "* ]] || continue
        _guard_is svcroute "${nline#*: }" || continue
        live_seq+="$nline"$'\n'
    done <<< "$norm_rules"
    if [[ $live_seq != "$want_seq" ]]; then
        return 0
    fi

    # Every lookup is followed by its prohibit, as _tunnel_svcroute_sync writes them: a clear that
    # took the prohibit rules and left the lookups rewrites the journal with the lookups alone, which
    # the live rules match, and the service would go on to the next table once its tunnel lost the
    # route. Also collect the live destination set to compare with FORCED_CIDRS below.
    local seq_line seq_sel seq_cidr unguarded=" "
    local -A seq_dsts=() exp_dsts=()
    while IFS= read -r seq_line; do
        [[ -n $seq_line ]] || continue
        seq_sel="${seq_line#*: }"
        seq_cidr="${seq_sel#from all to }"
        seq_cidr="${seq_cidr%% *}"
        [[ -n $seq_cidr ]] && seq_dsts[${seq_cidr%/32}]=1
        case "$seq_sel" in
            *" lookup "*) unguarded+="$seq_cidr " ;;
            *" prohibit") unguarded="${unguarded/" $seq_cidr "/ }" ;;
        esac
    done <<< "$want_seq"
    [[ $unguarded == " " ]] || return 0

    # Compare the svcroute destinations (order ignored) with the expected destinations from
    # FORCED_CIDRS, capped at VPN_ONLY_FORCED_MAX_PREFIXES as _tunnel_svcroute_sync does.
    local max_prefixes="${VPN_ONLY_FORCED_MAX_PREFIXES:-256}"
    local exp_count=0 f_cidr f_norm
    local -a forced_arr=()
    read -ra forced_arr <<< "$forced_cidrs" || true
    for f_cidr in ${forced_arr[@]+"${forced_arr[@]}"}; do
        is_ipv4_net "$f_cidr" || continue
        f_norm="${f_cidr%/32}"
        [[ -z ${exp_dsts[$f_norm]+x} ]] || continue
        (( exp_count < max_prefixes )) || break
        exp_dsts[$f_norm]=1
        exp_count=$((exp_count + 1))
        [[ -n ${seq_dsts[$f_norm]+x} ]] || return 0
    done
    (( ${#seq_dsts[@]} == exp_count )) || return 0

    if _vpnonly_svcroute_stale_prefs "$norm_rules" "$active_pref" >/dev/null; then
        return 0
    fi

    return 1
}

# -------------------------------------------------------------------------------------------------
# vpnonly_status_json - single-line JSON document reporting live kernel enforcement state
# -------------------------------------------------------------------------------------------------
vpnonly_status_json() {
    local l1_ok=0 l2_count=0 td_stopped=0
    local l2_routes_raw line services_str="" prefixes_str="" last_error="" chain_out=""
    local active_json="false" stopped_json="false" l1_json="false" l2_json="false" ipv6_json="false"
    local services_json prefixes_json routes_json="{}"

    if [[ -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]]; then
        stopped_json="true"
    fi
    if _vpnonly_tunnel_director_stopped; then
        td_stopped=1
    fi

    local l1_live=0
    if _vpnonly_layer1_ok; then
        l1_live=1
        l1_ok=1
        l1_json="true"
        chain_out="$_VPNONLY_LAST_CHAIN_OUT"
    fi

    if (( l1_ok == 1 )) && vpnonly_active; then
        if [[ $(_vpnonly_state_get LAYER1_OK || true) == "0" ]] || _vpnonly_block_mode_drifted "$chain_out"; then
            l1_ok=0
            l1_json="false"
        fi
    fi

    l2_routes_raw="$(_vpnonly_routes_list_ours 2>/dev/null)" || l2_routes_raw=""
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        l2_count=$((l2_count + 1))
    done <<< "$l2_routes_raw"

    if (( l2_count > 0 )); then
        l2_json="true"
    fi
    if (( l1_live == 1 || l2_count > 0 )); then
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

    _vpnonly_collect_route_statuses "$l1_ok" "$chain_out" "$td_stopped"

    if (( ${#_VPNONLY_ST_SVCS[@]} > 0 )); then
        local -a route_jsons=()
        local idx r_rules_json r_route_json r_bypass_json item_json
        for (( idx = 0; idx < ${#_VPNONLY_ST_SVCS[@]}; idx++ )); do
            r_rules_json="false"; (( _VPNONLY_ST_RULES_OK[idx] == 1 )) && r_rules_json="true"
            r_route_json="false"; (( _VPNONLY_ST_ROUTE_OK[idx] == 1 )) && r_route_json="true"
            r_bypass_json="false"; (( _VPNONLY_ST_BYPASS_OK[idx] == 1 )) && r_bypass_json="true"
            item_json="$(jq -cn \
                --arg svc "${_VPNONLY_ST_SVCS[idx]}" \
                --arg tunnel "${_VPNONLY_ST_TUNNELS[idx]}" \
                --arg confirmed_tunnel "${_VPNONLY_ST_CONFIRMED_TUNNELS[idx]}" \
                --arg iface "${_VPNONLY_ST_IFACES[idx]}" \
                --arg state "${_VPNONLY_ST_STATES[idx]}" \
                --argjson rules_ok "$r_rules_json" \
                --argjson route_ok "$r_route_json" \
                --argjson bypass_ok "$r_bypass_json" \
                --arg error "${_VPNONLY_ST_ERRORS[idx]}" \
                '{($svc):{tunnel:$tunnel,confirmed_tunnel:$confirmed_tunnel,iface:$iface,state:$state,rules_ok:$rules_ok,route_ok:$route_ok,bypass_ok:$bypass_ok,error:$error}}')"
            route_jsons+=("$item_json")
        done
        routes_json="$(printf '%s\n' "${route_jsons[@]}" | jq -cs 'add // {}')"
    fi

    services_json="$(_vpnonly_words_to_json_array "$services_str")"
    prefixes_json="$(_vpnonly_words_to_json_array "$prefixes_str")"

    local exempt_json xray_inside_json xray_inside_raw=""
    exempt_json="$(_vpnonly_exempt_in_services "$services_str" | jq -R -s -c '
        split("\n") | map(select(length > 0) | split("\u001f") | {address: .[0], reason: .[1], service: .[2]})')" || exempt_json="[]"
    if vpnonly_active; then
        xray_inside_raw="$(_vpnonly_state_get XRAY_INSIDE || true)"
    fi
    xray_inside_json="$(printf '%s' "$xray_inside_raw" | jq -R -s -c '
        split(" ") | map(select(length > 0) | split("=") as $a | ($a[1:] | join("=") | split(":")) as $b
            | {address: $a[0], service: $b[0], path: ($b[1:] | join(":"))})')" || xray_inside_json="[]"

    printf '%s' "${xray_inside_json:-[]}" | jq -c \
        --argjson active "$active_json" \
        --argjson stopped "$stopped_json" \
        --argjson services "$services_json" \
        --argjson routes "$routes_json" \
        --argjson prefixes "$prefixes_json" \
        --argjson layer1_ok "$l1_json" \
        --argjson layer2_active "$l2_json" \
        --argjson layer2_routes "$l2_count" \
        --argjson ipv6_enabled "$ipv6_json" \
        --arg last_error "$last_error" \
        --argjson exempt "${exempt_json:-[]}" \
        '. as $xray_inside | {active:$active,stopped:$stopped,services:$services,routes:$routes,prefixes:$prefixes,layer1_ok:$layer1_ok,layer2_active:$layer2_active,layer2_routes:$layer2_routes,ipv6_enabled:$ipv6_enabled,last_error:$last_error,exempt:$exempt,xray_inside:$xray_inside}'
}

# -------------------------------------------------------------------------------------------------
# vpnonly_status - human-readable status (honors VPN_ONLY_STATUS_BRIEF=1 for 1-2 compact lines)
# -------------------------------------------------------------------------------------------------
vpnonly_status() {
    local l1_ok=0 fwd_ok=0 out_ok=0 chain_rules=0 l2_count=0 ipv6_enabled=0
    local td_stopped=0 any_route_degraded=0
    local fwd_out out_out chain_out="" first l2_routes_raw line
    local services_str="" prefixes_str="" last_error="" state_label="Inactive"
    local -a svc_arr=() prefix_arr=() l2_arr=()

    _vpnonly_tunnel_director_stopped && td_stopped=1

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
    else
        chain_out=""
    fi
    if (( fwd_ok == 1 && out_ok == 1 && chain_rules > 0 )) && _vpnonly_filter_ipset_ok; then
        l1_ok=1
    fi
    if (( l1_ok == 1 )) && vpnonly_active; then
        if [[ $(_vpnonly_state_get LAYER1_OK || true) == "0" ]] || _vpnonly_block_mode_drifted "$chain_out"; then
            l1_ok=0
        fi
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
    [[ -z $services_str ]] || read -ra svc_arr <<< "$services_str" || true
    [[ -z $prefixes_str ]] || read -ra prefix_arr <<< "$prefixes_str" || true

    _vpnonly_collect_route_statuses "$l1_ok" "$chain_out" "$td_stopped"

    local idx
    for (( idx = 0; idx < ${#_VPNONLY_ST_STATES[@]}; idx++ )); do
        [[ ${_VPNONLY_ST_STATES[idx]} == "degraded" ]] && any_route_degraded=1
    done

    if (( l1_ok == 1 && any_route_degraded == 0 )); then
        state_label="Active"
    elif (( l1_ok == 1 && any_route_degraded == 1 )) || (( l2_count > 0 )) || vpnonly_active; then
        state_label="Degraded"
    fi

    local svc r_idx found_rt tun_disp iface_disp brief_svcs="" brief_sep="" desc
    if [[ ${VPN_ONLY_STATUS_BRIEF:-0} == 1 ]]; then
        if [[ $state_label == "Inactive" ]]; then
            printf 'Inactive (no VPN-only services enabled)\n'
            return 0
        fi
        for svc in ${svc_arr[@]+"${svc_arr[@]}"}; do
            found_rt=-1
            for (( r_idx = 0; r_idx < ${#_VPNONLY_ST_SVCS[@]}; r_idx++ )); do
                if [[ ${_VPNONLY_ST_SVCS[r_idx]} == "$svc" ]]; then
                    found_rt=$r_idx
                    break
                fi
            done
            if (( found_rt >= 0 )); then
                tun_disp="${_VPNONLY_ST_TUNNELS[found_rt]:-<invalid>}"
                iface_disp="${_VPNONLY_ST_IFACES[found_rt]:-none}"
                desc="${svc} (forced -> ${tun_disp} (${iface_disp}): ${_VPNONLY_ST_STATES[found_rt]})"
            else
                desc="${svc} (any VPN)"
            fi
            brief_svcs+="${brief_sep}${desc}"
            brief_sep=", "
        done
        local filter_label="broken"
        (( l1_ok == 1 )) && filter_label="ok"
        printf '%s: %s (%d prefixes; filter: %s, routes: %d)\n' \
            "$state_label" "${brief_svcs:-unknown}" "${#prefix_arr[@]}" "$filter_label" "$l2_count"
        if (( ipv6_enabled == 1 )); then
            printf 'WARN: router IPv6 is enabled (IPv6 traffic is not blocked)\n'
        fi
        return 0
    fi

    printf '%s\n' "=== VPN-Only Direct Block ==="
    printf 'State:    %s\n' "$state_label"
    printf 'Services: %s\n' "${services_str:-none}"
    if (( ${#svc_arr[@]} > 0 )); then
        for svc in "${svc_arr[@]}"; do
            found_rt=-1
            for (( r_idx = 0; r_idx < ${#_VPNONLY_ST_SVCS[@]}; r_idx++ )); do
                if [[ ${_VPNONLY_ST_SVCS[r_idx]} == "$svc" ]]; then
                    found_rt=$r_idx
                    break
                fi
            done
            if (( found_rt >= 0 )); then
                tun_disp="${_VPNONLY_ST_TUNNELS[found_rt]:-<invalid>}"
                iface_disp="${_VPNONLY_ST_IFACES[found_rt]:-none}"
                printf '  %s: forced -> %s (%s): %s\n' \
                    "$svc" "$tun_disp" "$iface_disp" "${_VPNONLY_ST_STATES[found_rt]}"
                if [[ -n ${_VPNONLY_ST_ERRORS[found_rt]} ]]; then
                    printf '    WARN: %s\n' "${_VPNONLY_ST_ERRORS[found_rt]}"
                fi
            else
                printf '  %s: any VPN\n' "$svc"
            fi
        done
    fi

    if (( ${#prefix_arr[@]} > 0 )); then
        printf 'Prefixes: %s (%d)\n' "$prefixes_str" "${#prefix_arr[@]}"
    else
        printf 'Prefixes: none\n'
    fi

    local ex_ip ex_reason ex_svc xi xi_ip xi_svc xi_path
    while IFS=$'\x1f' read -r ex_ip ex_reason ex_svc; do
        [[ -n ${ex_ip:-} ]] || continue
        printf 'Exempt:   %s (%s) from %s\n' "$ex_ip" "$ex_reason" "$ex_svc"
    done <<< "$(_vpnonly_exempt_in_services "$services_str")"
    local -a xi_arr=()
    if vpnonly_active; then
        read -ra xi_arr <<< "$(_vpnonly_state_get XRAY_INSIDE || true)" || true
    fi
    for xi in ${xi_arr[@]+"${xi_arr[@]}"}; do
        xi_ip="${xi%%=*}"
        xi_svc="${xi#*=}"
        xi_path="${xi_svc#*:}"
        xi_svc="${xi_svc%%:*}"
        case "$xi_path" in
            refused)
                printf 'WARN: Xray server %s is inside %s: refused (block)\n' "$xi_ip" "$xi_svc"
                ;;
            invalid)
                printf 'WARN: Xray server %s is inside %s: refused (no valid forced tunnel)\n' "$xi_ip" "$xi_svc"
                ;;
            *)
                printf 'WARN: Xray server %s is inside %s: forced through %s, refused while that tunnel is down or unlisted\n' "$xi_ip" "$xi_svc" "$xi_path"
                ;;
        esac
    done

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
