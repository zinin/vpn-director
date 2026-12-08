#!/usr/bin/env bash

###################################################################################################
# tunnel.sh - tunnel director module for VPN Director
# -------------------------------------------------------------------------------------------------
# Purpose:
#   Modular library for tunnel director operations: status, apply, stop.
#   Routes LAN client traffic through VPN tunnels with exclusion-based routing.
#
# Dependencies:
#   - common.sh (log, tmp_file, compute_hash, is_lan_ip, is_ipv4_net, rt_table_label)
#     and, through it, the tunnels of lib/iftunnel.sh's vpd_* layer (vpd_tunnels,
#     vpd_tunnel_table, vpd_tunnel_route_ensure, vpd_tunnel_table_release,
#     vpd_tunnel_slot_table, vpd_tunnel_slot_release, vpd_tunnel_unlisted_reason;
#     iftunnel_init, iftunnel_state_write, iftunnel_status)
#     and the platform contract (platform_prerouting_base_pos, platform_lan_ifaces,
#     platform_tunnel_offload_target)
#   - firewall.sh (delete_fw_chain, ensure_fw_rule, sync_fw_rule, swap_fw_chain,
#                  purge_fw_rules, find_fw_rules, fw_chain_exists)
#   - config.sh (TUN_DIR_TUNNELS_JSON, TUN_DIR_CHAIN, TUN_DIR_PREF_BASE,
#                TUN_DIR_MARK_MASK, TUN_DIR_MARK_SHIFT; XRAY_CHAIN, to keep the
#                PREROUTING jump behind the Xray jumps)
#   - guard.sh (guard_layout_check, guard_direct_mark_hex, guard_direct_ensure: the
#               direct mark the exclusions set, and the direct rule that routes it;
#               guard_sync, guard_clear, guard_status, guard_direct_release: the
#               guards, which route a client while the firmware has deleted the
#               chain; guard_sync_svcroute, guard_clear_svcroute, guard_list_svcroute,
#               guard_svcroute_prefs, _guard_listing_norm, GUARD_STATE_DIR: VPN-only
#               forced service routes)
#   - ipset.sh (_ipset_exists, _is_valid_country_code, parse_exclude_sets_from_json,
#               TUN_DIR_HASH, TUN_DIR_RESTORED, TUN_DIR_TABLES)
#   - vpnonly.sh (optional in isolated tests: VPN_ONLY_FORCED_MAX_PREFIXES,
#                 vpnonly_route_tunnels, vpnonly_forced_entries)
#
# Public API:
#   tunnel_status()              - show TUN_DIR chain, ip rules, the guards, configured tunnels
#   tunnel_apply()               - apply rules from config (idempotent; a rebuild happens in place);
#                                  reports the clients the live TUN_DIR does not carry (TUNNEL_UNCARRIED)
#   tunnel_uncarried()           - print what the last tunnel_apply reported, one client per line
#   tunnel_clients()             - print every client the config puts on a tunnel, one per line;
#                                  main is no tunnel, and its clients are left out
#   tunnel_stop()                - remove chain, ip rules, the guards and tunnel tables
#   tunnel_get_required_ipsets() - return list of ipsets needed for rules
#
# Internal functions (for testing):
#   _tunnel_table_allowed()      - check if a tunnel id is one the platform lists
#   _tunnel_gateway()            - the configured gateway of a tunnel, or nothing
#   _tunnel_clients_of()         - the clients of one tunnel, one per line
#   _tunnel_not_carried()        - add clients to TUNNEL_UNCARRIED, each once
#   _tunnel_not_carried_on()     - the same for clients of one tunnel; nothing for main
#   _tunnel_not_carried_non_rfc1918() - add every client of a tunnel outside RFC1918
#   _tunnel_ensure_routes()      - re-install the routes and ip rules of every applied tunnel
#   _tunnel_jumps_ensure()       - put back a missing PREROUTING jump without a rebuild
#   _tunnel_marks_present()      - is every client's MARK rule still in TUN_DIR
#   _tunnel_collect_applied()    - the slot of every tunnel: kept from TUN_DIR_TABLES, or the lowest free
#   _tunnel_tables_write()       - replace TUN_DIR_TABLES in one step
#   _tunnel_build_chain()        - fill a fresh chain with every client's rules (swap_fw_chain's build_fn)
#   _tunnel_guard_lines()        - the guards of a layout, in the chain's order
#   _tunnel_slot_guards()        - the guards of some clients of one slot
#   _tunnel_guards_sync()        - make the guards those of a layout (guard_sync)
#   _tunnel_svcroute_sync()      - sync VPN-only forced service route ip rules and svcroute.tables
#   _tunnel_svcroute_present()   - verify recorded svcroute rules and tables file are live
#   _tunnel_svcroute_tables_write() - atomically write $GUARD_STATE_DIR/svcroute.tables (0644)
#   _tunnel_slot_release()       - drop the ip rules and the table of a slot the new layout dropped
#   _tunnel_init()               - initialize module state
#
# Usage:
#   source lib/tunnel.sh              # source and run main if any
#   source lib/tunnel.sh --source-only # source only for testing
###################################################################################################

# -------------------------------------------------------------------------------------------------
# Disable unneeded shellcheck warnings
# -------------------------------------------------------------------------------------------------
# shellcheck disable=SC2086
# shellcheck disable=SC2155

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
# Module state variables (initialized by _tunnel_init)
###################################################################################################

# Valid routing tables (space-separated) and exit code of vpd_tunnels
_tunnel_valid_tables=""
_tunnel_vpd_rc=0

# Fwmark helpers (computed from config)
_tunnel_mark_mask_val=""
_tunnel_mark_shift_val=""
_tunnel_mark_field_max=""
_tunnel_mark_mask_hex=""

# Initialization flag
_tunnel_initialized=0

# The clients the live TUN_DIR may not mark or route when tunnel_apply returns 0 - each spelled as
# its tunnel's client list spells it - reset by every tunnel_apply. A full apply hands them to
# tproxy_prune (vpn-director.sh, through tunnel_uncarried), which keeps each one XRAY_CLIENTS still
# holds: a client on its way from Xray to a tunnel stays proxied until an apply in which Tunnel
# Director carries it, rather than leave through the WAN. tunnel_apply returns 0 on a refused rule,
# a swap that did not finish, a tunnel the platform does not list, so its status alone could not
# say that. A client of main is never here: main is no tunnel, and a client of it that TUN_DIR does
# not mark still goes direct, which is what main means (_tunnel_not_carried_on). The functions that
# add to it run inside tunnel_apply, some inside swap_fw_chain; the array is global, so no local of
# theirs can shadow it.
TUNNEL_UNCARRIED=()

# Result of the last _tunnel_svcroute_sync in tunnel_apply: 1 when svcroute ip rules were synced
# cleanly (or no forced routes are configured), 0 on resolver failure, 256-prefix cap overflow,
# or guard_sync_svcroute failure. Consumed by vpn-director.sh apply vpn-only.
# shellcheck disable=SC2034
TUNNEL_SVCROUTE_OK=1

# The format of the rules a rebuild puts in TUN_DIR, a line of the hash input (tunnel_apply). Raise
# it whenever the same configuration is to give other rules: the first apply after the upgrade is
# then a rebuild, where an unchanged hash would take the up-to-date path, which looks for the MARK
# rules alone and leaves the old ones in place. 2: the offload opt-out opens each client's block,
# and each exclusion sets the direct mark before it returns. 3: Asuswrt-Merlin's firmware tunnels
# route through tables of their own (2000 + idx, platform_tunnel_table), no longer through the
# firmware's ovpncN and wgcN.
_tunnel_format=3

###################################################################################################
# Internal helper functions (defined before --source-only for testability)
###################################################################################################

# -------------------------------------------------------------------------------------------------
# _tunnel_init - initialize module state
# -------------------------------------------------------------------------------------------------
# Builds the valid_tables list from vpd_tunnels and computes fwmark helpers.
# Safe to call multiple times (idempotent).
# -------------------------------------------------------------------------------------------------
_tunnel_init() {
    # Skip if already initialized
    [[ $_tunnel_initialized -eq 1 ]] && return 0

    # Valid tunnel ids come through the vpd_* layer (lib/iftunnel.sh): the
    # platform's (Merlin: wgcN tables from rt_tables, and ovpncN ones while
    # their OpenVPN client is in VPN Director mode; Keenetic: OpenVPN*/Wireguard*
    # interfaces), then the interfaces of tunnel_director.interfaces, "main"
    # last. The list is checked here, in this shell, so its WARNs come once and
    # every $(vpd_*) below finds it checked.
    iftunnel_init
    local tables_list
    _tunnel_vpd_rc=0
    tables_list="$(vpd_tunnels_inventory)" || _tunnel_vpd_rc=$?

    # Single-line, space-separated (for matching)
    _tunnel_valid_tables="$(printf '%s\n' "$tables_list" | xargs)"

    # Precompute numeric and hex helpers from config
    _tunnel_mark_mask_val=$((TUN_DIR_MARK_MASK))
    _tunnel_mark_shift_val=$((TUN_DIR_MARK_SHIFT))
    _tunnel_mark_field_max=$((_tunnel_mark_mask_val >> _tunnel_mark_shift_val))
    _tunnel_mark_mask_hex="$(printf '0x%x' "$_tunnel_mark_mask_val")"

    _tunnel_initialized=1
}

# _tunnel_fw_inventory_unavailable - returns 0 iff firmware tunnel inventory could not be read
# (vpd_tunnels_inventory returned non-zero rc: unreadable Merlin rt_tables or silent/invalid
# Keenetic RCI). An authoritative empty list on either platform (rc 0) returns 1.
_tunnel_fw_inventory_unavailable() {
    (( ${_tunnel_vpd_rc:-0} != 0 ))
}

# -------------------------------------------------------------------------------------------------
# _tunnel_table_allowed - check the tunnel id is one the platform lists
# -------------------------------------------------------------------------------------------------
# Returns 0 if the id is in _tunnel_valid_tables (built from vpd_tunnels), 1 otherwise.
# -------------------------------------------------------------------------------------------------
_tunnel_table_allowed() {
    local table="${1:-}"

    # Empty table is not allowed
    [[ -z $table ]] && return 1

    # Ensure initialized
    [[ $_tunnel_initialized -eq 0 ]] && _tunnel_init

    # Check if table is in valid list
    [[ " $_tunnel_valid_tables " == *" $table "* ]]
}

# _tunnel_json - print TUN_DIR_TUNNELS_JSON, or '{}' when unset/empty.
_tunnel_json() {
    if [[ -n ${TUN_DIR_TUNNELS_JSON:-} ]]; then
        printf '%s\n' "$TUN_DIR_TUNNELS_JSON"
    else
        printf '{}\n'
    fi
}

# -------------------------------------------------------------------------------------------------
# _tunnel_gateway <id> - the configured gateway of a tunnel, or nothing
# -------------------------------------------------------------------------------------------------
# tunnel_director.tunnels.<id>.gateway (spec 12): the Keenetic route of an
# OpenVPN tunnel uses it, every other platform ignores it. Anything but a
# dotted IPv4 address is dropped with a WARN so a typo never reaches ip route.
# -------------------------------------------------------------------------------------------------
_tunnel_gateway() {
    local raw gateway o
    raw="$(_tunnel_json | jq -r --arg t "${1:-}" '.[$t] | if type == "object" then .gateway // empty else empty end' 2>/dev/null)" || raw=""
    [[ -n $raw ]] || return 0
    gateway="$raw"
    if [[ $gateway =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        for o in "${BASH_REMATCH[@]:1}"; do
            if [[ $((10#$o)) -gt 255 ]]; then
                gateway=""
                break
            fi
        done
    else
        gateway=""
    fi
    if [[ -z $gateway ]]; then
        log -l WARN "Tunnel '$1': invalid gateway '$raw' ignored (expected an IPv4 address)"
        return 0
    fi
    printf '%s\n' "$gateway"
}

# -------------------------------------------------------------------------------------------------
# _tunnel_clients_of <tunnel> - the clients of one tunnel, one per line
# -------------------------------------------------------------------------------------------------
# As the rebuild reads them: TUN_DIR_TUNNELS_JSON, paused_clients already subtracted (config.sh).
# An entry that is no object, or whose clients are no array, has none - _tunnel_collect_applied
# skips such a tunnel with a WARN of its own - so this is safe on a tunnel nothing has validated.
# -------------------------------------------------------------------------------------------------
_tunnel_clients_of() {
    _tunnel_json | jq -r --arg t "${1:-}" '
        .[$t] | if type == "object" then .clients else null end
        | if type == "array" then .[] | select(type == "string") else empty end' 2>/dev/null || true
}

# _tunnel_config_has_clients - returns 0 iff TUN_DIR_TUNNELS_JSON has at least one tunnel object
# with a non-empty clients array (at least one non-empty string).
_tunnel_config_has_clients() {
    _tunnel_json | jq -e '
        type == "object" and
        ([.[] | select(type == "object") | .clients
          | select(type == "array") | .[]
          | select(type == "string" and length > 0)] | length) > 0
    ' >/dev/null 2>&1
}

# _tunnel_slots_have_clients <slots_file> - returns 0 iff any slot in <slots_file> has regular
# Tunnel Director clients (_tunnel_clients_of).
_tunnel_slots_have_clients() {
    local slots="${1:-/dev/null}" _idx t
    [[ -f $slots ]] || return 1
    while read -r _idx t; do
        [[ -n $t ]] || continue
        [[ -n $(_tunnel_clients_of "$t") ]] && return 0
    done < "$slots"
    return 1
}

# -------------------------------------------------------------------------------------------------
# _tunnel_not_carried <clients>... - add clients to TUNNEL_UNCARRIED, each once
# -------------------------------------------------------------------------------------------------
# An argument may hold several clients, one per line (_tunnel_clients_of, tunnel_clients). Runs
# under "||" as well (_tunnel_emit_client, _tunnel_ensure_routes): nothing here can fail.
# -------------------------------------------------------------------------------------------------
_tunnel_not_carried() {
    local arg client have
    for arg in "$@"; do
        while IFS= read -r client; do
            [[ -n $client ]] || continue
            for have in ${TUNNEL_UNCARRIED[@]+"${TUNNEL_UNCARRIED[@]}"}; do
                [[ $have != "$client" ]] || continue 2
            done
            TUNNEL_UNCARRIED+=("$client")
        done <<< "$arg"
    done
}

# -------------------------------------------------------------------------------------------------
# _tunnel_not_carried_on <tunnel> <clients>... - _tunnel_not_carried, for clients of <tunnel>
# -------------------------------------------------------------------------------------------------
# Nothing for main, which is no tunnel. Its slot sends a mark to the main table, which an unmarked
# packet reaches as well: a client of main that TUN_DIR does not mark, or whose rule is not in
# place, still goes direct - what main means - or, where main carves it out of a later tunnel's
# network, into that tunnel; neither is a leak. Reported, it would stay proxied instead: a client
# moved from Xray to main is let go, as one that left Xray for direct is. tunnel_clients leaves
# main out for the same reason. Runs under "||" as well (_tunnel_emit_client,
# _tunnel_ensure_routes): nothing here can fail.
# -------------------------------------------------------------------------------------------------
_tunnel_not_carried_on() {
    [[ ${1:-} != main ]] || return 0
    shift
    _tunnel_not_carried "$@"
}

# -------------------------------------------------------------------------------------------------
# _tunnel_not_carried_non_rfc1918 - add every client of a tunnel outside RFC1918
# -------------------------------------------------------------------------------------------------
# A rebuild skips such a client (_tunnel_emit_client returns 2) and still records the hash - the
# skip is a state of the configuration - so every later apply takes the up-to-date path, which puts
# no rule of it in place either. Reported there too, the client stays proxied on every apply, not
# only on the one that moved it. An entry that is no IPv4 address at all is no client TPROXY can
# take either, and is left out; so is a client of main (tunnel_clients), which goes direct.
# -------------------------------------------------------------------------------------------------
_tunnel_not_carried_non_rfc1918() {
    local client
    while IFS= read -r client; do
        [[ -n $client ]] || continue
        if is_ipv4_net "$client" && ! is_lan_ip "${client%%/*}"; then
            _tunnel_not_carried "$client"
        fi
    done <<< "$(tunnel_clients)"
}

# -------------------------------------------------------------------------------------------------
# _tunnel_ensure_routes - re-install the routes of every applied tunnel
# -------------------------------------------------------------------------------------------------
# Reads TUN_DIR_TABLES ("<idx> <id>" per line, written by tunnel_apply) and calls
# vpd_tunnel_route_ensure for each, so the route follows the tunnel's
# interface state. The platform may refuse a configured tunnel it no longer
# lists; vpd_tunnel_unlisted_reason supplies the warning's reason then.
# A tunnel whose route or ip rule is not in place refuses its marks (the block
# rule): its clients are not carried (TUNNEL_UNCARRIED). Nor are they while the
# block rule itself is not in place: a route that goes would send their marks
# to main. Returns 1 when the failover tunnel's route or block rule did not go
# back in.
# -------------------------------------------------------------------------------------------------
_tunnel_ensure_routes() {
    local idx tunnel rc=0 carried rules_ok
    [[ -f $TUN_DIR_TABLES ]] || return 0
    while read -r idx tunnel; do
        [[ -n $tunnel ]] || continue
        carried=1
        rules_ok=1
        # The block rule first: a router an earlier version applied has none,
        # and this path is the one its first apply takes. A slot without it
        # carries nothing, and its failover is not ready.
        if ! _tunnel_block_ensure "$idx" "$tunnel"; then
            carried=0
            rules_ok=0
            if [[ $tunnel == "${XRAY_FAILOVER_TUNNEL:-}" ]]; then
                rc=1
            fi
        fi
        if ! vpd_tunnel_route_ensure "$tunnel" "$idx" "$(_tunnel_gateway "$tunnel")"; then
            _tunnel_route_warn "$tunnel"
            carried=0
            if [[ $tunnel == "${XRAY_FAILOVER_TUNNEL:-}" ]]; then
                rc=1
            fi
        fi
        # The rule outlives an interface flap, but one that never went in at
        # rebuild time is retried nowhere else. The failover check below reads
        # the result; a rule that cannot be installed has logged its own error.
        if ! _tunnel_rule_ensure "$idx" "$tunnel"; then
            carried=0
            rules_ok=0
        fi
        # What a former pref_base left of the slot goes once both of its own
        # rules are in place, never before: until then the old ones are all
        # that route its marks and refuse them when its route goes.
        if [[ $rules_ok -eq 1 ]]; then
            _tunnel_stale_rules_release "$idx"
        fi
        if [[ $carried -eq 0 ]]; then
            _tunnel_not_carried_on "$tunnel" "$(_tunnel_clients_of "$tunnel")"
        fi
    done < "$TUN_DIR_TABLES"
    return "$rc"
}

# -------------------------------------------------------------------------------------------------
# _tunnel_rule_ensure - put back the ip rule of a recorded tunnel
# -------------------------------------------------------------------------------------------------
# A rebuild records TUN_DIR_HASH even when an "ip rule add" failed, so every
# later apply lands in the up-to-date branch and this is the only place left to
# retry. Without it a rule that never went in stays gone until the configuration
# changes: those clients' marks meet the slot's block rule and are refused - they
# reach main only where the block rule is missing too - and for the failover
# tunnel failover_ready is never written, so the watch keeps its Xray clients on
# a dead outbound.
#
# A rule that is in place is left alone. Deleting and re-adding it would open a
# window in which marked packets are refused by the block rule, or reach main
# where that is missing too. Another owner's rule on the preference makes way for
# it - the range is this module's, as the rebuild and tunnel_stop treat it - while
# a rule of another slot of this module stays beside it (_tunnel_pref_make_way).
# -------------------------------------------------------------------------------------------------
_tunnel_rule_ensure() {
    local idx="$1" tunnel="$2"
    local pref=$((TUN_DIR_PREF_BASE + idx))
    local mark_hex table
    mark_hex=$(_tunnel_mark_hex "$idx")
    table="$(vpd_tunnel_table "$tunnel" "$idx")"
    if _tunnel_rule_listed "$pref" "$mark_hex" "$table"; then
        _tunnel_held_add "$tunnel" "$pref" "$mark_hex" lookup "$table"
        return 0
    fi
    _tunnel_pref_make_way "$pref" "$mark_hex"
    if ! ip rule add pref "$pref" fwmark "$mark_hex/$_tunnel_mark_mask_hex" lookup "$table" 2>/dev/null; then
        log -l ERROR "Tunnel '$tunnel': ip rule still not installed: pref=$pref fwmark=$mark_hex lookup=$table"
        return 1
    fi
    log "Tunnel '$tunnel': re-installed the ip rule at pref $pref"
    _tunnel_held_add "$tunnel" "$pref" "$mark_hex" lookup "$table"
    return 0
}

# _tunnel_held_add <tunnel> <pref> <mark_hex> <action...> - hold a client-carrying slot's rule as
# ip prints it (guard_held_add, part tunnel.slots): "from all fwmark <mark>/<mask> <action>", the
# mask left out when it is all ones. Skips clientless route-only slots (allocated exclusively for
# VPN-only forced routing, which uses separate svcroute rules) so their unused fwmark rules never
# trigger the Merlin fuse against unrelated protected clients.
_tunnel_held_add() {
    local tunnel="$1" pref="$2" mark_hex="$3" fwmark
    shift 3
    [[ -n $(_tunnel_clients_of "$tunnel") ]] || return 0
    fwmark="$mark_hex/$_tunnel_mark_mask_hex"
    [[ $_tunnel_mark_mask_hex != 0xffffffff ]] || fwmark="$mark_hex"
    guard_held_add tunnel.slots "$pref" from all fwmark "$fwmark" "$@"
}

# _tunnel_mark_hex <idx> - the fwmark of the tunnel in slot idx, as ip prints it
_tunnel_mark_hex() {
    printf '0x%x' $(( ($1 + 1) << _tunnel_mark_shift_val ))
}

# _tunnel_rule_listed <pref> <mark> <table> - is this module's rule at that
# preference: "from all fwmark <mark>/<mask> lookup <table>"? Another rule can
# hold the same preference - a firmware's, a user's, one an older layout left -
# and a look at the preference alone took it for ours: the up-to-date path never
# put ours back, and failover_ready went out with the failover clients' marks
# routed by that rule or by main. The table is compared as the kernel prints it
# (rt_table_label) and every part as a whole word: iproute2 4.4 ends each rule
# with a space, and a mask of all ones is left out of the listing.
#
# "ip rule show pref N" is refused by iproute2 4.4 (Entware's ip-full), so the
# unfiltered listing is searched here - read whole first. Piped into "grep -q"
# it was wrong under pipefail: grep leaves at its match, iproute2 writes each
# rule as it prints it, and the SIGPIPE that ends "ip" made the pipeline report
# 141, so a rule in place read as missing. A fourth argument is the listing to
# search instead: one the caller read whole, for many rules at once.
_tunnel_rule_listed() {
    _tunnel_ip_rule_listed "$1" "$2" "lookup $(rt_table_label "$3")" "${@:4}"
}

# _tunnel_block_listed <pref> <mark> - is this module's block rule at that preference: "from all
# fwmark <mark>/<mask> prohibit"? Read as _tunnel_rule_listed reads a lookup rule.
_tunnel_block_listed() {
    _tunnel_ip_rule_listed "$1" "$2" "prohibit"
}

# _tunnel_ip_rule_listed <pref> <mark> <action> [<rules>] - is "from all fwmark <mark>/<mask>
# <action>" at that preference, every part a whole word (iproute2 4.4 ends each rule with a space),
# a mask of all ones left out as iproute2 leaves it out? The listing is read whole first, or is
# <rules>, one the caller read whole: piped into "grep -q" it was wrong under pipefail
# (shell-conventions.md).
_tunnel_ip_rule_listed() {
    local pref="$1" fwmark="fwmark $2/$_tunnel_mark_mask_hex" action="$3" rules line
    [[ $_tunnel_mark_mask_hex != 0xffffffff ]] || fwmark="fwmark $2"
    if [[ $# -ge 4 ]]; then
        rules=$4
    else
        rules=$(ip rule show 2>/dev/null) || true
    fi
    while IFS= read -r line; do
        [[ $line == "$pref:"* ]] || continue
        line=" ${line#*:} "
        line=${line//$'\t'/ }
        if [[ $line == *" from all "* && $line == *" $fwmark "* && $line == *" $action "* ]]; then
            return 0
        fi
    done <<< "$rules"
    return 1
}

# True when the failover tunnel's own ip rule is at pref TUN_DIR_PREF_BASE+idx.
_tunnel_failover_rule_present() {
    local idx table
    [[ -n ${XRAY_FAILOVER_TUNNEL:-} ]] || return 0
    [[ -f $TUN_DIR_TABLES ]] || return 1
    idx=$(_tunnel_slot_idx "$XRAY_FAILOVER_TUNNEL" "$TUN_DIR_TABLES")
    [[ -n $idx ]] || return 1
    table=$(vpd_tunnel_table "$XRAY_FAILOVER_TUNNEL" "$idx") || return 1
    _tunnel_rule_listed $((TUN_DIR_PREF_BASE + idx)) "$(_tunnel_mark_hex "$idx")" "$table"
}

# _tunnel_failover_carried - does TUN_DIR mark every failover client still on
# the failover tunnel? One outside RFC1918 is TPROXY's to take but never marked
# here: dropped from Xray on failover_ready, it would leave through the WAN.
# An entry that is no IPv4 address at all is neither TPROXY's nor ours and does
# not count. A MARK rule or an offload opt-out the kernel refused is the
# rebuild's to see - that rebuild is not recorded, so the up-to-date path never
# runs on one - and a MARK rule that went missing since sends the apply back
# through a rebuild before this is asked (_tunnel_marks_present).
_tunnel_failover_carried() {
    local fo_client fo_on_tunnel
    fo_on_tunnel="$(_tunnel_clients_of "${XRAY_FAILOVER_TUNNEL:-}")"
    for fo_client in ${XRAY_FAILOVER_CLIENTS:-}; do
        grep -qxF -- "$fo_client" <<< "$fo_on_tunnel" || continue
        is_ipv4_net "$fo_client" || continue
        is_lan_ip "${fo_client%%/*}" || return 1
    done
    return 0
}

# _tunnel_marks_present - does TUN_DIR still hold the MARK rule of every client
# the recorded rebuild marked? The hash, the chain and TUN_DIR_TABLES say that a
# rebuild ran, not that its rules are still there: Merlin's firewall start runs
# "iptables -t mangle -F", which empties every chain of the table and deletes
# none, and firewall-start then applies again. The up-to-date path used to put
# the jumps back into the empty chain and write failover_ready, and every Tunnel
# Director client - the failover clients the watch then took off Xray among
# them - left through the WAN until the configuration changed.
#
# Each client of each recorded tunnel is looked up with "iptables -C", as
# ensure_fw_rule looks before it adds; the failover clients are clients of their
# tunnel under its mark, so they are among them. A client the rebuild skips - no
# IPv4 address, outside RFC1918 - has no rule to find, and looking for one would
# rebuild the chain on every apply. The exclusion and offload rules are not
# looked for: a flush takes the MARK rules with them.
_tunnel_marks_present() {
    local idx tunnel mark_hex clients client
    [[ -f $TUN_DIR_TABLES ]] || return 1
    while read -r idx tunnel; do
        [[ -n $tunnel ]] || continue
        mark_hex=$(_tunnel_mark_hex "$idx")
        clients="$(_tunnel_clients_of "$tunnel")"
        while IFS= read -r client; do
            [[ -n $client ]] || continue
            is_ipv4_net "$client" || continue
            is_lan_ip "${client%%/*}" || continue
            if ! iptables -t mangle -C "$TUN_DIR_CHAIN" -s "$client" \
                -m mark --mark "0x0/$_tunnel_mark_mask_hex" \
                -j MARK --set-xmark "$mark_hex/$_tunnel_mark_mask_hex" 2>/dev/null; then
                log -l WARN "Tunnel '$tunnel': client '$client' has no MARK rule in $TUN_DIR_CHAIN any more (the firewall flushed the chain?)"
                return 1
            fi
        done <<< "$clients"
    done < "$TUN_DIR_TABLES"
    return 0
}

# True when the failover tunnel still has clients after pause filtering.
_tunnel_failover_needed() {
    [[ -n ${XRAY_FAILOVER_TUNNEL:-} ]] || return 1
    local c
    c="$(_tunnel_clients_of "$XRAY_FAILOVER_TUNNEL")"
    [[ -n $c ]]
}

# _tunnel_slot_idx <tunnel> <file> - the idx a slot record ("<idx> <id>" per line) gives <tunnel>,
# its first line; nothing when it names none. Ids compare as strings: awk compares two numeric
# strings as numbers, and the interfaces "01" and "1" are two tunnels, each with a slot of its own.
_tunnel_slot_idx() {
    awk -v id="$1" '($2 "") == (id "") { print $1; exit }' "$2" 2>/dev/null
}

# _tunnel_collect_applied <prev> - print "idx tunnel" for every tunnel that gets a
# slot, in JSON order followed by any route-only forced VPN-only target tunnels. A
# tunnel <prev> (the previous TUN_DIR_TABLES) records keeps its idx - its mark,
# preference and table - so a rebuild puts its chain in place over the rules it
# already has. A tunnel new to the layout takes the lowest idx that neither layout
# holds: a slot this apply frees still carries marks until the swap, and its ip
# rule goes only after it. warnings, skipped_unknown, incomplete, forced_tunnels_raw
# and forced_resolve_err are tunnel_apply's locals (bash dynamic scope). One pass, so
# the failover MARK slots cannot drift from the rules. A tunnel the platform does not
# list keeps a slot when it has clients or is a forced VPN-only target: their MARK
# rules and the slot's block rule (or prohibit-only svcroute rules) refuse what they
# would send through it. Its clients are not carried, nor are those of a tunnel the
# mark field has no room for (TUNNEL_UNCARRIED).
_tunnel_collect_applied() {
    local prev="${1:-/dev/null}"
    local tunnel tunnel_type clients_type clients idx used tunnels reason
    local forced_set=" " seen_tunnels=" " is_forced
    local client_kept_count=0 client_starved_count=0 pass2_max_slots=0 pass2_kept=0
    if [[ -n ${forced_tunnels_raw:-} ]]; then
        forced_set=" ${forced_tunnels_raw//$'\n'/ } "
    fi
    tunnels=$(_tunnel_json | jq -r 'keys_unsorted[]')
    used=" $(awk '{ printf "%s ", $1 }' "$prev" 2>/dev/null) "
    while IFS= read -r tunnel; do
        [[ -n $tunnel ]] || continue
        is_forced=0
        [[ $forced_set == *" $tunnel "* ]] && is_forced=1
        tunnel_type=$(_tunnel_json | jq -r --arg t "$tunnel" '.[$t] | type')
        if [[ $tunnel_type != "object" ]]; then
            warnings=1
            if [[ $is_forced -eq 0 ]]; then
                if ! _tunnel_table_allowed "$tunnel"; then
                    reason="$(vpd_tunnel_unlisted_reason "$tunnel")" || reason=""
                    if [[ -n $reason ]]; then
                        log -l WARN "Tunnel '$tunnel' is skipped: $reason"
                    else
                        log -l WARN "Tunnel '$tunnel' is not a tunnel this platform knows; skipping"
                    fi
                else
                    log -l WARN "Tunnel '$tunnel' has invalid config (expected object, got $tunnel_type); skipping"
                fi
                continue
            fi
            # Defer clientless forced VPN-only targets to Pass 2 so client-carrying tunnels always
            # receive slots first on tight mark fields.
            log -l WARN "Tunnel '$tunnel' has invalid config (expected object, got $tunnel_type); allocating route-only slot for forced VPN-only route"
            continue
        fi
        clients_type=$(_tunnel_json | jq -r --arg t "$tunnel" '.[$t].clients | type')
        if [[ $clients_type != "array" ]] && [[ $clients_type != "null" ]]; then
            warnings=1
            if [[ $is_forced -eq 0 ]]; then
                if ! _tunnel_table_allowed "$tunnel"; then
                    reason="$(vpd_tunnel_unlisted_reason "$tunnel")" || reason=""
                    if [[ -n $reason ]]; then
                        log -l WARN "Tunnel '$tunnel' is skipped: $reason"
                    else
                        log -l WARN "Tunnel '$tunnel' is not a tunnel this platform knows; skipping"
                    fi
                else
                    log -l WARN "Tunnel '$tunnel' has invalid clients (expected array, got $clients_type); skipping"
                fi
                continue
            fi
            log -l WARN "Tunnel '$tunnel' has invalid clients (expected array, got $clients_type); allocating route-only slot for forced VPN-only route"
            continue
        fi
        clients="$(_tunnel_clients_of "$tunnel")"
        if [[ -z $clients ]]; then
            if [[ $is_forced -eq 1 ]]; then
                # Clientless forced VPN-only tunnel: defer to Pass 2 after all client-carrying tunnels.
                continue
            fi
            warnings=1
            if ! _tunnel_table_allowed "$tunnel"; then
                reason="$(vpd_tunnel_unlisted_reason "$tunnel")" || reason=""
                if [[ -n $reason ]]; then
                    log -l WARN "Tunnel '$tunnel' is skipped: $reason"
                else
                    log -l WARN "Tunnel '$tunnel' is not a tunnel this platform knows; skipping"
                fi
            else
                log -l WARN "Tunnel '$tunnel' has no clients; skipping"
            fi
            continue
        fi
        if ! _tunnel_table_allowed "$tunnel"; then
            reason="$(vpd_tunnel_unlisted_reason "$tunnel")" || reason=""
            warnings=1
            # One with clients keeps a slot: their MARK rules and the slot's block rule refuse
            # what they would send through it. Skipped, they went unmarked - out through the WAN,
            # every client of every tunnel at once while KeeneticOS's RCI was silent. The hash
            # stays unrecorded, so the next apply looks again.
            if [[ -n $reason ]]; then
                log -l WARN "Tunnel '$tunnel' is not on the platform's list: $reason; its clients are refused"
            else
                log -l WARN "Tunnel '$tunnel' is not a tunnel this platform knows; its clients are refused"
            fi
            _tunnel_not_carried_on "$tunnel" "$clients"
            skipped_unknown=1
        fi
        seen_tunnels+="$tunnel "
        idx=$(_tunnel_slot_idx "$tunnel" "$prev")
        [[ $idx =~ ^[0-9]+$ ]] || idx=""
        if [[ -z $idx ]]; then
            idx=0
            while [[ $used == *" $idx "* ]]; do
                idx=$((idx + 1))
            done
        fi
        if [[ $((idx + 1)) -gt $_tunnel_mark_field_max ]]; then
            # The field can be full while the tunnels would fit it: a slot this
            # apply frees is not handed out before the swap. Not recorded, so the
            # next apply rebuilds and gives this tunnel the slot freed by then.
            log -l WARN "Too many tunnels (max $_tunnel_mark_field_max); skipping '$tunnel'"
            warnings=1
            incomplete=1
            client_starved_count=$((client_starved_count + 1))
            [[ $is_forced -eq 1 ]] && forced_slot_starved=1
            [[ -z $clients ]] || _tunnel_not_carried_on "$tunnel" "$(_tunnel_clients_of "$tunnel")"
            continue
        fi
        used+="$idx "
        client_kept_count=$((client_kept_count + 1))
        printf '%s %s\n' "$idx" "$tunnel"
    done <<< "$tunnels"

    # Pass 2: route-only slots for valid forced VPN-only tunnels not already in TUN_DIR_TUNNELS_JSON.
    # Cap Pass 2 to the slots left over after ALL configured client-carrying tunnels (kept + starved)
    # so previously allocated route-only slots yield to newly added client tunnels on tight mark
    # fields (Step 1.5 switches svcroute to prohibit-only, Step 3 releases the slot, and the retry
    # pass hands the freed slot to the client tunnel — matching cold-start priority).
    pass2_max_slots=$((_tunnel_mark_field_max - client_kept_count - client_starved_count))
    if (( pass2_max_slots < 0 )); then
        pass2_max_slots=0
    fi
    if [[ -n ${forced_tunnels_raw:-} ]]; then
        while IFS= read -r tunnel; do
            [[ -n $tunnel ]] || continue
            [[ $seen_tunnels != *" $tunnel "* ]] || continue
            seen_tunnels+="$tunnel "
            if ! _tunnel_table_allowed "$tunnel"; then
                reason="$(vpd_tunnel_unlisted_reason "$tunnel")" || reason=""
                warnings=1
                skipped_unknown=1
                if [[ -n $reason ]]; then
                    log -l WARN "Tunnel '$tunnel' is not on the platform's list: $reason; forced VPN-only routes targeting it are refused"
                else
                    log -l WARN "Tunnel '$tunnel' is not a tunnel this platform knows; forced VPN-only routes targeting it are refused"
                fi
            fi
            idx=$(_tunnel_slot_idx "$tunnel" "$prev")
            [[ $idx =~ ^[0-9]+$ ]] || idx=""
            if (( pass2_kept >= pass2_max_slots )); then
                log -l WARN "Too many tunnels (max $_tunnel_mark_field_max); skipping '$tunnel'"
                warnings=1
                incomplete=1
                forced_slot_starved=1
                continue
            fi
            if [[ -z $idx ]]; then
                idx=0
                while [[ $used == *" $idx "* ]]; do
                    idx=$((idx + 1))
                done
            fi
            if [[ $((idx + 1)) -gt $_tunnel_mark_field_max ]]; then
                log -l WARN "Too many tunnels (max $_tunnel_mark_field_max); skipping '$tunnel'"
                warnings=1
                incomplete=1
                forced_slot_starved=1
                continue
            fi
            used+="$idx "
            pass2_kept=$((pass2_kept + 1))
            printf '%s %s\n' "$idx" "$tunnel"
        done <<< "$forced_tunnels_raw"
    fi

    # Pass 3: on vpnonly resolver failure (rc 1), preserve previously allocated route-only slots
    # from $prev so Step 3 never releases tables backing live svcroute ip rules.
    if [[ ${forced_resolve_err:-0} -eq 1 && -s $prev ]]; then
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        local st_file="$gdir/svcroute.tables"
        local preserve_tuns=" " _r_svc r_tun _r_rest prev_idx prev_tun
        if [[ -f $st_file && ! -L $st_file && -O $st_file && -s $st_file ]]; then
            while read -r _r_svc r_tun _r_rest; do
                [[ -n $r_tun && $r_tun != "-" && $r_tun != "?" ]] || continue
                preserve_tuns+="$r_tun "
            done < "$st_file"
        fi
        while read -r prev_idx prev_tun; do
            [[ -n $prev_tun && $prev_idx =~ ^[0-9]+$ ]] || continue
            [[ $seen_tunnels != *" $prev_tun "* ]] || continue
            if [[ $preserve_tuns == *" $prev_tun "* ]] ||
               { [[ $preserve_tuns == " " ]] && [[ -f $gdir/svcroute || -f $gdir/svcroute.lines ]]; }; then
                seen_tunnels+="$prev_tun "
                used+="$prev_idx "
                printf '%s %s\n' "$prev_idx" "$prev_tun"
            fi
        done < "$prev"
    fi
}

# One client's rules in <chain>: the offload opt-out, then the direct mark and a
# RETURN for each exclusion (country sets, addresses and CIDRs), then the MARK.
#
# The opt-out opens the block, with the MARK rule's match, so no flow of the
# client is accelerated, those to its exclusions included: the fast path routes
# a flow it took over by the ip rules alone, never by a mark, and the client's
# guard would take an accelerated flow to an excluded destination into the
# tunnel, where it dies. Every other device keeps its acceleration.
#
# An exclusion sets the direct mark and returns, both with its own match: the
# direct rule sends the mark to main ahead of the guards, which a packet that
# returned bare would meet. A single RETURN on the direct mark would also return
# what XRAY_TPROXY marks direct: what Xray lets through of a client that is on a
# tunnel too would no longer reach the tunnel.
#
# warnings, changes, incomplete, offload_target and direct_mark are tunnel_apply's
# locals (bash dynamic scope); incomplete says a rule did not go in, so the
# rebuild is not recorded.
#
# Returns 0 when the client is marked, 1 when it is skipped as no IPv4 address
# or CIDR at all - nothing TPROXY can take either - 2 when it is skipped as
# outside RFC1918, 3 when its MARK rule did not go in, and 4 when its MARK rule
# went in but its offload opt-out did not - marked, yet not carried. The callers
# run it under "||", which turns errexit off here, so every rule is checked by
# hand: under errexit one refused rule used to end the whole apply half-way.
#
# A client skipped as outside RFC1918, or whose MARK rule did not go in, is not
# carried (TUNNEL_UNCARRIED); nor is one whose offload opt-out did not go in:
# the firmware's fast path then takes its flows past mangle after their first
# packets, and those leave through the WAN unmarked (packet-flow.md, "The
# firmware fast path"). A client of main is never reported: unmarked, it still
# goes direct, which is what main means (_tunnel_not_carried_on).
_tunnel_emit_client() {
    local chain="$1" client="$2" tunnel="$3" mark_hex="$4" excludes="$5"
    local client_ip="${client%%/*}"
    # is_lan_ip looks at the prefix only: 192.168.1.1000 passes it and then
    # makes "iptables -s" fail, 192.168.1.010 would be read as .8.
    if ! is_ipv4_net "$client"; then
        log -l WARN "Client '$client' is not an IPv4 address or CIDR; skipping"
        warnings=1
        return 1
    fi
    if ! is_lan_ip "$client_ip"; then
        log -l WARN "Client '$client' is not RFC1918; skipping"
        warnings=1
        _tunnel_not_carried_on "$tunnel" "$client"
        return 2
    fi

    local offload_ok=1
    if [[ -n $offload_target ]]; then
        if ! ensure_fw_rule -q mangle "$chain" \
            -s "$client" -m mark --mark "0x0/$_tunnel_mark_mask_hex" \
            -j "$offload_target"; then
            warnings=1
            incomplete=1
            _tunnel_not_carried_on "$tunnel" "$client"
            offload_ok=0
        fi
    fi

    local excl excl_set
    local -a excl_match=()
    while IFS= read -r excl; do
        [[ -n $excl ]] || continue
        # An address or a CIDR matches its destination as it stands, an IPv6
        # entry is skipped, and anything else names a set. iptables reads a
        # leading zero as octal ("010" is 8); is_ipv4_net takes only what
        # iptables reads as written, so "203.0.113.010" falls through to the set
        # lookup and its WARN.
        if is_ipv4_net "$excl"; then
            excl_match=(-d "$excl")
        elif [[ $excl == *:* ]]; then
            log -l WARN "Tunnel '$tunnel': exclusion '$excl' is IPv6; Tunnel Director routes IPv4 only, skipping it"
            warnings=1
            continue
        else
            excl_set=$(printf '%s' "$excl" | tr 'A-Z' 'a-z')
            if ! _ipset_exists "$excl_set"; then
                log -l WARN "Exclude ipset '$excl_set' not found; skipping exclusion"
                warnings=1
                if [[ ${TUN_DIR_OFFLINE_APPLY:-0} == 1 ]] &&
                    declare -F _is_valid_country_code >/dev/null 2>&1 &&
                    _is_valid_country_code "$excl_set"; then
                    incomplete=1
                fi
                continue
            fi
            excl_match=(-m set --match-set "$excl_set" dst)
        fi
        # Each of the pair is tried on its own. A RETURN whose mark was refused
        # still keeps the destination from the tunnel's mark; a mark whose RETURN
        # was refused is followed by the tunnel's mark, whose lookup rule comes
        # before the direct rule. Either way the apply is not recorded, and the
        # next one rebuilds.
        if ! ensure_fw_rule -q mangle "$chain" -s "$client" "${excl_match[@]}" \
            -j MARK --set-xmark "$direct_mark/$direct_mark"; then
            warnings=1
            incomplete=1
        fi
        if ! ensure_fw_rule -q mangle "$chain" -s "$client" "${excl_match[@]}" -j RETURN; then
            warnings=1
            incomplete=1
        fi
    done <<< "$excludes"

    if ! ensure_fw_rule -q mangle "$chain" \
        -s "$client" -m mark --mark "0x0/$_tunnel_mark_mask_hex" \
        -j MARK --set-xmark "$mark_hex/$_tunnel_mark_mask_hex"; then
        log -l ERROR "Client '$client' is not marked for tunnel '$tunnel'; its traffic falls through to main"
        warnings=1
        incomplete=1
        _tunnel_not_carried_on "$tunnel" "$client"
        return 3
    fi

    log "Added: client=$client tunnel=$tunnel mark=$mark_hex"
    changes=1
    [[ $offload_ok -eq 1 ]] || return 4
}

# _tunnel_prerouting_pos - where the first TUN_DIR jump goes
# The platform's base position, never ahead of the Xray jumps. XRAY_TPROXY
# inserts from position 1 and runs before this chain by design (packet-flow.md);
# on Merlin the base position is 1 as well when the firmware has no iface-mark
# rules, so a rebuild put TUN_DIR first and the next apply found the Xray jump
# off its position and purged and re-inserted it - a window with no TPROXY jump
# on every apply. Count the jumps already there and go behind them. Returns 1
# when the platform cannot say.
_tunnel_prerouting_pos() {
    local base_pos xray_jumps
    base_pos=$(platform_prerouting_base_pos) || base_pos=""
    [[ -n $base_pos ]] || return 1
    xray_jumps=$(iptables -t mangle -S PREROUTING 2>/dev/null | grep -c -- "-j ${XRAY_CHAIN:-XRAY_TPROXY}\$" || true)
    if (( base_pos <= xray_jumps )); then
        base_pos=$((xray_jumps + 1))
    fi
    printf '%s\n' "$base_pos"
}

# _tunnel_jumps_ensure - put back a PREROUTING jump that is missing
# A rebuild whose jumps did not all go in records no hash, and the next apply
# rebuilds; a jump that goes missing after a recorded rebuild is put back here,
# on the up-to-date path. A jump that is there stays where it is: moving it is a
# window with no jump. Returns 1 when a jump is still missing.
_tunnel_jumps_ensure() {
    local lan_ifaces lan_if pos="" idx=0 rc=0
    lan_ifaces="$(platform_lan_ifaces)" || lan_ifaces=""
    [[ -n $lan_ifaces ]] || return 1
    while IFS= read -r lan_if; do
        [[ -n $lan_if ]] || continue
        if [[ -z $(find_fw_rules "mangle PREROUTING" "-i $lan_if .*-j ${TUN_DIR_CHAIN}\$") ]]; then
            if [[ -z $pos ]]; then
                pos=$(_tunnel_prerouting_pos) || return 1
            fi
            if sync_fw_rule -q mangle PREROUTING "-i $lan_if .*-j ${TUN_DIR_CHAIN}\$" \
                "-i $lan_if -m mark --mark 0x0/$_tunnel_mark_mask_hex -j $TUN_DIR_CHAIN" "$((pos + idx))"; then
                log "Tunnel Director: re-installed the PREROUTING jump for $lan_if"
            else
                rc=1
            fi
        fi
        idx=$((idx + 1))
    done <<< "$lan_ifaces"
    return "$rc"
}

# _tunnel_build_chain <chain> - fill a fresh chain with every client's rules
# The build_fn of swap_fw_chain. It reads the new layout from slots_tmp and sets
# warnings, incomplete, changes and fo_carried - tunnel_apply's locals (bash
# dynamic scope; swap_fw_chain's own locals carry a _sw_ prefix). The failover
# snapshot clients come first, under the failover tunnel's mark, so a covering
# earlier rule (often main) does not send them to the WAN; the other tunnels
# follow in JSON order. Returns 0: a refused rule costs its client only
# (_tunnel_emit_client says which), and the chain always goes in.
_tunnel_build_chain() {
    local chain="$1"
    local tunnel_idx tunnel mark_hex exclude_type clients excludes client
    local fo_idx fo_mark="" fo_on_tunnel="" fo_excl_type fo_excludes="" fo_client fo_rc
    local fo_have fo_still fo_skip fo_c

    if [[ -n ${XRAY_FAILOVER_TUNNEL:-} && -n ${XRAY_FAILOVER_CLIENTS:-} ]]; then
        fo_idx=$(_tunnel_slot_idx "$XRAY_FAILOVER_TUNNEL" "$slots_tmp")
        if [[ -n $fo_idx ]]; then
            fo_mark=$(_tunnel_mark_hex "$fo_idx")
            fo_on_tunnel="$(_tunnel_clients_of "$XRAY_FAILOVER_TUNNEL")"
        fi
    fi
    if [[ -n $fo_mark ]]; then
        fo_excl_type=$(_tunnel_json | jq -r --arg t "$XRAY_FAILOVER_TUNNEL" '.[$t] | if type == "object" then .exclude | type else "null" end')
        if [[ $fo_excl_type == array ]]; then
            fo_excludes=$(_tunnel_json | jq -r --arg t "$XRAY_FAILOVER_TUNNEL" '.[$t] | if type == "object" then (.exclude // [] | .[]) else empty end')
        fi
        for fo_client in $XRAY_FAILOVER_CLIENTS; do
            # DELETE /api/clients drops the address from the tunnel but leaves
            # xray.failover. An override for an IP no longer on this tunnel
            # would first-match it onto the old fallback.
            fo_still=0
            while IFS= read -r fo_have; do
                if [[ $fo_have == "$fo_client" ]]; then
                    fo_still=1
                    break
                fi
            done <<< "$fo_on_tunnel"
            [[ $fo_still -eq 1 ]] || continue
            fo_rc=0
            _tunnel_emit_client "$chain" "$fo_client" "$XRAY_FAILOVER_TUNNEL" "$fo_mark" "$fo_excludes" || fo_rc=$?
            # 1 is no address at all, which TPROXY cannot take either. 2, 3
            # and 4 are clients TPROXY takes and TUN_DIR does not carry:
            # dropped from Xray on failover_ready, they would leave through the
            # WAN, or with the keep-list sit on a dead Xray while the watch
            # counts them carried.
            [[ $fo_rc -lt 2 ]] || fo_carried=0
        done
    fi

    while read -r tunnel_idx tunnel; do
        [[ -n $tunnel ]] || continue

        # Validate exclude is an array (if present)
        exclude_type=$(_tunnel_json | jq -r --arg t "$tunnel" '.[$t] | if type == "object" then .exclude | type else "null" end')
        if [[ $exclude_type != "array" ]] && [[ $exclude_type != "null" ]]; then
            log -l WARN "Tunnel '$tunnel' has invalid exclude (expected array, got $exclude_type); skipping exclusions"
            warnings=1
            exclude_type="null"  # Skip excludes but continue with clients
        fi

        clients="$(_tunnel_clients_of "$tunnel")"
        if [[ $exclude_type == "array" ]]; then
            excludes=$(_tunnel_json | jq -r --arg t "$tunnel" '.[$t] | if type == "object" then (.exclude // [] | .[]) else empty end')
        else
            excludes=""
        fi
        mark_hex=$(_tunnel_mark_hex "$tunnel_idx")

        # Add rules for each client. Snapshot IPs were already emitted first.
        while IFS= read -r client; do
            [[ -n $client ]] || continue
            if [[ $tunnel == "${XRAY_FAILOVER_TUNNEL:-}" && -n ${XRAY_FAILOVER_CLIENTS:-} ]]; then
                fo_skip=0
                for fo_c in $XRAY_FAILOVER_CLIENTS; do
                    if [[ $client == "$fo_c" ]]; then
                        fo_skip=1
                        break
                    fi
                done
                [[ $fo_skip -eq 0 ]] || continue
            fi
            # A client that is skipped or not marked has said so; the rest of
            # the tunnel, and every other tunnel, still goes in.
            _tunnel_emit_client "$chain" "$client" "$tunnel" "$mark_hex" "$excludes" || true
        done <<< "$clients"
    done < "$slots_tmp"
    return 0
}

# _tunnel_guard_lines <slots> - the guards of the layout <slots> ("<idx> <id>" per line, as
# slots_tmp and TUN_DIR_TABLES hold it), one ip rule's selectors per line, in the order they are to
# match (guard_sync). The firmware's firewall rebuilds take TUN_DIR away - NDM deletes it, Merlin's
# firewall start empties it - and until the apply puts it back a client's packets carry no mark:
# the lookup and block rules never see them, and they would reach main and the WAN. ip rules
# survive the rebuilds, and a client's guards send such a packet where the chain would have: into
# its tunnel, or nowhere, its address and CIDR exclusions direct (_tunnel_slot_guards). A packet the
# chain marked meets the fwmark rules or the direct rule first, so in normal operation only an
# unmarked one reaches a guard.
#
# The order is the chain's (_tunnel_build_chain), so the first match is the same one: the failover
# clients still on the failover tunnel first, under it, then the clients of each row in the order
# of <slots>, those failover clients left out on their tunnel's row. The ip rules are listed once,
# read whole, for the lookup rule of every slot. Returns 1 with an ERROR, printing nothing, when
# the platform names no LAN interface - the empty list would take every guard away - or the
# listing fails.
_tunnel_guard_lines() {
    local slots="$1" lan_ifaces rules idx tunnel clients client kept fo_idx="" fo_on_tunnel
    local fo_client fo_c fo_clients=""
    lan_ifaces="$(platform_lan_ifaces)" || lan_ifaces=""
    if [[ -z $lan_ifaces ]]; then
        log -l ERROR "Tunnel Director: cannot determine the LAN interfaces; the guards stay as they are"
        return 1
    fi
    if ! rules=$(ip rule show 2>/dev/null); then
        log -l ERROR "Tunnel Director: cannot list the ip rules; the guards stay as they are"
        return 1
    fi

    if [[ -n ${XRAY_FAILOVER_TUNNEL:-} && -n ${XRAY_FAILOVER_CLIENTS:-} ]]; then
        fo_idx=$(_tunnel_slot_idx "$XRAY_FAILOVER_TUNNEL" "$slots")
    fi
    if [[ -n $fo_idx ]]; then
        fo_on_tunnel=$(_tunnel_clients_of "$XRAY_FAILOVER_TUNNEL")
        for fo_client in $XRAY_FAILOVER_CLIENTS; do
            grep -qxF -- "$fo_client" <<< "$fo_on_tunnel" || continue
            fo_clients+="$fo_client"$'\n'
        done
        _tunnel_slot_guards "$fo_idx" "$XRAY_FAILOVER_TUNNEL" "$fo_clients" "$lan_ifaces" "$rules"
    fi

    while read -r idx tunnel; do
        [[ -n $tunnel ]] || continue
        clients=$(_tunnel_clients_of "$tunnel")
        if [[ -n $fo_idx && $tunnel == "$XRAY_FAILOVER_TUNNEL" ]]; then
            kept=""
            while IFS= read -r client; do
                for fo_c in $XRAY_FAILOVER_CLIENTS; do
                    [[ $client != "$fo_c" ]] || continue 2
                done
                kept+="$client"$'\n'
            done <<< "$clients"
            clients=$kept
        fi
        _tunnel_slot_guards "$idx" "$tunnel" "$clients" "$lan_ifaces" "$rules"
    done < "$slots"
    return 0
}

# _tunnel_slot_guards <idx> <tunnel> <clients> <lan_ifaces> <rules> - the guards of <clients> (one
# per line) under the tunnel in slot <idx>, per client and LAN interface L:
#
#   from <C> to <X> iif L lookup main    each exclusion X that is an address or a CIDR: direct
#   from <C> iif L lookup <table>        the tunnel's table, while the slot's lookup rule is listed
#   from <C> iif L prohibit              refused when that table holds no route
#
# The lookup follows the slot's own lookup rule, found in the listing <rules>
# (_tunnel_rule_listed), so an unmarked packet goes where the slot sends its marks. While that rule
# is not listed - refused by the kernel, or by an iproute2 that does not know a table's name;
# taken off a slot with no table to route through (_tunnel_unroute); never there for a key the
# layer names no table for - the marks meet the block rule, and the guard is the refusal alone. A
# line the kernel refuses on every apply would keep each sync from completing, and the list that
# guarded before would stay, with the guards of a client that has left Tunnel Director since
# (guard_sync).
#
# "iif" keeps the router's own traffic out - a client's CIDR may hold the router's LAN address -
# and the local table, at preference 0, answers traffic to the router before any guard. A country
# exclusion gets no line - no ip rule matches a set - and while the chain is gone that traffic goes
# through the tunnel. Nothing for main: its clients go direct anyway, and a guard sending them to
# main would take them past the guard of an Xray client entry that covers them. Nothing for a
# client the chain skips either - no IPv4 address or CIDR (is_ipv4_net), outside RFC1918
# (is_lan_ip) - nor for an exclusion that is no address to iptables (is_ipv4_net: IPv6, a leading
# zero). A paused client is in no client list (config.sh).
_tunnel_slot_guards() {
    local idx="$1" tunnel="$2" clients="$3" lan_ifaces="$4" rules="$5" table excludes client
    local lan_if excl pref mark_hex
    [[ $tunnel != main ]] || return 0
    pref=$((TUN_DIR_PREF_BASE + idx))
    mark_hex=$(_tunnel_mark_hex "$idx")
    table=$(vpd_tunnel_table "$tunnel" "$idx") || table=""
    if [[ -n $table ]] && ! _tunnel_rule_listed "$pref" "$mark_hex" "$table" "$rules"; then
        table=""
    fi
    excludes=$(printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r --arg t "$tunnel" '
        .[$t] | if type == "object" then .exclude else null end
        | if type == "array" then .[] | select(type == "string") else empty end' 2>/dev/null) ||
        excludes=""
    while IFS= read -r client; do
        is_ipv4_net "$client" || continue
        is_lan_ip "${client%%/*}" || continue
        client=${client%/32}
        while IFS= read -r lan_if; do
            [[ -n $lan_if ]] || continue
            while IFS= read -r excl; do
                is_ipv4_net "$excl" || continue
                printf 'from %s to %s iif %s lookup main\n' "$client" "${excl%/32}" "$lan_if"
            done <<< "$excludes"
            if [[ -n $table ]]; then
                printf 'from %s iif %s lookup %s\n' "$client" "$lan_if" "$table"
            fi
            printf 'from %s iif %s prohibit\n' "$client" "$lan_if"
        done <<< "$lan_ifaces"
    done <<< "$clients"
}

# _tunnel_guards_sync <slots> - make Tunnel Director's guards those of the layout <slots>
# (_tunnel_guard_lines), the new list in before the old one goes (guard_sync). Returns 1 when a
# guard did not go in - guard_sync logs an ERROR for each and keeps the old guards of the clients
# the list still names - or when _tunnel_guard_lines cannot say what they are (it logs the ERROR),
# the guards left as they are.
_tunnel_guards_sync() {
    local lines
    lines=$(_tunnel_guard_lines "$1") || return 1
    guard_sync tunnel "$lines"
}

# _tunnel_svcroute_target_valid <tunnel> - returns 0 iff <tunnel> is a syntactically valid
# forced VPN-only tunnel target (non-empty, not case-insensitive main/xray, not ./.., ASCII safe chars).
_tunnel_svcroute_target_valid() {
    local LC_ALL=C t="${1:-}" re='^[A-Za-z0-9_.-]+$'
    [[ -n $t && $t != [Mm][Aa][Ii][Nn] && $t != [Xx][Rr][Aa][Yy] && $t != . && $t != .. && $t =~ $re ]]
}

# _tunnel_svcroute_tables_write <lines> - atomically write "<service> <tunnel> <table>" records
# to $GUARD_STATE_DIR/svcroute.tables under OwnedDir policy (umask 077 -> chmod 644 -> mv),
# refusing symlinks. Empty <lines> removes the record.
_tunnel_svcroute_tables_write() {
    local dir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}" file tmp
    file="$dir/svcroute.tables"
    if [[ -z ${1:-} ]]; then
        if [[ ! -L $dir ]]; then
            [[ ! -e $file && ! -L $file ]] || rm -f "$file" 2>/dev/null || true
        fi
        return 0
    fi
    if ! { ensure_owned_dir "${dir%/*}" && ensure_owned_dir "$dir"; }; then
        log -l WARN "Tunnel Director: cannot record svcroute tables in $file"
        return 1
    fi
    if [[ -L $file ]]; then
        log -l WARN "Tunnel Director: refusing to write svcroute tables through symlink '$file'"
        return 1
    fi
    tmp="$( ( umask 077; mktemp "$dir/.svcroute.tables.XXXXXX" ) 2>/dev/null )" || {
        log -l WARN "Tunnel Director: cannot record svcroute tables in $file"
        return 1
    }
    if ! { printf '%s\n' "${1%$'\n'}" > "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$file"; } 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null || true
        log -l WARN "Tunnel Director: cannot record svcroute tables in $file"
        return 1
    fi
    return 0
}

# _tunnel_svcroute_resolve_table <tunnel> <slots_file> <fw_inv_unavail> - print the routing table
# for forced target <tunnel> if valid, allocated a slot, and routable via vpd_* (matching
# vpnonly.sh's strict unlisted/Merlin policy-mode rules while keeping Keenetic RCI-silence /
# unreadable rt_tables tolerance when fw_inv_unavail == 1). Returns 1 when fail-closed.
_tunnel_svcroute_resolve_table() {
    local tunnel="$1" slots="$2" fw_inv_unavail="$3" idx table
    _tunnel_svcroute_target_valid "$tunnel" || return 1
    [[ -f $slots ]] || return 1
    idx="$(_tunnel_slot_idx "$tunnel" "$slots")"
    [[ $idx =~ ^[0-9]+$ ]] || return 1
    if _tunnel_table_allowed "$tunnel"; then
        ! _tunnel_routeless "$tunnel" "$idx" || return 1
        table="$(vpd_tunnel_table "$tunnel" "$idx" 2>/dev/null)" || return 1
        [[ -n $table && $table != main ]] || return 1
        printf '%s\n' "$table"
        return 0
    fi
    if vpd_tunnel_unlisted_reason "$tunnel" >/dev/null 2>&1; then
        return 1
    fi
    if (( fw_inv_unavail == 1 )) && ! _tunnel_routeless "$tunnel" "$idx"; then
        table="$(vpd_tunnel_table "$tunnel" "$idx" 2>/dev/null)" || return 1
        [[ -n $table && $table != main ]] || return 1
        printf '%s\n' "$table"
        return 0
    fi
    return 1
}

# _tunnel_svcroute_present - fast check on tunnel_apply's up-to-date path: are svcroute.lines and
# svcroute.tables present, and does the ordered sequence of live svcroute ip rules at the active
# guard_svcroute_prefs priority match svcroute.lines exactly?
_tunnel_svcroute_present() {
    local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
    local lines_file="$gdir/svcroute.lines"
    local tables_file="$gdir/svcroute.tables"
    local prefs p0 p1 rules norm_rules line pref active_pref="" want_seq="" live_seq=""
    [[ -f $lines_file && ! -L $lines_file && -O $lines_file && -s $lines_file ]] || return 1
    [[ -f $tables_file && ! -L $tables_file && -O $tables_file && -s $tables_file ]] || return 1
    prefs="$(guard_svcroute_prefs 2>/dev/null)" || return 1
    read -r p0 p1 <<< "$prefs"
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        pref="${line%%:*}"
        [[ $pref == "$p0" || $pref == "$p1" ]] || return 1
        if [[ -z $active_pref ]]; then
            active_pref="$pref"
        elif [[ $pref != "$active_pref" ]]; then
            return 1
        fi
        want_seq+="$line"$'\n'
    done < "$lines_file"
    [[ -n $active_pref && -n $want_seq ]] || return 1
    rules="$(ip rule show 2>/dev/null)" || return 1
    norm_rules="$(_guard_listing_norm "$rules")"
    while IFS= read -r line; do
        [[ $line == "${active_pref}: "* ]] || continue
        _guard_is svcroute "${line#*: }" || continue
        live_seq+="$line"$'\n'
    done <<< "$norm_rules"
    [[ $live_seq == "$want_seq" ]] || return 1
    return 0
}

# _tunnel_svcroute_sync <slots_file> - build ordered svcroute ip rules from vpnonly_forced_entries,
# enforce the VPN_ONLY_FORCED_MAX_PREFIXES (256) safety cap, sync via guard_sync_svcroute, write
# $GUARD_STATE_DIR/svcroute.tables, and update TUNNEL_SVCROUTE_OK. Preserves live svcroute rules
# and records untouched on resolver failure (rc 1).
_tunnel_svcroute_sync() {
    local slots="${1:-/dev/null}"
    local entries="" max_prefixes="${VPN_ONLY_FORCED_MAX_PREFIXES:-256}"
    local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"

    if [[ ${forced_resolve_err:-0} -eq 1 ]]; then
        # shellcheck disable=SC2034
        svcroute_rules_synced=0
        TUNNEL_SVCROUTE_OK=0
        return 1
    fi

    if [[ ${_tunnel_forced_loaded:-0} -eq 1 ]]; then
        entries="${forced_entries_raw:-}"
    elif declare -F vpnonly_forced_entries >/dev/null 2>&1; then
        if ! entries="$(vpnonly_forced_entries)"; then
            log -l ERROR "Tunnel Director: failed to resolve VPN-only forced routes; preserving existing service routes"
            # shellcheck disable=SC2034
            svcroute_rules_synced=0
            TUNNEL_SVCROUTE_OK=0
            return 1
        fi
    else
        TUNNEL_SVCROUTE_OK=1
        return 0
    fi

    if [[ -z $entries ]]; then
        if [[ -e $gdir/svcroute || -e $gdir/svcroute.lines || -e $gdir/svcroute.tables ]]; then
            if ! guard_clear_svcroute; then
                # shellcheck disable=SC2034
                svcroute_rules_synced=0
                TUNNEL_SVCROUTE_OK=0
                return 1
            fi
        fi
        TUNNEL_SVCROUTE_OK=1
        return 0
    fi

    local fw_inv_unavail=0
    _tunnel_fw_inventory_unavailable && fw_inv_unavail=1

    local -a svc_order=() svc_tuns=() svc_tbls=() svc_capped=()
    local svc tun cidr table table_resolved cnorm
    local seen_cidrs=" " rule_lines="" total_unique=0 emitted=0 cap_exceeded=0
    local idx found

    while read -r svc tun cidr; do
        [[ -n $svc && -n $tun && -n $cidr ]] || continue
        is_ipv4_net "$cidr" || continue
        cnorm="${cidr%/32}"

        found=-1
        for (( idx = 0; idx < ${#svc_order[@]}; idx++ )); do
            if [[ ${svc_order[idx]} == "$svc" ]]; then
                found=$idx
                break
            fi
        done
        if (( found < 0 )); then
            table="-"
            if table_resolved="$(_tunnel_svcroute_resolve_table "$tun" "$slots" "$fw_inv_unavail")"; then
                table="$table_resolved"
            fi
            found=${#svc_order[@]}
            svc_order+=("$svc")
            svc_tuns+=("$tun")
            svc_tbls+=("$table")
            svc_capped+=(0)
        else
            table="${svc_tbls[found]}"
        fi

        [[ $seen_cidrs != *" $cnorm "* ]] || continue
        seen_cidrs+="$cnorm "
        total_unique=$((total_unique + 1))

        if (( emitted >= max_prefixes )); then
            cap_exceeded=1
            svc_capped[found]=1
            continue
        fi

        emitted=$((emitted + 1))
        if [[ $table != "-" ]]; then
            rule_lines+="from all to ${cidr} lookup ${table}"$'\n'
        fi
        rule_lines+="from all to ${cidr} prohibit"$'\n'
    done <<< "$entries"

    if (( cap_exceeded == 1 )); then
        local capped_names="" ci costliest=""
        for (( ci = 0; ci < ${#svc_order[@]}; ci++ )); do
            if (( svc_capped[ci] == 1 )); then
                capped_names+="${capped_names:+, }${svc_order[ci]}"
            fi
        done
        if declare -F _vpnonly_exempt_in_services _vpnonly_catalog_cidrs _vpnonly_cidr_u32 _vpnonly_cidr_covers >/dev/null 2>&1; then
            local ex_ip ex_reason ex_svc ex_u32 cat_cidr ex_cost pick best_k best_c k
            local -a ex_costs=() ex_labels=() ex_used=()
            local -A svc_cat_cidrs=()
            while IFS=$'\x1f' read -r ex_ip ex_reason ex_svc; do
                [[ -n ${ex_ip:-} && -n ${ex_svc:-} ]] || continue
                _vpnonly_cidr_u32 "$ex_ip" || continue
                ex_u32="$_VPNONLY_U32"
                if [[ -z ${svc_cat_cidrs[$ex_svc]+x} ]]; then
                    svc_cat_cidrs[$ex_svc]="$(_vpnonly_catalog_cidrs "$ex_svc" 2>/dev/null || true)"
                fi
                ex_cost=0
                while IFS= read -r cat_cidr; do
                    [[ -n $cat_cidr ]] || continue
                    _vpnonly_cidr_u32 "$cat_cidr" || continue
                    if _vpnonly_cidr_covers "$_VPNONLY_U32" "$_VPNONLY_PLEN" "$ex_u32" 32; then
                        ex_cost=$((31 - _VPNONLY_PLEN))
                        break
                    fi
                done <<< "${svc_cat_cidrs[$ex_svc]}"
                if (( ex_cost > 0 )); then
                    ex_costs+=("$ex_cost")
                    ex_labels+=("${ex_ip} (${ex_reason}, +${ex_cost})")
                    ex_used+=(0)
                fi
            done <<< "$(_vpnonly_exempt_in_services "${svc_order[*]}" 2>/dev/null || true)"
            for (( pick = 0; pick < 3 && pick < ${#ex_costs[@]}; pick++ )); do
                best_k=-1
                best_c=-1
                for (( k = 0; k < ${#ex_costs[@]}; k++ )); do
                    (( ex_used[k] == 0 )) || continue
                    if (( ex_costs[k] > best_c )); then
                        best_c=${ex_costs[k]}
                        best_k=$k
                    fi
                done
                (( best_k >= 0 )) || break
                ex_used[best_k]=1
                costliest+="${costliest:+, }${ex_labels[best_k]}"
            done
        fi
        local cap_tail=" (the router's carve-outs split prefixes too: status vpn-only lists them)"
        if [[ -n $costliest ]]; then
            cap_tail="; the carve-outs that cost the most: $costliest (status vpn-only lists every carve-out)"
        fi
        log -l ERROR "Tunnel Director: forced VPN-only route prefixes ($total_unique) exceed safety cap ($max_prefixes); omitted $((total_unique - max_prefixes)) excess prefix(es) of ${capped_names:-?} from svcroute ip rules${cap_tail}"
    fi

    if [[ -z $rule_lines ]]; then
        local clear_rc=0
        guard_clear_svcroute || clear_rc=$?
        if (( clear_rc != 0 )); then
            # shellcheck disable=SC2034
            svcroute_rules_synced=0
            TUNNEL_SVCROUTE_OK=0
            return 1
        fi
        if (( cap_exceeded == 1 )); then
            local table_lines="" rec_tbl
            for (( idx = 0; idx < ${#svc_order[@]}; idx++ )); do
                rec_tbl="${svc_tbls[idx]}"
                (( svc_capped[idx] == 1 )) && rec_tbl="-"
                table_lines+="${svc_order[idx]} ${svc_tuns[idx]} ${rec_tbl}"$'\n'
            done
            _tunnel_svcroute_tables_write "$table_lines" || true
            TUNNEL_SVCROUTE_OK=0
            return 1
        fi
        TUNNEL_SVCROUTE_OK=1
        return 0
    fi

    if ! guard_sync_svcroute "$rule_lines"; then
        # shellcheck disable=SC2034
        svcroute_rules_synced=0
        TUNNEL_SVCROUTE_OK=0
        return 1
    fi

    local table_lines="" rec_tbl
    for (( idx = 0; idx < ${#svc_order[@]}; idx++ )); do
        rec_tbl="${svc_tbls[idx]}"
        (( svc_capped[idx] == 1 )) && rec_tbl="-"
        table_lines+="${svc_order[idx]} ${svc_tuns[idx]} ${rec_tbl}"$'\n'
    done

    if ! _tunnel_svcroute_tables_write "$table_lines"; then
        TUNNEL_SVCROUTE_OK=0
        return 1
    fi

    if (( cap_exceeded == 1 )); then
        TUNNEL_SVCROUTE_OK=0
        return 1
    fi

    TUNNEL_SVCROUTE_OK=1
    return 0
}

# _tunnel_block_pref <idx> - the preference of the slot's block rule: right after the lookup
# range, which ends at pref_base + field_max - 1. 16639-16893 with the defaults.
_tunnel_block_pref() {
    printf '%d' $((TUN_DIR_PREF_BASE + _tunnel_mark_field_max + $1))
}

# _tunnel_block_ensure <idx> <tunnel> - the kill switch of a slot: "fwmark <mark>/<mask>
# prohibit" after its lookup rule. When the tunnel's table holds no route - the interface is
# missing or down, the route never went in, the firmware flushed the table - the lookup falls
# through to this rule, never to main, and the client gets ICMP "administratively prohibited"
# instead of its traffic leaving through the WAN. main's slot has none: main is no tunnel. A rule
# that is in place is left alone; another owner's rule on the preference makes way - the range is
# this module's - while one of another slot stays beside it (_tunnel_pref_make_way). Returns 1
# when the rule did not go in.
_tunnel_block_ensure() {
    local idx="$1" tunnel="$2" pref mark_hex
    [[ $tunnel != main ]] || return 0
    pref=$(_tunnel_block_pref "$idx")
    mark_hex=$(_tunnel_mark_hex "$idx")
    if ! _tunnel_block_listed "$pref" "$mark_hex"; then
        _tunnel_pref_make_way "$pref" "$mark_hex"
        if ! ip rule add pref "$pref" fwmark "$mark_hex/$_tunnel_mark_mask_hex" prohibit 2>/dev/null; then
            log -l ERROR "Tunnel '$tunnel': the block rule did not go in (pref=$pref fwmark=$mark_hex); while its table has no route its clients fall through to main"
            return 1
        fi
    fi
    _tunnel_held_add "$tunnel" "$pref" "$mark_hex" prohibit
    return 0
}

# _tunnel_route_warn <tunnel> - a tunnel's route did not go in: say so, and why when the layer
# knows. Its marks meet the slot's block rule, never main.
_tunnel_route_warn() {
    local reason
    reason="$(vpd_tunnel_unlisted_reason "$1")" || reason=""
    if [[ -n $reason ]]; then
        log -l WARN "Tunnel '$1': route not installed: $reason; its clients are refused"
    else
        log -l WARN "Tunnel '$1': route not installed (interface down or not mapped?); its clients are refused until it is"
    fi
}

# _tunnel_routeless <tunnel> <idx> - has a tunnel the platform does not list no table to route
# through? An interface taken off tunnel_director.interfaces has none - though the layer still
# names the table the last apply recorded, that table would carry its clients on into the
# interface - and any other id has none when the layer names no table for it. KeeneticOS's
# WireguardN and Merlin's ovpncN keep theirs: the platform decides about their routes.
_tunnel_routeless() {
    vpd_tunnel_retired "$1" && return 0
    ! vpd_tunnel_table "$1" "$2" >/dev/null
}

# _tunnel_unroute <idx> <tunnel> - what a known past left on the slot of a routeless tunnel: its
# lookup rule (ours only) and its table - for an interface the list no longer names, the route,
# the NAT and MSS rules too (vpd_tunnel_slot_release). An interface whose record is gone - an
# interrupted first apply, a failed write, a removed file - is one the layer names no table for:
# its lookup rule can point only to the slot's own table, 2000 + idx (vpd_tunnel_slot_table), and
# only that rule in place lets its NAT and MSS rules go by its name. A key never routed may name a
# firmware interface, whose own rules read the same.
_tunnel_unroute() {
    local idx="$1" tunnel="$2" pref mark_hex table routed=0
    pref=$((TUN_DIR_PREF_BASE + idx))
    mark_hex=$(_tunnel_mark_hex "$idx")
    if table="$(vpd_tunnel_slot_table "$tunnel" "$idx")" && _tunnel_rule_listed "$pref" "$mark_hex" "$table"; then
        ip rule del pref "$pref" fwmark "$mark_hex/$_tunnel_mark_mask_hex" lookup "$table" 2>/dev/null || true
        routed=1
    fi
    vpd_tunnel_slot_release "$tunnel" "$idx" "$routed"
}

# _tunnel_pref_make_way <pref> <mark> - clear <pref> for this module's rule of the slot with
# <mark>. Another owner's rule there makes way - the range is this module's - and so do a rule of
# the same slot that is not the one wanted and one of a slot no layout holds, an older layout's.
# A rule of another slot that TUN_DIR_TABLES holds stays: after a change of pref_base that slot
# may still route and refuse by its old rules, its new ones not in place yet, and they go with its
# stale rules once those are (_tunnel_stale_rules_release); on a rebuild the file holds both
# layouts, so a slot about to be dropped keeps its rules until its release. Live svcroute rules at
# current or recorded svcroute prefs stay for the same reason: on a negative pref_base shift Step 1
# places a slot's fwmark rule beside them, and Step 1.5's guard_sync_svcroute clears them by
# selector only after installing the new svcroute preference. The new rule then goes in beside
# them, rules on one preference being tried in turn, and the delete by the preference alone - it
# takes the first rule there - is left out while one shares it.
_tunnel_pref_make_way() {
    local pref="$1" mark_hex="$2" rules line rest m m_idx i live=" " shared=0 mark_re
    local lookup_re=' lookup ([^ ]+) ' svc_prefs=""
    local -a action
    mark_re=" from all fwmark (0x[0-9a-f]+)/$_tunnel_mark_mask_hex "
    [[ $_tunnel_mark_mask_hex != 0xffffffff ]] || mark_re=' from all fwmark (0x[0-9a-f]+) '
    if [[ -f $TUN_DIR_TABLES ]]; then
        while read -r i _; do
            [[ -z $i ]] || live+="$i "
        done < "$TUN_DIR_TABLES"
    fi
    svc_prefs=" $(guard_svcroute_prefs 2>/dev/null || true) $(_guard_record svcroute 2>/dev/null || true) "
    rules=$(ip rule show 2>/dev/null) || rules=""
    while IFS= read -r line; do
        [[ $line == "$pref:"* ]] || continue
        rest=" ${line#*:} "
        rest=${rest//$'\t'/ }
        if [[ $svc_prefs == *" $pref "* ]] && _guard_is svcroute "${line#*:}"; then
            shared=1
            continue
        fi
        [[ $rest =~ $mark_re ]] || continue
        m=${BASH_REMATCH[1]}
        if [[ $m != "$mark_hex" ]]; then
            m_idx=$(( (m >> _tunnel_mark_shift_val) - 1 ))
            if [[ $live == *" $m_idx "* ]]; then
                shared=1
                continue
            fi
        fi
        if [[ $rest == *" prohibit "* ]]; then
            action=(prohibit)
        elif [[ $rest =~ $lookup_re ]]; then
            action=(lookup "${BASH_REMATCH[1]}")
        else
            continue
        fi
        if [[ $_tunnel_mark_mask_hex == 0xffffffff ]]; then
            ip rule del pref "$pref" fwmark "$m" "${action[@]}" 2>/dev/null || true
        else
            ip rule del pref "$pref" fwmark "$m/$_tunnel_mark_mask_hex" "${action[@]}" 2>/dev/null || true
        fi
    done <<< "$rules"
    if [[ $shared -eq 0 ]]; then
        ip rule del pref "$pref" 2>/dev/null || true
    fi
    return 0
}

# _tunnel_stale_rules_release <idx> - this module's rules of slot <idx> on any preference but the
# slot's own two: a lookup or block rule carrying the slot's mark under this module's mask, as an
# apply with another pref_base leaves it - pref_base is no part of the hash. Ahead of the slot's
# own rules such a rule would route its marks into a past tunnel's table, or refuse them, once the
# slot goes to another tunnel. An apply calls it only once the slot's own lookup and block rules
# are in place - until then the old ones are all that route the slot's marks and refuse them when
# its route goes - and a released slot and stop, which leave no mark to protect, whatever. A
# preference from 32766 on is never touched.
_tunnel_stale_rules_release() {
    local idx="$1" mark_hex pref bpref rules line p rest lookup_re=' lookup ([^ ]+) '
    local -a sel action
    mark_hex=$(_tunnel_mark_hex "$idx")
    pref=$((TUN_DIR_PREF_BASE + idx))
    bpref=$(_tunnel_block_pref "$idx")
    sel=(fwmark "$mark_hex/$_tunnel_mark_mask_hex")
    [[ $_tunnel_mark_mask_hex != 0xffffffff ]] || sel=(fwmark "$mark_hex")
    rules=$(ip rule show 2>/dev/null) || return 0
    while IFS= read -r line; do
        p=${line%%:*}
        [[ $p =~ ^[0-9]+$ && $p != "$pref" && $p != "$bpref" ]] || continue
        (( p < 32766 )) || continue
        rest=" ${line#*:} "
        rest=${rest//$'\t'/ }
        [[ $rest == *" from all ${sel[*]} "* ]] || continue
        if [[ $rest == *" prohibit "* ]]; then
            action=(prohibit)
        elif [[ $rest =~ $lookup_re ]]; then
            action=(lookup "${BASH_REMATCH[1]}")
        else
            continue
        fi
        ip rule del pref "$p" "${sel[@]}" "${action[@]}" 2>/dev/null || true
    done <<< "$rules"
}

# _tunnel_slot_release <idx> <tunnel> - drop the ip rules and the table of a slot
# the new layout no longer holds. Called after the swap, when no packet carries
# the slot's mark any more. Only this module's rule goes (_tunnel_rule_listed):
# another owner's rule on the preference stays, as the up-to-date path leaves it.
# A slot the layer names no table for whose lookup rule points into the slot's
# own interface table is an interface whose record is gone, and goes as that
# table, its NAT and MSS rules with it (vpd_tunnel_slot_table,
# vpd_tunnel_slot_release); without that rule nothing of its name is ours.
_tunnel_slot_release() {
    local idx="$1" tunnel="$2" pref bpref mark_hex table routed=0
    pref=$((TUN_DIR_PREF_BASE + idx))
    bpref=$(_tunnel_block_pref "$idx")
    mark_hex=$(_tunnel_mark_hex "$idx")
    if table="$(vpd_tunnel_slot_table "$tunnel" "$idx")" && _tunnel_rule_listed "$pref" "$mark_hex" "$table"; then
        routed=1
        if ! ip rule del pref "$pref" fwmark "$mark_hex/$_tunnel_mark_mask_hex" lookup "$table" 2>/dev/null; then
            log -l WARN "Tunnel '$tunnel': the ip rule at pref $pref did not go; it routes a mark nothing sets any more"
        fi
    fi
    vpd_tunnel_slot_release "$tunnel" "$idx" "$routed"
    if [[ $tunnel != main ]] && _tunnel_block_listed "$bpref" "$mark_hex"; then
        if ! ip rule del pref "$bpref" fwmark "$mark_hex/$_tunnel_mark_mask_hex" prohibit 2>/dev/null; then
            log -l WARN "Tunnel '$tunnel': the block rule at pref $bpref did not go; it refuses a mark nothing sets any more"
        fi
    fi
    _tunnel_stale_rules_release "$idx"
    log "Tunnel '$tunnel': released slot $idx"
}

# _tunnel_routes_write - record "<iface> <table>" of every firmware tunnel of TUN_DIR_TABLES the
# platform lists - main left out, and the interface tunnels, which IFTUNNEL_STATE_FILE records - for
# the minute check (vpd_routes_missing): an interface that is UP while its table holds no default is
# a tunnel that came back without its route. A tunnel the platform does not list - an OpenVPN client
# out of VPN Director mode - is left out: its route never goes in, and the check would apply every
# minute for it. Through a file beside it and a rename; no row removes the record. A write that
# fails is a WARN.
_tunnel_routes_write() {
    local idx tunnel iface table lines="" new="$TUN_DIR_ROUTES.new"
    local fw_inv_unavail=0
    _tunnel_fw_inventory_unavailable && fw_inv_unavail=1
    if [[ -f $TUN_DIR_TABLES ]]; then
        while read -r idx tunnel; do
            [[ -n $tunnel && $tunnel != main ]] || continue
            ! iftunnel_is "$tunnel" || continue
            if ! _tunnel_table_allowed "$tunnel"; then
                if vpd_tunnel_unlisted_reason "$tunnel" >/dev/null 2>&1; then
                    continue
                fi
                (( fw_inv_unavail == 1 )) || continue
            fi
            iface=$(vpd_tunnel_iface "$tunnel" 2>/dev/null) || continue
            table=$(vpd_tunnel_table "$tunnel" "$idx" 2>/dev/null) || continue
            lines+="$iface $table"$'\n'
        done < "$TUN_DIR_TABLES"
    fi
    if [[ -z $lines ]]; then
        rm -f "$TUN_DIR_ROUTES"
        return 0
    fi
    if ! { mkdir -p "${TUN_DIR_ROUTES%/*}" && printf '%s' "$lines" > "$new" && mv -f "$new" "$TUN_DIR_ROUTES"; } 2>/dev/null; then
        rm -f "$new" 2>/dev/null || true
        log -l WARN "Tunnel Director: cannot write $TUN_DIR_ROUTES; ensure-routes does not see the firmware tunnels"
    fi
    return 0
}

# _tunnel_tables_write <file>... - make TUN_DIR_TABLES the lines of <file>...,
# each once, in one step: they go into a file beside it, which a rename then
# puts in its place. Written in place, the record was emptied before the new
# lines went in, and an apply killed in that instant - or a full /tmp failing
# the write - left it empty or partial after the hash was already gone: the next
# rebuild handed out slots the live chain still marks with as free ones. Returns
# 1, TUN_DIR_TABLES as it was, when the write fails.
_tunnel_tables_write() {
    local new="$TUN_DIR_TABLES.new"
    mkdir -p "$(dirname "$TUN_DIR_TABLES")" &&
        awk '!seen[$0]++' "$@" > "$new" &&
        mv -f "$new" "$TUN_DIR_TABLES"
}

###################################################################################################
# Public API (defined before --source-only for testability)
###################################################################################################

# -------------------------------------------------------------------------------------------------
# tunnel_status - show tunnel director status
# -------------------------------------------------------------------------------------------------
# Displays TUN_DIR chain rules, ip rules, the guards and configured tunnels, then the interface
# tunnels the last apply recorded: each one's table, route, and NAT and MSS rules (iftunnel_status).
# -------------------------------------------------------------------------------------------------
tunnel_status() {
    _tunnel_init

    printf '%s\n' "=== Tunnel Director Status ==="
    printf '\n'

    # Show chain rules. A swap that stopped half-way leaves TUN_DIR_NEW behind; one that stopped
    # at the rename leaves it carrying the traffic until the next apply, with TUN_DIR gone.
    local shadow="${TUN_DIR_CHAIN}_NEW" shadow_found=0
    fw_chain_exists mangle "$shadow" && shadow_found=1
    printf '%s\n' "--- Chain: $TUN_DIR_CHAIN ---"
    if fw_chain_exists mangle "$TUN_DIR_CHAIN"; then
        iptables -t mangle -S "$TUN_DIR_CHAIN" 2>/dev/null | tail -n +2
    elif [[ $shadow_found -eq 1 ]]; then
        printf '%s\n' "Chain not found"
    else
        printf '%s\n' "Chain not found (not applied)"
    fi
    printf '\n'

    if [[ $shadow_found -eq 1 ]]; then
        printf '%s\n' "--- Chain: $shadow (left by an interrupted swap; the next apply finishes or removes it) ---"
        iptables -t mangle -S "$shadow" 2>/dev/null | tail -n +2
        printf '\n'
    fi

    # Show IP rules: the lookup rules and the block rules, which refuse a mark whose table has no
    # route (the kill switch).
    printf '%s\n' "--- IP Rules (fwmark-based) ---"
    local ip_rules
    ip_rules=$(ip rule show 2>/dev/null | grep -E "fwmark.*(lookup|prohibit)" || true)

    if [[ -z $ip_rules ]]; then
        printf '%s\n' "No fwmark-based ip rules found."
    else
        printf '%s\n' "$ip_rules"
    fi
    printf '\n'

    # Show the guards, which route a client's packets while the firmware has deleted the chain,
    # and the direct rule ahead of them, which sends what the chains mark direct to main: listed,
    # or counted per preference in the full status (GUARD_STATUS_BRIEF=1, guard_status).
    printf '%s\n' "--- Guards (ip rules by source) ---"
    guard_status tunnel
    printf '\n'

    local svc_rules
    svc_rules=$(guard_list_svcroute 2>/dev/null || true)
    if [[ -n $svc_rules ]]; then
        printf '%s\n' "--- Service Routes (vpn-only) ---"
        printf '%s\n' "$svc_rules"
        printf '\n'
    fi

    # Show configured tunnels
    printf '%s\n' "--- Configured Tunnels ---"
    if [[ -z $TUN_DIR_TUNNELS_JSON ]] || [[ $TUN_DIR_TUNNELS_JSON == "{}" ]]; then
        printf '%s\n' "No tunnels configured."
    else
        printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '
            to_entries[] |
            "Tunnel: \(.key)\n  Clients: \(.value.clients // [] | join(", "))\n  Exclude: \(.value.exclude // [] | join(", "))"
        ' 2>/dev/null || printf '%s\n' "Error: Failed to parse tunnels JSON"
    fi
    printf '\n'

    printf '%s\n' "--- Interface tunnels ---"
    iftunnel_status
    printf '\n'

    return 0
}

# -------------------------------------------------------------------------------------------------
# tunnel_get_required_ipsets - return list of ipsets needed for rules
# -------------------------------------------------------------------------------------------------
# Parses TUN_DIR_TUNNELS_JSON and returns exclude country codes.
# -------------------------------------------------------------------------------------------------
tunnel_get_required_ipsets() {
    if [[ -z $TUN_DIR_TUNNELS_JSON ]] || [[ $TUN_DIR_TUNNELS_JSON == "{}" ]]; then
        return 0
    fi

    printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | parse_exclude_sets_from_json
}

# -------------------------------------------------------------------------------------------------
# tunnel_uncarried - print the clients the last tunnel_apply did not carry, one per line
# -------------------------------------------------------------------------------------------------
# TUNNEL_UNCARRIED, for a caller that hands the list on (vpn-director.sh to tproxy_prune). Nothing
# when every client is carried: the guard spares the caller bash before 4.4, which refuses to expand
# an empty array under "set -u".
# -------------------------------------------------------------------------------------------------
tunnel_uncarried() {
    [[ ${#TUNNEL_UNCARRIED[@]} -gt 0 ]] || return 0
    printf '%s\n' "${TUNNEL_UNCARRIED[@]}"
}

# -------------------------------------------------------------------------------------------------
# tunnel_clients - print every client the config puts on a tunnel, one per line
# -------------------------------------------------------------------------------------------------
# The clients of every key of tunnel_director.tunnels but main, less paused_clients (config.sh
# subtracts them), spelled as they are configured: the ones a rebuild would mark for a tunnel. A
# command that does not run tunnel_apply knows none of them to be carried - vpn-director.sh hands
# them to tproxy_prune for "apply xray" and "restart xray" - and tunnel_apply reports them all
# when the swap or a jump did not take over every interface. main is no tunnel: a client of it that
# TUN_DIR does not mark still goes direct, which is what main means (_tunnel_not_carried_on), so
# none of its clients is here. A tunnel whose entry is no object, or whose clients are no array,
# contributes none.
# -------------------------------------------------------------------------------------------------
tunnel_clients() {
    [[ -n ${TUN_DIR_TUNNELS_JSON:-} ]] || return 0
    printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | jq -r '
        if type == "object" then del(.main) | .[] else empty end
        | if type == "object" then .clients else null end
        | if type == "array" then .[] | select(type == "string") else empty end' 2>/dev/null || true
}

# -------------------------------------------------------------------------------------------------
# tunnel_stop - remove chain, ip rules, the guards and tunnel tables
# -------------------------------------------------------------------------------------------------
# Removes TUN_DIR chain, all associated ip rules - the guards among them, and
# the direct rule once neither module needs it - and the tunnel tables this
# module owns. An interface tunnel loses its route and its NAT and MSS rules
# too (vpd_tunnel_slot_release) - one whose record is gone as well, while its
# lookup rule shows it was routed - and the record ensure-routes reads
# (IFTUNNEL_STATE_FILE) goes. Where the firmware owns the tables, the platform
# may only clear a default route Tunnel Director left in a table it no longer
# uses.
# -------------------------------------------------------------------------------------------------
tunnel_stop() {
    _tunnel_init
    guard_held_reset tunnel.slots

    log "Stopping Tunnel Director..."

    local stop_fail=0

    # Remove the PREROUTING jumps, those to a shadow an interrupted swap left included
    if ! purge_fw_rules -q "mangle PREROUTING" "-j ${TUN_DIR_CHAIN}(_NEW)?\$"; then
        log -l ERROR "Failed to remove PREROUTING jumps for $TUN_DIR_CHAIN"
        stop_fail=1
    fi

    # Delete chain if exists
    if fw_chain_exists mangle "$TUN_DIR_CHAIN"; then
        if delete_fw_chain -q mangle "$TUN_DIR_CHAIN"; then
            log "Removed chain: $TUN_DIR_CHAIN"
        else
            log -l ERROR "Failed to remove chain: $TUN_DIR_CHAIN"
            stop_fail=1
        fi
    fi
    if fw_chain_exists mangle "${TUN_DIR_CHAIN}_NEW"; then
        delete_fw_chain -q mangle "${TUN_DIR_CHAIN}_NEW" || true
    fi

    local pref_base="${TUN_DIR_PREF_BASE:-16384}"
    local max_rules="${_tunnel_mark_field_max:-255}"
    local i idx tunnel table routed routed_slots=" "

    # The slots whose lookup rule is in place, read before the rules go: for a
    # slot the layer names no table for, that rule into the slot's own interface
    # table is the sign of an interface whose record is gone, and the only one
    # that lets the release below take NAT and MSS rules by its name.
    if [[ -f $TUN_DIR_TABLES ]]; then
        while read -r idx tunnel; do
            [[ -n $tunnel ]] || continue
            if table="$(vpd_tunnel_slot_table "$tunnel" "$idx")" &&
                _tunnel_rule_listed "$((pref_base + idx))" "$(_tunnel_mark_hex "$idx")" "$table"; then
                routed_slots+="$idx "
            fi
        done < "$TUN_DIR_TABLES"
    fi

    # Remove the ip rules in our pref range: the lookup rules, then the block
    # rules right after them (_tunnel_block_pref). The loop stops short of main's
    # rule at 32766: tunnel_apply refuses a layout whose block rules would reach
    # it, but this runs with whatever pref_base the config holds - from "stop",
    # and from tunnel_apply's no-tunnels branch, ahead of that check - and
    # "ip rule del pref N" deletes a rule at N, whoever owns it. At 32766 and
    # 32767 those are main's and the default's: the router's routing would go
    # with them. Nor does it touch pref 0, where "ip rule del pref 0" takes the local rule - every
    # packet to the router - or the fuse's anchor at 1: guard_layout_check refuses such a base, but
    # only an apply runs it.
    for ((i = 0; i < 2 * max_rules; i++)); do
        (( pref_base + i < 32766 )) || break
        (( pref_base + i > GUARD_ANCHOR_PREF )) || continue
        ip rule del pref $((pref_base + i)) 2>/dev/null || true
    done

    # Remove forced VPN-only service routes and their records before releasing
    # slot tables (Option A: forced routing stops while VPD_VPN_ONLY filter and
    # Layer 2 prohibit proto 199 remain active). When clearing fails, keep slot
    # bindings whose tables are still referenced by live svcroute rules and fail.
    local svcroute_clear_ok=1
    if ! guard_clear_svcroute; then
        svcroute_clear_ok=0
    fi

    # The guards, and with them the direct rule once neither module needs it:
    # guard_direct_release leaves it while XRAY_TPROXY is in mangle or Xray's
    # guards are in place. Those a former pref_base left go too, at the
    # preferences guard.sh recorded. guard.sh touches nothing from main's rule
    # at 32766 on, for the same reason as the loop above.
    guard_clear tunnel
    guard_direct_release

    local keep_tables=" " keep_all_slots=0
    if (( svcroute_clear_ok == 0 )); then
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        local _rsvc _rtun rtbl rlabel rline rpref live_rules norm_rules
        local rec_prefs=""
        if [[ -f $gdir/svcroute.tables && ! -L $gdir/svcroute.tables && -O $gdir/svcroute.tables ]]; then
            while read -r _rsvc _rtun rtbl _; do
                [[ -n $rtbl && $rtbl != "-" ]] || continue
                keep_tables+="$rtbl "
                rlabel="$(rt_table_label "$rtbl" 2>/dev/null || printf '%s' "$rtbl")"
                [[ $keep_tables == *" $rlabel "* ]] || keep_tables+="$rlabel "
            done < "$gdir/svcroute.tables"
        fi
        if [[ -f $gdir/svcroute.lines && ! -L $gdir/svcroute.lines && -O $gdir/svcroute.lines ]]; then
            while IFS= read -r rline; do
                if [[ $rline == *" lookup "* ]]; then
                    rtbl="${rline##* lookup }"
                    rtbl="${rtbl%% *}"
                    [[ -n $rtbl ]] || continue
                    [[ $keep_tables == *" $rtbl "* ]] || keep_tables+="$rtbl "
                fi
            done < "$gdir/svcroute.lines"
        fi
        rec_prefs="$(_guard_record svcroute 2>/dev/null || true)"
        if live_rules="$(ip rule show 2>/dev/null)"; then
            norm_rules="$(_guard_listing_norm "$live_rules")"
            for rpref in $rec_prefs; do
                while IFS= read -r rline; do
                    [[ $rline == "${rpref}: "* ]] || continue
                    _guard_is svcroute "${rline#*: }" || continue
                    if [[ $rline == *" lookup "* ]]; then
                        rtbl="${rline##* lookup }"
                        rtbl="${rtbl%% *}"
                        [[ -n $rtbl ]] || continue
                        [[ $keep_tables == *" $rtbl "* ]] || keep_tables+="$rtbl "
                    fi
                done <<< "$norm_rules"
            done
        else
            # Cannot inspect live ip rules -> conservatively keep all slot table bindings.
            keep_all_slots=1
        fi
        if [[ $keep_tables == " " ]]; then
            keep_all_slots=1
        fi
    fi

    # Release the tunnel tables this module owns; the platform may also clear
    # a default route that Tunnel Director left in a table it no longer uses.
    # A slot the layer names no table for goes as the slot's own interface
    # table where its lookup rule was there: an interface whose record is gone.
    # The rules a former pref_base left of a slot go with it: the loop above
    # covers the current range only. Slots still referenced by uncleaned
    # svcroute rules stay bound in TUN_DIR_TABLES so a retry can release them.
    local keep_slots_lines="" tlabel=""
    if [[ -f $TUN_DIR_TABLES ]]; then
        while read -r idx tunnel; do
            [[ -n $tunnel ]] || continue
            if (( svcroute_clear_ok == 0 )); then
                table="$(vpd_tunnel_slot_table "$tunnel" "$idx" 2>/dev/null || true)"
                tlabel=""
                [[ -n $table ]] && tlabel="$(rt_table_label "$table" 2>/dev/null || printf '%s' "$table")"
                if (( keep_all_slots == 1 )) ||
                   [[ -n $table && $keep_tables == *" $table "* ]] ||
                   [[ -n $tlabel && $keep_tables == *" $tlabel "* ]]; then
                    keep_slots_lines+="$idx $tunnel"$'\n'
                    continue
                fi
            fi
            routed=0
            [[ $routed_slots != *" $idx "* ]] || routed=1
            vpd_tunnel_slot_release "$tunnel" "$idx" "$routed"
            _tunnel_stale_rules_release "$idx"
        done < "$TUN_DIR_TABLES"
        if [[ -n $keep_slots_lines ]]; then
            if ! { mkdir -p "$(dirname "$TUN_DIR_TABLES")" &&
                printf '%s' "$keep_slots_lines" > "$TUN_DIR_TABLES.new" &&
                mv -f "$TUN_DIR_TABLES.new" "$TUN_DIR_TABLES"; } 2>/dev/null; then
                rm -f "$TUN_DIR_TABLES.new" 2>/dev/null || true
                log -l ERROR "Tunnel Director stop incomplete: failed to update $TUN_DIR_TABLES"
                stop_fail=1
            fi
        else
            rm -f "$TUN_DIR_TABLES"
        fi
    fi

    # Clear hash/ready/routes files; keep TUN_DIR_HASH when chain teardown failed so retry sees
    # incomplete state, and preserve IFTUNNEL_STATE_FILE only for retained slots.
    if (( stop_fail == 0 )); then
        rm -f "$TUN_DIR_HASH"
    fi
    rm -f "$TUN_DIR_RESTORED" "$TUN_DIR_FAILOVER_READY" "$TUN_DIR_ROUTES"
    if [[ -n $keep_slots_lines && -f $TUN_DIR_TABLES ]]; then
        iftunnel_state_write "$TUN_DIR_TABLES" || true
    else
        rm -f "$IFTUNNEL_STATE_FILE"
    fi

    if (( svcroute_clear_ok == 0 )); then
        TUNNEL_SVCROUTE_OK=0
        log -l ERROR "Tunnel Director stop incomplete: failed to clear VPN-only svcroute ip rules; keeping referenced slot table bindings"
        return 1
    fi

    if (( stop_fail != 0 )); then
        log -l ERROR "Tunnel Director stop incomplete: firewall teardown failed"
        return 1
    fi

    log "Tunnel Director stopped"
    return 0
}

# -------------------------------------------------------------------------------------------------
# tunnel_apply_svcroute_only - sync forced VPN-only service routes and route-only slots without
# rebuilding or touching the live TUN_DIR client chain, client guards or fuse records. TUN_DIR_HASH
# goes when the slots change (the release of the last one: only with no TUN_DIR chain in mangle):
# it covers the configuration, not the slots, and the next full apply rebuilds over them
# -------------------------------------------------------------------------------------------------
# Called by `vpn-director.sh apply vpn-only` (and offline `ensure-routes` svcroute recovery) so
# changing or repairing a VPN-only service policy never rebuilds the regular client TUN_DIR chain
# (e.g. when a regular tunnel has a saved country exclude whose ipset is not yet downloaded).
# Preserves every live client-carrying slot already in TUN_DIR_TABLES, allocates/ensures routes for
# forced VPN-only target slots, runs make-before-break _tunnel_svcroute_sync, and releases only
# dropped clientless route-only slots. Retries once if a forced target was slot-starved solely by
# an outgoing route-only slot that Step 3 just freed.
# -------------------------------------------------------------------------------------------------
tunnel_apply_svcroute_only() {
    TUNNEL_SVCROUTE_OK=1
    _tunnel_init

    local forced_tunnels_raw="" forced_entries_raw="" forced_resolve_err=0
    if declare -F vpnonly_forced_entries >/dev/null 2>&1; then
        if forced_entries_raw="$(vpnonly_forced_entries 2>/dev/null)"; then
            if declare -F vpnonly_route_tunnels >/dev/null 2>&1; then
                forced_tunnels_raw="$(vpnonly_route_tunnels 2>/dev/null || true)"
            fi
        else
            forced_resolve_err=1
            log -l WARN "Tunnel Director: failed to resolve forced VPN-only routes; preserving live svcroute rules and slots"
        fi
    fi

    # Validate pref/mark layout before installing any svcroute ip rules.
    guard_layout_check || return 1

    local prev_tmp slots_tmp
    prev_tmp="$(tmp_file)"
    slots_tmp="$(tmp_file)"
    if [[ -f $TUN_DIR_TABLES ]]; then
        cp -f "$TUN_DIR_TABLES" "$prev_tmp"
    else
        : > "$prev_tmp"
    fi

    # Every MARK rule of mangle counts, whatever chain holds it: PREROUTING may still jump to the
    # _NEW of an interrupted swap, or to a chain the last apply named before
    # advanced.tunnel_director.chain changed, and the clients it marks reach their slot's rules
    # until a full apply rebuilds. A listing that fails keeps every slot.
    local tun_dir_out="" live_chains_unreadable=0
    if ! tun_dir_out="$(iptables -t mangle -S 2>/dev/null)"; then
        tun_dir_out=""
        live_chains_unreadable=1
        log -l WARN "Tunnel Director: cannot list mangle; preserving all existing slots"
    fi

    local used=" $(awk '{ printf "%s ", $1 }' "$prev_tmp" 2>/dev/null) "
    local seen_tunnels=" " forced_set=" "
    if [[ -n $forced_tunnels_raw ]]; then
        forced_set=" ${forced_tunnels_raw//$'\n'/ } "
    fi

    # Pass 1: preserve every live client-carrying slot from TUN_DIR_TABLES on its current index
    # (never dropping a slot marked by live TUN_DIR / TUN_DIR_NEW chains or carrying configured
    # clients, and preserving every previous slot when mangle rules cannot be read).
    local idx tunnel mark_hex
    : > "$slots_tmp"
    while read -r idx tunnel; do
        [[ -n $tunnel && $idx =~ ^[0-9]+$ ]] || continue
        mark_hex="$(_tunnel_mark_hex "$idx")"
        if [[ $live_chains_unreadable -eq 1 ]] ||
           { [[ -n $tun_dir_out ]] && [[ $tun_dir_out == *"--set-xmark ${mark_hex}/"* || $tun_dir_out == *"--set-xmark ${mark_hex} "* || $tun_dir_out == *"--set-xmark ${mark_hex}"$'\n'* ]]; } ||
           [[ -n $(_tunnel_clients_of "$tunnel") ]]; then
            seen_tunnels+="$tunnel "
            printf '%s %s\n' "$idx" "$tunnel" >> "$slots_tmp"
        fi
    done < "$prev_tmp"

    # Pass 2: allocate route-only slots for forced VPN-only target tunnels not already kept above.
    local forced_slot_starved=0 reason=""
    if [[ -n $forced_tunnels_raw ]]; then
        while IFS= read -r tunnel; do
            [[ -n $tunnel ]] || continue
            [[ $seen_tunnels != *" $tunnel "* ]] || continue
            seen_tunnels+="$tunnel "
            if ! _tunnel_table_allowed "$tunnel"; then
                reason="$(vpd_tunnel_unlisted_reason "$tunnel")" || reason=""
                if [[ -n $reason ]]; then
                    log -l WARN "Tunnel '$tunnel' is not on the platform's list: $reason; forced VPN-only routes targeting it are refused"
                else
                    log -l WARN "Tunnel '$tunnel' is not a tunnel this platform knows; forced VPN-only routes targeting it are refused"
                fi
            fi
            idx=$(_tunnel_slot_idx "$tunnel" "$prev_tmp")
            [[ $idx =~ ^[0-9]+$ ]] || idx=""
            if [[ -z $idx ]]; then
                idx=0
                while [[ $used == *" $idx "* ]]; do
                    idx=$((idx + 1))
                done
            fi
            if [[ $((idx + 1)) -gt $_tunnel_mark_field_max ]]; then
                log -l WARN "Too many tunnels (max $_tunnel_mark_field_max); skipping '$tunnel'"
                forced_slot_starved=1
                continue
            fi
            used+="$idx "
            printf '%s %s\n' "$idx" "$tunnel" >> "$slots_tmp"
        done <<< "$forced_tunnels_raw"
    fi

    # Pass 3: on vpnonly resolver failure, preserve prior route-only slots referenced by svcroute.
    if [[ $forced_resolve_err -eq 1 && -s $prev_tmp ]]; then
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        local st_file="$gdir/svcroute.tables"
        local preserve_tuns=" " _r_svc r_tun _r_rest prev_idx prev_tun
        if [[ -f $st_file && ! -L $st_file && -O $st_file && -s $st_file ]]; then
            while read -r _r_svc r_tun _r_rest; do
                [[ -n $r_tun && $r_tun != "-" && $r_tun != "?" ]] || continue
                preserve_tuns+="$r_tun "
            done < "$st_file"
        fi
        while read -r prev_idx prev_tun; do
            [[ -n $prev_tun && $prev_idx =~ ^[0-9]+$ ]] || continue
            [[ $seen_tunnels != *" $prev_tun "* ]] || continue
            if [[ $preserve_tuns == *" $prev_tun "* ]] ||
               { [[ $preserve_tuns == " " ]] && [[ -f $gdir/svcroute || -f $gdir/svcroute.lines ]]; }; then
                seen_tunnels+="$prev_tun "
                used+="$prev_idx "
                printf '%s %s\n' "$prev_idx" "$prev_tun" >> "$slots_tmp"
            fi
        done < "$prev_tmp"
    fi

    # Record union of old + new slots before mutating tables so a crash still tracks every slot.
    if [[ -s $prev_tmp || -s $slots_tmp ]]; then
        _tunnel_tables_write "$prev_tmp" "$slots_tmp" || {
            log -l ERROR "Tunnel Director: cannot write $TUN_DIR_TABLES"
            TUNNEL_SVCROUTE_OK=0
            return 1
        }
    fi

    # Step 1 (forced slots only): ensure routing table and default route for forced target slots.
    while read -r idx tunnel; do
        [[ -n $tunnel ]] || continue
        [[ $forced_set == *" $tunnel "* ]] || continue
        if ! _tunnel_table_allowed "$tunnel" && _tunnel_routeless "$tunnel" "$idx"; then
            _tunnel_unroute "$idx" "$tunnel"
        elif grep -qxF "$idx $tunnel" "$prev_tmp"; then
            if ! vpd_tunnel_route_ensure "$tunnel" "$idx" "$(_tunnel_gateway "$tunnel")"; then
                _tunnel_route_warn "$tunnel"
            fi
        else
            vpd_tunnel_table_release "$tunnel" "$idx" || true
            if ! vpd_tunnel_route_ensure "$tunnel" "$idx" "$(_tunnel_gateway "$tunnel")"; then
                _tunnel_route_warn "$tunnel"
            fi
        fi
    done < "$slots_tmp"

    # Step 1.5: make-before-break svcroute sync.
    local svcroute_rules_synced=1
    if ! _tunnel_svcroute_sync "$slots_tmp"; then
        TUNNEL_SVCROUTE_OK=0
    fi

    # Step 3: release only dropped clientless route-only slots once svcroute switched cleanly
    # and live mangle chains were successfully inspected.
    local released_any=0
    if [[ $svcroute_rules_synced -eq 1 ]]; then
        if [[ $live_chains_unreadable -eq 0 ]]; then
            local old_idx old_tunnel
            while read -r old_idx old_tunnel; do
                [[ -n $old_tunnel ]] || continue
                grep -qxF "$old_idx $old_tunnel" "$slots_tmp" && continue
                _tunnel_slot_release "$old_idx" "$old_tunnel"
                released_any=1
            done < "$prev_tmp"
        fi
        if [[ -s $slots_tmp ]]; then
            _tunnel_tables_write "$slots_tmp" || {
                log -l ERROR "Tunnel Director: cannot write $TUN_DIR_TABLES"
                TUNNEL_SVCROUTE_OK=0
                return 1
            }
            iftunnel_state_write "$TUN_DIR_TABLES" ||
                log -l WARN "Tunnel Director: cannot write $IFTUNNEL_STATE_FILE; ensure-routes does not see the interface tunnels"
            _tunnel_routes_write
        else
            rm -f "$TUN_DIR_TABLES" "$IFTUNNEL_STATE_FILE" "$TUN_DIR_ROUTES"
            # The hash an earlier full apply recorded named the slots just released: with no chain
            # in mangle it would only make the next full apply with no tunnels run tunnel_stop.
            if ! fw_chain_exists mangle "$TUN_DIR_CHAIN" && ! fw_chain_exists mangle "${TUN_DIR_CHAIN}_NEW"; then
                rm -f "$TUN_DIR_HASH"
            fi
        fi
    fi

    # The hash covers the configuration, not these slots: a full apply whose configuration is the
    # hashed one again - the forced tunnel switched here, then back by hand - would take the
    # up-to-date path over them, where the service's tunnel has no slot and its routes are prohibit
    # alone. Slots that changed drop it, so that apply rebuilds them.
    if [[ -s $TUN_DIR_TABLES ]] &&
       [[ "$(LC_ALL=C sort "$prev_tmp")" != "$(LC_ALL=C sort "$TUN_DIR_TABLES")" ]]; then
        rm -f "$TUN_DIR_HASH"
    fi

    if (( forced_slot_starved == 1 && released_any == 1 && ${_TUNNEL_SLOT_RETRY:-0} == 0 )); then
        log "Tunnel Director: retrying forced VPN-only slot allocation after releasing old slot(s)"
        _TUNNEL_SLOT_RETRY=1 tunnel_apply_svcroute_only
        return $?
    fi
    if (( forced_slot_starved == 1 )); then
        TUNNEL_SVCROUTE_OK=0
    fi

    if [[ $TUNNEL_SVCROUTE_OK -eq 1 ]]; then
        log "Forced VPN-only service routes synced"
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# tunnel_apply - apply rules from config (idempotent)
# -------------------------------------------------------------------------------------------------
# Applies TUN_DIR_TUNNELS_JSON configuration. Single chain, exclusion-based routing.
#
# A rebuild happens in place, make before break. The routes and ip rules of the new layout go in
# first, the chain is built beside the live one and swapped in (swap_fw_chain), its guards replace
# the old ones (guard_sync), and only then do the slots the new layout dropped lose their rules
# and tables. A tunnel keeps its slot - its mark, preference and table - for as long as it has
# clients (_tunnel_collect_applied), so a swap changes the chain alone. The rebuild used to start
# with tunnel_stop: every Tunnel Director client left through the WAN until the last rule was
# back, on every change of any client. TUN_DIR_FORCE_REBUILD=1 rebuilds even when the state reads
# up to date ("restart").
#
# A failure that ends the apply - rc 1 before any rule is touched (a tunnels value that is no
# object, a tunnel name that is empty or holds whitespace or a control character, a pref_base and
# mark field whose block rules would reach main's rule at 32766, a direct mark or guard
# preferences guard_layout_check refuses, no LAN interface, no PREROUTING position), or errexit -
# ends vpn-director.sh before its prune. A refused
# rule, a swap that did not take over every interface, a tunnel the platform does not list cost
# their clients and return 0, and TUNNEL_UNCARRIED names those clients: the ones the live TUN_DIR
# may not mark or route when this returns. On a rebuild, the clients of a tunnel the platform does
# not list - it keeps a slot, and its clients are reported even when its route went in - and of one
# the mark field has no room for, of a slot whose route or ip rule is not in place, every client
# _tunnel_emit_client did not carry, and every client when the swap did not take over every
# interface; on the up-to-date path, the clients of a slot whose route or rule did not go back in,
# every client when a jump did not, and the clients outside RFC1918, which no path marks. The
# failover clients count as clients of their tunnel. A client of main is never reported: main is
# no tunnel, and a client of it that TUN_DIR does not mark still goes direct
# (_tunnel_not_carried_on). A full apply keeps those of them Xray still has in XRAY_CLIENTS
# (tproxy_prune). A guard that did not go in returns 0 as well and is not reported: while the
# chain is in place, its client is carried.
# -------------------------------------------------------------------------------------------------
tunnel_apply() {
    # Before anything else: a run never hands on what an earlier one reported, nor holds the rules
    # an earlier one put in (guard_held).
    TUNNEL_UNCARRIED=()
    TUNNEL_SVCROUTE_OK=1
    guard_held_reset tunnel.slots
    _tunnel_init

    local changes=0
    local warnings=0
    local skipped_unknown=0
    local incomplete=0
    local forced_slot_starved=0

    # Resolve forced VPN-only routes once via lib/vpnonly.sh (guarded for isolated unit tests).
    # On resolver failure (rc 1), preserve existing svcroute rules and route-only slots untouched.
    local forced_tunnels_raw="" forced_entries_raw="" forced_resolve_err=0 _tunnel_forced_loaded=1
    if declare -F vpnonly_route_tunnels >/dev/null 2>&1; then
        if ! forced_tunnels_raw="$(vpnonly_route_tunnels)"; then
            forced_resolve_err=1
            forced_tunnels_raw=""
        fi
    fi
    if declare -F vpnonly_forced_entries >/dev/null 2>&1; then
        if ! forced_entries_raw="$(vpnonly_forced_entries)"; then
            forced_resolve_err=1
            forced_entries_raw=""
        fi
    fi
    if (( forced_resolve_err == 1 )); then
        log -l ERROR "Tunnel Director: failed to resolve VPN-only forced routes; preserving existing service routes and slots"
        forced_tunnels_raw=""
        forced_entries_raw=""
        # shellcheck disable=SC2034
        TUNNEL_SVCROUTE_OK=0
        warnings=1
        incomplete=1
    fi

    local tunnels_json
    tunnels_json="$(_tunnel_json)"
    local tunnels_empty=0
    if [[ -z ${TUN_DIR_TUNNELS_JSON:-} || ${TUN_DIR_TUNNELS_JSON:-} == "{}" ]]; then
        tunnels_empty=1
    fi

    # Check if both regular tunnels and forced VPN-only routes are absent. A leftover
    # chain/jump/ip rule would still force previously matched clients or services into
    # a tunnel, so tear down.
    if [[ $tunnels_empty -eq 1 && $forced_resolve_err -eq 0 && -z $forced_tunnels_raw && -z $forced_entries_raw ]]; then
        log "No tunnels configured"
        # Only when there is something to tear down: a state file, or a chain
        # that outlived its state files in /tmp. Every Xray-only install (the
        # template's default) takes this branch on every hook and cron run,
        # and an unconditional tunnel_stop is 510 `ip rule del` spawns, a
        # PREROUTING purge and two syslog lines each time.
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        if [[ -f $TUN_DIR_HASH || -f $TUN_DIR_TABLES ||
              -e $gdir/svcroute || -e $gdir/svcroute.lines || -e $gdir/svcroute.tables ]] ||
            fw_chain_exists mangle "$TUN_DIR_CHAIN"; then
            if ! tunnel_stop; then
                TUNNEL_SVCROUTE_OK=0
                return 1
            fi
        fi
        return 0
    fi

    # Validate JSON before modifying firewall state
    if ! printf '%s\n' "$tunnels_json" | jq -e 'type == "object"' >/dev/null 2>&1; then
        log -l ERROR "Invalid tunnels JSON configuration"
        return 1
    fi

    # The slot record and TUN_DIR_TABLES are whitespace-separated fields: a tunnel name that is
    # empty or holds whitespace or a control character comes back from them as another name or as
    # none, and its clients would get no MARK - they would leave through the WAN instead of being
    # refused. Each such key is listed JSON-encoded, so the whitespace shows; no jq regex builtins.
    local bad_names
    bad_names=$(printf '%s\n' "$tunnels_json" |
        jq -r '[keys_unsorted[] | select(length == 0 or (explode | any(. <= 32 or . == 127)))] | map(@json) | join(", ")')
    if [[ -n $bad_names ]]; then
        log -l ERROR "Tunnel Director: a tunnel name must not be empty or hold whitespace or a control character: $bad_names; rules not applied"
        return 1
    fi

    # The block rules take the preferences right after the lookup range. They
    # have to stay ahead of main's rule at 32766, or a mark with no route in its
    # table would reach main after all.
    if (( TUN_DIR_PREF_BASE + 2 * _tunnel_mark_field_max > 32766 )); then
        log -l ERROR "Tunnel Director: the block rules would reach main's rule (32766) with pref_base $TUN_DIR_PREF_BASE and $_tunnel_mark_field_max slots; rules not applied"
        return 1
    fi

    # The direct mark the exclusions set is a bit of its own: in the mark field
    # or in Xray's mask it would read as a tunnel's mark or as Xray's. The direct
    # rule and the guards follow the block range, and stay ahead of main's rule
    # as well. guard_layout_check logs the ERROR.
    guard_layout_check || return 1
    local direct_mark
    direct_mark=$(guard_direct_mark_hex)

    # Compute config hash for change detection. Failover snapshot clients are
    # extra MARK rules, not a key reorder, so they belong in the hash, and so do
    # the interfaces of tunnel_director.interfaces: as written, and the names
    # the check keeps of them. The platform's answers, the LAN and the WAN can
    # change those under the same list, and a name no longer kept has to reach
    # the rebuild, which releases what it left - the up-to-date path releases no
    # slot. Forced VPN-only routes belong in the hash as well so changing, adding,
    # or removing any forced route triggers a clean in-place rebuild.
    #
    # The direct mark and the format of the rules end it. Every exclusion's rule
    # sets the mark, and guard_direct_ensure takes the direct rule of a former
    # one away: a new direct_mark rebuilds the chain in that same apply. A new
    # _tunnel_format makes the first apply after an upgrade a rebuild, where the
    # up-to-date path, which looks for the MARK rules alone, would leave the
    # rules of the old format in place.
    local new_hash old_hash empty_hash hash_input="$tunnels_json"
    if [[ -n ${TUN_DIR_INTERFACES:-} ]]; then
        hash_input+=$'\n'"interfaces: $TUN_DIR_INTERFACES"$'\n'"kept: $(iftunnel_list | tr '\n' ' ')"
    fi
    if [[ -n ${XRAY_FAILOVER_TUNNEL:-} ]]; then
        hash_input+=$'\n'"$XRAY_FAILOVER_TUNNEL"$'\n'"${XRAY_FAILOVER_CLIENTS:-}"
    fi
    if [[ -n $forced_entries_raw ]]; then
        hash_input+=$'\n'"vpn_only_routes:"$'\n'"$forced_entries_raw"
    fi
    hash_input+=$'\n'"direct_mark: $direct_mark"$'\n'"format: $_tunnel_format"
    new_hash=$(printf '%s' "$hash_input" | compute_hash)
    empty_hash=$(printf '' | compute_hash)
    old_hash=$(cat "$TUN_DIR_HASH" 2>/dev/null || printf '%s' "$empty_hash")

    local has_client_tunnels=0
    _tunnel_config_has_clients && has_client_tunnels=1

    # Check if rebuild needed. A firmware hook that put the chain back from the
    # snapshot (fwsnap-restore.sh) removed the hash and left the restored marker:
    # the snapshot is the last apply's and may be older than the configuration,
    # and the up-to-date path looks for the MARK rules alone. The marker holds
    # where the hash alone does not - an apply rebuilding while the restore ran
    # can record its hash after it: it stays until a rebuild that starts later
    # takes it away, and no rebuild records the hash while it is there (4. below).
    local rebuild=0 restored=0
    [[ ! -e $TUN_DIR_RESTORED ]] || restored=1
    if [[ ${TUN_DIR_FORCE_REBUILD:-0} == 1 ]]; then
        rebuild=1
    elif [[ $restored -eq 1 ]]; then
        rebuild=1
    elif [[ $new_hash != "$old_hash" ]]; then
        rebuild=1
    elif [[ $forced_resolve_err -eq 1 ]]; then
        rebuild=1
    elif [[ $has_client_tunnels -eq 1 ]] && ! fw_chain_exists mangle "$TUN_DIR_CHAIN"; then
        rebuild=1
    elif [[ $has_client_tunnels -eq 0 ]] && fw_chain_exists mangle "$TUN_DIR_CHAIN"; then
        rebuild=1
    elif [[ ! -f $TUN_DIR_TABLES ]]; then
        rebuild=1
    elif [[ $has_client_tunnels -eq 1 ]] && ! _tunnel_marks_present; then
        rebuild=1
    elif [[ -n $forced_entries_raw ]] && ! _tunnel_svcroute_present; then
        rebuild=1
    fi

    if [[ $rebuild -eq 0 ]]; then
        local route_rc=0 jumps_rc=0 direct_rc=0 guards_rc=0
        if [[ $has_client_tunnels -eq 1 ]]; then
            # The direct rule first: the chain marks every excluded destination
            # direct, and the rule sends that to main ahead of the guards. One that
            # is gone is put back, one in place is left alone; one that does not go
            # in (guard_direct_ensure logs the ERROR) keeps the failover not ready.
            guard_direct_ensure || direct_rc=1
        fi
        # Always re-install the recorded routes. Gating that on the failover
        # row being in TUN_DIR_TABLES skipped Keenetic route repair for every
        # other tunnel after an interface flap.
        _tunnel_ensure_routes || route_rc=$?
        # Keep forced VPN-only service routes synced on the up-to-date path too.
        _tunnel_svcroute_sync "$TUN_DIR_TABLES" || rm -f "$TUN_DIR_HASH"
        if [[ $has_client_tunnels -eq 1 ]]; then
            # The guards, after the routes they lead to: one that is gone goes back
            # in, the ones in place are left alone (guard_sync). One that does not
            # go in keeps the failover not ready.
            _tunnel_guards_sync "$TUN_DIR_TABLES" || guards_rc=1
            if ! _tunnel_jumps_ensure; then
                log -l ERROR "Tunnel Director: a PREROUTING jump to $TUN_DIR_CHAIN is missing and did not go back in"
                jumps_rc=1
                # An interface without its jump runs no Tunnel Director at all.
                _tunnel_not_carried "$(tunnel_clients)"
            fi
            _tunnel_not_carried_non_rfc1918
            if _tunnel_failover_needed; then
                if [[ -z $(_tunnel_slot_idx "$XRAY_FAILOVER_TUNNEL" "$TUN_DIR_TABLES") ]] \
                    || [[ $route_rc -ne 0 ]] \
                    || [[ $jumps_rc -ne 0 ]] \
                    || [[ $direct_rc -ne 0 ]] \
                    || [[ $guards_rc -ne 0 ]] \
                    || ! _tunnel_failover_carried \
                    || ! _tunnel_failover_rule_present; then
                    rm -f "$TUN_DIR_FAILOVER_READY"
                    log -l WARN "Failover tunnel '${XRAY_FAILOVER_TUNNEL}' is not carrying traffic; Xray membership stays"
                else
                    printf '%s\n' "$XRAY_FAILOVER_TUNNEL" > "$TUN_DIR_FAILOVER_READY"
                fi
            else
                rm -f "$TUN_DIR_FAILOVER_READY"
            fi
        else
            rm -f "$TUN_DIR_FAILOVER_READY"
        fi
        iftunnel_state_write "$TUN_DIR_TABLES" ||
            log -l WARN "Tunnel Director: cannot write $IFTUNNEL_STATE_FILE; ensure-routes does not see the interface tunnels"
        _tunnel_routes_write
        log "Rules are applied and up-to-date"
        return 0
    fi

    # Written back only by a rebuild that completes, and removed first, so that
    # no exit short of that leaves either behind: not a rebuild refused just
    # below, not one that dies part-way. Without the hash the next apply is a
    # rebuild as well, and it finishes the swap a dead one left and releases the
    # slots it left on record. The failover marker goes with the hash, as it
    # went with the tunnel_stop a rebuild used to start with: the watch trusts
    # the marker over the apply's exit status, so a rebuild that is refused or
    # dies part-way must not leave a stale "ready" behind. The restored marker
    # goes too: the chain this rebuild swaps in replaces what a restore brought
    # back. A restore that lands while it runs leaves a new one.
    rm -f "$TUN_DIR_HASH" "$TUN_DIR_FAILOVER_READY" "$TUN_DIR_RESTORED"

    # The PREROUTING jumps below are what make the chain matter, so ask for the
    # LAN interfaces before touching any firewall state (when client tunnels exist).
    # A platform that cannot name them would otherwise leave a fully populated chain
    # with nothing jumping to it - every client routed direct instead of through its
    # tunnel - and tunnel_apply would still return 0. Asking first leaves the rules
    # that are already installed alone.
    local lan_ifaces=""
    if [[ $has_client_tunnels -eq 1 ]]; then
        lan_ifaces="$(platform_lan_ifaces)" || lan_ifaces=""
        if [[ -z $lan_ifaces ]]; then
            log -l ERROR "Cannot determine the LAN interfaces; Tunnel Director rules not applied"
            return 1
        fi

        # Where the jumps go is asked first for the same reason: an rc 1 here used to
        # trip errexit mid-rebuild and end the whole CLI run without a log line.
        # swap_fw_chain asks again for the insert, on the listing as it is then.
        if ! _tunnel_prerouting_pos >/dev/null; then
            log -l ERROR "Cannot determine the PREROUTING insert position; Tunnel Director rules not applied"
            return 1
        fi
    fi

    if [[ ${TUN_DIR_FORCE_REBUILD:-0} == 1 ]]; then
        log "Rebuilding Tunnel Director in place..."
    elif [[ $restored -eq 1 ]]; then
        # The restore took the hash away as well: no change of the configuration.
        log "The rules were restored from the snapshot; rebuilding in place..."
    elif [[ $new_hash != "$old_hash" ]]; then
        log "Configuration changed; rebuilding in place..."
    else
        # A rebuild also fires with the hash unchanged - a missing chain, a
        # missing TUN_DIR_TABLES, a MARK rule gone, or drifted svcroute rules -
        # and that is no change.
        log "Applied rules are incomplete; rebuilding..."
    fi
    changes=1

    # A platform whose firmware accelerates established forwarded flows past
    # mangle names the target that opts a flow out of it (KeeneticOS: PPE);
    # one that needs none prints nothing and returns 1. Asked once rather than
    # per client: one answer keeps every client's block consistent, and the
    # platform is not made to answer the same question N times.
    local offload_target=""
    if [[ $has_client_tunnels -eq 1 ]]; then
        offload_target="$(platform_tunnel_offload_target)" || offload_target=""
    fi

    local fo_applied=0 fo_route_ok=1 fo_rule_ok=1 fo_carried=1
    local prev_tmp slots_tmp
    prev_tmp="$(tmp_file)"
    slots_tmp="$(tmp_file)"
    if [[ -f $TUN_DIR_TABLES ]]; then
        cp -f "$TUN_DIR_TABLES" "$prev_tmp"
    else
        : > "$prev_tmp"
    fi
    _tunnel_collect_applied "$prev_tmp" > "$slots_tmp"
    has_client_tunnels=0
    _tunnel_slots_have_clients "$slots_tmp" && has_client_tunnels=1

    # The direct rule ahead of everything the rebuild puts in: from the swap on,
    # the chain marks every excluded destination direct, and the rule sends that
    # to main ahead of the guards. One that does not go in (guard_direct_ensure
    # logs the ERROR) leaves the rebuild unrecorded, so the next apply tries
    # again, and the failover not ready.
    local direct_ok=1
    if [[ $has_client_tunnels -eq 1 ]]; then
        if ! guard_direct_ensure; then
            warnings=1
            incomplete=1
            direct_ok=0
        fi
    fi

    # 1. Routing, before any packet carries a new mark. TUN_DIR_TABLES holds
    # both layouts until the release below: an apply that dies in between
    # leaves every slot in use on record, and the next one releases the extras.
    _tunnel_tables_write "$prev_tmp" "$slots_tmp" || {
        log -l ERROR "Tunnel Director: cannot write $TUN_DIR_TABLES; the next apply rebuilds"
        return 1
    }

    local tunnel_idx tunnel table pref mark_hex route_ok rule_ok
    while read -r tunnel_idx tunnel; do
        [[ -n $tunnel ]] || continue
        route_ok=1
        rule_ok=1
        # The block rule first: from here on a mark whose table holds no route
        # is refused, never sent to main (the kill switch, tunnel-director.md).
        # One that did not go in logged its ERROR, and its slot carries nothing
        # until the up-to-date path puts it in: a route that goes would send the
        # slot's marks to main. Its clients are reported, its failover not ready.
        if ! _tunnel_block_ensure "$tunnel_idx" "$tunnel"; then
            warnings=1
            rule_ok=0
        fi
        if ! _tunnel_table_allowed "$tunnel" && _tunnel_routeless "$tunnel" "$tunnel_idx"; then
            # Not listed, and no table to route it through - a typo, an
            # interface taken off tunnel_director.interfaces: the block rule
            # alone refuses its clients. What a known past left on the slot goes.
            _tunnel_unroute "$tunnel_idx" "$tunnel"
            route_ok=0
        elif grep -qxF "$tunnel_idx $tunnel" "$prev_tmp"; then
            # A kept slot is carrying its clients now: its route and its rule
            # are ensured, never released - an empty table is a window in which
            # they are refused.
            if ! vpd_tunnel_route_ensure "$tunnel" "$tunnel_idx" "$(_tunnel_gateway "$tunnel")"; then
                _tunnel_route_warn "$tunnel"
                warnings=1
                route_ok=0
            fi
            if ! _tunnel_rule_ensure "$tunnel_idx" "$tunnel"; then
                warnings=1
                rule_ok=0
            fi
        else
            # A new slot starts from an empty table. An apply that died after
            # ensuring a route but before recording its slot left the route
            # with no record, and a route_ensure that fails now (interface
            # down) would leave the previous owner's route behind the ip rule
            # installed below. The release flushes the slot's table - Tunnel
            # Director's own on either platform; for an interface tunnel it also
            # takes the interface's NAT and MSS rules, which the route ensure
            # right after puts back.
            vpd_tunnel_table_release "$tunnel" "$tunnel_idx" || true
            if ! vpd_tunnel_route_ensure "$tunnel" "$tunnel_idx" "$(_tunnel_gateway "$tunnel")"; then
                _tunnel_route_warn "$tunnel"
                warnings=1
                route_ok=0
            fi
            # The ip rule goes in even when the route does not: a lookup in an
            # empty table falls through to the block rule.
            table="$(vpd_tunnel_table "$tunnel" "$tunnel_idx")"
            pref=$((TUN_DIR_PREF_BASE + tunnel_idx))
            mark_hex=$(_tunnel_mark_hex "$tunnel_idx")
            _tunnel_pref_make_way "$pref" "$mark_hex"
            if ! ip rule add pref "$pref" fwmark "$mark_hex/$_tunnel_mark_mask_hex" lookup "$table" 2>/dev/null; then
                log -l ERROR "Failed to add ip rule: pref=$pref fwmark=$mark_hex lookup=$table"
                warnings=1
                rule_ok=0
            else
                _tunnel_held_add "$tunnel" "$pref" "$mark_hex" lookup "$table"
            fi
        fi
        # What a former pref_base left of the slot goes once the slot's own
        # rules are in place, never before: until then the old ones are all that
        # route its marks and refuse them when its route goes.
        if [[ $rule_ok -eq 1 ]]; then
            _tunnel_stale_rules_release "$tunnel_idx"
        fi
        if [[ $tunnel == "${XRAY_FAILOVER_TUNNEL:-}" ]]; then
            fo_applied=1
            [[ $route_ok -eq 1 ]] || fo_route_ok=0
            [[ $rule_ok -eq 1 ]] || fo_rule_ok=0
        fi
        # Marked or not, a client of this slot is not carried: its marks are
        # refused (the block rule), and without one it goes to main.
        if [[ $route_ok -eq 0 || $rule_ok -eq 0 ]]; then
            _tunnel_not_carried_on "$tunnel" "$(_tunnel_clients_of "$tunnel")"
        fi
    done < "$slots_tmp"

    # 1.5. Forced VPN-only service routes: installed make-before-break right after
    # Step 1 ensured all new slot tables and routes, and before Step 3 releases old slots.
    local svcroute_ok=1 svcroute_rules_synced=1
    if ! _tunnel_svcroute_sync "$slots_tmp"; then
        warnings=1
        incomplete=1
        svcroute_ok=0
    fi

    # 2. The chain, built beside the live one and swapped in, one jump per LAN
    # interface (only when client-carrying tunnels exist). The mark test on the
    # jump makes the first match win: a packet an earlier rule marked skips this chain.
    local lan_if swap_rc=0 jumps_ok=1 guard_lines guard_lines_ok=1 guards_ok=1
    local -a jump_matches=()
    if [[ $has_client_tunnels -eq 1 ]]; then
        while IFS= read -r lan_if; do
            [[ -n $lan_if ]] || continue
            jump_matches+=("-i $lan_if -m mark --mark 0x0/$_tunnel_mark_mask_hex")
        done <<< "$lan_ifaces"
        # The lines of the new layout's guards, computed before the swap and synced
        # after it (below).
        guard_lines=$(_tunnel_guard_lines "$slots_tmp") || guard_lines_ok=0
        swap_fw_chain mangle "$TUN_DIR_CHAIN" _tunnel_build_chain _tunnel_prerouting_pos "${jump_matches[@]}" || swap_rc=$?
        if [[ $swap_rc -ge 2 ]]; then
            log -l ERROR "Tunnel Director: the rebuilt chain did not take over every LAN interface; the next apply finishes it"
            warnings=1
            jumps_ok=0
            # An interface still on the old chain marks none of the clients new to
            # it, and which clients use that interface is not known here.
            _tunnel_not_carried "$(tunnel_clients)"
        fi

        # The guards of the new layout, once the new chain carries every interface:
        # the old guards route the old layout's clients until then, and the slots
        # they route into go only in 3. Not before the swap: the chain an earlier
        # version left returns bare from every exclusion, and that traffic would
        # meet the new guards and go into the tunnel. Their lines were computed
        # before the swap - they depend only on the configuration and on the
        # lookup rules step 1 put in - so that only the sync falls in the window
        # in which a client new to the layout has no guard. A guard that did not
        # go in (guard_sync logs the ERROR), or lines that could not be computed
        # (_tunnel_guard_lines logged the ERROR), leave the rebuild unrecorded, so
        # the next apply tries again, and the failover not ready.
        if [[ $jumps_ok -eq 1 ]] &&
            { [[ $guard_lines_ok -eq 0 ]] || ! guard_sync tunnel "$guard_lines"; }; then
            warnings=1
            incomplete=1
            guards_ok=0
        fi
    else
        # No regular client-carrying tunnels: skip TUN_DIR chain creation and clean up
        # any leftover chain, PREROUTING jumps, tunnel guards, and direct rule.
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        if fw_chain_exists mangle "$TUN_DIR_CHAIN" || fw_chain_exists mangle "${TUN_DIR_CHAIN}_NEW"; then
            purge_fw_rules -q "mangle PREROUTING" "-j ${TUN_DIR_CHAIN}(_NEW)?\$"
            if fw_chain_exists mangle "$TUN_DIR_CHAIN"; then
                delete_fw_chain -q mangle "$TUN_DIR_CHAIN" || true
            fi
            if fw_chain_exists mangle "${TUN_DIR_CHAIN}_NEW"; then
                delete_fw_chain -q mangle "${TUN_DIR_CHAIN}_NEW" || true
            fi
        fi
        if [[ -e $gdir/tunnel ]] || [[ -n $(guard_list tunnel 2>/dev/null || true) ]]; then
            guard_clear tunnel
        else
            guard_held_reset tunnel.guards
        fi
        guard_direct_release
    fi

    # 3. Release the slots the new layout dropped - only once the new chain
    # carries every interface and svcroute rules have switched over (otherwise the
    # old chain or rolled-back live svcroute rules still route into those tables).
    local released_any=0
    if [[ $jumps_ok -eq 1 && $svcroute_rules_synced -eq 1 ]]; then
        local old_idx old_tunnel
        while read -r old_idx old_tunnel; do
            [[ -n $old_tunnel ]] || continue
            grep -qxF "$old_idx $old_tunnel" "$slots_tmp" && continue
            _tunnel_slot_release "$old_idx" "$old_tunnel"
            released_any=1
        done < "$prev_tmp"
        _tunnel_tables_write "$slots_tmp" || {
            log -l ERROR "Tunnel Director: cannot write $TUN_DIR_TABLES; the next apply rebuilds"
            return 1
        }
        # The record of the interface tunnels is rewritten only once the dropped
        # slots are released: until then the last apply's record is what tells a
        # release that an id the list no longer names was an interface tunnel. A
        # rebuild whose swap did not finish keeps it for the next apply, which is
        # a rebuild too, since this one records no hash.
        iftunnel_state_write "$TUN_DIR_TABLES" ||
            log -l WARN "Tunnel Director: cannot write $IFTUNNEL_STATE_FILE; ensure-routes does not see the interface tunnels"
        _tunnel_routes_write
    fi

    # If a forced VPN-only tunnel could not get a slot, or a route-only slot was evicted to
    # make room for a higher-priority client tunnel, retry once now that Step 3 freed old slot(s).
    if (( forced_slot_starved == 1 && released_any == 1 && ${_TUNNEL_SLOT_RETRY:-0} == 0 )); then
        log "Tunnel Director: retrying slot allocation after releasing old slot(s)"
        _TUNNEL_SLOT_RETRY=1 tunnel_apply
        return $?
    fi
    if (( forced_slot_starved == 1 )); then
        TUNNEL_SVCROUTE_OK=0
        svcroute_ok=0
    fi

    # 4. The hash is what makes the next apply take the up-to-date branch, so it
    # is recorded only when every configured tunnel was applied, every client
    # rule went in and the chain took over. A tunnel with clients that the
    # platform does not list is not a configuration state: the platform's tunnel
    # list may be temporarily incomplete, a tunnel's settings may change, or its
    # id may be wrong. Recording the hash would send later applies down the
    # up-to-date branch and leave routing unrestored until a rebuild. Keeping the
    # hash absent repeats the warning and retries on the next apply. A refused
    # chain rule is the same: the up-to-date branch looks for the MARK rules
    # alone, so a refused exclusion or offload rule would stay missing, and only
    # a rebuild retries it. A direct rule, guard, or svcroute that did not go in
    # keeps it out too, and so does the restored marker: a firmware hook put the
    # snapshot back while this rebuild ran, and the live chain may be that one.
    # The apply the hook queued rebuilds; a hash recorded here would send it down
    # the up-to-date branch.
    if [[ $skipped_unknown -eq 0 && $incomplete -eq 0 && $jumps_ok -eq 1 && ! -e $TUN_DIR_RESTORED ]]; then
        printf '%s\n' "$new_hash" > "$TUN_DIR_HASH"
    elif [[ $skipped_unknown -ne 0 ]]; then
        log -l WARN "Tunnel Director: a configured tunnel is not in the platform list (see the warning above); this apply is not recorded as up-to-date and the next apply retries"
    elif [[ $jumps_ok -eq 0 ]]; then
        log -l WARN "Tunnel Director: the rebuild did not finish; this apply is not recorded as up-to-date and the next apply finishes it"
    elif [[ $direct_ok -eq 0 ]]; then
        log -l WARN "Tunnel Director: the direct rule did not go in; this apply is not recorded as up-to-date and the next apply rebuilds"
    elif [[ $guards_ok -eq 0 ]]; then
        log -l WARN "Tunnel Director: a guard did not go in; this apply is not recorded as up-to-date and the next apply rebuilds"
    elif [[ $svcroute_ok -eq 0 ]]; then
        log -l WARN "Tunnel Director: forced VPN-only service routes did not complete cleanly; this apply is not recorded as up-to-date and the next apply retries"
    elif [[ $incomplete -ne 0 ]]; then
        log -l WARN "Tunnel Director: a client rule did not go in; this apply is not recorded as up-to-date and the next apply rebuilds"
    else
        log "Tunnel Director: the rules were restored from the snapshot during this rebuild; this apply is not recorded as up-to-date and the next apply rebuilds"
    fi

    # A failover tunnel that is not ready does not fail the apply: S99 start,
    # hooks and Web UI Apply would then skip cron and report failure while the
    # fallback interface is still coming up. The watch reads
    # TUN_DIR_FAILOVER_READY instead of the apply exit status, and drops Xray
    # membership on it: every failover client has to be marked - and, where the
    # platform names an offload target, out of the fast path - the jump that
    # sends LAN traffic to those marks has to be there, and so do the direct
    # rule and the guards: a client moved off Xray without its guard would
    # leave through the WAN in the next firewall rebuild.
    if _tunnel_failover_needed && [[ $fo_applied -eq 1 && $fo_route_ok -eq 1 && $fo_rule_ok -eq 1 \
        && $fo_carried -eq 1 && $jumps_ok -eq 1 && $direct_ok -eq 1 && $guards_ok -eq 1 ]]; then
        printf '%s\n' "$XRAY_FAILOVER_TUNNEL" > "$TUN_DIR_FAILOVER_READY"
    else
        rm -f "$TUN_DIR_FAILOVER_READY"
        if _tunnel_failover_needed; then
            log -l WARN "Failover tunnel '${XRAY_FAILOVER_TUNNEL}' is not carrying traffic; Xray membership stays"
        fi
    fi

    if [[ $changes -eq 0 ]]; then
        log "No changes applied"
    elif [[ $warnings -eq 0 ]]; then
        log "All rules applied successfully"
    else
        log -l WARN "Completed with warnings"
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
