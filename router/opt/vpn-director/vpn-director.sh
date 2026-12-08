#!/bin/sh
# shellcheck shell=bash
# KeeneticOS has no /usr/bin/env and mounts / read-only, so the usual
# "#!/usr/bin/env bash" cannot start this script there. Begin as a POSIX shell
# and hand over to bash by absolute path - Entware's first, a workstation's
# after it. PATH is no help here: Asuswrt-Merlin's /bin/sh has no "command"
# builtin (see .claude/rules/shell-conventions.md) and its /bin/bash is a
# symlink to busybox rather than bash.
# Asuswrt-Merlin runs everything under umask 0; nothing this creates may be writable by others.
umask 022
if [ -z "${BASH_VERSION:-}" ]; then
    for _vpd_bash in /opt/bin/bash /usr/bin/bash /bin/bash; do
        # Asuswrt-Merlin's /bin/bash is busybox: a POSIX shell that never sets
        # BASH_VERSION, so exec-ing it would re-run this block forever. Only a
        # candidate that proves it is bash gets the script.
        [ -x "$_vpd_bash" ] && "$_vpd_bash" -c '[ -n "$BASH_VERSION" ]' 2>/dev/null &&
            exec "$_vpd_bash" "$0" "$@"
    done
    echo "$0: bash not found; install it (Entware package \"bash\")" >&2
    exit 1
fi

###################################################################################################
# vpn-director.sh - Unified CLI for VPN Director
# -------------------------------------------------------------------------------------------------
# Usage:
#   vpn-director status [tunnel|xray|ipset|vpn-only] [--json]  - Show status
#   vpn-director apply [tunnel|xray|vpn-only]                  - Apply configuration
#   vpn-director stop [tunnel|xray|vpn-only]                   - Stop components
#   vpn-director restart [tunnel|xray|vpn-only]                - Rebuild in place, nothing stopped (all and xray restart Xray)
#   vpn-director restart xray-process                          - Restart the Xray process only (TPROXY rules kept)
#   vpn-director update                                        - Download fresh country lists and reapply all
#   vpn-director platform                                      - Print platform facts as JSON (for the daemons)
#   vpn-director cron install|remove                           - Schedule or drop the daily ipset update
#   vpn-director ensure-routes                                 - Put back a route an interface tunnel lost (cron runs it)
#   vpn-director hooks                                         - Put the call of our hooks into the firmware's shared hooks
#
# Options:
#   -f, --force    Force operation (ignore hash checks); apply downloads every country list again,
#                  update accepts a country list that shrank
#   --accept CC=FP With update: take the list of country CC whose fingerprint is FP past the size
#                  check (the button of the bot's question); exit 3 when it is not taken
#   --json         With status vpn-only: print live kernel enforcement state as one JSON line
#   -q, --quiet    Minimal output
#   -v, --verbose  Debug output
#   --dry-run      Show what would be done
#   --wait[=SEC]   Wait up to SEC seconds (default 120) for a running instance instead of exiting
#   -h, --help     Show this help
###################################################################################################

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Support --source-only for testing (must be before any parsing)
[[ "${1:-}" == "--source-only" ]] && { shift; _SOURCE_ONLY=1; } || _SOURCE_ONLY=0

###################################################################################################
# Parse options (supports both pre-command and post-command placement)
# vpn-director --force apply     # works
# vpn-director apply --force     # works
# vpn-director apply tunnel -v   # works
###################################################################################################
FORCE=0
QUIET=0
VERBOSE=0
DRY_RUN=0
JSON=0
UNLESS_STOPPED=0
# update --accept <cc>=<fingerprint>, once or more: the refused files the owner accepted
ACCEPT_LISTS=()
COMMAND=""
COMPONENT=""

parse_option() {
    case $1 in
        -f|--force)   FORCE=1; return 0 ;;
        -q|--quiet)   QUIET=1; return 0 ;;
        -v|--verbose) VERBOSE=1; export DEBUG=1; return 0 ;;
        --dry-run)    DRY_RUN=1; return 0 ;;
        --json)       JSON=1; return 0 ;;
        --unless-stopped) UNLESS_STOPPED=1; return 0 ;;
        --wait)       export VPD_LOCK_WAIT=120; return 0 ;;
        --wait=*)
            local secs="${1#--wait=}"
            [[ $secs =~ ^[0-9]+$ ]] || { echo "Invalid --wait value: $secs (expected seconds)" >&2; exit 1; }
            export VPD_LOCK_WAIT="$secs"; return 0 ;;
        -h|--help)    COMMAND="help"; return 0 ;;
        -*)           echo "Unknown option: $1" >&2; exit 1 ;;
        *)            return 1 ;;
    esac
}

# Phase 1: Parse pre-command options and extract command/component
while [[ $# -gt 0 ]]; do
    # --accept takes a value, in the next word or after "=": parse_option sees one word at a time.
    if [[ $1 == --accept ]]; then
        [[ $# -ge 2 ]] || { echo "Missing value for --accept" >&2; exit 1; }
        ACCEPT_LISTS+=("$2"); shift 2
    elif [[ $1 == --accept=* ]]; then
        ACCEPT_LISTS+=("${1#--accept=}"); shift
    elif parse_option "$1"; then
        shift
    elif [[ -z $COMMAND ]]; then
        COMMAND="$1"; shift
    elif [[ -z $COMPONENT ]]; then
        COMPONENT="$1"; shift
    else
        # Extra positional argument
        echo "Unexpected argument: $1" >&2; exit 1
    fi
done

# Phase 2: Default command
COMMAND="${COMMAND:-help}"

# --accept names a file update takes; any other command would ignore it without a word.
if [[ ${#ACCEPT_LISTS[@]} -gt 0 && $COMMAND != update ]]; then
    echo "--accept goes with update" >&2
    exit 1
fi

# --json is defined for "status vpn-only" alone; refuse it everywhere else.
if [[ $JSON -eq 1 && ( $COMMAND != status || $COMPONENT != vpn-only ) ]]; then
    echo "--json goes with status vpn-only" >&2
    exit 1
fi

# Debug mode
if [[ $VERBOSE -eq 1 ]]; then
    set -x
    PS4='+${BASH_SOURCE[0]##*/}:${LINENO}:${FUNCNAME[0]:-main}: '
fi

###################################################################################################
# Help (shown before loading modules - no config required)
###################################################################################################
show_help() {
    cat <<'EOF'
VPN Director - Unified traffic routing for Asuswrt-Merlin and KeeneticOS

Usage:
  vpn-director <command> [component] [options]

Commands:
  status [tunnel|xray|ipset|vpn-only] [--json]  Show status (all or specific component)
  apply [tunnel|xray|vpn-only]                  Apply configuration (only a full apply moves a client between Xray and a tunnel)
  stop [tunnel|xray|vpn-only]                   Stop components (full stop preserves vpn-only direct-WAN block)
  restart [tunnel|xray|vpn-only]                Rebuild in place, nothing stopped (all and xray restart the Xray process)
  restart xray-process                          Restart the Xray process only, TPROXY rules kept
  update                                        Download fresh country lists and reapply all
  platform                                      Print platform facts as JSON
  cron install|remove                           Schedule or drop the daily "update" job
  ensure-routes                                 Put back a route an interface tunnel lost (cron runs it every minute)
  hooks                                         Put the call of VPN Director's hooks into the firmware's shared hook scripts (Asuswrt-Merlin)

Options:
  -f, --force       Force operation (ignore hash checks); apply downloads every country list again, update accepts one that shrank
  --accept CC=FP    With update: take the list of country CC whose fingerprint is FP past the size check (the button of the bot's question); exit 3 when it is not taken
  --json            With status vpn-only: print live enforcement state as one JSON line
  -q, --quiet       Minimal output
  -v, --verbose     Debug output
  --dry-run         Show what would be done
  --wait[=SEC]      Wait up to SEC seconds (default 120) for a running instance instead of exiting
  --unless-stopped  Skip apply or restart if "stop" has run since (for automatic callers)
  -h, --help        Show this help

Examples:
  vpn-director status              # Show all status
  vpn-director apply               # Apply all (ipsets + tunnel + xray)
  vpn-director restart tunnel      # Restart only Tunnel Director
  vpn-director update              # Download fresh country lists and reapply

EOF
}

###################################################################################################
# Load modules (deferred until after help check)
###################################################################################################
# common.sh alone: a command that mutates state has to take the lock before
# lib/config.sh reads the JSON. Reading first applies the file as it was when
# the process started, and a --wait apply that waited out another one would
# then commit a snapshot its writer has already superseded - with two queued
# applies, in either order.
_load_common() {
    [[ ${_COMMON_LOADED:-0} -eq 1 ]] && return 0
    . "$SCRIPT_DIR/lib/common.sh"
    _COMMON_LOADED=1
}

# guard.sh, fwsnap.sh and vpnonly.sh are newer than the rest: a router a partially copied update
# left without one would otherwise die on the shell's bare "No such file or directory" in every
# command. Name the missing library and the way out, as common.sh does for platform.sh, and fail:
# every caller runs this as a plain command, so errexit ends the run.
_load_modules() {
    [[ ${_MODULES_LOADED:-0} -eq 1 ]] && return 0
    _load_common
    . "$SCRIPT_DIR/lib/firewall.sh"
    . "$SCRIPT_DIR/lib/config.sh"
    if [[ ! -f "$SCRIPT_DIR/lib/guard.sh" ]]; then
        log -l ERROR "Guard library not found: $SCRIPT_DIR/lib/guard.sh - re-run install.sh to reinstall it"
        return 1
    fi
    . "$SCRIPT_DIR/lib/guard.sh"
    . "$SCRIPT_DIR/lib/ipset.sh" --source-only
    . "$SCRIPT_DIR/lib/tunnel.sh" --source-only
    . "$SCRIPT_DIR/lib/tproxy.sh" --source-only
    if [[ ! -f "$SCRIPT_DIR/lib/fwsnap.sh" ]]; then
        log -l ERROR "Firewall snapshot library not found: $SCRIPT_DIR/lib/fwsnap.sh - re-run install.sh to reinstall it"
        return 1
    fi
    . "$SCRIPT_DIR/lib/fwsnap.sh"
    if [[ ! -f "$SCRIPT_DIR/lib/vpnonly.sh" ]]; then
        log -l ERROR "VPN-only library not found: $SCRIPT_DIR/lib/vpnonly.sh - re-run install.sh to reinstall it"
        return 1
    fi
    . "$SCRIPT_DIR/lib/vpnonly.sh" --source-only
    _MODULES_LOADED=1
}

# _load_vpnonly_minimal - load only the libraries needed for config-independent VPN-only
# operations (stop vpn-only, status vpn-only, ensure-routes), skipping config.sh, ipset.sh, and jq.
_load_vpnonly_minimal() {
    [[ ${_MODULES_LOADED:-0} -eq 1 || ${_VPNONLY_LOADED:-0} -eq 1 ]] && return 0
    _load_common
    . "$SCRIPT_DIR/lib/firewall.sh"
    if [[ ! -f "$SCRIPT_DIR/lib/guard.sh" ]]; then
        log -l ERROR "Guard library not found: $SCRIPT_DIR/lib/guard.sh - re-run install.sh to reinstall it"
        return 1
    fi
    . "$SCRIPT_DIR/lib/guard.sh"
    if [[ ! -f "$SCRIPT_DIR/lib/fwsnap.sh" ]]; then
        log -l ERROR "Firewall snapshot library not found: $SCRIPT_DIR/lib/fwsnap.sh - re-run install.sh to reinstall it"
        return 1
    fi
    . "$SCRIPT_DIR/lib/fwsnap.sh"
    if [[ ! -f "$SCRIPT_DIR/lib/vpnonly.sh" ]]; then
        log -l ERROR "VPN-only library not found: $SCRIPT_DIR/lib/vpnonly.sh - re-run install.sh to reinstall it"
        return 1
    fi
    . "$SCRIPT_DIR/lib/vpnonly.sh" --source-only
    _VPNONLY_LOADED=1
}

# Marker written by "stop tunnel" so ensure-routes and "apply vpn-only" keep Tunnel Director
# stopped until a full apply/restart/update (including firmware hooks) or apply/restart tunnel
# brings it back (cleared by full stop as well).
TUN_DIR_STOPPED_FILE="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"
# Marker written by "apply tunnel" / "restart tunnel" when VPD_STOPPED_FILE is already in place
# (explicitly starting Tunnel Director after a full stop without clearing the global stopped
# marker that pauses watchd automation). Cleared by full apply/update and by stop / stop tunnel.
TUN_DIR_STARTED_FILE="${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"

# _write_safe_marker <path> <label> - write "1" to <path> only inside owned non-symlink directories
# (refusing /, /tmp, and symlinked target paths).
_write_safe_marker() {
    local path="$1" label="${2:-marker}" dir parent=""
    dir="$(dirname "$path")"
    if [[ $dir == */* ]]; then
        parent="${dir%/*}"
    fi
    if [[ $dir == / || $dir == /tmp ]] ||
       ! { { [[ -z $parent || $parent == / || $parent == /tmp ]] || ensure_owned_dir "$parent"; } && ensure_owned_dir "$dir"; }; then
        log -l WARN "Refusing to write $label in untrusted directory '$dir'"
        return 1
    fi
    if [[ -L $path ]]; then
        log -l WARN "Refusing to write $label through symlink '$path'"
        return 1
    fi
    if ! printf '1\n' > "$path" 2>/dev/null; then
        log -l ERROR "Failed to write $label '$path'"
        return 1
    fi
    return 0
}

# _tunnel_director_stopped - returns 0 when Tunnel Director is stopped: either TUN_DIR_STOPPED_FILE
# is present, or VPD_STOPPED_FILE is present without an explicit TUN_DIR_STARTED_FILE marker.
_tunnel_director_stopped() {
    local vpd_stopped="${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}"
    local tun_stopped="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"
    local tun_started="${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"
    [[ -e $tun_stopped ]] && return 0
    if [[ -e $vpd_stopped ]] && ! [[ -f $tun_started && ! -L $tun_started && -O $tun_started ]]; then
        return 0
    fi
    return 1
}

# _vpnonly_state_active - matches vpnonly_active without requiring vpnonly.sh to be loaded.
_vpnonly_state_active() {
    local state="${VPN_ONLY_STATE_FILE:-/tmp/vpn-director/vpn_only.state}"
    [[ -f $state && ! -L $state && -O $state && -s $state ]]
}

# _ensure_xray_forced_bypass_in_chain <chain> <bypass_set> <forced_set> - ensure mangle <chain>
# carries Rule 4b (-m set --match-set <forced_set> dst -j RETURN) before any -j TPROXY rule.
# Sets _XRAY_CHAIN_MODIFIED=1 iff a rule was inserted/appended. Returns 1 on failure.
_ensure_xray_forced_bypass_in_chain() {
    local chain="$1" bypass_set="$2" forced_set="$3"
    local listing line idx=0 bypass_pos=0 fallback_pos=0 insert_pos=1 seen_tproxy=0

    _XRAY_CHAIN_MODIFIED=0
    listing="$(iptables -t mangle -S "$chain" 2>/dev/null)" || {
        log -l ERROR "Cannot inspect mangle chain $chain for $forced_set bypass rule"
        return 1
    }

    while IFS= read -r line; do
        [[ $line == "-A $chain "* ]] || continue
        idx=$((idx + 1))
        if [[ $line == *" -j TPROXY "* || $line == *" -j TPROXY" ]]; then
            seen_tproxy=1
        fi
        if (( seen_tproxy == 0 )) &&
           _vpnonly_is_forced_bypass_rule "$chain" "$line" "$forced_set"; then
            return 0
        fi
        if (( seen_tproxy == 0 && bypass_pos == 0 )) &&
           [[ $line == *" -m set --match-set ${bypass_set} dst "* &&
              $line != *" ! --match-set ${bypass_set} "* &&
              $line == *" -j RETURN" ]]; then
            bypass_pos=$idx
        fi
        if (( fallback_pos == 0 )) &&
           [[ $line == *"-d 127.0.0.0/8 -j RETURN" || $line == *" -j TPROXY "* || $line == *" -j TPROXY" ]]; then
            fallback_pos=$idx
        fi
    done <<< "$listing"

    if ! ipset create -exist "$forced_set" hash:net family inet 2>/dev/null; then
        log -l ERROR "Cannot ensure ipset $forced_set for $chain bypass rule"
        return 1
    fi

    if (( bypass_pos > 0 )); then
        insert_pos=$((bypass_pos + 1))
    elif (( fallback_pos > 0 )); then
        insert_pos=$fallback_pos
    else
        insert_pos=1
    fi

    if (( insert_pos > idx )); then
        if ! iptables -t mangle -A "$chain" \
            -m set --match-set "$forced_set" dst -j RETURN 2>/dev/null; then
            log -l ERROR "Failed to append $forced_set bypass rule to mangle $chain"
            return 1
        fi
        _XRAY_CHAIN_MODIFIED=1
        log "Appended $forced_set bypass rule to mangle $chain"
    else
        if ! iptables -t mangle -I "$chain" "$insert_pos" \
            -m set --match-set "$forced_set" dst -j RETURN 2>/dev/null; then
            log -l ERROR "Failed to insert $forced_set bypass rule into mangle $chain at position $insert_pos"
            return 1
        fi
        _XRAY_CHAIN_MODIFIED=1
        log "Inserted $forced_set bypass rule into mangle $chain at position $insert_pos"
    fi
    return 0
}

# _ensure_xray_forced_bypass_rule - ensure every active live mangle Xray chain (XRAY_CHAIN,
# PREROUTING-referenced XRAY_CHAIN_NEW after an interrupted swap_fw_chain rename, and any other
# PREROUTING-referenced chain carrying -j TPROXY such as a prior chain after advanced.xray.chain
# changed in config) has Rule 4b (-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN) right after
# TPROXY_BYPASS, without calling tproxy_apply or resolve_ip (zero DNS). Sets
# _XRAY_FORCED_BYPASS_MODIFIED=1 if any chain changed and _XRAY_FORCED_BYPASS_MAIN_MODIFIED=1 if the
# primary chain changed.
_ensure_xray_forced_bypass_rule() {
    local chain="${XRAY_CHAIN:-XRAY_TPROXY}"
    local bypass_set="${XRAY_BYPASS_IPSET:-TPROXY_BYPASS}"
    local forced_set="${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED}"
    local targets_raw="" rc=0 target

    _XRAY_FORCED_BYPASS_MODIFIED=0
    _XRAY_FORCED_BYPASS_MAIN_MODIFIED=0

    if ! targets_raw="$(_vpnonly_live_xray_chains "$chain")"; then
        log -l ERROR "Cannot inspect mangle PREROUTING to locate active Xray chains"
        return 1
    fi
    [[ -n $targets_raw ]] || return 0

    while IFS= read -r target; do
        [[ -n $target ]] || continue
        if _ensure_xray_forced_bypass_in_chain "$target" "$bypass_set" "$forced_set"; then
            if (( _XRAY_CHAIN_MODIFIED == 1 )); then
                _XRAY_FORCED_BYPASS_MODIFIED=1
                [[ $target == "$chain" ]] && _XRAY_FORCED_BYPASS_MAIN_MODIFIED=1
            fi
        else
            rc=1
        fi
    done <<< "$targets_raw"
    return "$rc"
}

# _refresh_vpnonly_exempt - after the boot wait of a full apply or update: find the router's own
# plumbing inside the VPN-only services - its VPN clients' servers, its time servers - which every
# layer carves out (vpnonly_exempt_refresh; finding it may take DNS, ready only after the wait).
# It runs whether VPN-only is on or not, so a service enabled later by apply vpn-only (the Web UI,
# the bot) finds the file. When the carve-outs changed while VPN-only is on, the early VPN-only
# apply runs again with them.
_refresh_vpnonly_exempt() {
    local rc=0
    vpnonly_exempt_refresh || rc=$?
    if [[ $rc -eq 0 ]] && vpnonly_active; then
        log "VPN-only: the router's plumbing inside the services changed; applying VPN-only again"
        _apply_vpnonly_soft
    fi
    return 0
}

# _refresh_vpnonly_exempt_early - before the early VPN-only apply of a full apply or update, which
# comes ahead of the boot wait: the plumbing written as addresses (a WireGuard endpoint) is carved
# out at once, while a host keeps what the file held for it until _refresh_vpnonly_exempt resolves
# it. No DNS.
_refresh_vpnonly_exempt_early() {
    vpnonly_exempt_refresh --no-dns || true
    return 0
}

# _apply_vpnonly_soft - apply VPN-only direct block with soft failure for full apply/restart/update
# and tunnel apply. Zero network calls, so full apply/update/tunnel run this (plus Rule 4b repair
# on active Xray chains) before _ipset_boot_wait and before country ipset downloads/checks. Syncs
# the route-check cron immediately when active so self-healing is scheduled even if country ipsets
# later abort the run.
# Runs vpnonly_apply in a subshell so iftunnel_init does not freeze the parent shell's
# platform_tunnels cache before _ipset_boot_wait and tunnel_apply.
_apply_vpnonly_soft() {
    _VPNONLY_APPLY_FAILED=0
    _XRAY_FORCED_BYPASS_FAILED=0
    if ( vpnonly_apply ); then
        fwsnap_save_filter
    else
        _VPNONLY_APPLY_FAILED=1
        log -l WARN "VPN-only direct block apply failed; continuing with remaining components"
    fi
    if [[ -n $(vpnonly_forced_cidrs 2>/dev/null || _vpnonly_state_get FORCED_CIDRS 2>/dev/null || true) ]]; then
        if _ensure_xray_forced_bypass_rule; then
            if [[ ${_XRAY_FORCED_BYPASS_MAIN_MODIFIED:-0} -eq 1 &&
                  ! -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]]; then
                FWSNAP_SKIP_FILTER=1 fwsnap_save
            fi
        else
            _XRAY_FORCED_BYPASS_FAILED=1
            log -l ERROR "Failed to ensure ${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED} bypass rule in live Xray chain"
        fi
    fi
    if _vpnonly_state_active; then
        _routes_cron_sync
    fi
}

# _reconcile_vpnonly_after_routing - re-check forced-route egress interfaces (and any failed Rule 4b
# insertion) after boot wait and routing apply so an early fail-closed filter upgrades to strict
# -o <iface> -j RETURN once the interface is ready and Rule 4b failure is re-verified.
_reconcile_vpnonly_after_routing() {
    if [[ ${_VPNONLY_APPLY_FAILED:-0} -eq 1 || ${_XRAY_FORCED_BYPASS_FAILED:-0} -eq 1 ]] || vpnonly_filter_ifaces_stale; then
        _apply_vpnonly_soft
    fi
}

###################################################################################################
# Helper to ensure ipsets (handles space-separated list)
###################################################################################################
_ensure_ipsets() {
    local set
    for set in "$@"; do
        [[ -z $set ]] && continue
        ipset_ensure "$set" || return 1
    done
}

###################################################################################################
# _required_ipsets - every country set the configuration needs, sorted and unique, on one line
###################################################################################################
_required_ipsets() {
    local sets
    sets="$(tunnel_get_required_ipsets) $(tproxy_get_required_ipsets)"
    # shellcheck disable=SC2086
    echo $sets | xargs -n1 | sort -u | xargs
}

###################################################################################################
# _prune_keeping <clients> - the break half of an apply: tproxy_prune, told which clients the live
# TUN_DIR may not carry (<clients>, one per line), so that each one XRAY_CLIENTS still holds stays in
# it. After tunnel_apply those are the ones it reported (tunnel_uncarried); an apply of Xray alone
# runs no Tunnel Director and names every client the config puts on a tunnel (tunnel_clients).
# Neither names a client of main: main is no tunnel, and a client of it that Tunnel Director does
# not mark still goes direct, which is what main means. Either way only a client that left Xray for
# direct - paused, deleted, moved to main - is let go.
###################################################################################################
_prune_keeping() {
    local -a keep=()
    [[ -z ${1:-} ]] || mapfile -t keep <<< "$1"
    # bash before 4.4 refuses "${keep[@]}" of an empty array under set -u.
    if [[ ${#keep[@]} -gt 0 ]]; then
        tproxy_prune "${keep[@]}"
    else
        tproxy_prune
    fi
}

###################################################################################################
# _apply_all_routing - the routing of a full apply, then the fuse's commit
# -------------------------------------------------------------------------------------------------
# Make before break (cmd_apply): tproxy_apply, tunnel_apply, the prune. Then the anchor of the fuse
# goes in over the layout they put in or found in place (guard_fuse_commit). A firmware flush that
# lands in the middle - at a WAN coming up the hooks' apply runs while the firmware starts its
# firewall and then flushes the rule list - leaves holes the commit finds, and it answers 2: the
# routing runs again, three times at most. After the third the protected clients stay refused, by
# their pairs without the anchor, and the ready markers go: no protected client is carried. Returns
# 0, as Tunnel Director's soft failures do: the watch reads the markers, not the exit status. Plain
# calls, no "||" around the applies, for the reason spelled out in cmd_apply.
###################################################################################################
_apply_all_routing() {
    local attempt rc
    for attempt in 1 2 3; do
        tproxy_apply
        tunnel_apply
        _prune_keeping "$(tunnel_uncarried)"
        rc=0
        guard_fuse_commit || rc=$?
        [[ $rc -eq 2 ]] || return 0
        if [[ $attempt -lt 3 ]]; then
            log -l WARN "The ip rules changed under the apply; applying the routing again (attempt $((attempt + 1)) of 3)"
        fi
    done
    log -l ERROR "The fuse's anchor did not go in after 3 attempts; protected clients are refused until an apply puts it in"
    # An anchor an earlier commit left would lead them on through rules this apply could not check.
    guard_fuse_withdraw
    rm -f "$XRAY_TPROXY_READY" "$TUN_DIR_FAILOVER_READY"
    return 0
}

###################################################################################################
# _recover_xray_fuse_while_tunnel_stopped <vpnonly_broken> - restore Xray and the fuse alone
# -------------------------------------------------------------------------------------------------
# Called under the vpn-director lock by cmd_ensure_routes when the fuse is blown while
# TUN_DIR_STOPPED_FILE is in place: restores Xray (and VPN-only direct block if drifted) and
# commits Xray's fuse anchor without calling tunnel_apply or removing TUN_DIR_STOPPED_FILE.
###################################################################################################
_recover_xray_fuse_while_tunnel_stopped() {
    local vpnonly_broken="${1:-0}"
    _load_modules
    if UNLESS_STOPPED=1 _skip_when_stopped apply; then
        return 0
    fi

    _VPNONLY_APPLY_FAILED=0
    _XRAY_FORCED_BYPASS_FAILED=0
    if [[ $vpnonly_broken -eq 1 ]]; then
        _apply_vpnonly_soft
    fi

    local required_ipsets
    required_ipsets=$(tproxy_get_required_ipsets)
    if [[ -n $required_ipsets ]]; then
        # shellcheck disable=SC2086
        _ensure_ipsets $required_ipsets
    fi

    local attempt rc committed=0
    for attempt in 1 2 3; do
        tproxy_apply
        _prune_keeping "$(tunnel_clients)"
        rc=0
        guard_fuse_commit || rc=$?
        if [[ $rc -ne 2 ]]; then
            committed=1
            break
        fi
        if [[ $attempt -lt 3 ]]; then
            log -l WARN "The ip rules changed under the apply; applying Xray routing again (attempt $((attempt + 1)) of 3)"
        fi
    done
    if [[ $committed -eq 0 ]]; then
        log -l ERROR "The fuse's anchor did not go in after 3 attempts; protected clients are refused until an apply puts it in"
        guard_fuse_withdraw
        rm -f "$XRAY_TPROXY_READY"
    fi

    if [[ ${_XRAY_FORCED_BYPASS_FAILED:-0} -eq 1 ]]; then
        if _ensure_xray_forced_bypass_rule; then
            _XRAY_FORCED_BYPASS_FAILED=0
        fi
    fi
    _routes_cron_sync
    if [[ $vpnonly_broken -eq 1 ]]; then
        FWSNAP_SKIP_FILTER="${_VPNONLY_APPLY_FAILED:-0}" fwsnap_save
    else
        FWSNAP_SKIP_FILTER=1 fwsnap_save
    fi
    [[ ${_XRAY_FORCED_BYPASS_FAILED:-0} -eq 0 ]] || return 1
    return 0
}

###################################################################################################
# --unless-stopped is for automatic callers - watchd's subscription watch. Once stop has
# left its marker, only an apply without it turns routing back on. The commands check right after
# taking the lock, so an apply that queued behind that stop still sees the marker it left.
###################################################################################################
_skip_when_stopped() {
    [[ $UNLESS_STOPPED -eq 1 && -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]] || return 1
    log "VPN Director is stopped; skipping $1 (--unless-stopped)"
}

###################################################################################################
# Commands
###################################################################################################

cmd_status() {
    if [[ $COMPONENT == "vpn-only" ]]; then
        _load_vpnonly_minimal
        if [[ $JSON -eq 1 ]]; then
            vpnonly_status_json
        else
            vpnonly_status
        fi
        return 0
    fi

    _load_modules
    case "$COMPONENT" in
        ""|all)
            # The guards counted per preference, not listed (guard_status): the bot's /status
            # keeps the tail of this, and the guards of a few Xray clients alone pushed Tunnel
            # Director's section out of it. "status tunnel" and "status xray" list them.
            # shellcheck disable=SC2046
            ipset_status $(_required_ipsets)
            echo ""
            GUARD_STATUS_BRIEF=1 tunnel_status
            echo ""
            GUARD_STATUS_BRIEF=1 tproxy_status
            echo ""
            printf '%s\n' "=== VPN-Only Direct Block ==="
            VPN_ONLY_STATUS_BRIEF=1 vpnonly_status
            # The firmware's shared hooks and our line in each (Asuswrt-Merlin); a platform whose
            # hooks are files of its own has nothing to show.
            local hooks_status
            if hooks_status="$(platform_hooks_status)"; then
                echo ""
                printf '%s\n' "=== Firmware Hooks ===" "$hooks_status"
            fi
            ;;
        ipset)
            # shellcheck disable=SC2046
            ipset_status $(_required_ipsets)
            ;;
        tunnel)
            tunnel_status
            ;;
        xray|tproxy)
            tproxy_status
            ;;
        *)
            echo "Unknown component: $COMPONENT" >&2
            exit 1
            ;;
    esac
}

cmd_apply() {
    _load_common
    acquire_lock "vpn-director"
    _load_modules

    # Handle --dry-run: show plan without applying (skip boot wait and lock)
    if [[ $DRY_RUN -eq 1 ]]; then
        case "$COMPONENT" in
            ""|all)
                log "DRY-RUN: would apply all components"
                log "DRY-RUN: tunnel ipsets needed: $(tunnel_get_required_ipsets)"
                log "DRY-RUN: tproxy ipsets needed: $(tproxy_get_required_ipsets)"
                log "DRY-RUN: vpn-only services: ${VPN_ONLY_SERVICES:-none}"
                log "DRY-RUN: vpn-only routes: ${VPN_ONLY_ROUTES:-none}"
                ;;
            tunnel)
                log "DRY-RUN: would apply tunnel"
                log "DRY-RUN: tunnel ipsets needed: $(tunnel_get_required_ipsets)"
                ;;
            xray|tproxy)
                log "DRY-RUN: would apply tproxy"
                log "DRY-RUN: tproxy ipsets needed: $(tproxy_get_required_ipsets)"
                ;;
            vpn-only)
                log "DRY-RUN: would apply vpn-only"
                log "DRY-RUN: vpn-only services: ${VPN_ONLY_SERVICES:-none}"
                log "DRY-RUN: vpn-only routes: ${VPN_ONLY_ROUTES:-none}"
                ;;
            *)
                echo "Unknown component: $COMPONENT" >&2
                exit 1
                ;;
        esac
        return 0
    fi

    # vpn-only uses only the static catalog (zero network calls), skips boot wait, and never clears
    # VPD_STOPPED_FILE or TUN_DIR_STOPPED_FILE. Layer 1 + VPD_VPN_ONLY_FORCED + Layer 2 + filter.rules
    # always update first; when neither stopped marker exists and forced routes are or were active,
    # also ensures Rule 4b in live XRAY_TPROXY (zero DNS) and reconciles Tunnel Director slots and
    # svcroute ip rules offline (TUN_DIR_OFFLINE_APPLY=1). When TUN_DIR_STOPPED_FILE exists but
    # XRAY_TPROXY is still live with forced CIDRs active, still inserts Rule 4b in-place (refreshing
    # mangle.rules if modified) without starting Tunnel Director.
    if [[ $COMPONENT == "vpn-only" ]]; then
        local had_forced_routes=0 vpnonly_rc=0 forced_cidrs="" forced_cidrs_rc=0 bypass_ok=1
        local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
        # Capture BEFORE vpnonly_apply: explicit disable runs vpnonly_stop and removes both.
        if [[ -f $gdir/svcroute || -f $gdir/svcroute.lines || -f $gdir/svcroute.tables ]] ||
           [[ -n $(_vpnonly_state_get FORCED_CIDRS 2>/dev/null || true) ]] ||
           [[ -n $(_vpnonly_ipset_members "$VPN_ONLY_FORCED_IPSET" 2>/dev/null || true) ]]; then
            had_forced_routes=1
        fi

        vpnonly_apply || vpnonly_rc=$?
        if [[ $vpnonly_rc -eq 0 ]]; then
            fwsnap_save_filter
        fi
        _routes_cron_sync

        if [[ $vpnonly_rc -ne 0 ]]; then
            return "$vpnonly_rc"
        fi

        forced_cidrs="$(vpnonly_forced_cidrs)" || forced_cidrs_rc=$?
        if [[ $forced_cidrs_rc -ne 0 ]]; then
            return 1
        fi

        if ! _tunnel_director_stopped &&
           [[ $had_forced_routes -eq 1 || -n $forced_cidrs ]]; then
            local escalate="" other="${XRAY_CHAIN:-}" mark_in_place="" td_chain="${TUN_DIR_CHAIN:-TUN_DIR}"
            if [[ ! -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]] && guard_fuse_blown; then
                log -l WARN "The firmware flushed the ip rules (the fuse's anchor at pref $GUARD_ANCHOR_PREF is gone); this apply runs in full"
                escalate="all"
            elif [[ -n $other ]] && guard_layout_moved "$other"; then
                log -l WARN "pref_base, mark_mask or mark_shift moved the direct rule from preference $(_guard_record direct) to $(guard_direct_pref) since the last apply; Xray's rules have to move with it, so this apply runs in full"
                escalate="all"
            elif [[ -n $other ]] && mark_in_place=$(guard_direct_mark_moved "$other"); then
                log -l WARN "direct_mark or a mark mask changed the direct mark from $mark_in_place to $(guard_direct_mark_hex) since the last apply; Xray's rules have to move with it, so this apply runs in full"
                escalate="all"
            elif guard_layout_moved "$td_chain"; then
                log -l WARN "pref_base, mark_mask or mark_shift moved the direct rule from preference $(_guard_record direct) to $(guard_direct_pref) since the last apply; Tunnel Director's rules have to move with it, so this apply rebuilds Tunnel Director"
                escalate="tunnel"
            elif mark_in_place=$(guard_direct_mark_moved "$td_chain"); then
                log -l WARN "direct_mark or a mark mask changed the direct mark from $mark_in_place to $(guard_direct_mark_hex) since the last apply; Tunnel Director's rules have to move with it, so this apply rebuilds Tunnel Director"
                escalate="tunnel"
            fi

            if [[ $escalate == "all" ]]; then
                # Bare command (no || or if !): preserve errexit on hard layout/config failures.
                TPROXY_OFFLINE_APPLY=1 TUN_DIR_OFFLINE_APPLY=1 _apply_all_routing
                if [[ -n $forced_cidrs ]]; then
                    _ensure_xray_forced_bypass_rule || bypass_ok=0
                fi
                _routes_cron_sync
                FWSNAP_SKIP_FILTER=1 fwsnap_save
            elif [[ $escalate == "tunnel" ]]; then
                # Only Tunnel Director is active (e.g. stop -> apply tunnel, stop xray, or TD-only
                # router): rebuild Tunnel Director offline without restarting stopped Xray TPROXY.
                if [[ -n $forced_cidrs ]]; then
                    _ensure_xray_forced_bypass_rule || bypass_ok=0
                fi
                TUN_DIR_OFFLINE_APPLY=1 tunnel_apply
                guard_fuse_settle tunnel
                _routes_cron_sync
                FWSNAP_SKIP_FILTER=1 fwsnap_save
            else
                if [[ -n $forced_cidrs ]]; then
                    _ensure_xray_forced_bypass_rule || bypass_ok=0
                fi
                # Update only forced VPN-only slots and svcroute rules without rebuilding the
                # live TUN_DIR client chain (preserving client exclusions when country lists are
                # not yet downloaded). Bare command preserves errexit on hard layout failures.
                tunnel_apply_svcroute_only
                _routes_cron_sync
                # Refresh NAT (and mangle TCPMSS/Rule 4b) snapshots after route-only slot changes
                # regardless of whether Rule 4b modified XRAY_TPROXY. If an interrupted _NEW swap
                # has no primary chain yet, update nat.rules alone so mangle.rules stays intact.
                local tun_chain="${TUN_DIR_CHAIN:-TUN_DIR}" mangle_swap_pending=0
                if { fw_chain_exists mangle "${tun_chain}_NEW" && ! fw_chain_exists mangle "$tun_chain"; } ||
                   { [[ -n $other ]] && fw_chain_exists mangle "${other}_NEW" && ! fw_chain_exists mangle "$other"; }; then
                    mangle_swap_pending=1
                fi
                if [[ $mangle_swap_pending -eq 1 ]]; then
                    fwsnap_save_nat
                else
                    FWSNAP_SKIP_FILTER=1 fwsnap_save
                fi
            fi
            # A kept mangle.rules (an interrupted swap's, an earlier version's) must not restore an
            # Xray chain without Rule 4b while forced routes are active: it goes instead.
            if [[ -n $forced_cidrs ]]; then
                fwsnap_drop_mangle_without_forced_bypass "${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED}"
            fi

            if [[ ${TUNNEL_SVCROUTE_OK:-1} -ne 1 || $bypass_ok -ne 1 ]]; then
                local -a fail_parts=()
                [[ $bypass_ok -ne 1 ]] && fail_parts+=("Xray forced-bypass rule (Rule 4b)")
                [[ ${TUNNEL_SVCROUTE_OK:-1} -ne 1 ]] && fail_parts+=("forced service routes (svcroute)")
                local fail_msg="" fsep="" fp
                for fp in "${fail_parts[@]}"; do
                    fail_msg+="${fsep}${fp}"
                    fsep=", "
                done
                log -l ERROR "VPN-only apply incomplete: failed to apply ${fail_msg}"
                return 1
            fi
        elif [[ -n $forced_cidrs ]]; then
            _ensure_xray_forced_bypass_rule || bypass_ok=0
            if [[ $bypass_ok -eq 1 && ${_XRAY_FORCED_BYPASS_MAIN_MODIFIED:-0} -eq 1 &&
                  ! -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]]; then
                FWSNAP_SKIP_FILTER=1 fwsnap_save
            fi
            # Unless the snapshot was just written from a primary chain that holds Rule 4b, the kept
            # mangle.rules may restore an Xray chain without it (Rule 4b failed, was in place
            # already, or VPN Director is stopped): such a file goes, before any return.
            fwsnap_drop_mangle_without_forced_bypass "${VPN_ONLY_FORCED_IPSET:-VPD_VPN_ONLY_FORCED}"
            if [[ $bypass_ok -ne 1 ]]; then
                log -l ERROR "VPN-only apply incomplete: failed to apply Xray forced-bypass rule (Rule 4b)"
                return 1
            fi
        fi

        return 0
    fi

    if _skip_when_stopped apply; then
        return 0
    fi

    # stop's marker pauses watchd's subscription watch, and an apply
    # of everything hands routing back to it - a real one only, so not above
    # the dry run. One component turned back on leaves the stop of the rest in
    # force: a Web UI server switch restarts xray alone, and a watch that read
    # the router as running again would bring everything back with its next
    # failover apply.
    local vpnonly_applied=0
    _VPNONLY_APPLY_FAILED=0
    _XRAY_FORCED_BYPASS_FAILED=0
    case "$COMPONENT" in
        ""|all)
            rm -f "${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}" \
                  "${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}" \
                  "${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"
            # Static catalog (zero network calls): enforce direct-WAN block ahead of boot wait
            # and ahead of country ipset downloads/checks.
            _refresh_vpnonly_exempt_early
            _apply_vpnonly_soft
            vpnonly_applied=1
            ;;
        tunnel)
            rm -f "${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"
            ;;
    esac

    # Wait for network if system just booted (before any downloads)
    _ipset_boot_wait

    if [[ $vpnonly_applied -eq 1 ]]; then
        _refresh_vpnonly_exempt
    fi

    # Handle --force: pass to ipset module - download every list. The size check stays: only
    # update --force accepts a list that shrank, after the owner has looked at it.
    if [[ $FORCE -eq 1 ]]; then
        export IPSET_FORCE_UPDATE=1
    fi

    # An apply of one component moves the direct rule (guard_direct_ensure) and rebuilds that
    # component's rules alone, while the other component's chain may still be in mangle. After a
    # change of pref_base, mark_mask or mark_shift the other's rules would stay at the former
    # preferences (guard_layout_moved), and after a change of the direct mark - direct_mark, or a
    # mask that moved the bit picked without it - its chain would keep setting the former bit,
    # which no rule routes any more (guard_direct_mark_moved): Tunnel Director's exclusions would
    # go into the tunnel, what Xray lets go direct would be refused. Such an apply runs in full, so
    # both chains and the rule move together: restart xray, restart tunnel and ensure-routes,
    # which end in a component's cmd_apply, too. Plain conditions: both return 1 for a layout that
    # has not moved, and that must not end the run.
    local other="" others_rules="" mark_in_place
    case "$COMPONENT" in
        xray|tproxy) other="${TUN_DIR_CHAIN:-TUN_DIR}" others_rules="Tunnel Director's rules" ;;
        tunnel) other="${XRAY_CHAIN:-}" others_rules="Xray's rules" ;;
    esac
    # The firmware's flush of the ip rule list (a WAN coming up on Asuswrt-Merlin) took the fuse's
    # anchor and every rule of both components with it: only a full apply puts them all back, and
    # only a full apply commits the anchor over them (_apply_all_routing).
    local component_only=0
    case "$COMPONENT" in
        tunnel|xray|tproxy) component_only=1 ;;
    esac
    if [[ $component_only -eq 1 ]] && guard_fuse_blown; then
        log -l WARN "The firmware flushed the ip rules (the fuse's anchor at pref $GUARD_ANCHOR_PREF is gone); this apply runs in full"
        COMPONENT=all
    elif [[ -n $other ]] && guard_layout_moved "$other"; then
        log -l WARN "pref_base, mark_mask or mark_shift moved the direct rule from preference $(_guard_record direct) to $(guard_direct_pref) since the last apply; $others_rules have to move with it, so this apply runs in full"
        COMPONENT=all
    elif [[ -n $other ]] && mark_in_place=$(guard_direct_mark_moved "$other"); then
        log -l WARN "direct_mark or a mark mask changed the direct mark from $mark_in_place to $(guard_direct_mark_hex) since the last apply; $others_rules have to move with it, so this apply runs in full"
        COMPONENT=all
    fi

    local required_ipsets=""

    # Every branch that applies ends with the snapshot of the rules it leaves (fwsnap_save),
    # which the firmware hooks restore after a rebuild of the firewall, ahead of the apply they
    # queue. A branch that fails part-way ends the run before it, and the snapshot of an earlier
    # apply stays.
    case "$COMPONENT" in
        ""|all)
            rm -f "${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}" \
                  "${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"
            if [[ $vpnonly_applied -eq 0 ]]; then
                # A component apply that runs in full refreshes the carve-outs as a full apply does; the boot wait has run.
                vpnonly_exempt_refresh || true
                _apply_vpnonly_soft
            fi
            required_ipsets=$(_required_ipsets)

            if [[ -n $required_ipsets ]]; then
                log "Ensuring ipsets: $required_ipsets"
                # shellcheck disable=SC2086
                _ensure_ipsets $required_ipsets
            fi

            # Make before break, whichever way a client moves. tproxy_apply adds every
            # effective Xray client to XRAY_CLIENTS and removes none; tunnel_apply puts
            # Tunnel Director's rules in place; only then does tproxy_prune let go of the
            # clients that left Xray. XRAY_TPROXY runs ahead of TUN_DIR, so a client moving
            # from Xray to a tunnel stays proxied until TUN_DIR marks it, and one moving the
            # other way is proxied before TUN_DIR lets it go. Applied Xray-then-Tunnel
            # Director in one step, a client moving to a tunnel was on neither for the length
            # of tunnel_apply and left through the WAN.
            #
            # tproxy_apply soft-fails (a WARN and rc 0), but for a direct mark or guard
            # preferences guard_layout_check refuses, which end the run with rc 1 before it
            # touches anything, Tunnel Director included. tunnel_apply hard-fails under
            # errexit when it cannot apply at all - a malformed tunnels object, no LAN
            # interface - and the run ends before the prune: the clients that left Xray stay
            # proxied rather than leak. On a soft failure - a refused rule, a swap that did not
            # take over every interface, a tunnel the platform does not list - it returns 0 and
            # reports the clients the live TUN_DIR does not carry, and the prune keeps each of
            # them that Xray still has. The PREROUTING positions: XRAY_TPROXY always goes in at
            # 1; TUN_DIR at the platform's base position, never ahead of the XRAY_TPROXY jumps -
            # tunnel_apply counts them - so the order is [XRAY_TPROXY, TUN_DIR] on both
            # platforms. No call is wrapped in `||` or `if !`: that would run its whole body
            # with errexit off and let an unguarded failure inside pass as success.
            _apply_all_routing
            # An apply a firmware hook queued (VPD_FUSE_RECHECK, seconds): the firmware's flush
            # can still be deleting when the commit checks, so the fuse is checked once more.
            if [[ ${VPD_FUSE_RECHECK:-} =~ ^[1-9][0-9]{0,2}$ ]]; then
                sleep "$VPD_FUSE_RECHECK"
                if ! guard_fuse_check; then
                    log -l WARN "The fuse's anchor went after the commit (a flush still deleting?); applying the routing again"
                    _apply_all_routing
                fi
            fi
            _reconcile_vpnonly_after_routing
            _routes_cron_sync
            FWSNAP_SKIP_FILTER="${_VPNONLY_APPLY_FAILED:-0}" fwsnap_save
            if [[ ${_XRAY_FORCED_BYPASS_FAILED:-0} -ne 0 ]]; then
                log -l ERROR "Apply incomplete: failed to apply Xray forced-bypass rule (Rule 4b)"
                return 1
            fi
            ;;
        tunnel)
            local vpnonly_relevant=0 started_marker_ok=1
            if vpnonly_active || [[ -n ${VPN_ONLY_SERVICES:-} || -n ${VPN_ONLY_ROUTES:-} ]]; then
                vpnonly_relevant=1
                _apply_vpnonly_soft
            fi
            required_ipsets=$(tunnel_get_required_ipsets)
            if [[ -n $required_ipsets ]]; then
                # shellcheck disable=SC2086
                _ensure_ipsets $required_ipsets
            fi
            tunnel_apply
            # If the global stop marker is still in place (explicit "apply tunnel" after "stop"),
            # record that Tunnel Director itself is explicitly running so "apply vpn-only", status,
            # and ensure-routes reconcile svcroute without clearing watchd's stopped marker.
            if [[ -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]]; then
                if ! _write_safe_marker "${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}" "tunnel started marker"; then
                    started_marker_ok=0
                fi
            fi
            if [[ $vpnonly_relevant -eq 1 ]]; then
                _reconcile_vpnonly_after_routing
            fi
            # With the anchor in place, the pairs follow the clients and the records the rules;
            # without it nothing goes in (guard_fuse_settle).
            guard_fuse_settle tunnel
            _routes_cron_sync
            FWSNAP_SKIP_FILTER="${_VPNONLY_APPLY_FAILED:-0}" fwsnap_save
            if [[ ${_XRAY_FORCED_BYPASS_FAILED:-0} -ne 0 ]]; then
                log -l ERROR "Apply tunnel incomplete: failed to apply Xray forced-bypass rule (Rule 4b)"
                return 1
            fi
            [[ $started_marker_ok -eq 1 ]] || return 1
            ;;
        xray|tproxy)
            required_ipsets=$(tproxy_get_required_ipsets)
            if [[ -n $required_ipsets ]]; then
                # shellcheck disable=SC2086
                _ensure_ipsets $required_ipsets
            fi
            # No Tunnel Director here, so nothing marks a client moved from Xray to a
            # tunnel: the prune keeps every client the config puts on a tunnel while
            # Xray has it, and such a client stays proxied until a full apply moves it.
            # Only a client that left Xray for direct is let go, one moved to main among
            # them: main is no tunnel, and a client of it that no rule marks goes direct.
            # An apply that finds the direct rule moved by pref_base, mark_mask or
            # mark_shift, or its mark changed, since the last apply never gets here: it
            # runs in full, with a WARN (above).
            tproxy_apply
            _prune_keeping "$(tunnel_clients)"
            guard_fuse_settle xray
            _routes_cron_sync
            FWSNAP_SKIP_FILTER=1 fwsnap_save
            ;;
        *)
            echo "Unknown component: $COMPONENT" >&2
            exit 1
            ;;
    esac
}

cmd_stop() {
    _load_common
    acquire_lock "vpn-director"

    # stop vpn-only must work even when vpn-director.json is missing or corrupt: skip config.sh
    # and load only the libraries needed for teardown and route-check cron cleanup.
    if [[ $COMPONENT == "vpn-only" ]]; then
        local stop_rc=0
        _load_vpnonly_minimal
        vpnonly_stop || stop_rc=$?
        _routes_cron_sync
        return "$stop_rc"
    fi

    _load_modules

    local vpd_stopped="${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}"
    local tun_stopped="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"
    local tun_started="${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"

    # The marker first. The watch checks it under the config lock before every
    # write it makes, and a marker written after the teardown left that whole
    # teardown open to a failover write - one that takes effect on the next
    # manual apply of a router the user stopped.
    case "$COMPONENT" in
        ""|all)
            # 0755 whatever the caller's umask: this is also watchd's runtime
            # directory, and watchd refuses one group or others can write to.
            mkdir -p -m 755 "$(dirname "$vpd_stopped")"
            printf '1\n' > "$vpd_stopped"
            rm -f "$tun_stopped" "$tun_started"
            ;;
        tunnel)
            if ! _write_safe_marker "$tun_stopped" "tunnel stopped marker"; then
                log -l ERROR "Cannot write $tun_stopped; Tunnel Director not stopped"
                return 1
            fi
            rm -f "$tun_started"
            ;;
    esac
    # Then the snapshot of the rules goes, whichever component stops, before any teardown: the
    # hooks restore it after a rebuild of the firewall, and a rebuild during the teardown would
    # bring back what the stop takes away. A full stop leaves none of mangle/nat (keeping
    # filter.rules for VPN-only services). A component's stop then snapshots what keeps running -
    # fwsnap_save declares only the chains that exist, and the stopped one is gone by then - so a
    # rebuild after it brings the other component's chain back at once, where its clients would sit
    # on their guards until the hook's apply. An unknown component stops nothing and keeps the
    # snapshot.
    local stop_rc=0
    case "$COMPONENT" in
        ""|all)
            fwsnap_remove
            # The fuse first: its pairs, then its anchor. Left to the modules' stops, a pair
            # whose anchor went first would refuse its client for the rest of the teardown.
            guard_fuse_clear
            tproxy_stop
            tunnel_stop || stop_rc=$?
            if vpnonly_active; then
                log "VPN-only direct block remains active (use 'vpn-director.sh stop vpn-only' to disable it)"
            fi
            return "$stop_rc"
            ;;
        tunnel)
            fwsnap_remove
            tunnel_stop || stop_rc=$?
            if (( stop_rc == 0 )); then
                FWSNAP_SKIP_FILTER=1 fwsnap_save
            fi
            return "$stop_rc"
            ;;
        xray|tproxy)
            fwsnap_remove
            tproxy_stop
            FWSNAP_SKIP_FILTER=1 fwsnap_save
            ;;
        *)
            echo "Unknown component: $COMPONENT" >&2
            exit 1
            ;;
    esac
}

cmd_restart() {
    # Lock first for the same reason: cmd_apply below would find the modules
    # already loaded and reuse the config read before the wait.
    _load_common
    acquire_lock "vpn-director"
    _load_modules
    if [[ $COMPONENT == "vpn-only" ]]; then
        COMPONENT=vpn-only cmd_apply
        return
    fi
    if _skip_when_stopped restart; then
        return 0
    fi
    # Checked once, above, under the lock this restart holds throughout.
    UNLESS_STOPPED=0
    # Nothing is stopped first. An apply replaces its chains and sets whole, with
    # no moment without them (swap_fw_chain, ipset swap); a stop took the routing
    # away until the apply put it back, and every client left through the WAN in
    # between. TUN_DIR_FORCE_REBUILD rebuilds Tunnel Director even when its state
    # reads up to date: what a restart is asked for.
    case "$COMPONENT" in
        ""|all)
            tproxy_restart_process
            TUN_DIR_FORCE_REBUILD=1 cmd_apply
            ;;
        tunnel)
            TUN_DIR_FORCE_REBUILD=1 COMPONENT=tunnel cmd_apply
            ;;
        xray|tproxy)
            # A server switch (the Web UI, /xray, the wizard): the rules stay in
            # place while the process restarts, so its clients wait for it
            # instead of leaving through the WAN, and the apply swaps in
            # TPROXY_BYPASS, whose xray.servers the switch may have recomputed.
            tproxy_restart_process
            COMPONENT=xray cmd_apply
            ;;
        xray-process)
            # config.json changed and nothing else: the Telegram bot's
            # subscription watch writes one per server it tries.
            tproxy_restart_process
            ;;
        *)
            echo "Unknown component: $COMPONENT" >&2
            exit 1
            ;;
    esac
}

cmd_update() {
    _load_common
    acquire_lock "vpn-director"
    _load_modules

    local required_ipsets value cc seen=" "
    required_ipsets=$(_required_ipsets)

    # --accept names the refused files the owner accepted (the bot's question). A value that is no
    # <country>=<fingerprint> of a required country ends the run before anything is downloaded; a
    # stopped VPN Director takes nothing and stays stopped - a plain update starts it again, a
    # press on a button about one country's list must not.
    if [[ ${#ACCEPT_LISTS[@]} -gt 0 ]]; then
        for value in "${ACCEPT_LISTS[@]}"; do
            if [[ ! $value =~ ^([a-z]{2})=([0-9a-f]{64})$ ]] ||
                [[ " $(echo $required_ipsets) " != *" ${BASH_REMATCH[1]} "* ]]; then
                log -l ERROR "--accept $value: not <country>=<fingerprint> of a required country"
                return 2
            fi
            cc="${value%%=*}"
            if [[ $seen == *" $cc "* ]]; then
                log -l ERROR "--accept $value: $cc is named twice"
                return 2
            fi
            seen="$seen$cc "
        done
        if [[ -e ${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped} ]]; then
            for value in "${ACCEPT_LISTS[@]}"; do
                cc="${value%%=*}"
                log -l ERROR "Not accepted: $cc: VPN Director is stopped"
            done
            return 3
        fi
        export IPSET_ACCEPT="${ACCEPT_LISTS[*]}"
    fi

    rm -f "${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}" \
          "${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}" \
          "${TUN_DIR_STARTED_FILE:-/tmp/tunnel_director/started}"

    # Static catalog (zero network calls): enforce direct-WAN block ahead of boot wait and
    # ahead of country list downloads / IPSET_MISSING abort.
    _refresh_vpnonly_exempt_early
    _apply_vpnonly_soft

    # Wait for network if system just booted (before any downloads)
    _ipset_boot_wait

    _refresh_vpnonly_exempt

    # --force accepts a country list that shrank by more than the size check allows.
    if [[ $FORCE -eq 1 ]]; then
        export IPSET_ACCEPT_SMALLER=1
    fi

    # Every country is tried, whatever happened to the ones before it; one that got no acceptable
    # file keeps the list its set holds. The facts of the countries no longer required go, and the
    # verdict for watchd is written before the apply, so a run that stops below still leaves it.
    if [[ -n $required_ipsets ]]; then
        log "Updating ipsets: $required_ipsets"
    fi
    # shellcheck disable=SC2086
    ipset_update_all $required_ipsets
    # shellcheck disable=SC2086
    ipset_facts_prune $required_ipsets
    # shellcheck disable=SC2086
    ipset_verdict_write $required_ipsets
    _update_accepted

    # A country with no list at all cannot be applied, as in cmd_apply: the run ends here.
    if [[ ${#IPSET_MISSING[@]} -gt 0 ]]; then
        local missing
        missing=$(printf '%s, ' "${IPSET_MISSING[@]}")
        log -l ERROR "No country list for ${missing%, }; nothing applied"
        _update_accept_report || return 3
        return 1
    fi

    # Make before break, for the reason spelled out in cmd_apply, the fuse's commit, and the
    # snapshot of the rules last, as there.
    _apply_all_routing
    _reconcile_vpnonly_after_routing
    _routes_cron_sync
    FWSNAP_SKIP_FILTER="${_VPNONLY_APPLY_FAILED:-0}" fwsnap_save

    log "Update complete"
    local rc=0
    _update_report || rc=$?
    _update_accept_report || return 3
    if (( rc == 0 && ${_XRAY_FORCED_BYPASS_FAILED:-0} != 0 )); then
        rc=1
    fi
    return "$rc"
}

# _update_accepted - "Accepted: <cc>" for each file --accept named that the run took, as soon as it
# has: the set holds the file, and the facts and the verdict say so. The caller's evidence that the
# file was taken, which no exit status gives - a --wait that runs out exits 1 before the update
# starts, and an apply that ends the run after the take exits 1 as well
_update_accepted() {
    local value cc
    for value in ${ACCEPT_LISTS[@]+"${ACCEPT_LISTS[@]}"}; do
        cc="${value%%=*}"
        if [[ ${IPSET_ACCEPT_RESULT[$cc]:-} == taken ]]; then
            log "Accepted: $cc"
        fi
    done
}

# _update_accept_report - "Not accepted: <cc>: <reason>" for each file --accept named that the run
# did not take, as the last lines; returns 1 when there was one, and cmd_update exits 3
_update_accept_report() {
    local value cc result failed=0
    for value in ${ACCEPT_LISTS[@]+"${ACCEPT_LISTS[@]}"}; do
        cc="${value%%=*}"
        result="${IPSET_ACCEPT_RESULT[$cc]:-$IPSET_PRIMARY_SOURCE was not tried}"
        if [[ $result != taken ]]; then
            log -l ERROR "Not accepted: $cc: $result"
            failed=1
        fi
    done
    [[ $failed -eq 0 ]]
}

###################################################################################################
# _update_report - the end of an update: did every country list come in fresh?
# -------------------------------------------------------------------------------------------------
# The last line is an ERROR, which the Web UI's "Update IPsets" shows: the countries that kept the
# list they held (IPSET_NOT_UPDATED), the first reason the lists are out of date (IPSET_REASONS;
# with several, each is an ERROR of its own ahead of it), or both. Returns 1 then - the rules are applied by now -
# and 0, saying nothing, when every list came in and the verdict is fresh.
###################################################################################################
_update_report() {
    local reason summary="" more total
    # One reason goes into the last line itself; several are each logged first.
    if [[ ${#IPSET_REASONS[@]} -gt 1 ]]; then
        for reason in "${IPSET_REASONS[@]}"; do
            log -l ERROR "Out of date: $reason"
        done
    fi
    if [[ ${#IPSET_NOT_UPDATED[@]} -gt 0 ]]; then
        summary=$(printf '%s, ' "${IPSET_NOT_UPDATED[@]}")
        summary="Country lists not updated: ${summary%, }"
    fi
    if [[ ${#IPSET_REASONS[@]} -gt 0 ]]; then
        # All the reasons the verdict found, the 16 it wrote being capped.
        total="${IPSET_REASONS_TOTAL:-${#IPSET_REASONS[@]}}"
        more=""
        if [[ $total -gt 1 ]]; then
            more=" (and $(( total - 1 )) more)"
        fi
        if [[ -n $summary ]]; then
            summary="$summary; out of date: ${IPSET_REASONS[0]}$more"
        else
            summary="Country lists out of date: ${IPSET_REASONS[0]}$more"
        fi
    fi
    [[ -n $summary ]] || return 0
    log -l ERROR "$summary"
    return 1
}

###################################################################################################
# _routes_cron_sync - the cron job of ensure-routes follows the interface tunnels
# -------------------------------------------------------------------------------------------------
# Called after every tunnel_apply. With an interface tunnel applied (lib/iftunnel.sh's record) and
# no marker, it schedules "ensure-routes" every minute and leaves the marker; with none and the
# marker, it drops both. The marker lives in /tmp, as Merlin's cru jobs do, so the first apply
# after a reboot schedules the job again, and an upgrade gets it with its first apply. KeeneticOS's
# cron.d job outlives a reboot that skips S99's stop (its "cron remove"), and the marker does not:
# an apply without interface tunnels after such a reboot leaves the job in place, and it exits
# quietly every minute until "cron remove". A cron that refuses the job costs a WARN and no
# marker - the next apply tries again - never the apply.
###################################################################################################
_routes_cron_sync() {
    local cron_req marker="${IFTUNNEL_CRON_MARKER:-/tmp/tunnel_director/routes_cron}"
    if _routes_cron_wanted; then
        [[ ! -e $marker ]] || return 0
        if platform_cron_add vpn_director_routes "* * * * *" "$SCRIPT_DIR/vpn-director.sh ensure-routes"; then
            if mkdir -p "$(dirname "$marker")" && : > "$marker"; then
                log "Scheduled the route check (every minute)"
            else
                log -l WARN "Scheduled the route check, but cannot write $marker; the next apply schedules it again"
            fi
        else
            log -l WARN "Could not schedule the route check; a tunnel that comes back without its route keeps its clients refused until the next apply, and so does a firmware flush of the ip rules"
            if cron_req="$(platform_cron_requirements)"; then
                log -l WARN "$cron_req"
            fi
        fi
    elif [[ -e $marker ]]; then
        platform_cron_del vpn_director_routes || true
        rm -f "$marker"
        log "Dropped the route check"
    fi
}

# _routes_cron_wanted - is there anything for the minute check of ensure-routes to look at? An
# interface tunnel (IFTUNNEL_STATE_FILE), a firmware tunnel routed through a table of Tunnel
# Director's own (TUN_DIR_ROUTES), an active VPN-only direct-WAN block (VPN_ONLY_STATE_FILE), or a
# pair of the fuse on record - the protected clients, whose anchor a firmware flush of the ip rules
# takes. Or pairs listed without their anchor and none on record (guard_fuse_blown, when guard.sh
# is loaded).
_routes_cron_wanted() {
    [[ -s "${IFTUNNEL_STATE_FILE:-/tmp/tunnel_director/iftunnels}" ||
       -s "${TUN_DIR_ROUTES:-/tmp/tunnel_director/routes}" ||
       -s "${GUARD_STATE_DIR:-/tmp/vpn-director/guards}/fuse/pairs" ]] ||
        _vpnonly_state_active ||
        { declare -F guard_fuse_blown >/dev/null 2>&1 && guard_fuse_blown; }
}

###################################################################################################
# cmd_ensure_routes - the minute check: VPN-only drift, the fuse, and lost tunnel routes
# -------------------------------------------------------------------------------------------------
# VPN-only services survive full stop and stop tunnel, so always-on protection drift
# (vpnonly_needs_repair: Layer 1, Layer 2, VPD_VPN_ONLY_FORCED membership, and Rule 4b in live
# XRAY_TPROXY) is checked BEFORE returning on VPD_STOPPED_FILE: first try the fast POSIX
# fwsnap-restore.sh filter (no lock, no jq, no config), and only if protection is still drifted
# acquire the lock, re-check, and run "COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply" without
# removing VPD_STOPPED_FILE or TUN_DIR_STOPPED_FILE (never reinstalling svcroute rules while
# stopped).
#
# When VPD_STOPPED_FILE is absent, also checks the fuse (guard_fuse_check), and when
# TUN_DIR_STOPPED_FILE is absent checks lost tunnel routes (vpd_routes_missing) and forced-tunnel
# service route drift (vpnonly_routes_needs_repair, repairing via the offline
# "COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply"). That repair runs in a subshell of its own: a
# failure of it does not keep the lost tunnel routes from coming back, and the run returns its
# status after them.
# A minute with nothing drifted takes no lock and runs no jq or config.sh.
###################################################################################################
cmd_ensure_routes() {
    _load_common

    local vpd_stopped="${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}"
    local tun_stopped="${TUN_DIR_STOPPED_FILE:-/tmp/tunnel_director/stopped}"
    local vpnonly_broken=0 vpnonly_routes_broken=0
    if _vpnonly_state_active; then
        _load_vpnonly_minimal
        if vpnonly_needs_repair; then
            local restore_script="${VPD_RESTORE:-$SCRIPT_DIR/lib/fwsnap-restore.sh}"
            if [[ -x $restore_script ]]; then
                "$restore_script" filter >/dev/null 2>&1 || true
            fi
            if vpnonly_needs_repair; then
                vpnonly_broken=1
            fi
        fi
    fi

    if [[ -e $vpd_stopped ]] && _tunnel_director_stopped; then
        [[ $vpnonly_broken -eq 1 ]] || return 0
        acquire_lock "vpn-director"
        vpnonly_needs_repair || return 0
        log "VPN-only direct block drifted; reapplying"
        COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply
        return 0
    fi

    # The fuse's check needs guard.sh, which reads no config at all: firewall.sh and guard.sh alone.
    if [[ ${_MODULES_LOADED:-0} -eq 0 && ${_VPNONLY_LOADED:-0} -eq 0 ]]; then
        if [[ ! -f "$SCRIPT_DIR/lib/guard.sh" ]]; then
            log -l ERROR "Guard library not found: $SCRIPT_DIR/lib/guard.sh - re-run install.sh to reinstall it"
            return 1
        fi
        . "$SCRIPT_DIR/lib/firewall.sh"
        . "$SCRIPT_DIR/lib/guard.sh"
    fi

    if ! _tunnel_director_stopped && _vpnonly_state_active; then
        _load_vpnonly_minimal
        if vpnonly_routes_needs_repair; then
            vpnonly_routes_broken=1
        fi
    fi

    local missing="" fuse=0
    # A look without the lock and without a change first: a quiet minute takes no lock.
    if [[ ! -e $vpd_stopped ]]; then
        guard_fuse_check --look || fuse=1
    fi
    if ! _tunnel_director_stopped; then
        missing="$(vpd_routes_missing)" || missing=""
    fi
    [[ $vpnonly_broken -eq 1 || $vpnonly_routes_broken -eq 1 || $fuse -eq 1 || -n $missing ]] || return 0
    # Something to do. A command that holds the lock may be moving the very rules the fuse's records
    # name - a stop, an apply between its guard sync and its commit - and the look may have caught it
    # half-way: the work waits for a minute in which the lock is free (acquire_lock exits 0 while
    # it is not), and everything is looked at again under it.
    acquire_lock "vpn-director"

    vpnonly_broken=0
    if _vpnonly_state_active; then
        _load_vpnonly_minimal
        if vpnonly_needs_repair; then
            vpnonly_broken=1
        fi
    fi

    if [[ -e $vpd_stopped ]] && _tunnel_director_stopped; then
        [[ $vpnonly_broken -eq 1 ]] || return 0
        log "VPN-only direct block drifted; reapplying"
        COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply
        return 0
    fi

    vpnonly_routes_broken=0
    if ! _tunnel_director_stopped && _vpnonly_state_active; then
        _load_vpnonly_minimal
        if vpnonly_routes_needs_repair; then
            vpnonly_routes_broken=1
            log "VPN-only forced routes drifted; reapplying VPN-only routes offline"
        fi
    fi

    fuse=0
    if [[ ! -e $vpd_stopped ]] && ! guard_fuse_check; then
        fuse=1
        log "The fuse's anchor is gone (a firmware flush?); applying"
    fi
    missing=""
    if ! _tunnel_director_stopped; then
        missing="$(vpd_routes_missing)" || missing=""
    fi
    if [[ -n $missing ]]; then
        log "Tunnel interface back without its route: ${missing//$'\n'/ }; applying Tunnel Director"
    fi
    [[ $vpnonly_broken -eq 1 || $vpnonly_routes_broken -eq 1 || $fuse -eq 1 || -n $missing ]] || return 0
    if [[ $fuse -eq 1 && -e $tun_stopped ]]; then
        log "Tunnel Director is stopped; restoring Xray and the fuse without starting Tunnel Director"
        _recover_xray_fuse_while_tunnel_stopped "$vpnonly_broken"
    elif [[ $fuse -eq 1 ]]; then
        # The fuse comes back with a full apply alone: only its commit puts the anchor in.
        # Full apply also enforces VPN-only before boot wait and country ipsets.
        UNLESS_STOPPED=1 COMPONENT=all cmd_apply
    else
        local vpnonly_rc=0
        if [[ $vpnonly_broken -eq 1 || $vpnonly_routes_broken -eq 1 ]]; then
            if [[ $vpnonly_broken -eq 1 ]]; then
                log "VPN-only direct block drifted; reapplying"
            fi
            # Offline path (no country ipset downloads): repairs VPN-only filter, Rule 4b,
            # and svcroute without blocking on another tunnel's country list. A subshell with
            # errexit on, run as a plain command (shell-conventions.md, "errexit is off inside a
            # function on the left of || or &&"): errexit stays in force inside cmd_apply, and a
            # failure that repeats every minute - a foreign rule at the svcroute preferences, a
            # lost svcroute.lines, Rule 4b refused - ends the subshell alone, so the route
            # another tunnel lost still comes back below. The run returns its status after that.
            set +e
            ( set -e; COMPONENT=vpn-only UNLESS_STOPPED=0 cmd_apply )
            vpnonly_rc=$?
            set -e
            if [[ -n $missing ]]; then
                missing="$(vpd_routes_missing)" || missing=""
            fi
        fi
        if [[ -n $missing ]]; then
            if [[ -e $vpd_stopped ]]; then
                # Tunnel Director was explicitly started after a full stop (TUN_DIR_STARTED_FILE):
                # repair Tunnel Director without removing VPD_STOPPED_FILE or starting Xray.
                UNLESS_STOPPED=0 COMPONENT=tunnel cmd_apply
            else
                UNLESS_STOPPED=1 COMPONENT=tunnel cmd_apply
            fi
        fi
        return "$vpnonly_rc"
    fi
}

# -------------------------------------------------------------------------------------------------
# cmd_platform - print the platform facts the daemons need, as one JSON document
# -------------------------------------------------------------------------------------------------
# Tunnels are listed without "main" - the firmware's, then the interfaces of
# tunnel_director.interfaces; a tunnel whose interface or info lookup
# fails is omitted with a WARN so the rest of the document stays usable. An
# incomplete tunnel inventory aborts: an empty Merlin list is authoritative
# to the failover watch. The document is one line: the daemons read the
# command's combined output, WARN lines included, and take the last non-empty
# line as the document.
# -------------------------------------------------------------------------------------------------
cmd_platform() {
    _load_common

    # The interfaces of tunnel_director.interfaces are tunnels as well. This
    # command takes no lock and loads no config.sh - the daemons run it on every
    # poll - so it reads the one key it needs.
    TUN_DIR_INTERFACES="$(iftunnel_read_config "${VPD_CONFIG_FILE:-/opt/vpn-director/vpn-director.json}")"
    iftunnel_init

    local arch wan pw_file lan_json tunnels_json tunnel_ids
    arch="$(uname -m)"
    wan="$(platform_wan_if)" || wan=""
    pw_file="$(platform_password_file)"
    lan_json="$(platform_lan_ifaces | jq -R . | jq -s -c .)"

    if ! tunnel_ids="$(vpd_tunnels)"; then
        log -l ERROR "platform: cannot read tunnel inventory"
        return 1
    fi

    tunnels_json="[]"
    local id iface info type connected desc
    while IFS= read -r id; do
        [[ -n $id ]] || continue
        [[ $id == main ]] && continue
        if ! iface="$(vpd_tunnel_iface "$id")"; then
            log -l WARN "platform: cannot map tunnel '$id' to an interface; omitted"
            continue
        fi
        if ! info="$(vpd_tunnel_info "$id")"; then
            log -l WARN "platform: no info for tunnel '$id'; omitted"
            continue
        fi
        type="$(printf '%s\n' "$info" | sed -n 1p)"
        connected="$(printf '%s\n' "$info" | sed -n 2p)"
        desc="$(printf '%s\n' "$info" | sed -n 3p)"
        tunnels_json="$(jq -c --argjson list "$tunnels_json" \
            --arg id "$id" --arg iface "$iface" --arg type "$type" \
            --argjson connected "$([[ $connected == 1 ]] && echo true || echo false)" \
            --arg desc "$desc" \
            -n '$list + [{id:$id, iface:$iface, type:$type, connected:$connected, description:$desc}]')"
    done <<< "$tunnel_ids"

    jq -c -n \
        --arg platform "$(platform_name)" \
        --arg arch "$arch" \
        --arg password_file "$pw_file" \
        --argjson lan_ifaces "$lan_json" \
        --arg wan_if "$wan" \
        --argjson tunnels "$tunnels_json" \
        '{platform:$platform, arch:$arch, password_file:$password_file,
          lan_ifaces:$lan_ifaces, wan_if:$wan_if, tunnels:$tunnels}'
}

# -------------------------------------------------------------------------------------------------
# cmd_cron - schedule or drop the daily "update" job through the platform's cron
# -------------------------------------------------------------------------------------------------
cmd_cron() {
    _load_common
    case "$COMPONENT" in
        install)
            # update_ipsets is the job name of the versions before the unified CLI. It is dropped
            # on every install so a router upgraded from one of them does not keep two jobs.
            # `|| true`: the job usually does not exist, and a platform whose cron tool reports
            # that with an error must not abort the install.
            platform_cron_del update_ipsets || true
            # Bare, this call took errexit with it: a platform whose cron tool
            # is missing or refuses ended the CLI with that exit status and no
            # output at all. The platform says what is wrong with it; say that
            # the schedule is the thing that did not happen, and still fail.
            if ! platform_cron_add vpn_director_update "0 3 * * *" "$SCRIPT_DIR/vpn-director.sh update"; then
                log -l ERROR "Failed to schedule the daily ipset update"
                # The platform states what it needs; it does not log (the
                # contract in lib/platform.sh). A platform that needs nothing
                # installed says nothing, and the line above stands alone.
                local cron_req
                if cron_req="$(platform_cron_requirements)"; then
                    log -l ERROR "$cron_req"
                fi
                exit 1
            fi
            log "Scheduled daily ipset update"
            ;;
        remove)
            # Removing a job that is not there is not an error, and S99 stop must not abort here.
            platform_cron_del vpn_director_update || true
            # The legacy job as well, for the reason spelled out in install.
            platform_cron_del update_ipsets || true
            # Keep the minute check (and its marker) while VPN-only direct-WAN blocking is active
            # so self-healing survives S99vpn-director stop/restart.
            if _vpnonly_state_active; then
                log "Kept route check cron job (VPN-only direct block is active)"
            else
                platform_cron_del vpn_director_routes || true
                rm -f "${IFTUNNEL_CRON_MARKER:-/tmp/tunnel_director/routes_cron}"
            fi
            log "Removed daily ipset update"
            ;;
        *)
            echo "Usage: vpn-director cron install|remove" >&2
            exit 1
            ;;
    esac
}

# -------------------------------------------------------------------------------------------------
# cmd_hooks - put the call of our hooks into the firmware's shared hook scripts
# -------------------------------------------------------------------------------------------------
# Asuswrt-Merlin runs /jffs/scripts/<hook>, files shared with the owner and other add-ons: install
# and update run this to put one line of ours into each and keep the rest of it, cutting out the
# body an earlier release wrote (platform_hooks_install). Each line the platform prints is logged,
# a "warn:" one as a WARN. No config and no lock: it touches no rule, and a hook is replaced by a
# rename. Exits 1 when a hook is left without the line. An apply never runs it: a line the owner
# took out stays out until install, an update or this command.
# -------------------------------------------------------------------------------------------------
cmd_hooks() {
    _load_common
    local out line rc=0
    out="$(platform_hooks_install)" || rc=$?
    while IFS= read -r line; do
        case "$line" in
            "ok: "*)   log "${line#ok: }" ;;
            "warn: "*) log -l WARN "${line#warn: }" ;;
            ?*)        log "$line" ;;
        esac
    done <<< "$out"
    return "$rc"
}

###################################################################################################
# Main
###################################################################################################

# Exit early if sourced for testing
[[ $_SOURCE_ONLY -eq 1 ]] && return 0 2>/dev/null || true

case "$COMMAND" in
    help|--help|-h)
        show_help
        ;;
    status)
        cmd_status
        ;;
    apply)
        cmd_apply
        ;;
    stop)
        cmd_stop
        ;;
    restart)
        cmd_restart
        ;;
    update)
        cmd_update
        ;;
    platform)
        cmd_platform
        ;;
    cron)
        cmd_cron
        ;;
    ensure-routes)
        cmd_ensure_routes
        ;;
    hooks)
        cmd_hooks
        ;;
    *)
        echo "Unknown command: $COMMAND" >&2
        echo "Run 'vpn-director --help' for usage" >&2
        exit 1
        ;;
esac
