#!/usr/bin/env bash

###################################################################################################
# ipset.sh - ipset management module for VPN Director
# -------------------------------------------------------------------------------------------------
# Purpose:
#   Modular library for ipset operations: status, ensure, update.
#   Builds country ipsets for Tunnel Director and Xray TPROXY.
#
# Dependencies:
#   - common.sh (log, tmp_file, compute_hash, download_file, ensure_owned_dir)
#   - config.sh (IPS_BDR_DIR)
#
# Public API:
#   ipset_status()          - show loaded ipsets, sizes, cache info
#   ipset_ensure()          - ensure ipset exists (load from cache or download)
#   ipset_update()          - force fresh download of ipset
#
# Internal functions (for testing):
#   _next_pow2()            - round up to next power of 2
#   _calc_ipset_size()      - calculate hashsize from entry count (min 1024)
#   _derive_set_name()      - lowercase or hash for long names (>31 chars)
#   parse_exclude_sets_from_json() - extract exclude codes from tunnels JSON (stdin)
#   _ipset_exists()         - check if ipset exists
#   _ipset_count()          - get entry count
#
# Usage:
#   source lib/ipset.sh              # source and run main if any
#   source lib/ipset.sh --source-only # source only for testing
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
# State directories and files (from merged shared.sh)
###################################################################################################

# State directories
IPS_BUILDER_DIR="/tmp/ipset_builder"
TUN_DIRECTOR_DIR="/tmp/tunnel_director"

# State files
TUN_DIR_HASH="$TUN_DIRECTOR_DIR/tun_dir_rules.sha256"

# Left by a firmware hook that put the chain back from the snapshot of the last
# apply (fwsnap-restore.sh, which names this path itself): the next apply
# rebuilds, and none records the hash until a rebuild has replaced that chain.
TUN_DIR_RESTORED="$TUN_DIRECTOR_DIR/restored"

# Applied tunnels as "<idx> <id>" lines; tunnel.sh re-ensures their routes on
# every apply and releases their tables on stop.
TUN_DIR_TABLES="$TUN_DIRECTOR_DIR/tun_dir_tables"

# Tunnel id when the failover tunnel's route and ip rule are installed.
# The watch reads this so a plain apply can return 0 while Xray membership stays.
TUN_DIR_FAILOVER_READY="$TUN_DIRECTOR_DIR/failover_ready"

# Ensure directories exist, this user's alone (ensure_owned_dir, watchd's OwnedDir policy): root
# keeps its state there and acts on it, the restored marker fwsnap-restore.sh leaves included. A
# missing one is made 0755 whatever the umask, one that group or others can write to loses that
# write. A symlink, no directory or another user's is a WARN, and the run carries on.
for _ips_dir in "$IPS_BUILDER_DIR" "$TUN_DIRECTOR_DIR"; do
    [[ -d ${_ips_dir%/*} ]] || mkdir -p "${_ips_dir%/*}"
    ensure_owned_dir "$_ips_dir" ||
        log -l WARN "$_ips_dir is a symlink, no directory or not this user's alone; its state is used as it is"
done
unset _ips_dir

# Export for use by other modules
export IPS_BUILDER_DIR TUN_DIRECTOR_DIR TUN_DIR_HASH TUN_DIR_RESTORED TUN_DIR_TABLES TUN_DIR_FAILOVER_READY

###################################################################################################
# Constants (defined before --source-only for testability)
###################################################################################################

# All two-letter ISO country codes, lowercase
ALL_COUNTRY_CODES='
ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt
bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh
er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht
hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls
lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni
nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg
sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug
um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
'

# Source URLs for country zone files (priority order)
# 1. Loyalsoldier/geoip via GitHub (MaxMind GeoLite2, weekly)
LOYALSOLDIER_RAW_URL='https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text'
# 2. Loyalsoldier/geoip via jsDelivr CDN (mirror of the same release)
LOYALSOLDIER_JSDELIVR_URL='https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text'
# 3. ipverse/geo-ip-blocks via GitHub (RIR blocks, daily)
IPVERSE_GITHUB_URL='https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country'

# Minimum ratio (%) of unique IPv4 addresses compared to previous accepted list
IPSET_MIN_ADDRESS_RATIO=80

# Freshness thresholds (seconds): 7 days without download, 14 days without content change
IPSET_MAX_DOWNLOAD_AGE=604800
IPSET_MAX_UNCHANGED_AGE=1209600

# Result metadata populated by _download_zone_multi_source on success
_IPSET_LAST_SOURCE=""
_IPSET_LAST_FINGERPRINT=""
_IPSET_LAST_ADDR_COUNT=""

###################################################################################################
# Pure helper functions (defined before --source-only for testability)
###################################################################################################

# -------------------------------------------------------------------------------------------------
# _ipset_boot_wait - defer execution if system just booted
# -------------------------------------------------------------------------------------------------
# Uses MIN_BOOT_TIME and BOOT_WAIT_DELAY from config.sh
# If uptime < MIN_BOOT_TIME, sleep for BOOT_WAIT_DELAY seconds - at most once
# per boot. On Keenetic every NDM hook of the boot burst runs `--wait apply`
# (120 s), and a 60 s sleep under the lock by each successive holder pushed the
# third and later waiters past their budget: `Timed out waiting for lock` at
# every boot. The network only has to be waited for once, so the first instance
# that sleeps records the boot id in a marker and the ones behind it skip the
# sleep. The lock is still taken before this runs, so the semantics for
# stop/restart are unchanged.
#
# The marker counts only while its content equals the current boot id: a /tmp
# that survived a reboot, or a truncated marker, must never suppress the wait.
# A boot id that cannot be read leaves the id empty, which no marker matches -
# the safe direction is to sleep. The marker is written after the sleep, so a
# sleeper that was killed does not mark the wait as done.
#
# Test seams: VPD_PROC_UPTIME, VPD_BOOT_ID_FILE, VPD_BOOT_WAIT_MARKER.
# -------------------------------------------------------------------------------------------------
_ipset_boot_wait() {
    local uptime_secs min_time wait_delay marker boot_id

    # Get config values (default to sensible values if not set)
    min_time="${MIN_BOOT_TIME:-120}"
    wait_delay="${BOOT_WAIT_DELAY:-30}"

    # Skip if wait disabled
    [[ $wait_delay -eq 0 ]] && return 0

    # Get current uptime in seconds
    uptime_secs=$(awk '{ print int($1) }' "${VPD_PROC_UPTIME:-/proc/uptime}")

    [[ $uptime_secs -lt $min_time ]] || return 0

    marker="${VPD_BOOT_WAIT_MARKER:-$IPS_BUILDER_DIR/boot_wait_done}"
    boot_id="$(cat "${VPD_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}" 2>/dev/null || true)"

    if [[ -n $boot_id && "$(cat "$marker" 2>/dev/null || true)" == "$boot_id" ]]; then
        log "Uptime ${uptime_secs}s < ${min_time}s, but an earlier instance already waited this boot; not sleeping again"
        return 0
    fi

    log "Uptime ${uptime_secs}s < ${min_time}s, sleeping ${wait_delay}s..."
    sleep "$wait_delay"
    mkdir -p "$(dirname "$marker")" 2>/dev/null || true
    printf '%s\n' "$boot_id" > "$marker" 2>/dev/null || true
}

# -------------------------------------------------------------------------------------------------
# _next_pow2 - round up to the next power of two (>= 1)
# -------------------------------------------------------------------------------------------------
_next_pow2() {
    local n=${1:-1} p=1

    [[ $n -lt 1 ]] && n=1

    while [[ $p -lt $n ]]; do
        p=$((p<<1))
    done

    printf '%s\n' "$p"
}

# -------------------------------------------------------------------------------------------------
# _calc_ipset_size - calculate ipset hashsize from element count
# -------------------------------------------------------------------------------------------------
# Uses target load factor of ~0.75:
#   - buckets = ceil(4 * n / 3)
#   - round buckets to next power of 2
#   - floor at 1024 for safety
# -------------------------------------------------------------------------------------------------
_calc_ipset_size() {
    local n=${1:-0} floor=1024 buckets

    buckets=$(((4 * n + 2) / 3))
    [[ $buckets -lt $floor ]] && buckets=$floor

    _next_pow2 "$buckets"
}

# -------------------------------------------------------------------------------------------------
# _derive_set_name - return lowercase name or SHA-256 prefix for long names
# -------------------------------------------------------------------------------------------------
# IPset names are limited to 31 characters. For longer names, we use a
# 24-character SHA-256 prefix as a stable alias.
# -------------------------------------------------------------------------------------------------
_derive_set_name() {
    local set="$1" max=31 set_lc hash

    set_lc=$(printf '%s' "$set" | tr 'A-Z' 'a-z')

    # Fits already? Return as-is
    if [[ "${#set_lc}" -le "$max" ]]; then
        printf '%s\n' "$set_lc"
        return 0
    fi

    hash="$(printf '%s' "$set_lc" | compute_hash | cut -c1-24)"

    log -l TRACE "Assigned alias='$hash' for set='$set_lc'" \
        "because set name exceeds $max chars"

    printf '%s\n' "$hash"
}

# -------------------------------------------------------------------------------------------------
# _is_valid_country_code - check if string is a valid 2-letter ISO country code
# -------------------------------------------------------------------------------------------------
_is_valid_country_code() {
    local code="$1"
    local codes=" ${ALL_COUNTRY_CODES//$'\n'/ } "
    [[ $code =~ ^[a-z]{2}$ ]] && [[ $codes == *" $code "* ]]
}

# -------------------------------------------------------------------------------------------------
# _normalize_spec - normalize ipset spec (trim, lowercase, validate)
# -------------------------------------------------------------------------------------------------
# Input: raw spec (single country code only)
# Output: normalized spec or empty string if invalid
# Filters: trims whitespace, lowercases, validates country code
# Note: Combo sets (comma-separated) are no longer supported.
# -------------------------------------------------------------------------------------------------
_normalize_spec() {
    local raw="$1"

    # Remove leading/trailing whitespace and convert to lowercase
    # Note: use 'A-Z' 'a-z' instead of '[:upper:]' '[:lower:]' due to tr bug on some routers
    raw=$(printf '%s' "$raw" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')

    # Empty after trim?
    if [[ -z $raw ]]; then
        return 1
    fi

    # Reject comma-separated specs (combo support removed)
    if [[ $raw == *,* ]]; then
        log -l ERROR "Combo ipsets not supported: '$raw'"
        return 1
    fi

    # Validate as single country code
    if ! _is_valid_country_code "$raw"; then
        log -l ERROR "Invalid country code '$raw'"
        return 1
    fi

    printf '%s\n' "$raw"
}

# -------------------------------------------------------------------------------------------------
# parse_exclude_sets_from_json - extract exclude country codes from tunnels JSON
# -------------------------------------------------------------------------------------------------
# Reads tunnels JSON from stdin, extracts all exclude arrays, validates country codes.
# Output: one valid country code per line, sorted and deduplicated.
# -------------------------------------------------------------------------------------------------
parse_exclude_sets_from_json() {
    # Filter: only process objects with array-type exclude fields
    jq -r '
        [.[] | select(type == "object") | .exclude | select(type == "array") | .[]] | unique | .[]
    ' 2>/dev/null | while read -r code; do
        # Validate against known country codes
        code=$(printf '%s' "$code" | tr 'A-Z' 'a-z')
        if _is_valid_country_code "$code"; then
            printf '%s\n' "$code"
        fi
    done | sort -u
}

###################################################################################################
# IPSet command wrappers (for testing via mocks)
###################################################################################################

# -------------------------------------------------------------------------------------------------
# _ipset_exists - check if an ipset exists
# -------------------------------------------------------------------------------------------------
_ipset_exists() {
    ipset list -n "$1" >/dev/null 2>&1
}

# -------------------------------------------------------------------------------------------------
# _ipset_count - get number of entries in an ipset
# -------------------------------------------------------------------------------------------------
_ipset_count() {
    local name="$1" cnt
    # "Number of entries:" appears only on kernels whose set revision reports
    # it. KeeneticOS's 4.9 kernel prints a header with just "Size in memory:",
    # so the probe comes back empty - and an empty count reads as zero in
    # "[[ $cnt -eq 0 ]]", which reported every freshly built set as empty.
    # The dump is the portable answer: one "add" line per entry, everywhere.
    cnt=$(ipset list "$name" -t 2>/dev/null | awk '/Number of entries:/ { print $4; exit }' || true)
    if [[ -z $cnt ]]; then
        cnt=$(ipset save "$name" 2>/dev/null | grep -c '^add ' || true)
    fi
    printf '%s\n' "${cnt:-0}"
}

###################################################################################################
# Internal helper functions
###################################################################################################

# -------------------------------------------------------------------------------------------------
# _print_create_ipset - generate ipset create command
# -------------------------------------------------------------------------------------------------
_print_create_ipset() {
    local set_name="$1" cnt="${2:-0}" size
    size="$(_calc_ipset_size "$cnt")"

    printf 'create %s hash:net family inet hashsize %s maxelem %s\n' \
        "$set_name" "$size" "$size"
}

# -------------------------------------------------------------------------------------------------
# _print_add_entry - generate ipset add command
# -------------------------------------------------------------------------------------------------
_print_add_entry() {
    printf 'add %s %s\n' "$1" "$2"
}

# -------------------------------------------------------------------------------------------------
# _print_swap_and_destroy - generate ipset swap and destroy commands
# -------------------------------------------------------------------------------------------------
_print_swap_and_destroy() {
    printf 'swap %s %s\n' "$1" "$2"
    printf 'destroy %s\n' "$1"
}

# -------------------------------------------------------------------------------------------------
# _ipset_parse_zone - filter comments/blanks/IPv6 and strictly validate IPv4 CIDRs
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - raw input file
#   $2 - output file receiving clean IPv4 CIDR lines (one per line)
# Returns:
#   0 on valid non-empty IPv4 CIDR list, 1 on empty or invalid input
# -------------------------------------------------------------------------------------------------
_ipset_parse_zone() {
    local in_file="${1:-}" out_file="${2:-}"

    if [[ -z $in_file || -z $out_file || ! -f $in_file || ! -r $in_file ]]; then
        [[ -n $out_file ]] && rm -f "$out_file"
        return 1
    fi

    if ! awk '
        function is_ipv4(s, allow_bare,    parts, n, pstr, p, oct, m, i, v) {
            n = split(s, parts, "/")
            if (n == 1) {
                if (!allow_bare) return 0
            } else if (n == 2) {
                pstr = parts[2]
                if (pstr !~ /^([1-9]|[12][0-9]|3[0-2])$/) return 0
                p = pstr + 0
                if (p < 1 || p > 32) return 0
            } else {
                return 0
            }
            m = split(parts[1], oct, ".")
            if (m != 4) return 0
            for (i = 1; i <= 4; i++) {
                if (oct[i] !~ /^(0|[1-9][0-9]*)$/) return 0
                v = oct[i] + 0
                if (v < 0 || v > 255) return 0
            }
            return 1
        }
        function is_ipv6(s,    parts, n, pstr, p, addr, segs, m, i, last) {
            n = split(s, parts, "/")
            if (n > 2) return 0
            if (n == 2) {
                pstr = parts[2]
                if (pstr !~ /^(0|[1-9][0-9]*)$/) return 0
                p = pstr + 0
                if (p < 0 || p > 128) return 0
            }
            addr = parts[1]
            if (addr !~ /^[0-9A-Fa-f:.]+$/) return 0
            if (index(addr, ":::") > 0) return 0
            m = split(addr, segs, ":")
            if (m < 3) return 0
            last = m
            if (index(addr, ".") > 0) {
                if (!is_ipv4(segs[m], 1)) return 0
                last = m - 1
            }
            for (i = 1; i <= last; i++) {
                if (segs[i] !~ /^[0-9A-Fa-f]{0,4}$/) return 0
            }
            return 1
        }
        {
            gsub(/\r/, "")
            sub(/^[ \t]+/, "")
            sub(/[ \t]+$/, "")
            if ($0 == "" || $0 ~ /^#/) next
            if (index($0, ":") > 0) {
                if (is_ipv6($0)) next
                bad = 1
                exit 1
            }
            if (is_ipv4($0, 0)) {
                print $0
                cnt++
                next
            }
            bad = 1
            exit 1
        }
        END {
            if (bad || cnt < 1) exit 1
        }
    ' "$in_file" > "$out_file"; then
        rm -f "$out_file"
        return 1
    fi

    return 0
}

# -------------------------------------------------------------------------------------------------
# _ipset_analyze_cidrs - canonical merge, unique IPv4 address count and SHA-256 fingerprint
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - file containing IPv4 CIDRs (one per line)
#   $2 - optional "--allow-bare-ipv4" (treats bare a.b.c.d as /32, for ipset save dumps)
# Output (stdout):
#   "<unique_ipv4_count> <64-char-sha256>"
# Returns:
#   0 on success, 1 on empty or invalid input
# -------------------------------------------------------------------------------------------------
_ipset_analyze_cidrs() {
    local cidr_file="${1:-}" allow_bare=0
    [[ ${2:-} == "--allow-bare-ipv4" ]] && allow_bare=1

    if [[ -z $cidr_file || ! -f $cidr_file || ! -r $cidr_file || ! -s $cidr_file ]]; then
        return 1
    fi

    local intervals_tmp merged_tmp total fp
    intervals_tmp=$(tmp_file)
    merged_tmp=$(tmp_file)

    if ! awk -v allow_bare="$allow_bare" '
        BEGIN {
            pow2[0] = 1
            for (i = 1; i <= 32; i++) pow2[i] = pow2[i - 1] * 2
        }
        {
            gsub(/\r/, "")
            sub(/^[ \t]+/, "")
            sub(/[ \t]+$/, "")
            if ($0 == "") next
            n = split($0, parts, "/")
            if (n == 1) {
                if (!allow_bare) { bad = 1; exit 1 }
                p = 32
            } else if (n == 2) {
                if (parts[2] !~ /^([1-9]|[12][0-9]|3[0-2])$/) { bad = 1; exit 1 }
                p = parts[2] + 0
            } else {
                bad = 1; exit 1
            }
            m = split(parts[1], oct, ".")
            if (m != 4) { bad = 1; exit 1 }
            ip = 0
            for (i = 1; i <= 4; i++) {
                if (oct[i] !~ /^(0|[1-9][0-9]*)$/) { bad = 1; exit 1 }
                v = oct[i] + 0
                if (v < 0 || v > 255) { bad = 1; exit 1 }
                ip = ip * 256 + v
            }
            size = pow2[32 - p]
            start = int(ip / size) * size
            end = start + size - 1
            printf "%010.0f %010.0f\n", start, end
            cnt++
        }
        END {
            if (bad || cnt < 1) exit 1
        }
    ' "$cidr_file" > "$intervals_tmp"; then
        rm -f "$intervals_tmp" "$merged_tmp"
        return 1
    fi

    if ! total=$(LC_ALL=C sort "$intervals_tmp" | awk -v out="$merged_tmp" '
        {
            s = $1 + 0
            e = $2 + 0
            if (!have) {
                cur_s = s
                cur_e = e
                have = 1
            } else if (s <= cur_e + 1) {
                if (e > cur_e) cur_e = e
            } else {
                printf "%.0f %.0f\n", cur_s, cur_e > out
                total += (cur_e - cur_s + 1)
                cur_s = s
                cur_e = e
            }
        }
        END {
            if (!have) exit 1
            printf "%.0f %.0f\n", cur_s, cur_e > out
            close(out)
            total += (cur_e - cur_s + 1)
            printf "%.0f\n", total
        }
    '); then
        rm -f "$intervals_tmp" "$merged_tmp"
        return 1
    fi

    if ! fp=$(compute_hash "$merged_tmp"); then
        rm -f "$intervals_tmp" "$merged_tmp"
        return 1
    fi

    rm -f "$intervals_tmp" "$merged_tmp"
    printf '%s %s\n' "$total" "$fp"
    return 0
}

# -------------------------------------------------------------------------------------------------
# _ipset_validate_dump - verify an ipset save dump is readable and structurally valid
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - dump file path
#   $2 - expected ipset name
# Returns:
#   0 if regular readable non-empty file starting with "create <set_name> " and followed solely
#     by valid "add <set_name> <ipv4-or-cidr>" lines (at least one add), else 1
# -------------------------------------------------------------------------------------------------
_ipset_validate_dump() {
    local dump_file="${1:-}" set_name="${2:-}"

    if [[ -z $dump_file || -z $set_name || ! -f $dump_file || -d $dump_file || ! -r $dump_file || ! -s $dump_file ]]; then
        return 1
    fi

    awk -v set_name="$set_name" '
        function is_ipv4(s,    parts, n, pstr, p, oct, m, i, v) {
            n = split(s, parts, "/")
            if (n == 1) {
                # bare IPv4 (/32) as emitted by ipset save
            } else if (n == 2) {
                pstr = parts[2]
                if (pstr !~ /^([1-9]|[12][0-9]|3[0-2])$/) return 0
                p = pstr + 0
                if (p < 1 || p > 32) return 0
            } else {
                return 0
            }
            m = split(parts[1], oct, ".")
            if (m != 4) return 0
            for (i = 1; i <= 4; i++) {
                if (oct[i] !~ /^(0|[1-9][0-9]*)$/) return 0
                v = oct[i] + 0
                if (v < 0 || v > 255) return 0
            }
            return 1
        }
        {
            gsub(/\r/, "")
            if (NR == 1) {
                if (index($0, "create " set_name " ") != 1) {
                    bad = 1
                    exit 1
                }
                next
            }
            if ($0 == "") next
            if (NF != 3 || $1 != "add" || $2 != set_name || !is_ipv4($3)) {
                bad = 1
                exit 1
            }
            adds++
        }
        END {
            if (bad || adds < 1) exit 1
        }
    ' "$dump_file"
}

# -------------------------------------------------------------------------------------------------
# _ipset_check_truncation - check new address count meets IPSET_MIN_ADDRESS_RATIO% of previous
# -------------------------------------------------------------------------------------------------
# Uses POSIX awk (53-bit exact integers) so counts * 100 never overflow 32-bit signed integers.
# Args:
#   $1 - new unique IPv4 address count
#   $2 - previous unique IPv4 address count (<= 0 disables check)
# Returns:
#   0 if accepted, 1 if truncated
# -------------------------------------------------------------------------------------------------
_ipset_check_truncation() {
    local new_count="${1:-}" prev_count="${2:-0}"

    [[ $new_count =~ ^[0-9]+$ && $prev_count =~ ^[0-9]+$ ]] || return 1

    awk -v n="$new_count" -v p="$prev_count" -v r="${IPSET_MIN_ADDRESS_RATIO:-80}" '
        BEGIN {
            if (p <= 0) exit 0
            exit (n * 100 >= p * r) ? 0 : 1
        }
    '
}

# -------------------------------------------------------------------------------------------------
# _ipset_prev_address_count - baseline unique IPv4 address count for truncation guard
# -------------------------------------------------------------------------------------------------
# Reads state.json first; falls back to existing valid <cc>.dump (upgrade path before first
# state.json write). Prints 0 when no baseline exists.
# -------------------------------------------------------------------------------------------------
_ipset_prev_address_count() {
    local cc="${1:-}" dump_dir="${2:-}"
    local state_file="${dump_dir}/state.json" dump="${dump_dir}/${cc}.dump"
    local val=""

    if [[ -n $dump_dir && -f $state_file && ! -d $state_file && -r $state_file ]]; then
        val=$(jq -r --arg cc "$cc" '
            if type == "object" and .version == 1
               and (.countries | type) == "object"
               and (.countries[$cc] | type) == "object"
               and (.countries[$cc].address_count | type) == "number"
               and .countries[$cc].address_count > 0
               and (.countries[$cc].address_count | floor) == .countries[$cc].address_count
            then (.countries[$cc].address_count | tostring)
            else empty end
        ' "$state_file" 2>/dev/null || true)
        if [[ $val =~ ^[1-9][0-9]*$ ]]; then
            printf '%s\n' "$val"
            return 0
        fi
    fi

    if [[ -n $dump_dir ]] && _ipset_validate_dump "$dump" "$cc"; then
        local cidrs_tmp res
        cidrs_tmp=$(tmp_file)
        awk 'NR > 1 && $1 == "add" { print $3 }' "$dump" > "$cidrs_tmp" || true
        if res=$(_ipset_analyze_cidrs "$cidrs_tmp" --allow-bare-ipv4); then
            rm -f "$cidrs_tmp"
            printf '%s\n' "${res%% *}"
            return 0
        fi
        rm -f "$cidrs_tmp"
    fi

    printf '0\n'
    return 0
}

# -------------------------------------------------------------------------------------------------
# _ipset_state_update - atomically update <dump_dir>/state.json with accepted download metadata
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - dump directory (<data_dir>/ipsets)
#   $2 - country code
#   $3 - logical source ID (loyalsoldier | ipverse | manual)
#   $4 - 64-char SHA-256 fingerprint of merged IPv4 intervals
#   $5 - unique IPv4 address count
#   $6 - optional unix timestamp (defaults to VPD_NOW or date +%s)
# -------------------------------------------------------------------------------------------------
_ipset_state_update() {
    local dump_dir="${1:-}" cc="${2:-}" src="${3:-}" fp="${4:-}" count="${5:-}"
    local now="${6:-${VPD_NOW:-$(date +%s)}}"
    local state_file="${dump_dir}/state.json"
    local base_json='{"version":1,"countries":{}}' tmp_state

    [[ -n $dump_dir && -n $cc && -n $src && -n $fp ]] || return 1
    [[ $count =~ ^[0-9]+$ && $now =~ ^[0-9]+$ ]] || return 1

    mkdir -p "$dump_dir"

    if [[ -e $state_file || -L $state_file ]]; then
        if [[ -f $state_file && ! -d $state_file && -r $state_file ]] &&
           jq -e 'type == "object" and .version == 1 and (.countries | type) == "object"' "$state_file" >/dev/null 2>&1; then
            base_json=$(cat "$state_file")
        else
            log -l WARN "IPSet state file $state_file is unreadable or corrupt; reinitializing"
        fi
    fi

    if ! tmp_state=$(mktemp "${dump_dir}/.state.json.XXXXXX"); then
        log -l ERROR "Failed to create temp state file in $dump_dir"
        return 1
    fi

    if ! printf '%s\n' "$base_json" | jq \
        --arg cc "$cc" \
        --arg src "$src" \
        --arg fp "$fp" \
        --argjson count "$count" \
        --argjson now "$now" '
        .version = 1
        | .countries = (if (.countries | type) == "object" then .countries else {} end)
        | (if (.countries[$cc] | type) == "object" then .countries[$cc] else {} end) as $cobj
        | (if ($cobj.sources | type) == "object" then $cobj.sources else {} end) as $srcs
        | (if ($srcs[$src] | type) == "object" then $srcs[$src] else {} end) as $prev
        | (if $prev.fingerprint == $fp
              and ($prev.last_changed_at | type) == "number"
              and $prev.last_changed_at > 0
              and ($prev.last_changed_at | floor) == $prev.last_changed_at
           then $prev.last_changed_at
           else $now end) as $changed_at
        | .countries[$cc] = ($cobj + {
            active_source: $src,
            last_accepted_at: $now,
            address_count: $count,
            sources: ($srcs + {
              ($src): {
                fingerprint: $fp,
                last_changed_at: $changed_at,
                last_seen_at: $now,
                address_count: $count
              }
            })
          })
    ' > "$tmp_state"; then
        rm -f "$tmp_state"
        return 1
    fi

    if ! chmod 644 "$tmp_state" || ! mv -f "$tmp_state" "$state_file"; then
        rm -f "$tmp_state"
        return 1
    fi

    return 0
}

# -------------------------------------------------------------------------------------------------
# _try_download_zone - download zone file from URL, filter comments/IPv6, validate IPv4 CIDRs
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - URL to download from
#   $2 - temporary file path for download
#   $3 - destination file path
# Returns:
#   0 on success, 1 on failure (download error, invalid format)
# -------------------------------------------------------------------------------------------------
_try_download_zone() {
    local url="$1" tmp_file="$2" dest="$3"

    # Download with 30 sec timeout
    if ! download_file "$url" "$tmp_file" 30; then
        rm -f "$tmp_file"
        return 1
    fi

    if ! _ipset_parse_zone "$tmp_file" "$dest"; then
        log -l DEBUG "Invalid CIDR format from $url"
        rm -f "$tmp_file"
        return 1
    fi

    rm -f "$tmp_file"
    return 0
}

# -------------------------------------------------------------------------------------------------
# _try_manual_fallback - prompt user to manually download zone file (interactive only)
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - country code
#   $2 - destination file path
# Returns:
#   0 on success, 1 on failure or non-interactive mode
# -------------------------------------------------------------------------------------------------
_try_manual_fallback() {
    local cc="$1" dest="$2"
    local fallback_path="/tmp/${cc}.zone"

    # Only in interactive mode
    [[ ! -t 0 ]] && return 1

    printf '\n'
    printf 'All automatic sources failed for: %s\n' "$cc"
    printf 'Please download manually and place at: %s\n' "$fallback_path"
    printf 'Press Enter when ready (or Ctrl+C to cancel): '
    read -r

    if [[ -f "$fallback_path" ]]; then
        if _ipset_parse_zone "$fallback_path" "$dest"; then
            log "Using manually provided zone for '$cc'"
            return 0
        fi
        rm -f "$dest"
    fi

    log -l ERROR "Manual fallback failed for '$cc'"
    return 1
}

# -------------------------------------------------------------------------------------------------
# _download_zone_multi_source - download zone file trying multiple sources
# -------------------------------------------------------------------------------------------------
# Tries sources in priority order:
#   1. Loyalsoldier/geoip via GitHub raw (logical source: loyalsoldier)
#   2. Loyalsoldier/geoip via jsDelivr CDN (logical source: loyalsoldier)
#   3. ipverse/geo-ip-blocks via GitHub (logical source: ipverse)
#   4. Manual fallback (interactive only; logical source: manual)
#
# Args:
#   $1 - country code (2-letter ISO)
#   $2 - destination file path
#   $3 - optional dump directory (enables 80% truncation guard against previous baseline)
# Side effects on success:
#   Sets _IPSET_LAST_SOURCE, _IPSET_LAST_FINGERPRINT, _IPSET_LAST_ADDR_COUNT
# Returns:
#   0 on success, 1 if all sources failed or were rejected
# -------------------------------------------------------------------------------------------------
_download_zone_multi_source() {
    local cc="$1" dest="$2" dump_dir="${3:-}"
    local tmp_file prev_count=0 entry label logical_src url analysis new_count new_fp

    _IPSET_LAST_SOURCE=""
    _IPSET_LAST_FINGERPRINT=""
    _IPSET_LAST_ADDR_COUNT=""

    if [[ -n $dump_dir ]]; then
        prev_count=$(_ipset_prev_address_count "$cc" "$dump_dir")
    fi

    tmp_file=$(tmp_file)

    local -a sources=(
        "loyalsoldier-raw|loyalsoldier|${LOYALSOLDIER_RAW_URL}/${cc}.txt"
        "loyalsoldier-jsdelivr|loyalsoldier|${LOYALSOLDIER_JSDELIVR_URL}/${cc}.txt"
        "ipverse|ipverse|${IPVERSE_GITHUB_URL}/${cc}/${cc}-ipv4.txt"
    )

    for entry in "${sources[@]}"; do
        IFS='|' read -r label logical_src url <<< "$entry"
        log "Trying $label for '$cc'..."
        if ! _try_download_zone "$url" "$tmp_file" "$dest"; then
            log -l ERROR "$label failed for '$cc'"
            continue
        fi
        if ! analysis=$(_ipset_analyze_cidrs "$dest"); then
            log -l ERROR "$label analysis failed for '$cc'"
            rm -f "$dest"
            continue
        fi
        read -r new_count new_fp <<< "$analysis"
        if ! _ipset_check_truncation "$new_count" "$prev_count"; then
            log -l WARN "$label rejected for '$cc': truncated ($new_count addresses < ${IPSET_MIN_ADDRESS_RATIO}% of previous $prev_count)"
            rm -f "$dest"
            continue
        fi
        _IPSET_LAST_SOURCE="$logical_src"
        _IPSET_LAST_FINGERPRINT="$new_fp"
        _IPSET_LAST_ADDR_COUNT="$new_count"
        log "Downloaded zone for '$cc' from $label ($new_count IPv4 addresses)"
        rm -f "$tmp_file"
        return 0
    done

    # Source 4: Manual fallback (interactive only)
    if _try_manual_fallback "$cc" "$dest"; then
        if analysis=$(_ipset_analyze_cidrs "$dest"); then
            read -r new_count new_fp <<< "$analysis"
            if ! _ipset_check_truncation "$new_count" "$prev_count"; then
                log -l WARN "Manual zone for '$cc' is below ${IPSET_MIN_ADDRESS_RATIO}% of previous ($new_count vs $prev_count); accepting manual override"
            fi
            _IPSET_LAST_SOURCE="manual"
            _IPSET_LAST_FINGERPRINT="$new_fp"
            _IPSET_LAST_ADDR_COUNT="$new_count"
            rm -f "$tmp_file"
            return 0
        fi
        rm -f "$dest"
    fi

    rm -f "$tmp_file"
    return 1
}

# -------------------------------------------------------------------------------------------------
# _restore_from_cache - restore ipset from dump file
# -------------------------------------------------------------------------------------------------
# Returns 0 on success, 1 if restore failed or dump not found.
# Uses atomic swap for existing sets.
# -------------------------------------------------------------------------------------------------
_restore_from_cache() {
    local set_name="$1" dump="$2" force="${3:-0}"
    local cnt rc=0

    # If forcing update or dump missing, signal caller to rebuild
    if [[ $force -eq 1 ]] || [[ ! -f $dump ]]; then
        return 1
    fi

    # Validate dump structure before handing it to ipset restore -! (which ignores errors)
    if ! _ipset_validate_dump "$dump" "$set_name"; then
        log -l WARN "Cached dump for ipset '$set_name' is unreadable or corrupt; will rebuild"
        return 1
    fi

    if _ipset_exists "$set_name"; then
        # Existing set: restore into a temp clone, then swap
        local tmp_set="${set_name}_tmp" restore_script
        restore_script=$(tmp_file)
        ipset destroy "$tmp_set" 2>/dev/null || true

        {
            sed -e "s/^create $set_name /create $tmp_set /" \
                -e "s/^add $set_name /add $tmp_set /" "$dump"
            _print_swap_and_destroy "$tmp_set" "$set_name"
        } > "$restore_script"

        ipset restore -! < "$restore_script" || rc=$?
        rm -f "$restore_script"
    else
        # Set doesn't exist yet - restore directly
        ipset restore -! < "$dump" || rc=$?
    fi

    if [[ $rc -ne 0 ]]; then
        log -l WARN "Restore failed for ipset '$set_name'; will rebuild"
        return 1
    fi

    cnt=$(_ipset_count "$set_name")
    log "Restored ipset '$set_name' from dump ($cnt entries)"

    return 0
}

# -------------------------------------------------------------------------------------------------
# _build_country_ipset - build a country ipset from configured multi-source list
# -------------------------------------------------------------------------------------------------
_build_country_ipset() {
    local cc="$1" dump_dir="$2"
    local set_name="$cc"
    local dump="${dump_dir}/${set_name}.dump"
    local target_set cidr_list restore_script tmp_dump
    local cnt=0 rc=0

    log "Building country ipset '$set_name'..."

    # Decide whether we need a temporary set (for "hot" updates) or in-place create
    if _ipset_exists "$set_name"; then
        target_set="${set_name}_tmp"
        ipset destroy "$target_set" 2>/dev/null || true
    else
        target_set="$set_name"
    fi

    # Download CIDR list (with 80% truncation guard against baseline in dump_dir)
    cidr_list=$(tmp_file)
    if ! _download_zone_multi_source "$cc" "$cidr_list" "$dump_dir"; then
        rm -f "$cidr_list"
        return 1
    fi

    cnt=$(wc -l < "$cidr_list")
    log "Total CIDRs for ipset '$set_name': $cnt"

    # Generate an ipset-restore script
    restore_script=$(tmp_file)
    {
        _print_create_ipset "$target_set" "$cnt"

        while IFS= read -r line; do
            [[ -n $line ]] || continue
            _print_add_entry "$target_set" "$line"
        done < "$cidr_list"

        if [[ $target_set != "$set_name" ]]; then
            _print_swap_and_destroy "$target_set" "$set_name"
        fi
    } > "$restore_script"

    # Apply
    log "Applying ipset '$set_name'..."
    ipset restore -! < "$restore_script" || rc=$?
    rm -f "$restore_script" "$cidr_list"

    if [[ $rc -ne 0 ]]; then
        log -l ERROR "Failed to build ipset '$set_name'"
        return 1
    fi

    # Save dump atomically in dump_dir (never truncate existing dump in place)
    mkdir -p "$dump_dir"
    if ! tmp_dump=$(mktemp "${dump_dir}/.${set_name}.dump.XXXXXX"); then
        log -l ERROR "Failed to create temp dump file for ipset '$set_name'"
        return 1
    fi
    if ! ipset save "$set_name" > "$tmp_dump" || ! _ipset_validate_dump "$tmp_dump" "$set_name"; then
        rm -f "$tmp_dump"
        log -l ERROR "Failed to save valid dump for ipset '$set_name'"
        return 1
    fi
    if ! chmod 644 "$tmp_dump" || ! mv -f "$tmp_dump" "$dump"; then
        rm -f "$tmp_dump"
        log -l ERROR "Failed to replace dump for ipset '$set_name'"
        return 1
    fi

    # Record accepted source, fingerprint and timestamps in state.json
    if [[ -n ${_IPSET_LAST_SOURCE:-} && -n ${_IPSET_LAST_FINGERPRINT:-} && -n ${_IPSET_LAST_ADDR_COUNT:-} ]]; then
        if ! _ipset_state_update "$dump_dir" "$cc" "$_IPSET_LAST_SOURCE" "$_IPSET_LAST_FINGERPRINT" "$_IPSET_LAST_ADDR_COUNT"; then
            log -l WARN "Failed to update ipset state for '$cc'"
        fi
    fi

    cnt=$(_ipset_count "$set_name")
    if [[ $target_set == "$set_name" ]]; then
        log "Created new ipset '$set_name' ($cnt entries)"
    else
        log "Updated existing ipset '$set_name' ($cnt entries)"
    fi

    if [[ $cnt -eq 0 ]]; then
        log -l WARN "ipset '$set_name' is empty"
    fi

    return 0
}


###################################################################################################
# Public API
###################################################################################################

# -------------------------------------------------------------------------------------------------
# _ipset_configured_countries - sorted unique valid country codes from config
# -------------------------------------------------------------------------------------------------
# Combines TUN_DIR_TUNNELS_JSON (.exclude) and XRAY_EXCLUDE_SETS, ignoring IPv4 entries and
# unknown codes, matching tunnel_get_required_ipsets + tproxy_get_required_ipsets.
# -------------------------------------------------------------------------------------------------
_ipset_configured_countries() {
    local -a xray_arr=()
    local code

    {
        if [[ -n ${TUN_DIR_TUNNELS_JSON:-} && ${TUN_DIR_TUNNELS_JSON:-} != "{}" ]]; then
            printf '%s\n' "$TUN_DIR_TUNNELS_JSON" | parse_exclude_sets_from_json
        fi
        if [[ -n ${XRAY_EXCLUDE_SETS:-} ]]; then
            read -ra xray_arr <<< "$XRAY_EXCLUDE_SETS"
            for code in "${xray_arr[@]}"; do
                [[ -n $code ]] || continue
                code=$(printf '%s' "$code" | tr 'A-Z' 'a-z')
                if _is_valid_country_code "$code"; then
                    printf '%s\n' "$code"
                fi
            done
        fi
    } | LC_ALL=C sort -u
}

# -------------------------------------------------------------------------------------------------
# _ipset_file_mtime - print file modification time as unix epoch seconds (portable)
# -------------------------------------------------------------------------------------------------
_ipset_file_mtime() {
    local f="${1:-}" ts=""
    [[ -n $f && -e $f ]] || return 1

    ts=$(stat -c %Y "$f" 2>/dev/null || true)
    if [[ $ts =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$ts"
        return 0
    fi

    ts=$(date -r "$f" +%s 2>/dev/null || true)
    if [[ $ts =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$ts"
        return 0
    fi

    return 1
}

# -------------------------------------------------------------------------------------------------
# _ipset_health_check - evaluate country ipset dumps and state.json freshness
# -------------------------------------------------------------------------------------------------
# Twin of server/internal/ipsethealth.Evaluate (pinned by testdata/ipset_health/).
# Args:
#   $1 - dump directory (<data_dir>/ipsets)
#   $2 - current unix timestamp
#   $3... - configured 2-letter country codes
# Output (stdout):
#   One human-readable reason per line when unhealthy; empty when healthy.
# Returns:
#   0 when healthy, 1 when one or more reasons exist.
# -------------------------------------------------------------------------------------------------
_ipset_health_check() {
    local dump_dir="${1:-}" now="${2:-}"
    shift 2 2>/dev/null || return 0

    [[ $# -gt 0 ]] || return 0

    local -a countries=() reasons=()
    local c cc dump valid_dumps=" "
    while IFS= read -r c; do
        [[ -n $c ]] && countries+=("$c")
    done < <(printf '%s\n' "$@" | LC_ALL=C sort -u)

    [[ ${#countries[@]} -gt 0 ]] || return 0

    # 1. Dump existence & structural validation per country
    for cc in "${countries[@]}"; do
        dump="${dump_dir}/${cc}.dump"
        if [[ ! -e $dump && ! -L $dump ]]; then
            reasons+=("${cc}: cache dump missing")
        elif _ipset_validate_dump "$dump" "$cc"; then
            valid_dumps+="${cc} "
        else
            reasons+=("${cc}: cache dump unreadable or corrupt")
        fi
    done

    # 2. state.json schema validation (absent is allowed for upgrade grace)
    local state_file="${dump_dir}/state.json"
    local state_present=0 state_ok=0
    if [[ -e $state_file || -L $state_file ]]; then
        state_present=1
        if [[ -f $state_file && ! -d $state_file && -r $state_file ]] &&
           jq -e 'type == "object" and .version == 1 and (.countries | type) == "object"' "$state_file" >/dev/null 2>&1; then
            state_ok=1
        else
            reasons+=("state.json is unreadable or corrupt")
        fi
    fi

    # 3 & 4. Download recency (per country, >7d) and content freshness (all countries, >14d)
    if [[ $state_present -eq 0 || $state_ok -eq 1 ]]; then
        local newest_change=0 have_change=0
        local accepted changed mtime days info
        for cc in "${countries[@]}"; do
            accepted=""
            changed=""
            if [[ $state_ok -eq 1 ]]; then
                info=$(jq -r --arg cc "$cc" '
                    (.countries[$cc] // null) as $c
                    | if ($c | type) != "object" then "|"
                      else
                        (if ($c.last_accepted_at | type) == "number" and $c.last_accepted_at > 0 and ($c.last_accepted_at | floor) == $c.last_accepted_at
                         then ($c.last_accepted_at | tostring) else "" end) as $acc
                        | (if ($c.active_source | type) == "string" and ($c.sources | type) == "object"
                              and ($c.sources[$c.active_source] | type) == "object"
                              and ($c.sources[$c.active_source].last_changed_at | type) == "number"
                              and $c.sources[$c.active_source].last_changed_at > 0
                              and ($c.sources[$c.active_source].last_changed_at | floor) == $c.sources[$c.active_source].last_changed_at
                           then ($c.sources[$c.active_source].last_changed_at | tostring) else "" end) as $chg
                        | "\($acc)|\($chg)"
                      end
                ' "$state_file" 2>/dev/null || printf '|\n')
                IFS='|' read -r accepted changed <<< "$info"
            fi

            if [[ $accepted =~ ^[1-9][0-9]*$ ]]; then
                if awk -v now="$now" -v ts="$accepted" -v lim="$IPSET_MAX_DOWNLOAD_AGE" \
                    'BEGIN { exit (now > ts && (now - ts) > lim) ? 0 : 1 }'; then
                    days=$(awk -v now="$now" -v ts="$accepted" 'BEGIN { printf "%.0f\n", int((now - ts) / 86400) }')
                    reasons+=("${cc}: no accepted download for ${days}d (>7d)")
                fi
            elif [[ $valid_dumps == *" $cc "* ]]; then
                # Upgrade grace: no state.json entry for this country yet -> check dump mtime
                if mtime=$(_ipset_file_mtime "${dump_dir}/${cc}.dump"); then
                    if awk -v now="$now" -v ts="$mtime" -v lim="$IPSET_MAX_DOWNLOAD_AGE" \
                        'BEGIN { exit (now > ts && (now - ts) > lim) ? 0 : 1 }'; then
                        days=$(awk -v now="$now" -v ts="$mtime" 'BEGIN { printf "%.0f\n", int((now - ts) / 86400) }')
                        reasons+=("${cc}: no accepted download for ${days}d (>7d)")
                    fi
                elif [[ -n "$(find "${dump_dir}/${cc}.dump" -mtime +6 -print 2>/dev/null || true)" ]]; then
                    reasons+=("${cc}: no accepted download for >7d")
                fi
            fi

            if [[ $changed =~ ^[1-9][0-9]*$ ]]; then
                if [[ $have_change -eq 0 ]] || awk -v c="$changed" -v n="$newest_change" 'BEGIN { exit (c > n) ? 0 : 1 }'; then
                    newest_change="$changed"
                    have_change=1
                fi
            fi
        done

        if [[ $have_change -eq 1 ]]; then
            if awk -v now="$now" -v ts="$newest_change" -v lim="$IPSET_MAX_UNCHANGED_AGE" \
                'BEGIN { exit (now > ts && (now - ts) > lim) ? 0 : 1 }'; then
                days=$(awk -v now="$now" -v ts="$newest_change" 'BEGIN { printf "%.0f\n", int((now - ts) / 86400) }')
                reasons+=("country IP lists unchanged for ${days}d (>14d)")
            fi
        fi
    fi

    if [[ ${#reasons[@]} -gt 0 ]]; then
        printf '%s\n' "${reasons[@]}"
        return 1
    fi

    return 0
}

# -------------------------------------------------------------------------------------------------
# ipset_status - show ipset information
# -------------------------------------------------------------------------------------------------
ipset_status() {
    local ipsets

    printf '%s\n' "=== IPSet Status ==="
    printf '\n'

    # List all ipsets
    ipsets=$(ipset list -n 2>/dev/null | sort || true)

    if [[ -z $ipsets ]]; then
        printf '%s\n' "No ipsets loaded."
    else
        printf '%-24s %10s %s\n' "Name" "Entries" "Type"
        printf '%-24s %10s %s\n' "----" "-------" "----"

        while IFS= read -r name; do
            local info type entries
            # Guard against concurrent set removal: if lookup fails, skip this set.
            # "-t" asks for the header alone. Without it the kernel also prints every
            # member - 148 KiB for a 9657-entry "ru" - and the awk below stops at the
            # header line, leaving that listing half-written in a full pipe. The
            # writer then takes SIGPIPE, pipefail makes it 141, and errexit ends the
            # report where it stands: every set sorting after the big one vanished,
            # and so did the Tunnel Director and Xray sections.
            if ! info=$(ipset list "$name" -t 2>/dev/null); then
                continue
            fi
            type=$(printf '%s\n' "$info" | awk '/^Type:/ { print $2 }')
            entries=$(printf '%s\n' "$info" | awk '/Number of entries:/ { print $4; exit }')
            # Same kernels as in _ipset_count: no count in the header.
            [[ -n $entries ]] || entries=$(_ipset_count "$name")
            printf '%-24s %10s %s\n' "$name" "${entries:-0}" "${type:-unknown}"
        done <<< "$ipsets"
    fi

    # Compact freshness summary & health warnings for configured country sets
    local -a configured=()
    local c
    while IFS= read -r c; do
        [[ -n $c ]] && configured+=("$c")
    done < <(_ipset_configured_countries)

    if [[ ${#configured[@]} -gt 0 ]]; then
        local dump_dir="${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets"
        local state_file="${dump_dir}/state.json"
        local now="${VPD_NOW:-$(date +%s)}"
        local state_present=0 state_ok=0
        if [[ -e $state_file || -L $state_file ]]; then
            state_present=1
            if [[ -f $state_file && ! -d $state_file && -r $state_file ]] &&
               jq -e 'type == "object" and .version == 1 and (.countries | type) == "object"' "$state_file" >/dev/null 2>&1; then
                state_ok=1
            fi
        fi

        local summary="" cc item info src acc chg upd_d chg_d
        for cc in "${configured[@]}"; do
            item=""
            if [[ $state_ok -eq 1 ]]; then
                info=$(jq -r --arg cc "$cc" '
                    (.countries[$cc] // null) as $c
                    | if ($c | type) != "object" then "||"
                      else
                        (if ($c.active_source | type) == "string"
                            and ($c.active_source | contains("|") | not)
                            and ($c.active_source | contains("\n") | not)
                            and ($c.active_source | contains("\r") | not)
                         then $c.active_source else "" end) as $s
                        | (if ($c.last_accepted_at | type) == "number" and $c.last_accepted_at > 0 and ($c.last_accepted_at | floor) == $c.last_accepted_at
                           then ($c.last_accepted_at | tostring) else "" end) as $a
                        | (if $s != "" and ($c.sources | type) == "object" and ($c.sources[$s] | type) == "object"
                              and ($c.sources[$s].last_changed_at | type) == "number"
                              and $c.sources[$s].last_changed_at > 0
                              and ($c.sources[$s].last_changed_at | floor) == $c.sources[$s].last_changed_at
                           then ($c.sources[$s].last_changed_at | tostring) else "" end) as $ch
                        | "\($s)|\($a)|\($ch)"
                      end
                ' "$state_file" 2>/dev/null || printf '||\n')
                IFS='|' read -r src acc chg <<< "$info"
                if [[ -n $src && $acc =~ ^[1-9][0-9]*$ ]]; then
                    upd_d=$(awk -v now="$now" -v ts="$acc" 'BEGIN { d = (now > ts) ? int((now - ts) / 86400) : 0; printf "%.0f\n", d }')
                    if [[ $chg =~ ^[1-9][0-9]*$ ]]; then
                        chg_d=$(awk -v now="$now" -v ts="$chg" 'BEGIN { d = (now > ts) ? int((now - ts) / 86400) : 0; printf "%.0f\n", d }')
                        item="${cc} (${src}, updated ${upd_d}d ago, changed ${chg_d}d ago)"
                    else
                        item="${cc} (${src}, updated ${upd_d}d ago)"
                    fi
                fi
            fi
            if [[ -z $item ]]; then
                if _ipset_validate_dump "${dump_dir}/${cc}.dump" "$cc"; then
                    if [[ $state_present -eq 1 && $state_ok -eq 0 ]]; then
                        item="${cc} (cached dump, state unreadable)"
                    else
                        item="${cc} (cached dump, awaiting first update)"
                    fi
                else
                    item="${cc} (no valid dump)"
                fi
            fi
            summary="${summary:+${summary}, }${item}"
        done

        printf '\n'
        printf 'Configured sets: %s\n' "$summary"

        local health_out reason
        health_out=$(_ipset_health_check "$dump_dir" "$now" "${configured[@]}" || true)
        if [[ -n $health_out ]]; then
            while IFS= read -r reason; do
                [[ -n $reason ]] && printf 'WARNING: %s\n' "$reason"
            done <<< "$health_out"
        fi
    fi

    printf '\n'
    return 0
}

# -------------------------------------------------------------------------------------------------
# ipset_ensure - ensure ipset exists (load from cache or download)
# -------------------------------------------------------------------------------------------------
# Usage:
#   ipset_ensure "ru"           # ensure country ipset 'ru' exists
#
# Input is normalized and validated (trim, lowercase, valid ISO codes).
# Combo sets (comma-separated) are no longer supported.
# -------------------------------------------------------------------------------------------------
ipset_ensure() {
    local raw_spec="$1" spec
    local dump_dir="${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets"

    # Normalize and validate input
    if ! spec=$(_normalize_spec "$raw_spec"); then
        log -l ERROR "ipset_ensure: invalid spec '$raw_spec'"
        return 1
    fi

    mkdir -p "$dump_dir"

    # Single country set only (combo support removed)
    local set_name="$spec"
    local dump="${dump_dir}/${set_name}.dump"

    # Try restore from cache first (skip if IPSET_FORCE_UPDATE is set)
    if _restore_from_cache "$set_name" "$dump" "${IPSET_FORCE_UPDATE:-0}"; then
        return 0
    fi

    # Need to download and build
    _build_country_ipset "$spec" "$dump_dir"
}

# -------------------------------------------------------------------------------------------------
# ipset_update - force fresh download of ipset
# -------------------------------------------------------------------------------------------------
# Usage:
#   ipset_update "ru"           # force update country ipset 'ru'
#
# Input is normalized and validated (trim, lowercase, valid ISO codes).
# Combo sets (comma-separated) are no longer supported.
# -------------------------------------------------------------------------------------------------
ipset_update() {
    local raw_spec="$1" spec
    local dump_dir="${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets"

    # Normalize and validate input
    if ! spec=$(_normalize_spec "$raw_spec"); then
        log -l ERROR "ipset_update: invalid spec '$raw_spec'"
        return 1
    fi

    mkdir -p "$dump_dir"

    # Single country set - force rebuild
    _build_country_ipset "$spec" "$dump_dir"
}

# -------------------------------------------------------------------------------------------------
# ipset_cleanup - remove orphaned ipsets (placeholder for future implementation)
# -------------------------------------------------------------------------------------------------
ipset_cleanup() {
    log -l WARN "ipset_cleanup: not yet implemented"
    # TODO: Compare loaded ipsets with rules and remove orphans
    return 0
}

###################################################################################################
# Allow sourcing for testing
###################################################################################################
if [[ ${1:-} == "--source-only" ]]; then
    # shellcheck disable=SC2317
    return 0 2>/dev/null || exit 0
fi
