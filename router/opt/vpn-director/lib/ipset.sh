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
#   - jq (the facts and the verdict of the country lists)
#
# Public API:
#   ipset_status()          - show loaded ipsets, sizes, cache info
#   ipset_ensure()          - ensure ipset exists (load from cache or download)
#   ipset_update()          - download a fresh list of a country and build its set from it
#   ipset_update_all()      - ipset_update every country; IPSET_NOT_UPDATED, IPSET_MISSING
#   ipset_facts_prune()     - drop the facts of countries no longer required
#
# Internal functions (for testing):
#   _next_pow2()            - round up to next power of 2
#   _calc_ipset_size()      - calculate hashsize from entry count (min 1024)
#   _derive_set_name()      - lowercase or hash for long names (>31 chars)
#   parse_exclude_sets_from_json() - extract exclude codes from tunnels JSON (stdin)
#   _ipset_exists()         - check if ipset exists
#   _ipset_count()          - get entry count
#   _zone_parse()           - check every line of a downloaded list, count its addresses
#   _dump_addresses()       - the address count of an ipset dump
#   _facts_read(), _facts_accept(), _facts_turned_down() - the facts of a country's list
#   _ipset_fetch()          - the first acceptable list of a country from IPSET_SOURCES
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

# The primary source of the country lists: a required country that has had no file accepted from
# it for longer than IPSET_STALE_DAYS makes the lists stale, whatever a fallback gave meanwhile.
IPSET_PRIMARY_SOURCE='Loyalsoldier'
IPSET_STALE_DAYS=7
# Every required country unchanged at its current source for longer than this: the sources look
# frozen. All of them at once - a small list can stay unchanged for weeks at a live source.
IPSET_UNCHANGED_DAYS=14
# No fact and no verdict is written while the clock reads before 2026-01-01T00:00:00Z: a router
# that has not set its clock yet (before NTP at boot) would date them decades back, and a list
# "unchanged since 1970" would raise a false alarm once the clock is right.
IPSET_CLOCK_FLOOR=1767225600

# Sources of the country lists, tried in this order for each country; the first file accepted
# wins. One "<source id> <URL template>" per line, {cc} the country.
#   Loyalsoldier - MaxMind GeoLite2, built weekly (Thursdays); CC BY-SA 4.0, includes GeoLite2 data
#                  created by MaxMind. The second URL serves the same file through jsDelivr, for a
#                  network that cannot reach raw.githubusercontent.com: one source, one clock.
#   ipverse      - registry records including nested blocks (it sees leased ones), built daily;
#                  CC0. It shows where a block is registered, not where its traffic goes, which is
#                  why it is only the fallback.
# FireHOL's mirrors and ipdeny.com are gone: GeoLite2 there froze in May 2026, ipdeny's ru in
# October, and a fallback that downloads would hand stale data back without a word.
IPSET_SOURCES='Loyalsoldier https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/{cc}.txt
Loyalsoldier https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{cc}.txt
ipverse https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}-ipv4.txt'

# A file covering less than this share (%) of the addresses of the last list accepted from the same
# source is refused: a download cut short, a broken build. Addresses, not lines: ipverse's by has
# 60% of Loyalsoldier's lines for the same addresses. IPSET_ACCEPT_SMALLER=1 (update --force) skips it.
IPSET_MIN_SHARE=80

# Seconds one download may take (download_file). A failed one that took this long marks its host
# as not answering for the rest of the run: the update holds the VPN Director lock while it
# downloads, and every --wait apply, watchd's failover among them, waits 120 s at most.
IPSET_DOWNLOAD_TIMEOUT=30

# Hosts that did not answer in this run, space-separated (ipset_update_all starts it empty).
_IPSET_DOWN_HOSTS=""

# The files the owner accepted (update --accept), "<cc>=<fingerprint>" words: the primary source's
# file of <cc> with that fingerprint is taken past the size check. IPSET_ACCEPT_RESULT says, per
# country named, "taken" or why not, from the primary source's last URL tried (ipset_update_all
# starts it empty). -g: _load_modules sources this file inside a function.
IPSET_ACCEPT="${IPSET_ACCEPT:-}"
declare -gA IPSET_ACCEPT_RESULT=()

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
    [[ $code =~ ^[a-z]{2}$ ]] && [[ " $ALL_COUNTRY_CODES " == *" $code "* ]]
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
    local valid_codes="$ALL_COUNTRY_CODES"

    # Filter: only process objects with array-type exclude fields
    jq -r '
        [.[] | select(type == "object") | .exclude | select(type == "array") | .[]] | unique | .[]
    ' 2>/dev/null | while read -r code; do
        # Validate against known country codes
        code=$(printf '%s' "$code" | tr 'A-Z' 'a-z')
        if [[ " $valid_codes " == *" $code "* ]]; then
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
# _IPSET_ZONE_AWK - check every line of a country list and print its IPv4 networks
# -------------------------------------------------------------------------------------------------
# POSIX awk that BusyBox 1.25 awk and gawk both run, under LC_ALL=C so that every character is a
# byte. No power operator and no math function: a BusyBox built without FEATURE_AWK_LIBM refuses
# "2 ^ n" ("Math support is not compiled in"); the size of a network doubles from 1 instead.
#
# A UTF-8 byte-order mark on line 1, a trailing CR and blanks around a line go; empty lines and
# lines starting with "#" are skipped. A line holding ":" is IPv6 - Loyalsoldier's files hold the
# IPv6 networks after the IPv4 ones - and is skipped while it looks like one. Every other line is
# an IPv4 address or CIDR as ipset reads it: four decimal octets without leading zeros, a prefix of
# 1 to 32 (hash:net refuses /0), no bit set past the prefix; it is printed as a.b.c.d/len. The first
# line that is neither stops the run with exit 1, its number and the reason written to the file
# -v err names: one bad line refuses the whole file - an HTML page, a cut line, a new format.
# -------------------------------------------------------------------------------------------------
_IPSET_ZONE_AWK='
function refuse(why) {
    printf "line %d: %s\n", NR, why > err
    failed = 1
    exit 1
}
function is_ipv4_address(s,    octet, i) {
    if (split(s, octet, ".") != 4) return 0
    for (i = 1; i <= 4; i++)
        if (octet[i] !~ /^(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$/) return 0
    return 1
}
# An IPv6 address or network as written: groups of at most four hex digits, one "::" at most and a
# colon at either end only as half of it, an IPv4 address only as the last group, a prefix 0-128.
# A garbage line holding a colon - "1.2.3.4:80" - is no IPv6 line to skip.
function is_ipv6(s,    n, part, addr, at, groups, group, last, i) {
    n = split(s, part, "/")
    if (n > 2 || (n == 2 && part[2] !~ /^(0|[1-9][0-9]?|1[01][0-9]|12[0-8])$/)) return 0
    addr = part[1]
    if (addr !~ /^[0-9A-Fa-f:.]+$/ || index(addr, ":::")) return 0
    at = index(addr, "::")
    if (at && index(substr(addr, at + 2), "::")) return 0
    if (addr ~ /^:[^:]/ || addr ~ /[^:]:$/) return 0
    groups = split(addr, group, ":")
    if (groups < 3 || groups > 9) return 0
    last = groups
    if (index(addr, ".")) {
        if (!is_ipv4_address(group[groups])) return 0
        last = groups - 1
    }
    for (i = 1; i <= last; i++)
        if (length(group[i]) > 4 || group[i] !~ /^[0-9A-Fa-f]*$/) return 0
    return 1
}
{
    line = $0
    if (NR == 1 && substr(line, 1, 3) == "\357\273\277") line = substr(line, 4)
    sub(/\r$/, "", line)
    sub(/^[ \t]+/, "", line)
    sub(/[ \t]+$/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") next
    if (index(line, ":")) {
        if (!is_ipv6(line)) refuse("not an IPv6 network")
        next
    }
    n = split(line, part, "/")
    if (n > 2) refuse("not an IPv4 network")
    plen = (n == 2) ? part[2] : "32"
    if (plen !~ /^([1-9]|[12][0-9]|3[0-2])$/) refuse("not an IPv4 network")
    if (split(part[1], octet, ".") != 4) refuse("not an IPv4 network")
    addr = 0
    for (i = 1; i <= 4; i++) {
        if (octet[i] !~ /^(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$/) refuse("not an IPv4 network")
        addr = addr * 256 + octet[i]
    }
    size = 1
    for (k = plen; k < 32; k++) size = size * 2
    # A /32 is aligned whatever its address. BusyBox before 1.22 took "%" through a C int
    # quotient - L_d -= (int)(L_d / R_d) * R_d - which an address of 128.0.0.0 or more divided by
    # 1 overflows; from size 2 on, the quotient stays below 2^31. From 1.22 on, the 1.25.1 of
    # Asuswrt-Merlin among them, it casts the quotient to long long.
    if (size > 1 && addr % size != 0) refuse("bits set past the prefix")
    print part[1] "/" plen
}
'

# -------------------------------------------------------------------------------------------------
# _zone_count - count the networks and addresses of a list of a.b.c.d[/len] lines
# -------------------------------------------------------------------------------------------------
# Args:    $1 - the list ("-" for stdin); a bare address is a /32
# Output:  "<networks> <addresses>": every line is a network; an address several of them hold
#          counts once - a list may nest a block in another, and so may a dump, so a source that
#          drops a redundant entry does not look like a list that shrank. Each network becomes a
#          range of fixed-width numbers, sorted as text, and overlapping ranges merge.
# -------------------------------------------------------------------------------------------------
_zone_count() {
    # A "1" goes ahead of the zero padding: BusyBox awk before 1.36 reads a number in its input
    # that starts with a zero as octal. Every difference drops the offset of 10^10.
    LC_ALL=C awk '
        {
            n = split($1, part, "/")
            plen = (n == 2) ? part[2] : 32
            split(part[1], octet, ".")
            start = ((octet[1] * 256 + octet[2]) * 256 + octet[3]) * 256 + octet[4]
            size = 1
            for (k = plen; k < 32; k++) size = size * 2
            printf "1%010.0f 1%010.0f\n", start, start + size - 1
        }
    ' "$1" | LC_ALL=C sort | LC_ALL=C awk '
        {
            first = $1 + 0
            last = $2 + 0
            if (nets == 0 || first > high) {
                if (nets > 0) total += high - low + 1
                low = first
                high = last
            } else if (last > high) {
                high = last
            }
            nets++
        }
        END {
            if (nets > 0) total += high - low + 1
            printf "%d %.0f\n", nets, total
        }
    '
}

# -------------------------------------------------------------------------------------------------
# _zone_parse - validate a downloaded country list and normalize it
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - the file as downloaded
#   $2 - where the accepted list goes: a.b.c.d/len lines, sorted and unique (LC_ALL=C sort -u)
# Output:
#   rc 0: "<networks> <addresses>" of the accepted list
#   rc 1: why it was refused - "line <N>: not an IPv4 network", "line <N>: not an IPv6 network",
#         "line <N>: bits set past the prefix" or "no IPv4 network"; $2 is left absent
# -------------------------------------------------------------------------------------------------
_zone_parse() {
    local in="$1" out="$2" valid err rc=0

    rm -f "$out"
    valid=$(tmp_file)
    err=$(tmp_file)

    LC_ALL=C awk -v err="$err" "$_IPSET_ZONE_AWK" "$in" > "$valid" || rc=$?
    if [[ $rc -ne 0 ]]; then
        if [[ -s $err ]]; then
            cat "$err"
        else
            printf 'cannot read the list\n'
        fi
        rm -f "$valid" "$err"
        return 1
    fi
    rm -f "$err"

    if [[ ! -s $valid ]]; then
        printf 'no IPv4 network\n'
        rm -f "$valid"
        return 1
    fi

    if ! LC_ALL=C sort -u "$valid" > "$out"; then
        printf 'cannot sort the list\n'
        rm -f "$valid" "$out"
        return 1
    fi
    rm -f "$valid"

    _zone_count "$out"
}

# -------------------------------------------------------------------------------------------------
# _dump_addresses - the address count of an ipset dump ("add <set> <net>" lines)
# -------------------------------------------------------------------------------------------------
# The size check's baseline for a list accepted before the facts existed. rc 1 when the dump is
# missing, cannot be read or has no "add" line.
# -------------------------------------------------------------------------------------------------
_dump_addresses() {
    local dump="$1" nets counts

    [[ -f $dump && -r $dump ]] || return 1
    nets=$(awk '$1 == "add" && NF >= 3 { print $3 }' "$dump") || return 1
    [[ -n $nets ]] || return 1
    counts=$(printf '%s\n' "$nets" | _zone_count -) || return 1
    printf '%s\n' "${counts#* }"
}

###################################################################################################
# Country list facts - <data_dir>/ipsets/<cc>.facts.json
# -------------------------------------------------------------------------------------------------
# What the verdict and the size check need to know of every country, across reboots, beside its
# dump. Version 1, times in epoch seconds:
#   since, source, accepted, addresses  - the first acceptance; the source, time and address count
#                                         of the list the set holds
#   sources.<id>.hash, changed          - the fingerprint of the last list accepted from <id>, and
#                                         when it last changed: each source keeps its own clock, so
#                                         a switch to the fallback and back resets nothing
#   sources.<id>.accepted, addresses    - when <id> last gave a list, and that list's address count
#                                         (the baseline of its size check)
#   sources.<id>.outcome, at, why       - accepted, refused (and why) or not downloaded, and when
# Facts that cannot be read count as none and never stop a set from building.
###################################################################################################

# _ipset_now - the time in epoch seconds; VPD_NOW stands in for the clock in tests
_ipset_now() {
    printf '%s\n' "${VPD_NOW:-$(date +%s)}"
}

# _ipset_dump_dir - where the dumps, the facts and the verdict live
_ipset_dump_dir() {
    printf '%s\n' "${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets"
}

# _facts_read <cc> - the facts object of <cc>: {} when there is none or it cannot be read
_facts_read() {
    local cc="$1" file
    file="$(_ipset_dump_dir)/$cc.facts.json"
    if [[ ! -e $file ]]; then
        printf '{}\n'
        return 0
    fi
    if ! jq -ce 'select(type == "object" and .version == 1)' "$file" 2>/dev/null; then
        log -l WARN "Facts of '$cc' cannot be read; they start over"
        printf '{}\n'
    fi
    return 0
}

# _facts_write <cc> <json> - put the facts of <cc> in place through a temp file beside them
_facts_write() {
    local cc="$1" json="$2" dir tmp
    dir="$(_ipset_dump_dir)"
    mkdir -p "$dir" 2>/dev/null || true
    if ! tmp=$(mktemp "$dir/.$cc.facts.XXXXXX" 2>/dev/null); then
        log -l WARN "Cannot write the facts of '$cc' in $dir"
        return 1
    fi
    if ! printf '%s\n' "$json" > "$tmp" || ! chmod 644 "$tmp" || ! mv -f "$tmp" "$dir/$cc.facts.json"; then
        rm -f "$tmp"
        log -l WARN "Cannot write the facts of '$cc' in $dir"
        return 1
    fi
    return 0
}

# _facts_clock_ok <now> - may facts be recorded at <now>? (IPSET_CLOCK_FLOOR)
_facts_clock_ok() {
    if [[ $1 -lt $IPSET_CLOCK_FLOOR ]]; then
        log -l WARN "The clock reads before 2026; the facts of the country lists are not recorded"
        return 1
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# _facts_accept <cc> <source> <hash> <addresses> <now> - record a list the set now holds
# -------------------------------------------------------------------------------------------------
# The source's clock moves only when <hash> differs from the last list accepted from it. rc 1 and
# a WARN when nothing was written (a clock before the floor, a failed write).
# -------------------------------------------------------------------------------------------------
_facts_accept() {
    local cc="$1" source="$2" hash="$3" addresses="$4" now="$5" facts json
    _facts_clock_ok "$now" || return 1
    facts=$(_facts_read "$cc")
    if ! json=$(jq -c --arg src "$source" --arg hash "$hash" \
            --argjson n "$addresses" --argjson now "$now" '
            .version = 1
            | .since = (.since // $now)
            | .source = $src | .accepted = $now | .addresses = $n
            | .sources = (.sources // {})
            | .sources[$src] = ((.sources[$src] // {}) as $old
                | $old + {
                    hash: $hash,
                    changed: (if $old.hash == $hash and ($old.changed | type) == "number"
                              then $old.changed else $now end),
                    accepted: $now, addresses: $n, outcome: "accepted", at: $now, why: ""
                })
            | del(.sources[$src].refused)
        ' <<< "$facts"); then
        log -l WARN "Cannot record the facts of '$cc'"
        return 1
    fi
    _facts_write "$cc" "$json"
}

# -------------------------------------------------------------------------------------------------
# _facts_turned_down <cc> <source> <outcome> <why> <now> [<hash> <addresses> <baseline> <share>]
# - record a file a source did not give
# -------------------------------------------------------------------------------------------------
# <outcome> is "refused" (with <why>) or "not downloaded". Everything else stays, the baseline of
# the source's size check included. A size refusal passes the refused file's fingerprint, address
# count, baseline and share, kept as the source's "refused" - the file the owner may accept; any
# other outcome drops it. Same return codes as _facts_accept.
# -------------------------------------------------------------------------------------------------
_facts_turned_down() {
    local cc="$1" source="$2" outcome="$3" why="$4" now="$5" facts json refused='null'
    _facts_clock_ok "$now" || return 1
    if [[ $# -ge 9 ]]; then
        refused=$(jq -nc --arg hash "$6" --argjson n "$7" --argjson b "$8" --argjson s "$9" \
            '{hash: $hash, addresses: $n, baseline: $b, share: $s}') || refused='null'
    fi
    facts=$(_facts_read "$cc")
    if ! json=$(jq -c --arg src "$source" --arg outcome "$outcome" --arg why "$why" \
            --argjson now "$now" --argjson refused "$refused" '
            .version = 1
            | .sources = (.sources // {})
            | .sources[$src] = ((.sources[$src] // {}) + {outcome: $outcome, at: $now, why: $why})
            | if $refused == null then del(.sources[$src].refused)
              else .sources[$src].refused = $refused end
        ' <<< "$facts"); then
        log -l WARN "Cannot record the facts of '$cc'"
        return 1
    fi
    _facts_write "$cc" "$json"
}

# -------------------------------------------------------------------------------------------------
# ipset_facts_prune <cc>... - drop the facts of every country not given (no longer required)
# -------------------------------------------------------------------------------------------------
ipset_facts_prune() {
    local keep=" $* " dir file cc
    dir="$(_ipset_dump_dir)"
    for file in "$dir"/*.facts.json; do
        [[ -e $file ]] || continue
        cc="${file##*/}"
        cc="${cc%.facts.json}"
        [[ $keep == *" $cc "* ]] && continue
        # update runs this under errexit: a facts file it cannot remove costs a WARN, not the run.
        if ! rm -f "$file"; then
            log -l WARN "Cannot drop the facts of country list '$cc' ($file)"
            continue
        fi
        log "Dropped the facts of country list '$cc': no longer required"
    done
    return 0
}

###################################################################################################
# The verdict on the country lists - are they stale - and the file watchd reads
# -------------------------------------------------------------------------------------------------
# The lists are stale when a required country has no list (no set, no dump); when one has had no
# file accepted from IPSET_PRIMARY_SOURCE for more than IPSET_STALE_DAYS; or when every required
# country's list from its current source has gone more than IPSET_UNCHANGED_DAYS without a change.
# The last rule takes them all at once: a small list can stay unchanged for weeks at a live source,
# and a country without a change history keeps it from firing. An age is never negative: a clock
# that went back counts as no time passed.
###################################################################################################

# _IPSET_FACT_JQ - jq definitions for reading facts into the shell. A time reaches bash arithmetic,
# where a string such as "BASH_VERSINFO[$(cmd)]" would run cmd - bash evaluates an array's
# subscript even under set -u - so only a whole number of seconds in range passes, as digits; any
# other value is "", no time known. A text field passes only as a string without a control
# character: the fields come back joined by \u001f, and one inside a text would shift the fields
# after it, a payload into a time. Entware's jq has no regex, hence explode. The shell checks every
# time for digits again before arithmetic (_ipset_digits).
_IPSET_FACT_JQ='
def epoch: if type == "number" and . >= 0 and . < 100000000000 then floor | tostring else "" end;
def text: if type == "string" and (explode | all(. >= 32 and (. < 127 or . > 159)))
          then . else "" end;
'

# _ipset_digits <name>... - empty each variable whose value is not a whole number in digits
_ipset_digits() {
    local name
    for name in "$@"; do
        [[ ${!name:-} =~ ^[0-9]+$ ]] || printf -v "$name" '%s' ""
    done
}

# _ipset_date <epoch> - the UTC date of an epoch time, YYYY-MM-DD
_ipset_date() {
    jq -rn --argjson t "$1" '$t | todate[0:10]'
}

# _ipset_age <now> <then> - the seconds from <then> to <now>, never negative; 0 unless both are
# whole numbers in digits, which is all that reaches arithmetic here
_ipset_age() {
    if [[ ! $1 =~ ^[0-9]+$ || ! $2 =~ ^[0-9]+$ ]]; then
        printf '0\n'
        return 0
    fi
    local age=$(( $1 - $2 ))
    if (( age < 0 )); then
        age=0
    fi
    printf '%s\n' "$age"
}

# -------------------------------------------------------------------------------------------------
# ipset_verdict <cc>... - the reasons the lists of the countries given are stale, one per line
# -------------------------------------------------------------------------------------------------
# Nothing when they are fresh. The reasons of each country come in the order given, those of the
# last rule after them all:
#   <cc>: no list
#   <cc>: no list accepted since <date>; <primary's outcome>
#   <cc>: no list from <primary> since <date>, on <source>; <primary's outcome>
#   <cc>: unchanged at <source> since <date>
# <primary's outcome> is "<primary> refused: <why>", "<primary> not downloaded" or "<primary> not
# tried yet". A list from before the facts counts as accepted when its dump was written.
# -------------------------------------------------------------------------------------------------
ipset_verdict() {
    local now dump_dir cc dump facts fields since source accepted p_accepted p_outcome p_why changed
    local dump_time accepted_at primary_at primary_said all_unchanged=1
    local stale_after=$(( IPSET_STALE_DAYS * 86400 )) unchanged_after=$(( IPSET_UNCHANGED_DAYS * 86400 ))
    local -a unchanged=()

    now=$(_ipset_now)
    dump_dir="$(_ipset_dump_dir)"

    for cc in "$@"; do
        [[ -n $cc ]] || continue
        dump="$dump_dir/$cc.dump"
        # Without its set, a country has a list only in a dump _restore_from_cache would restore:
        # an empty or foreign one is no list, whatever its date.
        if ! _ipset_exists "$cc" && ! _ipset_dump_entries "$dump" "$cc" > /dev/null; then
            printf '%s: no list\n' "$cc"
            all_unchanged=0
            continue
        fi

        facts=$(_facts_read "$cc")
        fields=$(jq -r --arg p "$IPSET_PRIMARY_SOURCE" "$_IPSET_FACT_JQ"'
            (.source | text) as $src
            | [ (.since | epoch), $src, (.accepted | epoch),
                (.sources[$p].accepted | epoch), (.sources[$p].outcome | text), (.sources[$p].why | text),
                (if $src == "" then "" else (.sources[$src].changed | epoch) end) ]
            | join("\u001f")' <<< "$facts" 2>/dev/null) || fields=""
        IFS=$'\x1f' read -r since source accepted p_accepted p_outcome p_why changed <<< "$fields" || true
        _ipset_digits since accepted p_accepted changed

        dump_time=""
        if [[ -f $dump ]]; then
            dump_time=$(date -r "$dump" +%s 2>/dev/null) || dump_time=""
        fi
        # A dump written before the clock was set (IPSET_CLOCK_FLOOR) dates nothing.
        if [[ ! $dump_time =~ ^[0-9]+$ ]] || (( dump_time < IPSET_CLOCK_FLOOR )); then
            dump_time=""
        fi
        accepted_at="${accepted:-$dump_time}"
        primary_at="${p_accepted:-${since:-$dump_time}}"

        if [[ -n $primary_at ]] && (( $(_ipset_age "$now" "$primary_at") > stale_after )); then
            case $p_outcome in
                refused) primary_said="$IPSET_PRIMARY_SOURCE refused: $p_why" ;;
                "not downloaded") primary_said="$IPSET_PRIMARY_SOURCE not downloaded" ;;
                *) primary_said="$IPSET_PRIMARY_SOURCE not tried yet" ;;
            esac
            if [[ -z $accepted_at ]] || (( $(_ipset_age "$now" "$accepted_at") > stale_after )); then
                printf '%s: no list accepted since %s; %s\n' \
                    "$cc" "$(_ipset_date "${accepted_at:-$primary_at}")" "$primary_said"
            else
                printf '%s: no list from %s since %s, on %s; %s\n' \
                    "$cc" "$IPSET_PRIMARY_SOURCE" "$(_ipset_date "$primary_at")" "$source" "$primary_said"
            fi
        fi

        if [[ -n $source && -n $changed ]] && (( $(_ipset_age "$now" "$changed") > unchanged_after )); then
            unchanged+=("$cc: unchanged at $source since $(_ipset_date "$changed")")
        else
            all_unchanged=0
        fi
    done

    if [[ $all_unchanged -eq 1 && ${#unchanged[@]} -gt 0 ]]; then
        printf '%s\n' "${unchanged[@]}"
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# _ipset_pending_json <cc>... - the refused files that wait for the owner, as a JSON array
# -------------------------------------------------------------------------------------------------
# One entry per country given whose primary source's last outcome is a size refusal with its file
# (the facts' "refused"), in the order given, the first 16: what the bot asks the owner about
# (telegram-bot.md). An entry goes in only whole - the fingerprint 64 lowercase hex digits, the
# share a whole number 0-79, the counts whole numbers IPv4 can hold, the time an epoch, the source
# of the list the set holds a text of 1-64 characters - so the bot never skips one the shell wrote.
# -------------------------------------------------------------------------------------------------
_ipset_pending_json() {
    local cc facts entry
    local -a entries=()

    for cc in "$@"; do
        [[ -n $cc ]] || continue
        (( ${#entries[@]} < 16 )) || break
        facts=$(_facts_read "$cc")
        entry=$(jq -c --arg cc "$cc" --arg p "$IPSET_PRIMARY_SOURCE" "$_IPSET_FACT_JQ"'
            def hex64: type == "string"
                and (explode | length == 64 and all((. >= 48 and . <= 57) or (. >= 97 and . <= 102)));
            def whole($max): type == "number" and . >= 0 and . <= $max and . == floor;
            .sources[$p] as $s
            | (.source | text) as $holding
            | select(($s | type) == "object" and $s.outcome == "refused"
                and ($s.refused | type) == "object")
            | $s.refused as $r
            | select(($r.hash | hex64) and ($r.share | whole(79))
                and ($r.addresses | whole(4294967296)) and ($r.baseline | whole(4294967296))
                and ($s.at | epoch) != "" and ($holding | length) >= 1 and ($holding | length) <= 64)
            | {country: $cc, source: $p, fingerprint: $r.hash, share: $r.share,
               addresses: $r.addresses, baseline: $r.baseline, refused: ($s.at | floor | todate),
               holding: $holding}
            ' <<< "$facts" 2>/dev/null) || entry=""
        if [[ -n $entry ]]; then
            entries+=("$entry")
        fi
    done

    if (( ${#entries[@]} == 0 )); then
        printf '[]\n'
        return 0
    fi
    printf '%s\n' "${entries[@]}" | jq -sc '.'
}

# -------------------------------------------------------------------------------------------------
# ipset_verdict_write <cc>... - write the verdict on the countries given for watchd
# -------------------------------------------------------------------------------------------------
# <data_dir>/ipsets/freshness.json, version 1, through a temp file beside it, mode 0644:
#   {"version": 1, "checked": "<UTC RFC 3339>", "countries": [<sorted>], "stale": <bool>,
#    "reasons": [...], "pending": [...]}
# pending is the bot's (_ipset_pending_json), written whether the lists are stale or not; watchd
# ignores it.
# At most 16 reasons - more become the first 15 and "and <N> more" - of at most 200 characters:
# watchd refuses a file past those bounds. Sets IPSET_REASONS to the reasons written and
# IPSET_REASONS_TOTAL to how many there were before the cap. Returns 0:
# a file that cannot be written is a WARN, and watchd keeps the state it had; while the clock reads
# before IPSET_CLOCK_FLOOR nothing is written either.
# -------------------------------------------------------------------------------------------------
ipset_verdict_write() {
    local now dir file tmp verdict countries_json reasons_json pending_json json more i
    local -a reasons=()

    now=$(_ipset_now)
    dir="$(_ipset_dump_dir)"
    file="$dir/freshness.json"

    verdict=$(ipset_verdict "$@")
    if [[ -n $verdict ]]; then
        mapfile -t reasons <<< "$verdict"
    fi
    # Every reason, before the cap: the summary of update counts them all.
    IPSET_REASONS_TOTAL=${#reasons[@]}
    if (( ${#reasons[@]} > 16 )); then
        more=$(( ${#reasons[@]} - 15 ))
        reasons=("${reasons[@]:0:15}" "and $more more")
    fi
    for i in "${!reasons[@]}"; do
        reasons[i]="${reasons[i]:0:200}"
    done
    IPSET_REASONS=(${reasons[@]+"${reasons[@]}"})

    if (( now < IPSET_CLOCK_FLOOR )); then
        log -l WARN "The clock reads before 2026; the verdict of the country lists is not written"
        return 0
    fi

    countries_json=$(printf '%s\n' "$@" | LC_ALL=C sort -u | jq -Rnc '[inputs | select(length > 0)]')
    reasons_json=$(for i in ${reasons[@]+"${!reasons[@]}"}; do printf '%s\n' "${reasons[i]}"; done |
        jq -Rnc '[inputs]')
    pending_json=$(_ipset_pending_json "$@") || pending_json=""
    [[ -n $pending_json ]] || pending_json='[]'
    json=$(jq -nc --argjson now "$now" --argjson countries "$countries_json" --argjson reasons "$reasons_json" \
        --argjson pending "$pending_json" \
        '{version: 1, checked: ($now | todate), countries: $countries, stale: ($reasons | length > 0),
          reasons: $reasons, pending: $pending}')

    mkdir -p "$dir" 2>/dev/null || true
    if ! tmp=$(mktemp "$dir/.freshness.XXXXXX" 2>/dev/null); then
        log -l WARN "Cannot write $file; watchd keeps the last verdict"
        return 0
    fi
    if ! printf '%s\n' "$json" > "$tmp" || ! chmod 644 "$tmp" || ! mv -f "$tmp" "$file"; then
        rm -f "$tmp"
        log -l WARN "Cannot write $file; watchd keeps the last verdict"
        return 0
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# _try_manual_fallback - prompt user to manually download zone file (interactive only)
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - country code
#   $2 - destination file path
# Returns:
#   0 on success - the file passed _zone_parse into $2, the IPSET_FETCHED_* globals set, source
#   "manual"; 1 on failure or non-interactive mode
# -------------------------------------------------------------------------------------------------
_try_manual_fallback() {
    local cc="$1" dest="$2"
    local fallback_path="/tmp/${cc}.zone" counts

    # Only in interactive mode
    [[ ! -t 0 ]] && return 1

    printf '\n'
    printf 'All automatic sources failed for: %s\n' "$cc"
    printf 'Please download manually and place at: %s\n' "$fallback_path"
    printf 'Press Enter when ready (or Ctrl+C to cancel): '
    read -r

    if [[ -f "$fallback_path" ]] && counts=$(_zone_parse "$fallback_path" "$dest"); then
        IPSET_FETCHED_SOURCE=manual
        IPSET_FETCHED_NETWORKS="${counts%% *}"
        IPSET_FETCHED_ADDRESSES="${counts#* }"
        IPSET_FETCHED_HASH=$(compute_hash "$dest")
        log "Using manually provided zone for '$cc'"
        return 0
    fi

    log -l ERROR "Manual fallback failed for '$cc'"
    return 1
}

# -------------------------------------------------------------------------------------------------
# _ipset_baseline <facts> <source> <dump> - the address count a source's file is measured against
# -------------------------------------------------------------------------------------------------
# The last list accepted from the same source; for a source that has given none, the list the set
# holds - its recorded count, or the count of its dump for a list from before the facts. Prints
# nothing when there is no baseline: any file with a network then passes. A recorded count is one
# only as a whole number of addresses IPv4 can hold, as it goes into arithmetic.
# -------------------------------------------------------------------------------------------------
_ipset_baseline() {
    local facts="$1" source="$2" dump="$3" count set_name
    count=$(jq -r --arg src "$source" '
        (.sources[$src].addresses // .addresses // empty)
        | select(type == "number" and . >= 0 and . <= 4294967296 and . == floor) | tostring
        ' <<< "$facts" 2>/dev/null) || count=""
    # A dump is the list the set holds only when _restore_from_cache would restore it.
    set_name="${dump##*/}"
    set_name="${set_name%.dump}"
    if [[ -z $count ]] && _ipset_dump_entries "$dump" "$set_name" > /dev/null; then
        count=$(_dump_addresses "$dump" 2>/dev/null) || count=""
    fi
    _ipset_digits count
    printf '%s\n' "$count"
}

# _ipset_accepted_fingerprint <cc> - the fingerprint IPSET_ACCEPT names for <cc>, or nothing
_ipset_accepted_fingerprint() {
    local word
    for word in $IPSET_ACCEPT; do
        if [[ $word == "$1="* ]]; then
            printf '%s\n' "${word#*=}"
            return 0
        fi
    done
    return 0
}

# -------------------------------------------------------------------------------------------------
# _ipset_fetch - download the list of a country from the first source that gives an acceptable one
# -------------------------------------------------------------------------------------------------
# Tries each line of IPSET_SOURCES, then the interactive manual fallback. A file is accepted when
# _zone_parse takes every line of it and it covers at least IPSET_MIN_SHARE % of its baseline
# (_ipset_baseline; IPSET_ACCEPT_SMALLER=1 skips that check). Every attempt that gives no file
# records its outcome under its source id (_facts_turned_down), so a source's outcome is that of
# the last of its URLs tried. A download that fails after IPSET_DOWNLOAD_TIMEOUT seconds or more
# marks its host down, and the URLs on that host are skipped for the rest of the run.
#
# A country IPSET_ACCEPT names: the primary source's file whose fingerprint is the one named is
# taken past the size check, on the owner's acceptance; IPSET_ACCEPT_RESULT[<cc>] says "taken", or
# why not, from the primary source's last URL tried. Every other file keeps the check.
#
# Args:
#   $1 - country code (2-letter ISO)
#   $2 - where the accepted list goes (a.b.c.d/len lines, sorted)
# Returns:
#   0 - accepted; IPSET_FETCHED_SOURCE, IPSET_FETCHED_HASH, IPSET_FETCHED_NETWORKS and
#       IPSET_FETCHED_ADDRESSES describe it
#   1 - no source gave an acceptable file
# -------------------------------------------------------------------------------------------------
_ipset_fetch() {
    local cc="$1" dest="$2"
    local dump facts raw parsed id template url host started now counts nets addresses base share
    local hash named owned
    # A reason the primary source's own file gave stands over a later URL that brings no file, as
    # a size refusal does in the facts (size_refused below).
    local file_reason=0
    named=$(_ipset_accepted_fingerprint "$cc")
    if [[ -n $named ]]; then
        IPSET_ACCEPT_RESULT[$cc]="$IPSET_PRIMARY_SOURCE was not tried"
    fi
    # The sources that had a URL tried in this fetch, and those recorded as skipped: a source
    # whose every URL is on a host that did not answer is "not downloaded" too, or the verdict
    # would read an outcome from an earlier run. A source whose file the size check refused keeps
    # that outcome when a later URL of it brings no file (size_refused): a jsDelivr blocked on the
    # router's network would otherwise erase the refused file the owner is to be asked about.
    local tried=" " skipped=" " size_refused=" "

    dump="$(_ipset_dump_dir)/$cc.dump"
    facts=$(_facts_read "$cc")
    raw=$(tmp_file)
    parsed=$(tmp_file)

    # The sources come in on descriptor 3: nothing a download runs may read them off stdin.
    while IFS=' ' read -r id template <&3; do
        [[ -n $id && -n $template ]] || continue
        url="${template//\{cc\}/$cc}"
        host="${url#*://}"
        host="${host%%/*}"
        # Does this URL decide what happens to the file the owner accepted?
        owned=0
        if [[ -n $named && $id == "$IPSET_PRIMARY_SOURCE" ]]; then
            owned=1
        fi
        if [[ " $_IPSET_DOWN_HOSTS " == *" $host "* ]]; then
            log -l DEBUG "Skipping $url: $host did not answer earlier in this run"
            if [[ $tried != *" $id "* && $skipped != *" $id "* ]]; then
                skipped="$skipped$id "
                _facts_turned_down "$cc" "$id" "not downloaded" "" "$(_ipset_now)" || true
            fi
            if [[ $owned -eq 1 && $file_reason -eq 0 ]]; then
                IPSET_ACCEPT_RESULT[$cc]="$id did not answer"
            fi
            continue
        fi

        tried="$tried$id "
        log "Trying $id for '$cc': $url"
        started=$(_ipset_now)
        if ! download_file "$url" "$raw" "$IPSET_DOWNLOAD_TIMEOUT"; then
            now=$(_ipset_now)
            if (( now - started >= IPSET_DOWNLOAD_TIMEOUT )); then
                _IPSET_DOWN_HOSTS="$_IPSET_DOWN_HOSTS $host"
                log -l WARN "$host did not answer; skipping it for the rest of this run"
                if [[ $owned -eq 1 && $file_reason -eq 0 ]]; then
                    IPSET_ACCEPT_RESULT[$cc]="$id did not answer"
                fi
            elif [[ $owned -eq 1 && $file_reason -eq 0 ]]; then
                IPSET_ACCEPT_RESULT[$cc]="$id was not downloaded"
            fi
            log -l WARN "$id: the list of '$cc' was not downloaded"
            if [[ $size_refused != *" $id "* ]]; then
                _facts_turned_down "$cc" "$id" "not downloaded" "" "$now" || true
            fi
            continue
        fi

        if ! counts=$(_zone_parse "$raw" "$parsed"); then
            log -l WARN "$id: the list of '$cc' is refused: $counts"
            if [[ $size_refused != *" $id "* ]]; then
                _facts_turned_down "$cc" "$id" refused "$counts" "$(_ipset_now)" || true
            fi
            if [[ $owned -eq 1 ]]; then
                IPSET_ACCEPT_RESULT[$cc]="$id's file was refused: $counts"
                file_reason=1
            fi
            continue
        fi
        nets="${counts%% *}"
        addresses="${counts#* }"

        hash=""
        if [[ $owned -eq 1 ]]; then
            hash=$(compute_hash "$parsed") || hash=""
        fi
        base=$(_ipset_baseline "$facts" "$id" "$dump")
        if [[ -n $base && $base -gt 0 && ${IPSET_ACCEPT_SMALLER:-0} != 1 ]] &&
            (( addresses * 100 < base * IPSET_MIN_SHARE )); then
            share=$(( addresses * 100 / base ))
            if [[ -n $hash && $hash == "$named" ]]; then
                log -l WARN "$id: the list of '$cc' is taken at $share% of its previous list, on the owner's acceptance"
            else
                log -l WARN "$id: the list of '$cc' is refused: $share% of its previous list ($addresses addresses against $base); vpn-director.sh update --force takes it"
                if [[ -z $hash ]]; then
                    hash=$(compute_hash "$parsed") || hash=""
                fi
                if [[ -n $hash ]]; then
                    _facts_turned_down "$cc" "$id" refused "$share% of its previous list" "$(_ipset_now)" \
                        "$hash" "$addresses" "$base" "$share" || true
                else
                    _facts_turned_down "$cc" "$id" refused "$share% of its previous list" "$(_ipset_now)" || true
                fi
                size_refused="$size_refused$id "
                if [[ $owned -eq 1 ]]; then
                    IPSET_ACCEPT_RESULT[$cc]="$id now gives another file, $share% of its previous list"
                    file_reason=1
                fi
                continue
            fi
        fi

        if ! mv -f "$parsed" "$dest"; then
            log -l WARN "$id: cannot keep the list of '$cc'"
            continue
        fi
        IPSET_FETCHED_SOURCE="$id"
        IPSET_FETCHED_NETWORKS="$nets"
        IPSET_FETCHED_ADDRESSES="$addresses"
        IPSET_FETCHED_HASH=$(compute_hash "$dest")
        if [[ $owned -eq 1 ]]; then
            if [[ $IPSET_FETCHED_HASH == "$named" ]]; then
                IPSET_ACCEPT_RESULT[$cc]=taken
            else
                IPSET_ACCEPT_RESULT[$cc]="$id now gives another file, which passed the size check"
            fi
        fi
        rm -f "$raw"
        log "Accepted the list of '$cc' from $id: $nets networks, $addresses addresses"
        return 0
    done 3<<< "$IPSET_SOURCES"

    rm -f "$raw" "$parsed"
    if _try_manual_fallback "$cc" "$dest"; then
        return 0
    fi
    return 1
}

# -------------------------------------------------------------------------------------------------
# _ipset_dump_entries <dump> <set> - is <dump> what ipset save writes of the country set <set>?
# -------------------------------------------------------------------------------------------------
# A regular file, no symlink, whose first line creates <set> as hash:net and whose every other line
# adds an IPv4 address or network to it, one at least. Prints the number of entries; rc 1 for
# anything else: empty, cut short inside a line, or holding a command ipset restore would run on
# another set.
# -------------------------------------------------------------------------------------------------
_ipset_dump_entries() {
    local dump="$1" set_name="$2"

    [[ -f $dump && ! -L $dump && -r $dump ]] || return 1
    LC_ALL=C awk -v set_name="$set_name" '
        NR == 1 {
            if ($1 != "create" || $2 != set_name || $3 != "hash:net") { bad = 1; exit 1 }
            next
        }
        {
            if (NF != 3 || $1 != "add" || $2 != set_name) { bad = 1; exit 1 }
            n = split($3, part, "/")
            if (n > 2 || (n == 2 && part[2] !~ /^([1-9]|[12][0-9]|3[0-2])$/)) { bad = 1; exit 1 }
            if (split(part[1], octet, ".") != 4) { bad = 1; exit 1 }
            for (i = 1; i <= 4; i++)
                if (octet[i] !~ /^(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$/) { bad = 1; exit 1 }
            entries++
        }
        END {
            if (bad || entries < 1) exit 1
            print entries
        }
    ' "$dump"
}

# -------------------------------------------------------------------------------------------------
# _ipset_dump_save <set> <dump> - write the dump of <set> whole, or leave <dump> as it was
# -------------------------------------------------------------------------------------------------
# Through a temp file beside it, which replaces it only when it is a dump of <set> holding every
# entry the set holds: a full disk cuts ipset save short. A symlink in its place is replaced, not
# written through. Mode 0644 whatever the umask.
# -------------------------------------------------------------------------------------------------
_ipset_dump_save() {
    local set_name="$1" dump="$2" tmp entries

    tmp=$(mktemp "${dump%/*}/.${set_name}.dump.XXXXXX" 2>/dev/null) || return 1
    if ipset save "$set_name" > "$tmp" 2>/dev/null &&
        entries=$(_ipset_dump_entries "$tmp" "$set_name") &&
        [[ $entries == "$(_ipset_count "$set_name")" ]] &&
        chmod 644 "$tmp" && mv -f "$tmp" "$dump"; then
        return 0
    fi
    rm -f "$tmp"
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

    # ipset restore runs every line it is given: only what ipset save writes of this set goes to
    # it. A dump cut short, empty, or holding a command on another set means a rebuild.
    if ! _ipset_dump_entries "$dump" "$set_name" > /dev/null; then
        log -l WARN "The dump of ipset '$set_name' is not one ipset save wrote of it; will rebuild"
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
        # Set doesn't exist yet - restore directly. One that fails part-way leaves the set half
        # made, and restore erases nothing: it goes, so nothing takes it for the dump's list.
        ipset restore -! < "$dump" || rc=$?
        if [[ $rc -ne 0 ]]; then
            ipset destroy "$set_name" 2>/dev/null || true
        fi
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
# _build_country_ipset - build a country ipset from an accepted list and save its dump
# -------------------------------------------------------------------------------------------------
# Args:
#   $1 - country code
#   $2 - dump directory
#   $3 - the accepted list (_ipset_fetch), a network per line
#   $4 - its network count, for the set's size
# Returns 0 when the set holds the list, 1 when ipset refused it (the set is left as it was).
# A dump that cannot be saved whole is a WARN: the set is built, and the dump before it stays
# (_ipset_dump_save); without one, the next boot downloads the list again.
# -------------------------------------------------------------------------------------------------
_build_country_ipset() {
    local cc="$1" dump_dir="$2" cidr_list="$3" cnt="${4:-0}"
    local set_name="$cc"
    local dump="${dump_dir}/${set_name}.dump"
    local target_set restore_script
    local rc=0

    log "Building country ipset '$set_name' ($cnt networks)..."

    # Decide whether we need a temporary set (for "hot" updates) or in-place create
    if _ipset_exists "$set_name"; then
        target_set="${set_name}_tmp"
        ipset destroy "$target_set" 2>/dev/null || true
    else
        target_set="$set_name"
    fi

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
    rm -f "$restore_script"

    if [[ $rc -ne 0 ]]; then
        log -l ERROR "Failed to build ipset '$set_name'"
        # A set this build created is half made - restore erases nothing it put in - and must not
        # pass for a list the set held; the temporary set of an update goes with the next build.
        if [[ $target_set == "$set_name" ]]; then
            ipset destroy "$set_name" 2>/dev/null || true
        fi
        return 1
    fi

    if ! _ipset_dump_save "$set_name" "$dump"; then
        log -l WARN "Cannot save the dump of ipset '$set_name'; the dump it had stays as it was"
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
# ipset_status - show ipset information
# -------------------------------------------------------------------------------------------------
ipset_status() {
    local ipsets

    printf '%s\n' "=== IPSet Status ==="
    printf '\n'

    # List all ipsets
    ipsets=$(ipset list -n 2>/dev/null | sort)

    if [[ -z $ipsets ]]; then
        printf '%s\n' "No ipsets loaded."
        printf '\n'
        if [[ $# -gt 0 ]]; then
            _ipset_lists_status "$@"
        fi
        return 0
    fi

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

    printf '\n'
    if [[ $# -gt 0 ]]; then
        _ipset_lists_status "$@"
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# _ipset_lists_status <cc>... - where the lists of the required countries came from, and the verdict
# -------------------------------------------------------------------------------------------------
# For each country its source and when its list was last accepted and last changed, then the
# primary source's last outcome when it was no acceptance; then the verdict as ipset_verdict gives
# it now, and when the last update wrote one for watchd.
# -------------------------------------------------------------------------------------------------
_ipset_lists_status() {
    local dir checked cc facts fields source accepted changed p_outcome p_why line verdict reason

    dir="$(_ipset_dump_dir)"
    checked=$(jq -r "$_IPSET_FACT_JQ"'.checked | text' "$dir/freshness.json" 2>/dev/null) || checked=""
    printf 'Country lists (last update: %s):\n' "${checked:-never}"

    for cc in "$@"; do
        [[ -n $cc ]] || continue
        facts=$(_facts_read "$cc")
        fields=$(jq -r --arg p "$IPSET_PRIMARY_SOURCE" "$_IPSET_FACT_JQ"'
            (.source | text) as $src
            | [ $src, (.accepted | epoch),
                (if $src == "" then "" else (.sources[$src].changed | epoch) end),
                (.sources[$p].outcome | text), (.sources[$p].why | text) ]
            | join("\u001f")' <<< "$facts" 2>/dev/null) || fields=""
        IFS=$'\x1f' read -r source accepted changed p_outcome p_why <<< "$fields" || true
        _ipset_digits accepted changed
        if [[ -z $source || -z $accepted ]]; then
            printf '  %s  no facts yet\n' "$cc"
        else
            line="  $cc  $source  accepted $(_ipset_date "$accepted")"
            if [[ -n $changed ]]; then
                line="$line  changed $(_ipset_date "$changed")"
            fi
            printf '%s\n' "$line"
        fi
        if [[ -n $p_outcome && $p_outcome != accepted ]]; then
            printf '    %s %s%s\n' "$IPSET_PRIMARY_SOURCE" "$p_outcome" "${p_why:+: $p_why}"
        fi
    done

    verdict=$(ipset_verdict "$@")
    if [[ -z $verdict ]]; then
        printf 'Verdict: fresh\n'
    else
        printf 'Verdict: out of date\n'
        while IFS= read -r reason; do
            printf '  - %s\n' "$reason"
        done <<< "$verdict"
    fi
    printf '\n'
}

# -------------------------------------------------------------------------------------------------
# ipset_ensure - ensure ipset exists (load from cache or download)
# -------------------------------------------------------------------------------------------------
# Usage:
#   ipset_ensure "ru"           # ensure country ipset 'ru' exists
#
# The dump restores the set, unless IPSET_FORCE_UPDATE=1 (apply --force) asks for a download or
# there is no usable dump; then ipset_update. Returns 0 while the set holds a list, 1 when it
# holds none. Input is normalized and validated (trim, lowercase, valid ISO codes); combo sets
# (comma-separated) are no longer supported.
# -------------------------------------------------------------------------------------------------
ipset_ensure() {
    local raw_spec="$1" spec dump_dir rc=0

    # Normalize and validate input
    if ! spec=$(_normalize_spec "$raw_spec"); then
        log -l ERROR "ipset_ensure: invalid spec '$raw_spec'"
        return 1
    fi

    dump_dir="$(_ipset_dump_dir)"
    mkdir -p "$dump_dir"

    # Try restore from cache first (skip if IPSET_FORCE_UPDATE is set)
    if _restore_from_cache "$spec" "$dump_dir/$spec.dump" "${IPSET_FORCE_UPDATE:-0}"; then
        return 0
    fi

    ipset_update "$spec" || rc=$?
    [[ $rc -ne 2 ]]
}

# -------------------------------------------------------------------------------------------------
# ipset_update - download a fresh list of a country and build its set from it
# -------------------------------------------------------------------------------------------------
# Usage:
#   ipset_update "ru"           # force update country ipset 'ru'
#
# A country whose sources give no acceptable file keeps the list its set holds: the loaded set,
# or its dump restored when the set is not loaded. Callers run it on the left of "||", where
# errexit is off: every failure that matters is checked here.
#
# Returns:
#   0 - updated; its facts recorded (_facts_accept)
#   1 - not updated; the set holds the list it held
#   2 - no list at all: no file accepted, no set, no dump (also for an invalid spec)
# -------------------------------------------------------------------------------------------------
ipset_update() {
    local raw_spec="$1" spec dump_dir list

    # Normalize and validate input
    if ! spec=$(_normalize_spec "$raw_spec"); then
        log -l ERROR "ipset_update: invalid spec '$raw_spec'"
        return 2
    fi

    dump_dir="$(_ipset_dump_dir)"
    if ! mkdir -p "$dump_dir"; then
        log -l WARN "Cannot create $dump_dir"
    fi

    # Only a set that was there before this build holds a list: one a failed first build left
    # is half made.
    local had_set=0
    if _ipset_exists "$spec"; then
        had_set=1
    fi

    list=$(tmp_file)
    if _ipset_fetch "$spec" "$list" &&
        _build_country_ipset "$spec" "$dump_dir" "$list" "$IPSET_FETCHED_NETWORKS"; then
        _facts_accept "$spec" "$IPSET_FETCHED_SOURCE" "$IPSET_FETCHED_HASH" \
            "$IPSET_FETCHED_ADDRESSES" "$(_ipset_now)" || true
        rm -f "$list"
        return 0
    fi
    rm -f "$list"
    # A file the owner accepted is taken only once its set holds it: one whose build failed was not.
    if [[ ${IPSET_ACCEPT_RESULT[$spec]:-} == taken ]]; then
        IPSET_ACCEPT_RESULT[$spec]="the set of $spec could not be built"
    fi

    if [[ $had_set -eq 0 ]] && _ipset_exists "$spec"; then
        ipset destroy "$spec" 2>/dev/null || true
    fi
    if { [[ $had_set -eq 1 ]] && _ipset_exists "$spec"; } ||
        _restore_from_cache "$spec" "$dump_dir/$spec.dump" 0; then
        log -l WARN "Country list '$spec' not updated; kept the list it holds"
        return 1
    fi

    log -l ERROR "No country list for '$spec'"
    return 2
}

# -------------------------------------------------------------------------------------------------
# ipset_update_all - ipset_update every country given, whatever happened to the ones before it
# -------------------------------------------------------------------------------------------------
# Hosts that did not answer start over with the run. Sets IPSET_NOT_UPDATED (the countries that
# kept the list they held) and IPSET_MISSING (the countries with no list at all); returns 0.
# -------------------------------------------------------------------------------------------------
ipset_update_all() {
    local cc rc
    _IPSET_DOWN_HOSTS=""
    IPSET_ACCEPT_RESULT=()
    IPSET_NOT_UPDATED=()
    IPSET_MISSING=()
    for cc in "$@"; do
        [[ -n $cc ]] || continue
        rc=0
        ipset_update "$cc" || rc=$?
        case $rc in
            0) ;;
            1) IPSET_NOT_UPDATED+=("$cc") ;;
            *) IPSET_MISSING+=("$cc") ;;
        esac
    done
    return 0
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
