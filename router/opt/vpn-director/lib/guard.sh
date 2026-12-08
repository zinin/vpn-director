#!/usr/bin/env bash

###################################################################################################
# guard.sh - ip rule guards that outlive the firmware's firewall rebuilds
# -------------------------------------------------------------------------------------------------
# Purpose:
#   What keeps a protected client off the WAN lives in two mangle chains, TUN_DIR and XRAY_TPROXY,
#   and the firmware's own firewall rebuilds take both away: KeeneticOS's NDM deletes them (every
#   WAN lease renewal did on the KN-4521), Asuswrt-Merlin's "iptables -t mangle -F" on every
#   firewall start empties them. ip rules survive both. Until the hook's apply puts the chains
#   back, a protected client's packets carry no mark, and its guards - ip rules by source address
#   and LAN interface, behind the fwmark rules - route them instead: into its tunnel, or nowhere.
#   A packet a chain marked never reaches a guard.
#
#   Both chains set the direct mark on what they let go direct, and the direct rule - "fwmark
#   <mark>/<mark> lookup main", right after Tunnel Director's block range - sends that to main
#   ahead of every guard. Both modules need it, so it lives here, and it stays while either has a
#   chain or a guard (guard_direct_release). At its preference it stands alone: once it is in, the
#   rule of an earlier direct_mark goes, and so does any guard there - a former layout's. The mark
#   is direct_mark, or without it 0x200 - the lowest bit above it outside both mark masks where
#   one of them holds 0x200 (_guard_direct_mark).
#
#   Preferences, with field_max = mark_mask >> mark_shift (255 by default): the direct rule at
#   pref_base + 2 * field_max (16894), Tunnel Director's guards at the next two (16895, 16896),
#   Xray's at the two after them (16897, 16898). An owner's guards sit at one of its two
#   preferences, and while a changed list goes in at one, the list at the other goes on guarding
#   (guard_sync).
#
#   What this layer owns at a preference is a shape (_guard_is): at a direct rule's preference,
#   "from all fwmark <m>/<m> lookup main"; at an owner's, a guard - a rule with iif and without
#   fwmark. It lists, compares and deletes nothing else: a rule of another shape there is its
#   owner's, such as a slot rule of Tunnel Director's that a change of pref_base leaves for a
#   moment on what is a guard preference now. Nothing at 32766 or above is touched: main's rule
#   and default's are there, and stop runs with whatever pref_base the configuration holds.
#
#   The fuse: Asuswrt-Merlin flushes the ip rule list when a WAN comes up ("ip rule flush" in
#   add_multi_routes), and every rule above goes with it - the protected clients would reach main
#   and the WAN until an apply put them back. The flush leaves the rules at pref 0, so each
#   protected client has a pair there, "from <client> iif <lan> goto 1" then "... prohibit", and the
#   anchor "1: from all nop" is the one rule the gotos need: while it is there they lead on through
#   the rule list as before; once the flush took it they are unresolved, and the prohibit refuses the
#   client. Where the platform says its firmware does not flush the list (platform_rule_fuse), none
#   of it is written.
#
#   The preferences move with pref_base, mark_mask and mark_shift, and the rules at the former ones
#   would stay for good: after a raise past the lookup range, the direct rule would send a packet
#   that carries a tunnel's mark beside the direct bit to main, and the guards would route every
#   packet of their clients whatever its mark. So each kind - direct, tunnel, xray - has a record
#   in GUARD_STATE_DIR of the preferences its rules last went in at. Once the rules are in at the
#   current ones, those at the recorded ones go, and guard_clear and guard_direct_release take
#   both, the record with them. A pref_base moved by less than five puts a former preference of
#   one kind on a current one of another. A guard left on another owner's is that owner's to take,
#   as its own; a guard left on the direct rule's, and a direct rule left on a guard's, are never
#   live there, and go with their former owner, on stop as on an apply (_guard_release_former).
#
# Dependencies:
#   - common.sh (log, rt_table_label, ensure_owned_dir)
#   - firewall.sh (fw_chain_exists)
#   - config.sh (TUN_DIR_PREF_BASE, TUN_DIR_MARK_MASK, TUN_DIR_MARK_SHIFT, TUN_DIR_DIRECT_MARK,
#                TUN_DIR_CHAIN; XRAY_CHAIN, XRAY_FWMARK_MASK and XRAY_RULE_PREF; VPN_ONLY_ROUTES).
#                Read when a function runs, never when this file is sourced. Each TUN_DIR_* setting
#                has its default here - TUN_DIR_DIRECT_MARK the bit _guard_direct_mark picks outside
#                the mark masks - so a test that skips config.sh can call everything; an XRAY_* or
#                VPN_ONLY_ROUTES one that is unset or empty is nothing to look at.
#   - GUARD_STATE_DIR: the directory of the records, /tmp/vpn-director/guards unless set. /tmp
#     goes at a reboot, as the ip rules do. It and its parent are held to watchd's OwnedDir policy
#     (ensure_owned_dir), and a record is read only when it is this user's own (_guard_record).
#
# Public API:
#   guard_direct_pref          - the preference of the direct rule
#   guard_owner_prefs <owner>  - the two preferences of an owner's guards (tunnel, xray)
#   guard_svcroute_prefs       - the two preferences of VPN-only forced service routes (pref_base-2..1)
#   guard_direct_mark_hex      - the direct mark as ip prints it
#   guard_layout_check         - refuse a direct mark, guard/svcroute preferences or an Xray rule_pref
#                                that cannot work
#   guard_layout_moved <chain> - has the direct rule's preference moved since the last apply, with
#                                <chain> (the other component's) in mangle?
#   guard_direct_mark_moved <chain>
#                              - does the direct rule in place route another mark than the
#                                configuration gives, with <chain> in mangle? Prints that mark
#   guard_direct_ensure        - the direct rule, alone at its preference; a former one goes
#   guard_direct_release       - remove the direct rule once neither module needs it
#   guard_sync <owner> <lines> - make an owner's guards exactly <lines>, make before break
#   guard_clear <owner>        - remove an owner's guards, at its former preferences too
#   guard_list <owner>         - print an owner's guards as "ip rule show" lists them
#   guard_sync_svcroute <lines>
#                              - make VPN-only forced service routes exactly <lines>, make before break
#   guard_clear_svcroute       - remove VPN-only forced service routes and records (config-independent)
#   guard_list_svcroute        - print live VPN-only forced service routes as "ip rule show" lists them
#   guard_status <owner>       - the guards section of a status: the direct rule and the owner's
#                                guards, listed, or counted per preference (GUARD_STATUS_BRIEF=1)
#   guard_held_reset <part>    - forget the rules held for a part, and mark it touched
#   guard_held_add <part> <pref> <selectors...>
#                              - hold a rule an apply put in or found in place
#   guard_held [<part>...]     - the rules held, "<pref>: <selectors>" per line
#   guard_held_touched <part>  - did this process reset the part?
#   guard_fuse_on              - is the fuse on here (platform_rule_fuse)?
#   guard_fuse_sync            - one goto-then-prohibit pair at pref 0 per protected client
#   guard_fuse_clear [<owner>] - the pairs a stop leaves unprotected go, the anchor with the last
#   guard_fuse_blown           - the anchor gone while pairs are listed or on record?
#   guard_fuse_commit          - the anchor over a whole layout (a full apply's end); rc 2: again
#   guard_fuse_withdraw        - the anchor out, the pairs left refusing (a commit that never went)
#   guard_fuse_settle <owner>  - an apply of one component, with the anchor in place
#   guard_fuse_check [--look]  - does the fuse need a full apply? (the minute check)
#   guard_fuse_status [<owner>] - the fuse's lines of a status
#
# Internal functions (for testing):
#   _guard_direct_mark()       - the direct mark as a number, direct_mark or the bit picked without
#                                it; rc 1 for a value that is none, or no bit free
#   _guard_norm()              - an ip rule's selectors as they compare
#   _guard_is()                - is a rule of a shape this layer owns: direct, guard, fuse, svcroute?
#   _guard_client()            - the client a guard is for: its from and its iif
#   _guard_listed()            - the rules of a shape a listing holds at one preference
#   _guard_in_order()          - are the rules of one list rules of another, in its order?
#   _guard_pref_clear()        - delete the rules of a shape a listing holds at one preference
#   _guard_record()            - the preferences a kind's rules last went in at
#   _guard_record_set()        - record them
#   _guard_record_drop()       - remove a kind's record
#   _guard_svcroute_lines_write()
#                              - atomically record normalized active svcroute lines (0644 OwnedDir)
#   _guard_release_former()    - delete what a kind left at the preferences its record names
#   _guard_fuse_record*()      - the fuse's records, a file per part under GUARD_STATE_DIR/fuse
#   _guard_fuse_clients()      - the protected clients, from the guards held or recorded
#   _guard_fuse_seq()          - a client's rules of the fuse at pref 0, in listing order
#   _guard_fuse_fix()          - rebuild a client's pair, goto then prohibit
#   _guard_fuse_del()          - delete one rule of the fuse by its full selectors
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
# Internal helper functions
###################################################################################################

# The WARN guard_layout_check last logged for a mark _guard_direct_mark picked: a full apply
# checks the layout twice, in tproxy_apply and in tunnel_apply, and the WARN comes once per value.
_guard_direct_warned=""

# The ip rules the applies of this process put in or found in place, by part (guard_held_add):
# "<part><TAB><pref>: <selectors>" per line, the selectors as _guard_norm writes them. The fuse's
# commit checks them against the listing - never a listing taken after the apply, which a firmware
# flush in the middle of it would already have thinned. _GUARD_HELD_TOUCHED names the parts this
# process reset (guard_held_reset), space-separated.
_GUARD_HELD=""
_GUARD_HELD_TOUCHED=" "

# The anchor's preference: the gotos of the fuse at pref 0 jump to it (guard_fuse_sync). The
# firmware's flush of the rule list takes it - its pref is no 0 - and leaves the fuse.
GUARD_ANCHOR_PREF=1

# _guard_direct_mark - the direct mark as a number. direct_mark when it is set: rc 1, printing
# nothing, for a value that is none - 0x and 1-8 hex digits, or a decimal without a leading zero,
# which bash would read as octal. Bash arithmetic on anything else ends the caller with an error of
# its own, not an ERROR. Without it - the template leaves it out, so it is set only where the user
# set it - 0x200, unless that bit lies in Tunnel Director's mark_mask or in Xray's fwmark_mask,
# where guard_layout_check would refuse every apply: then the lowest bit above it outside both, up
# to 0x80000000. The same masks give the same bit; rc 1 when they take every one.
_guard_direct_mark() {
    local raw="${TUN_DIR_DIRECT_MARK:-}" taken bit
    if [[ -z $raw ]]; then
        taken=$(( ${TUN_DIR_MARK_MASK:-0x00ff0000} | ${XRAY_FWMARK_MASK:-0} ))
        for (( bit = 0x200; bit <= 0x80000000; bit <<= 1 )); do
            if (( (bit & taken) == 0 )); then
                printf '%d' "$bit"
                return 0
            fi
        done
        return 1
    fi
    [[ $raw =~ ^(0[xX][0-9a-fA-F]{1,8}|[1-9][0-9]{0,9})$ ]] || return 1
    printf '%d' $((raw))
}

# _guard_norm <var> <selectors> - set <var> to an ip rule's selectors as they compare: split at
# tabs and runs of spaces, ends trimmed (iproute2 4.4 ends each rule with a space), "/32" dropped
# after from and to (the kernel keeps a host, and iproute2 prints it without a length), a prefix
# of length 0 written as the kernel lists it ("from x/0" as "from all", "to x/0" not at all), a
# lookup table as rt_table_label prints it (table 111 reads back as "lookup wgc1" on
# Asuswrt-Merlin). Only a number goes to rt_table_label: it prints a name as given, and each
# lookup is a process, so the answer is kept per rt_tables file and number for the rest of the
# run (a listing of VPN-only service routes holds hundreds of "lookup 2001"). The locals carry a
# _gn_ prefix, so none of them can stand in for the caller's <var>.
declare -gA _GUARD_RT_LABELS=()
_guard_norm() {
    local -a _gn_words=()
    local _gn_w _gn_prev="" _gn_out="" _gn_key
    read -ra _gn_words <<< "$2"
    for _gn_w in ${_gn_words[@]+"${_gn_words[@]}"}; do
        case "$_gn_prev" in
            from|to)
                _gn_w=${_gn_w%/32}
                if [[ $_gn_w == */0 && $_gn_prev == from ]]; then
                    _gn_w=all
                elif [[ $_gn_w == */0 ]]; then
                    # "to" is written already: it goes, and the address with it.
                    _gn_out=${_gn_out%to}
                    _gn_out=${_gn_out% }
                    _gn_prev=""
                    continue
                fi
                ;;
            lookup)
                if [[ $_gn_w =~ ^[0-9]+$ ]]; then
                    _gn_key="${RT_TABLES_FILE:-/etc/iproute2/rt_tables}|$_gn_w"
                    if [[ -z ${_GUARD_RT_LABELS[$_gn_key]+x} ]]; then
                        _GUARD_RT_LABELS[$_gn_key]=$(rt_table_label "$_gn_w")
                    fi
                    _gn_w=${_GUARD_RT_LABELS[$_gn_key]}
                fi
                ;;
        esac
        _gn_out+="${_gn_out:+ }$_gn_w"
        _gn_prev=$_gn_w
    done
    printf -v "$1" '%s' "$_gn_out"
}

# _guard_is <shape> <selectors> - is the rule of <shape>, one of the shapes this layer owns?
# direct: "from all fwmark <m>/<m> lookup main", value and mask equal, the shape of the direct rule.
# guard: a rule with iif and without fwmark. main's, default's and local's rules carry no iif, so
# "from all lookup main" is no guard, while the "from all iif br0 ..." of a /0 client is one.
# fuse: a client's goto to the anchor or refusal at pref 0.
# svcroute: "from all to <dst> lookup <table>" or "from all to <dst> prohibit", disjoint from
# direct, guard, fuse, TD fwmark rules, and kernel built-ins.
# <selectors> as listed or as _guard_norm writes them: no shape rests on what it changes.
_guard_is() {
    local rule direct_re='^from all fwmark (0x[0-9a-f]+)/(0x[0-9a-f]+) lookup main$'
    local svcroute_re='^from all to [^ ]+ (lookup [^ ]+|prohibit)$'
    local -a words=()
    read -ra words <<< "$2"
    [[ ${#words[@]} -gt 0 ]] || return 1
    rule="${words[*]}"
    case "$1" in
        direct)
            [[ $rule =~ $direct_re && ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" ]]
            ;;
        guard)
            [[ " $rule " == *" iif "* && " $rule " != *" fwmark "* ]]
            ;;
        fuse)
            # A rule of the fuse at pref 0: a client's goto to the anchor, or its refusal.
            [[ $rule =~ ^from\ [^\ ]+\ iif\ [^\ ]+\ (goto\ $GUARD_ANCHOR_PREF|prohibit)$ ]]
            ;;
        svcroute)
            [[ $rule =~ $svcroute_re ]]
            ;;
        *)
            return 1
            ;;
    esac
}

# _guard_client <var> <rule> - set <var> to the client a guard (as _guard_norm writes it) is for:
# its from and its iif, as "<from> <iif>". The locals carry a _gc_ prefix, as _guard_norm's do.
_guard_client() {
    local -a _gc_words=()
    local _gc_w _gc_prev="" _gc_from="" _gc_iif=""
    read -ra _gc_words <<< "$2"
    for _gc_w in ${_gc_words[@]+"${_gc_words[@]}"}; do
        case "$_gc_prev" in
            from) _gc_from=$_gc_w ;;
            iif)  _gc_iif=$_gc_w ;;
        esac
        _gc_prev=$_gc_w
    done
    printf -v "$1" '%s %s' "$_gc_from" "$_gc_iif"
}

# _guard_listed <var> <pref> <rules> <shape> - set <var> to the rules of <shape> (_guard_is) the
# listing <rules> holds at <pref>, each as _guard_norm writes it, one per line in the order listed:
# the order the kernel tries them in. Empty when there are none, and at a <pref> from 32766 on.
_guard_listed() {
    local _gl_line _gl_norm _gl_out=""
    if (( $2 < 32766 )); then
        while IFS= read -r _gl_line; do
            [[ $_gl_line == "$2:"* ]] || continue
            _guard_is "$4" "${_gl_line#*:}" || continue
            _guard_norm _gl_norm "${_gl_line#*:}"
            _gl_out+="$_gl_norm"$'\n'
        done <<< "$3"
    fi
    printf -v "$1" '%s' "$_gl_out"
}

# _guard_in_order <part> <whole> - is every line of <part> a line of <whole>, in the order of
# <whole>, other lines of <whole> allowed between them? Both are rules one per line, as
# _guard_listed writes them. An empty <part> is.
_guard_in_order() {
    local -a part=() whole=()
    local line i=0
    [[ -z $1 ]] || mapfile -t part <<< "${1%$'\n'}"
    [[ -z $2 ]] || mapfile -t whole <<< "${2%$'\n'}"
    for line in ${whole[@]+"${whole[@]}"}; do
        (( i < ${#part[@]} )) || break
        if [[ $line == "${part[i]}" ]]; then
            i=$((i + 1))
        fi
    done
    (( i == ${#part[@]} ))
}

# _guard_pref_clear <pref> <rules> <shape> [<keep>] - delete every rule of <shape> the listing
# <rules> holds at <pref> but those <keep> holds (rules one per line, as _guard_norm writes them),
# one by one, in listing order, each by its selectors as listed. The kernel matches only the
# selectors a delete gives, and takes the first rule at the preference that matches them all: one
# with the same selectors and more - a to, a fwmark - listed earlier goes instead of the one named.
# The deletes here take the rules listed all the same. In listing order such a rule of ours has
# gone by then unless it is kept, and a client's guards go together or stay together (guard_sync
# splits by client, its from and iif). Every guard names its from and its iif, and the direct rule
# its fwmark and table, so no delete of ours matches another client's guard or a rule of another
# shape; a slot rule of Tunnel Director's that a change of pref_base leaves on a guard preference
# carries a fwmark and no iif, and a guard's delete, which names an iif, never takes it. Left: a
# foreign rule at one of these preferences with the same from, iif and action and one selector
# more, listed ahead of ours, goes instead of ours. A change that deletes some of a client's guards
# and keeps others has to take this into account; the ip mock deletes only an identical rule, so
# the tests do not show it. A delete that fails is logged and costs nothing else. A rule of another
# shape stays, and nothing goes at a <pref> from 32766 on.
_GUARD_PREF_CLEAR_FAILED=0
_GUARD_FORMER_FAILED_PREFS=""

_guard_pref_clear() {
    local line norm keep=$'\n'"${4:-}"$'\n'
    local -a sel=()
    _GUARD_PREF_CLEAR_FAILED=0
    (( $1 < 32766 )) || return 0
    while IFS= read -r line; do
        [[ $line == "$1:"* ]] || continue
        _guard_is "$3" "${line#*:}" || continue
        if [[ -n ${4:-} ]]; then
            _guard_norm norm "${line#*:}"
            [[ $keep != *$'\n'"$norm"$'\n'* ]] || continue
        fi
        read -ra sel <<< "${line#*:}"
        if ! ip rule del pref "$1" "${sel[@]}" 2>/dev/null; then
            log -l WARN "The ip rule at pref $1 did not go: ${sel[*]}"
            _GUARD_PREF_CLEAR_FAILED=1
        fi
    done <<< "$2"
    return 0
}

# _guard_record <kind> - print the preferences the record of <kind> (direct, tunnel, xray) names,
# on one line: where its rules last went in. Nothing when there is no record, and nothing for one
# that is no regular file, a symlink, or another user's: the record decides at which preferences
# root deletes rules of the guard shapes, and only one of this user's own may. A word that is no
# preference is left out.
_guard_record() {
    local file="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}/$1" line="" w out=""
    local -a words=()
    [[ -f $file && ! -L $file && -O $file ]] || return 0
    { IFS= read -r line < "$file"; } 2>/dev/null || true
    read -ra words <<< "$line"
    for w in ${words[@]+"${words[@]}"}; do
        [[ ! $w =~ ^[1-9][0-9]{0,9}$ ]] || out+="${out:+ }$w"
    done
    [[ -z $out ]] || printf '%s\n' "$out"
}

# _guard_record_set <kind> <prefs> - record that the rules of <kind> went in at <prefs>: through a
# file beside the record, written under umask 077, and a rename, and only when that changes it.
# The directory and its parent have to be this user's alone (ensure_owned_dir): a missing one is
# made 0755 whatever the umask, one that group or others can write to loses that write -
# /tmp/vpn-director is also watchd's runtime directory - and a symlink, no directory or another
# user's records nothing. A refusal or a write that fails is a WARN and nothing else: the next
# change of pref_base then finds no former preferences to release.
_guard_record_set() {
    local dir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}" file
    file="$dir/$1"
    [[ $(_guard_record "$1") != "$2" ]] || return 0
    if ! { ensure_owned_dir "${dir%/*}" && ensure_owned_dir "$dir"; }; then
        log -l WARN "Guards: cannot record preferences $2 in $file; after a change of pref_base their rules stay"
        return 0
    fi
    if ! { ( umask 077; printf '%s\n' "$2" > "$file.new" ) && mv -f "$file.new" "$file"; } 2>/dev/null; then
        rm -f "$file.new" 2>/dev/null || true
        log -l WARN "Guards: cannot record preferences $2 in $file; after a change of pref_base their rules stay"
    fi
    return 0
}

# _guard_record_drop <kind> - remove the record of <kind>, its rules gone.
_guard_record_drop() {
    local dir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}" file
    [[ ! -L $dir ]] || return 0
    file="$dir/$1"
    [[ ! -e $file && ! -L $file ]] || rm -f "$file" 2>/dev/null || true
}

# _guard_record_set_strict <kind> <prefs> - like _guard_record_set, but returns 1 with ERROR on
# any directory refusal or write failure so callers (svcroute) can abort before mutating ip rules.
_guard_record_set_strict() {
    local dir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}" file
    file="$dir/$1"
    if ! { ensure_owned_dir "${dir%/*}" && ensure_owned_dir "$dir"; }; then
        log -l ERROR "Guards ($1): cannot record preferences $2 in $file"
        return 1
    fi
    if [[ -L $file ]]; then
        log -l ERROR "Guards ($1): refusing to write preferences through symlink '$file'"
        return 1
    fi
    [[ $(_guard_record "$1") != "$2" ]] || return 0
    if ! { ( umask 077; printf '%s\n' "$2" > "$file.new" ) && mv -f "$file.new" "$file"; } 2>/dev/null; then
        rm -f "$file.new" 2>/dev/null || true
        log -l ERROR "Guards ($1): cannot record preferences $2 in $file"
        return 1
    fi
    return 0
}

# _guard_svcroute_lines_write <lines> - atomically write the active normalized svcroute rules
# ("<pref>: <norm>" per line) to $GUARD_STATE_DIR/svcroute.lines under watchd's OwnedDir policy
# (umask 077 -> chmod 644 -> mv). Empty <lines> removes the file. Returns 1 on write failure.
_guard_svcroute_lines_write() {
    local dir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}" file tmp
    file="$dir/svcroute.lines"
    if [[ -z ${1:-} ]]; then
        _guard_record_drop svcroute.lines
        return 0
    fi
    if ! { ensure_owned_dir "${dir%/*}" && ensure_owned_dir "$dir"; }; then
        log -l ERROR "Guards: cannot record svcroute lines in $file"
        return 1
    fi
    if [[ -L $file ]]; then
        log -l ERROR "Guards: refusing to write svcroute lines through symlink '$file'"
        return 1
    fi
    tmp="$( ( umask 077; mktemp "$dir/.svcroute.lines.XXXXXX" ) 2>/dev/null )" || {
        log -l ERROR "Guards: cannot record svcroute lines in $file"
        return 1
    }
    if ! { printf '%s\n' "${1%$'\n'}" > "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$file"; } 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null || true
        log -l ERROR "Guards: cannot record svcroute lines in $file"
        return 1
    fi
    return 0
}

# _guard_svcroute_del_ambiguous <pref> <rules> <norm> <target_line_num> - returns 0 (and prints the
# blocking earlier normalized rule) when Linux `ip rule del pref <pref> <norm>` would match an
# earlier non-identical rule at <pref> (e.g. a narrower foreign rule with the same `to <dst>` and
# action plus extra selectors like `from <src>`, `iif`, `oif`, or `fwmark`), since `from all` in
# `ip rule del` leaves src_len=0 and matches any earlier rule sharing dst and action.
# Returns 1 when deleting the rule at <target_line_num> is unambiguous.
_guard_svcroute_del_ambiguous() {
    local pref="$1" rules="$2" norm="$3" target_ln="$4"
    local -a nw=() rw=()
    local want_dst want_act want_tbl="" rline rnorm ln=0 j has_dst has_act

    read -ra nw <<< "$norm"
    (( ${#nw[@]} >= 5 )) || return 1
    want_dst="${nw[3]}"
    want_act="${nw[4]}"
    [[ $want_act == lookup ]] && want_tbl="${nw[5]:-}"

    while IFS= read -r rline; do
        ln=$((ln + 1))
        (( ln < target_ln )) || break
        [[ $rline == "${pref}:"* ]] || continue
        _guard_norm rnorm "${rline#*:}"
        [[ $rnorm != "$norm" ]] || continue
        [[ $rnorm != "not "* ]] || continue
        read -ra rw <<< "$rnorm"
        has_dst=0
        has_act=0
        for (( j = 0; j < ${#rw[@]}; j++ )); do
            if (( j + 1 < ${#rw[@]} )) && [[ ${rw[j]} == "to" && ${rw[j + 1]} == "$want_dst" ]]; then
                has_dst=1
            fi
            if [[ $want_act == "lookup" ]]; then
                if (( j + 1 < ${#rw[@]} )) && [[ ${rw[j]} == "lookup" && ${rw[j + 1]} == "$want_tbl" ]]; then
                    has_act=1
                fi
            elif [[ ${rw[j]} == "$want_act" ]]; then
                has_act=1
            fi
        done
        if (( has_dst == 1 && has_act == 1 )); then
            printf '%s\n' "$rnorm"
            return 0
        fi
    done <<< "$rules"
    return 1
}

# _guard_svcroute_clear_owned <pref> <rules> <owned_lines> - delete only svcroute rules at <pref>
# whose exact "<pref>: <norm>" entry appears in <owned_lines>, refusing any ambiguous delete that
# would match an earlier narrower foreign rule at <pref>. Never deletes foreign rules sharing
# <pref>. Sets _GUARD_PREF_CLEAR_FAILED=1 if any delete fails or is refused as ambiguous and
# appends failed "<pref>: <norm>" lines to _GUARD_SVCROUTE_FAILED_LINES.
_GUARD_SVCROUTE_FAILED_LINES=""
_guard_svcroute_clear_owned() {
    local pref="$1" rules="$2" owned_lines="$3"
    local line norm entry blocker ln=0
    local -a sel=()
    _GUARD_PREF_CLEAR_FAILED=0
    (( pref < 32766 )) || return 0
    while IFS= read -r line; do
        ln=$((ln + 1))
        [[ $line == "$pref:"* ]] || continue
        _guard_is svcroute "${line#*:}" || continue
        _guard_norm norm "${line#*:}"
        entry="$pref: $norm"
        [[ $'\n'$owned_lines == *$'\n'"$entry"$'\n'* ]] || continue
        if blocker="$(_guard_svcroute_del_ambiguous "$pref" "$rules" "$norm" "$ln")"; then
            log -l ERROR "Guard (svcroute): refusing ambiguous ip rule del at pref $pref for '$norm' (earlier rule '$blocker' would be matched first)"
            _GUARD_PREF_CLEAR_FAILED=1
            if [[ $'\n'$_GUARD_SVCROUTE_FAILED_LINES != *$'\n'"$entry"$'\n'* ]]; then
                _GUARD_SVCROUTE_FAILED_LINES+="$entry"$'\n'
            fi
            continue
        fi
        read -ra sel <<< "${line#*:}"
        if ! ip rule del pref "$pref" "${sel[@]}" 2>/dev/null; then
            log -l WARN "The ip rule at pref $pref did not go: ${sel[*]}"
            _GUARD_PREF_CLEAR_FAILED=1
            if [[ $'\n'$_GUARD_SVCROUTE_FAILED_LINES != *$'\n'"$entry"$'\n'* ]]; then
                _GUARD_SVCROUTE_FAILED_LINES+="$entry"$'\n'
            fi
        fi
    done <<< "$rules"
    return 0
}

# _guard_fuse_dir - the directory of the fuse's records: what the minute check compares the
# listing with (guard_fuse_check), a file per part.
_guard_fuse_dir() {
    printf '%s/fuse\n' "${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
}

# _guard_fuse_record <part> - print the lines of the fuse's record of <part>: nothing without one,
# and nothing for one that is no regular file, a symlink, or another user's - a record decides when
# root pulls the anchor and refuses every protected client.
_guard_fuse_record() {
    local file
    file="$(_guard_fuse_dir)/$1"
    [[ -f $file && ! -L $file && -O $file ]] || return 0
    cat "$file" 2>/dev/null || true
}

# _guard_fuse_record_write <part> <lines> - make the fuse's record of <part> hold <lines>, no lines
# removing it: through a file beside it, written under umask 077, and a rename. The directory and
# the two above it are held to watchd's OwnedDir policy (ensure_owned_dir), as the guards' records
# are; a refusal or a write that fails is a WARN, and the record stays as it was.
_guard_fuse_record_write() {
    local dir file
    dir="$(_guard_fuse_dir)"
    file="$dir/$1"
    if [[ -z ${2:-} ]]; then
        _guard_fuse_record_drop "$1"
        return 0
    fi
    if ! { ensure_owned_dir "${dir%/*/*}" && ensure_owned_dir "${dir%/*}" && ensure_owned_dir "$dir"; }; then
        log -l WARN "Fuse: cannot record $1 in $file"
        return 0
    fi
    if ! { ( umask 077; printf '%s\n' "${2%$'\n'}" > "$file.new" ) && mv -f "$file.new" "$file"; } 2>/dev/null; then
        rm -f "$file.new" 2>/dev/null || true
        log -l WARN "Fuse: cannot record $1 in $file"
    fi
    return 0
}

# _guard_fuse_record_drop <part> - remove the fuse's record of <part>.
_guard_fuse_record_drop() {
    local file
    file="$(_guard_fuse_dir)/$1"
    [[ ! -e $file && ! -L $file ]] || rm -f "$file" 2>/dev/null || true
}

# _guard_fuse_clients - "<from> <iif>" per protected client and LAN interface, sorted, each once:
# the clients the guards of either owner are written for. An owner this process applied gives the
# guards it holds (guard_held); one it did not, the record of its guards.
_guard_fuse_clients() {
    local owner lines line key out=""
    for owner in tunnel xray; do
        if guard_held_touched "$owner.guards"; then
            lines=$(guard_held "$owner.guards")
        else
            lines=$(_guard_fuse_record "$owner.guards")
        fi
        while IFS= read -r line; do
            [[ -n $line ]] || continue
            _guard_client key "${line#*: }"
            [[ $key != " "* && $key != *" " ]] || continue
            out+="$key"$'\n'
        done <<< "$lines"
    done
    [[ -z $out ]] || printf '%s' "$out" | LC_ALL=C sort -u
}

# _guard_fuse_rule <var> <line> - set <var> to a listed rule's selectors as they compare, the
# "[unresolved]" iproute2 appends to a goto whose target is gone dropped: a state, no selector.
_guard_fuse_rule() {
    local _fr_rule
    _guard_norm _fr_rule "${2#*:}"
    printf -v "$1" '%s' "${_fr_rule% \[unresolved\]}"
}

# _guard_fuse_seq <var> <rules> <from> <iif> - set <var> to the client's rules of the fuse at pref 0
# in the listing <rules>, in listing order: G for its goto, P for its refusal, space-separated.
_guard_fuse_seq() {
    local _fs_line _fs_rule _fs_out=""
    while IFS= read -r _fs_line; do
        [[ $_fs_line == "0:"* ]] || continue
        _guard_fuse_rule _fs_rule "$_fs_line"
        case "$_fs_rule" in
            "from $3 iif $4 goto $GUARD_ANCHOR_PREF") _fs_out+="${_fs_out:+ }G" ;;
            "from $3 iif $4 prohibit")               _fs_out+="${_fs_out:+ }P" ;;
        esac
    done <<< "$2"
    printf -v "$1" '%s' "$_fs_out"
}

# _guard_fuse_listed_clients <rules> - "<from> <iif>" of every client with a rule of the fuse at
# pref 0 in the listing <rules>, each once.
_guard_fuse_listed_clients() {
    local line rule key out=""
    while IFS= read -r line; do
        [[ $line == "0:"* ]] || continue
        _guard_fuse_rule rule "$line"
        _guard_is fuse "$rule" || continue
        _guard_client key "$rule"
        [[ $'\n'$out == *$'\n'"$key"$'\n'* ]] || out+="$key"$'\n'
    done <<< "$1"
    printf '%s' "$out"
}

# _guard_fuse_drop_unwanted <wanted> <rules> - every client with a rule of the fuse in the listing
# <rules> that <wanted> ("<from> <iif>" per line) does not name loses its rules there: its gotos
# first, then its refusals, each copy.
_guard_fuse_drop_unwanted() {
    local key from iif seq w k
    local -a l=()
    while IFS= read -r key; do
        [[ -n $key && $'\n'$1$'\n' != *$'\n'"$key"$'\n'* ]] || continue
        read -r from iif <<< "$key"
        _guard_fuse_seq seq "$2" "$from" "$iif"
        read -ra l <<< "$seq"
        for w in G P; do
            for k in "${!l[@]}"; do
                [[ ${l[k]} != "$w" ]] || _guard_fuse_del "$from" "$iif" "$w"
            done
        done
    done <<< "$(_guard_fuse_listed_clients "$2")"
}

# _guard_fuse_listed_lines <rules> - the rules of the fuse at pref 0 in the listing <rules>, as
# guard_held writes them ("0: <selectors>"), in listing order: the pairs' record.
_guard_fuse_listed_lines() {
    local line rule
    while IFS= read -r line; do
        [[ $line == "0:"* ]] || continue
        _guard_fuse_rule rule "$line"
        _guard_is fuse "$rule" || continue
        printf '0: %s\n' "$rule"
    done <<< "$1"
}

# _guard_fuse_del <from> <iif> G|P - delete one of the client's rules of the fuse at pref 0 by its
# full selectors and action, the oldest copy: never "ip rule del pref 0" alone, which takes the
# local rule and cuts the router off from itself.
_guard_fuse_del() {
    if [[ $3 == G ]]; then
        ip rule del pref 0 from "$1" iif "$2" goto "$GUARD_ANCHOR_PREF" 2>/dev/null || true
    else
        ip rule del pref 0 from "$1" iif "$2" prohibit 2>/dev/null || true
    fi
}

# _guard_fuse_fix <from> <iif> - make the client's rules at pref 0 its goto, then its refusal. The
# kernel tries the rules of one pref in the order they went in and puts a new one after them, so a
# pair out of order or half - the firmware's "ip rule del iif br0" takes the first rule with that
# iif - is rebuilt from its end: a goto and a refusal go in after what is there, then what comes
# ahead of the last goto goes, oldest first. Once the flush took the anchor every goto is skipped,
# and a refusal among the client's rules is what refuses it: on a kernel that keeps identical copies
# (4.1) no moment leaves the gotos without one; on one that refuses them (EEXIST) the refusal comes
# back right after the older one went. A refusal ahead of the goto refuses the client while the
# anchor stands, for the moment of the rebuild. rc 1 when the pair is not whole.
_guard_fuse_fix() {
    local from="$1" iif="$2" rules seq k last=-1
    local -a l=()
    rules=$(ip rule show 2>/dev/null) || return 1
    _guard_fuse_seq seq "$rules" "$from" "$iif"
    [[ $seq != "G P" ]] || return 0
    ip rule add pref 0 from "$from" iif "$iif" goto "$GUARD_ANCHOR_PREF" 2>/dev/null || true
    ip rule add pref 0 from "$from" iif "$iif" prohibit 2>/dev/null || true
    rules=$(ip rule show 2>/dev/null) || return 1
    _guard_fuse_seq seq "$rules" "$from" "$iif"
    read -ra l <<< "$seq"
    for k in "${!l[@]}"; do
        [[ ${l[k]} != G ]] || last=$k
    done
    for (( k = 0; k < last; k++ )); do
        _guard_fuse_del "$from" "$iif" "${l[k]}"
    done
    rules=$(ip rule show 2>/dev/null) || return 1
    _guard_fuse_seq seq "$rules" "$from" "$iif"
    if [[ $seq == G ]]; then
        ip rule add pref 0 from "$from" iif "$iif" prohibit 2>/dev/null || true
        rules=$(ip rule show 2>/dev/null) || return 1
        _guard_fuse_seq seq "$rules" "$from" "$iif"
    fi
    [[ $seq == "G P" ]]
}

# _guard_fuse_anchor_del <rules> - delete the anchor, every copy the listing <rules> holds:
# "<anchor pref>: from all nop", by its preference and action, so a rule of another owner there stays.
_guard_fuse_anchor_del() {
    local line rule
    while IFS= read -r line; do
        [[ $line == "$GUARD_ANCHOR_PREF:"* ]] || continue
        _guard_norm rule "${line#*:}"
        [[ $rule == "from all nop" ]] || continue
        ip rule del pref "$GUARD_ANCHOR_PREF" nop 2>/dev/null || true
    done <<< "$1"
}

# _guard_release_former <kind> <shape> <rules> - delete the rules of <shape> (_guard_pref_clear)
# the listing <rules> holds at each preference the record of <kind> names, but where a rule of that
# shape can be live: a guard at an owner's current preference, Tunnel Director's two or Xray's two,
# a direct rule at the direct rule's current one. The kind's own current ones it reconciles as
# such. A pref_base moved by less than five puts a former preference of one kind on a current one
# of another. Released at another owner's, a guard would go with that owner's live guards - "stop
# xray" taking Tunnel Director's - so that owner's sync takes it instead, as one of its own. A guard
# at the direct rule's preference and a direct rule at a guard's are never live there, and go with
# their former owner, on stop as on an apply.
_guard_release_former() {
    local live p failed_seen=" "
    local -a recorded=()
    _GUARD_FORMER_FAILED_PREFS=""
    read -ra recorded <<< "$(_guard_record "$1")"
    case "$2" in
        guard)    live=" $(guard_owner_prefs tunnel) $(guard_owner_prefs xray) " ;;
        *)        live=" $(guard_direct_pref) " ;;
    esac
    for p in ${recorded[@]+"${recorded[@]}"}; do
        if [[ $live != *" $p "* ]]; then
            _guard_pref_clear "$p" "$3" "$2"
            if (( _GUARD_PREF_CLEAR_FAILED == 1 )) && [[ $failed_seen != *" $p "* ]]; then
                failed_seen+="$p "
                _GUARD_FORMER_FAILED_PREFS+="${_GUARD_FORMER_FAILED_PREFS:+ }$p"
            fi
        fi
    done
    return 0
}

###################################################################################################
# Public API
###################################################################################################

# -------------------------------------------------------------------------------------------------
# guard_direct_pref - the preference of the direct rule
# -------------------------------------------------------------------------------------------------
# Right after Tunnel Director's block range, which ends at pref_base + 2 * field_max - 1: 16894
# with the defaults.
# -------------------------------------------------------------------------------------------------
guard_direct_pref() {
    local field_max=$(( ${TUN_DIR_MARK_MASK:-0x00ff0000} >> ${TUN_DIR_MARK_SHIFT:-16} ))
    printf '%d\n' $(( ${TUN_DIR_PREF_BASE:-16384} + 2 * field_max ))
}

# -------------------------------------------------------------------------------------------------
# guard_owner_prefs <owner> - the two preferences of an owner's guards, on one line
# -------------------------------------------------------------------------------------------------
# Tunnel Director's (tunnel) right after the direct rule, Xray's (xray) after those: 16895 16896
# and 16897 16898 with the defaults. Tunnel Director's come first, so a client on a tunnel and on
# Xray stays in its tunnel while the chains are gone - but for what Xray lets through between
# tproxy_apply and tunnel_apply of a full apply that finds both chains gone, which the direct rule
# sends to main (packet-flow.md, "Left open"). rc 1 for any other owner.
# -------------------------------------------------------------------------------------------------
guard_owner_prefs() {
    local direct
    direct=$(guard_direct_pref)
    case "${1:-}" in
        tunnel) printf '%d %d\n' $((direct + 1)) $((direct + 2)) ;;
        xray)   printf '%d %d\n' $((direct + 3)) $((direct + 4)) ;;
        *)      return 1 ;;
    esac
}

# -------------------------------------------------------------------------------------------------
# guard_svcroute_prefs - the two preferences of VPN-only forced service routes, on one line
# -------------------------------------------------------------------------------------------------
# Immediately ahead of Tunnel Director's lookup range (pref_base): 16382 16383 with the default
# pref_base (16384).
# -------------------------------------------------------------------------------------------------
guard_svcroute_prefs() {
    local base="${TUN_DIR_PREF_BASE:-16384}"
    [[ $base =~ ^[0-9]+$ ]] || return 1
    printf '%d %d\n' $((10#$base - 2)) $((10#$base - 1))
}

# -------------------------------------------------------------------------------------------------
# guard_direct_mark_hex - the direct mark as ip prints it
# -------------------------------------------------------------------------------------------------
# Lowercase hex: direct_mark, or without it the bit _guard_direct_mark picks, 0x200 unless a mark
# mask holds that bit. rc 1 for a value that is no number, and without direct_mark when no bit is
# free (guard_layout_check refuses both).
# -------------------------------------------------------------------------------------------------
guard_direct_mark_hex() {
    local mark
    mark=$(_guard_direct_mark) || return 1
    printf '0x%x\n' "$mark"
}

# -------------------------------------------------------------------------------------------------
# guard_held_reset <part> - forget the rules held for <part>, and mark it touched
# -------------------------------------------------------------------------------------------------
# Parts: direct, tunnel.slots, tunnel.guards, xray.rule, xray.guards, pairs. Whatever puts a part's
# rules in resets the part first, so that the part holds what its last run put in or found in
# place, and guard_held_touched tells a part this process ran from one it did not.
# -------------------------------------------------------------------------------------------------
guard_held_reset() {
    local part="${1:-}" line kept=""
    while IFS= read -r line; do
        [[ -n $line && ${line%%$'\t'*} != "$part" ]] || continue
        kept+="$line"$'\n'
    done <<< "$_GUARD_HELD"
    _GUARD_HELD=$kept
    [[ $_GUARD_HELD_TOUCHED == *" $part "* ]] || _GUARD_HELD_TOUCHED+="$part "
}

# -------------------------------------------------------------------------------------------------
# guard_held_add <part> <pref> <selectors...> - hold a rule of <part>
# -------------------------------------------------------------------------------------------------
# "<pref>: <selectors>", the selectors as _guard_norm writes them, once.
# -------------------------------------------------------------------------------------------------
guard_held_add() {
    local part="${1:-}" pref="${2:-}" norm line
    shift 2
    _guard_norm norm "$*"
    line="$part"$'\t'"$pref: $norm"
    [[ $'\n'$_GUARD_HELD == *$'\n'"$line"$'\n'* ]] || _GUARD_HELD+="$line"$'\n'
}

# -------------------------------------------------------------------------------------------------
# guard_held [<part>...] - the rules held for the parts, every part without an argument
# -------------------------------------------------------------------------------------------------
# One per line, "<pref>: <selectors>", in the order they were held.
# -------------------------------------------------------------------------------------------------
guard_held() {
    local line
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        [[ $# -eq 0 || " $* " == *" ${line%%$'\t'*} "* ]] || continue
        printf '%s\n' "${line#*$'\t'}"
    done <<< "$_GUARD_HELD"
}

# -------------------------------------------------------------------------------------------------
# guard_held_touched <part> - did this process reset <part> (guard_held_reset)?
# -------------------------------------------------------------------------------------------------
guard_held_touched() {
    [[ $_GUARD_HELD_TOUCHED == *" ${1:-} "* ]]
}

# -------------------------------------------------------------------------------------------------
# guard_layout_check - can the direct mark, the guard preferences and Xray's rule_pref work?
# -------------------------------------------------------------------------------------------------
# The direct mark is one bit of the 32-bit fwmark, outside Tunnel Director's mark field and
# outside Xray's fwmark_mask: inside either, a packet marked direct would read as one marked for a
# tunnel or for Xray. Xray's mask is looked at only when it is set - Tunnel Director's tests run
# without it. A direct_mark that is set is the user's, and refused there, and in the firmware's
# mark byte (0xff) too: the mark layout gives the firmware the low byte. Without it the mark is
# the bit _guard_direct_mark picks outside both, and one that is not 0x200 moves whenever the masks
# do: a WARN names it, the mask that holds 0x200 and the setting that pins it, once per value. No
# bit left to pick is refused. The direct rule and the guards stay ahead of main's rule at 32766,
# as tunnel_apply keeps the block rules there; their preferences follow the block range, so they
# never overlap it. Xray's rule_pref, when it is set, is a decimal number without a leading zero:
# ip reads "0x4200" as 16896 and "016000" as octal, which a check of a decimal string alone let
# past, and _tproxy_setup_routing finds its rule by the decimal preference ip lists. It stays
# below the direct rule: a packet TPROXY takes carries the direct mark too - --tproxy-mark changes
# the bits of fwmark_mask alone - and one that meets the direct rule first goes to main to be
# forwarded, which drops a packet TPROXY took, while the ready marker says Xray is ready. Returns 1
# with an ERROR naming the setting or the preferences, for a caller that refuses the apply before
# it touches a rule.
# -------------------------------------------------------------------------------------------------
guard_layout_check() {
    local raw="${TUN_DIR_DIRECT_MARK:-}" td_mask="${TUN_DIR_MARK_MASK:-0x00ff0000}" mark hex direct
    local masks held="" warning svc_p0 svc_p1 has_svcroute=0
    if declare -F vpnonly_forced_cidrs >/dev/null 2>&1; then
        local forced_cidrs_out=""
        if forced_cidrs_out="$(vpnonly_forced_cidrs 2>/dev/null)"; then
            [[ -n $forced_cidrs_out ]] && has_svcroute=1
        elif declare -F vpnonly_active >/dev/null 2>&1 && vpnonly_active &&
             [[ -n $(_vpnonly_state_get FORCED_CIDRS 2>/dev/null || true) ]]; then
            has_svcroute=1
        fi
    elif [[ -n ${VPN_ONLY_ROUTES:-} ]]; then
        has_svcroute=1
    fi
    if [[ -z $raw ]]; then
        if ! mark=$(_guard_direct_mark); then
            masks="Tunnel Director's mark field (mark_mask $td_mask)"
            [[ -z ${XRAY_FWMARK_MASK:-} ]] || masks+=" or Xray's fwmark_mask ($XRAY_FWMARK_MASK)"
            log -l ERROR "advanced.tunnel_director.direct_mark is not set, and every bit from 0x200 to 0x80000000 is taken by $masks; rules not applied"
            return 1
        fi
        if (( mark != 0x200 )); then
            printf -v hex '0x%x' "$mark"
            if (( 0x200 & td_mask )); then
                held="lies in Tunnel Director's mark field (mark_mask $td_mask)"
            fi
            if [[ -n ${XRAY_FWMARK_MASK:-} ]] && (( 0x200 & XRAY_FWMARK_MASK )); then
                held+="${held:+ and }is a bit of Xray's fwmark_mask ($XRAY_FWMARK_MASK)"
            fi
            warning="advanced.tunnel_director.direct_mark is not set, and 0x200 $held: the direct mark is $hex; set advanced.tunnel_director.direct_mark to \"$hex\" to pin it"
            if [[ $warning != "$_guard_direct_warned" ]]; then
                log -l WARN "$warning"
                _guard_direct_warned=$warning
            fi
        fi
    else
        mark=$(_guard_direct_mark) || mark=0
        if (( mark == 0 || mark > 0xffffffff || (mark & (mark - 1)) != 0 )); then
            log -l ERROR "advanced.tunnel_director.direct_mark '$raw' is not a single bit of the fwmark (such as 0x200); rules not applied"
            return 1
        fi
        if (( mark & 0xff )); then
            log -l ERROR "advanced.tunnel_director.direct_mark $(guard_direct_mark_hex) lies in the firmware's mark byte (0xff); rules not applied"
            return 1
        fi
        if (( mark & td_mask )); then
            log -l ERROR "advanced.tunnel_director.direct_mark $(guard_direct_mark_hex) lies in Tunnel Director's mark field (mark_mask $td_mask); rules not applied"
            return 1
        fi
        if [[ -n ${XRAY_FWMARK_MASK:-} ]] && (( mark & XRAY_FWMARK_MASK )); then
            log -l ERROR "advanced.tunnel_director.direct_mark $(guard_direct_mark_hex) is a bit of Xray's fwmark_mask ($XRAY_FWMARK_MASK); rules not applied"
            return 1
        fi
    fi
    # The fuse's anchor sits at pref 1 (GUARD_ANCHOR_PREF), and a pref_base at or below it would put
    # Tunnel Director's range on it - and tunnel_stop, which deletes its range by preference alone,
    # on the local rule at 0.
    if [[ ${TUN_DIR_PREF_BASE:-16384} =~ ^[0-9]+$ ]] && (( 10#${TUN_DIR_PREF_BASE:-16384} <= GUARD_ANCHOR_PREF )); then
        log -l ERROR "advanced.tunnel_director.pref_base ${TUN_DIR_PREF_BASE:-16384} must be above $GUARD_ANCHOR_PREF, the fuse's anchor; rules not applied"
        return 1
    fi
    if (( has_svcroute == 1 )) && [[ ${TUN_DIR_PREF_BASE:-16384} =~ ^[0-9]+$ ]] && (( 10#${TUN_DIR_PREF_BASE:-16384} - 2 <= GUARD_ANCHOR_PREF )); then
        log -l ERROR "advanced.tunnel_director.pref_base ${TUN_DIR_PREF_BASE:-16384} leaves no room above $GUARD_ANCHOR_PREF (the fuse's anchor) for VPN-only service routes (pref $((10#${TUN_DIR_PREF_BASE:-16384} - 2))-$((10#${TUN_DIR_PREF_BASE:-16384} - 1))); rules not applied"
        return 1
    fi
    direct=$(guard_direct_pref)
    if (( direct + 4 >= 32766 )); then
        log -l ERROR "Guards: the direct rule and the guards would take preferences $direct-$((direct + 4)) and reach main's rule (32766) with pref_base ${TUN_DIR_PREF_BASE:-16384}; rules not applied"
        return 1
    fi
    if [[ -n ${XRAY_RULE_PREF:-} && ! ${XRAY_RULE_PREF:-} =~ ^[1-9][0-9]{0,9}$ ]]; then
        log -l ERROR "advanced.xray.rule_pref '$XRAY_RULE_PREF' is not a decimal preference (such as 200); rules not applied"
        return 1
    fi
    if [[ ${XRAY_RULE_PREF:-} =~ ^[0-9]{1,10}$ ]] && (( 10#$XRAY_RULE_PREF <= GUARD_ANCHOR_PREF )); then
        log -l ERROR "advanced.xray.rule_pref $XRAY_RULE_PREF must be above $GUARD_ANCHOR_PREF, the fuse's anchor; rules not applied"
        return 1
    fi
    if [[ ${XRAY_RULE_PREF:-} =~ ^[0-9]{1,10}$ ]] && (( 10#$XRAY_RULE_PREF >= direct )); then
        log -l ERROR "advanced.xray.rule_pref $XRAY_RULE_PREF must be below $direct, the direct rule's preference: what TPROXY takes carries the direct mark too, and would be routed to main and dropped instead of reaching Xray; rules not applied"
        return 1
    fi
    if (( has_svcroute == 1 )) && [[ ${XRAY_RULE_PREF:-} =~ ^[0-9]{1,10}$ && ${TUN_DIR_PREF_BASE:-16384} =~ ^[0-9]+$ ]]; then
        read -r svc_p0 svc_p1 <<< "$(guard_svcroute_prefs)"
        if (( 10#$XRAY_RULE_PREF == svc_p0 || 10#$XRAY_RULE_PREF == svc_p1 )); then
            log -l ERROR "advanced.xray.rule_pref $XRAY_RULE_PREF collides with VPN-only service routes ($svc_p0-$svc_p1); rules not applied"
            return 1
        fi
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_layout_moved <chain> - has the direct rule's preference moved since the last apply, with
# <chain> in mangle?
# -------------------------------------------------------------------------------------------------
# rc 0 when the direct rule's record names a preference other than guard_direct_pref - pref_base,
# mark_mask or mark_shift changed since the last apply - while <chain>, the chain of the component
# an apply leaves alone, is in mangle. An apply of one component moves the direct rule
# (guard_direct_ensure) and that component's rules alone. Of Xray alone, it leaves Tunnel
# Director's lookup and block rules at the former base: after a lower base the direct rule lands
# ahead of the former lookup range, and sends a packet that carries a tunnel's mark beside the
# direct bit - what Xray lets through of a client that is on a tunnel too - to main. Of Tunnel
# Director alone, it leaves Xray's guards at the former preferences: after a higher base they come
# ahead of the direct rule and refuse what XRAY_TPROXY lets go direct. vpn-director.sh makes such
# an apply a full one. rc 1 without a record, with the same preference, or without <chain>:
# nothing of the other component's to move then. Prints nothing.
# -------------------------------------------------------------------------------------------------
guard_layout_moved() {
    local chain="${1:-}" recorded
    [[ -n $chain ]] || return 1
    recorded=$(_guard_record direct)
    [[ -n $recorded && $recorded != "$(guard_direct_pref)" ]] || return 1
    fw_chain_exists mangle "$chain"
}

# -------------------------------------------------------------------------------------------------
# guard_direct_mark_moved <chain> - does the direct rule in place route another mark than the
# configuration gives, with <chain> in mangle?
# -------------------------------------------------------------------------------------------------
# rc 0, printing the mark in place, when the rule of the direct shape at the recorded direct
# preference (the current one without a record) carries another mark than guard_direct_mark_hex -
# direct_mark changed since the last apply, or a mask that moved the bit picked without it - while
# <chain>, the chain of the component an apply leaves alone, is in mangle. Both chains set the
# direct mark, and the one rule routes it: an apply of one component puts the rule of the new mark
# in place of the former one (guard_direct_ensure) and rebuilds its own chain alone, and <chain>
# keeps setting the former bit, which no rule routes any more - what it lets go direct meets the
# guards: Tunnel Director's exclusions go into the tunnel, what Xray lets through is refused.
# vpn-director.sh makes such an apply a full one. rc 1 with no direct rule in place, with the
# configured mark, or without <chain>.
# -------------------------------------------------------------------------------------------------
guard_direct_mark_moved() {
    local chain="${1:-}" pref rules line selectors mark="" want
    [[ -n $chain ]] || return 1
    pref=$(_guard_record direct)
    [[ -n $pref ]] || pref=$(guard_direct_pref)
    # Read whole, never piped into grep -q (shell-conventions.md).
    rules=$(ip rule show 2>/dev/null) || return 1
    while IFS= read -r line; do
        [[ ${line%%:*} == "$pref" ]] || continue
        selectors=${line#*:}
        if _guard_is direct "$selectors" && [[ $selectors =~ fwmark\ (0x[0-9a-f]+)/ ]]; then
            mark=${BASH_REMATCH[1]}
            break
        fi
    done <<< "$rules"
    want=$(guard_direct_mark_hex 2>/dev/null) || want=""
    [[ -n $mark && $mark != "$want" ]] || return 1
    fw_chain_exists mangle "$chain" || return 1
    printf '%s\n' "$mark"
}

# -------------------------------------------------------------------------------------------------
# guard_direct_ensure - the direct rule, alone at its preference
# -------------------------------------------------------------------------------------------------
# "<pref>: from all fwmark <mark>/<mark> lookup main", put in when it is not listed and left alone
# when it is: deleting and re-adding it is a window in which what the chains mark direct meets the
# guards - an Xray client's excluded traffic refused, a tunnel client's taken into its tunnel. Once
# it is in, every other rule of its shape at its preference goes: the rule of an earlier
# direct_mark would otherwise route a mark nothing sets any more for good, and outlive stop. So
# does every guard there: none belongs there, so any is a former layout's - a pref_base raised by
# one or two puts the direct rule on Tunnel Director's former guards - and, tried ahead of the
# rule, it would take what the chains mark direct. Then the rules of its shape go at the
# preference the record names, when that is another one (_guard_release_former): after a raise of
# pref_base the former rule sits ahead of the new lookup range, and sends a packet that carries a
# tunnel's mark beside the direct bit to main. They go even where that preference is a guard
# preference now: no live rule there has their shape. Each goes by its full selector, a rule of
# another shape stays, and the record then names the current preference. Whether a rule is listed
# is read from the whole listing; one that fails releases nothing. Returns 1 when the rule did not
# go in - an ERROR, or a WARN for a preference from main's rule (32766) on - with nothing deleted
# and the record as it was.
# -------------------------------------------------------------------------------------------------
guard_direct_ensure() {
    local pref mark rules listed want why listed_ok=1
    guard_held_reset direct
    pref=$(guard_direct_pref)
    if ! mark=$(guard_direct_mark_hex); then
        why="advanced.tunnel_director.direct_mark '${TUN_DIR_DIRECT_MARK:-}' is no mark"
        [[ -n ${TUN_DIR_DIRECT_MARK:-} ]] || why="no bit outside the mark masks is left for the direct mark"
        log -l ERROR "Guards: the direct rule did not go in (pref $pref): $why"
        return 1
    fi
    if (( pref >= 32766 )); then
        log -l WARN "Guards: the direct rule not put in: pref $pref reaches main's rule (32766)"
        return 1
    fi
    want="from all fwmark $mark/$mark lookup main"
    rules=$(ip rule show 2>/dev/null) || { rules=""; listed_ok=0; }
    _guard_listed listed "$pref" "$rules" direct
    if [[ $'\n'$listed != *$'\n'"$want"$'\n'* ]]; then
        if ! ip rule add pref "$pref" fwmark "$mark/$mark" lookup main 2>/dev/null; then
            log -l ERROR "Guards: the direct rule did not go in (pref $pref, $want); what the chains mark direct meets the guards instead"
            return 1
        fi
    fi
    guard_held_add direct "$pref" "$want"
    [[ $listed_ok -eq 1 ]] || return 0
    _guard_pref_clear "$pref" "$rules" direct "$want"
    _guard_pref_clear "$pref" "$rules" guard
    _guard_release_former direct direct "$rules"
    _guard_record_set direct "$pref"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_direct_release - remove the direct rule once neither module needs it
# -------------------------------------------------------------------------------------------------
# Only when neither TUN_DIR_CHAIN nor XRAY_CHAIN is in mangle - either could still mark a packet
# direct - and no guard is listed at either owner's preferences, current or recorded, which would
# take such a packet instead. Then every rule of its shape goes, at its preference and at the one
# its record names, a guard preference now included (_guard_release_former) - the rule of an
# earlier direct_mark too, and that of a former pref_base - and the record with them. Each
# module's stop calls it once its own chain and guards are gone, so the one that stops last
# removes it. A listing that fails says nothing about the guards, and the rule stays. Returns 0.
# -------------------------------------------------------------------------------------------------
guard_direct_release() {
    local rules owners p listed
    local -a prefs=()
    fw_chain_exists mangle "${TUN_DIR_CHAIN:-TUN_DIR}" && return 0
    if [[ -n ${XRAY_CHAIN:-} ]] && fw_chain_exists mangle "$XRAY_CHAIN"; then
        return 0
    fi
    rules=$(ip rule show 2>/dev/null) || return 0
    owners="$(guard_owner_prefs tunnel) $(guard_owner_prefs xray)"
    read -ra prefs <<< "$owners $(_guard_record tunnel) $(_guard_record xray)"
    for p in "${prefs[@]}"; do
        _guard_listed listed "$p" "$rules" guard
        [[ -z $listed ]] || return 0
    done
    _guard_pref_clear "$(guard_direct_pref)" "$rules" direct
    _guard_release_former direct direct "$rules"
    _guard_record_drop direct
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_sync <owner> <lines> - make an owner's guards exactly <lines>, make before break
# -------------------------------------------------------------------------------------------------
# <lines>: ip rule selectors, one per line, in the order they are to match - such as
# "from 192.168.1.5 iif br0 lookup wgc1". Afterwards one of the owner's two preferences holds them
# in that order and the other holds no guard. The kernel tries the rules of one preference in the
# order they went in, and puts a new one after them, so the list is written at one preference while
# the other goes on guarding. Which one is decided by the guards each holds - every guard there,
# those another kind's former layout left included (_guard_release_former):
#
#   1. One that holds exactly <lines> keeps them, and the other is cleared: an unchanged list adds
#      and deletes nothing.
#   2. One whose rules are the start of <lines> - none at all is - gets the rest appended and loses
#      nothing: a client added at the end, or the rest of a list an apply killed half-way. Of two
#      such, the one that holds more, the first on a tie.
#   3. Otherwise <lines> is written anew at the one whose rules are lines of it in its order - the
#      list an earlier sync wrote for it, a line of it refused - or, of two such or none, at the
#      one that holds fewer rules, the second on a tie: cleared rule by rule, then given every line
#      in order. The other one, the list that guarded so far, keeps guarding meanwhile; a client
#      only the cleared list guarded - one new since that other list - is without a guard from
#      its delete to its add.
#
# Only once every line is in does the other preference go, and with it the guards at the
# preferences the record names (_guard_release_former): after a change of pref_base they would
# route every packet of their clients whatever its mark. The record then names the current two.
# A refused line leaves both, and the record, with an ERROR and rc 1, and so does every later sync
# of that list while the refusal lasts - each finds its own partial list by 2 or 3 - so a client
# whose new guard is refused keeps its old one. A client <lines> no longer names - no line with
# its from and iif - loses its guards at the other preference all the same: nothing protects it
# any more, and they would go on routing it while the refusal lasts. A preference from main's rule
# (32766) on takes no line: a WARN and rc 1.
#
# The listing is read once, whole (shell-conventions.md: never "ip rule show pref N", never piped
# into "grep -q"); one that fails changes nothing and returns 1. Lines compare as _guard_norm
# writes them, so a host written x/32, a prefix of length 0, or a table given by its number, reads
# as the kernel lists it. A line given twice goes in once, where it came first: the kernel refuses
# an identical rule (EEXIST), and an older kernel keeps it as a second copy.
# -------------------------------------------------------------------------------------------------
guard_sync() {
    local owner="${1:-}" lines="${2:-}" prefs p0 p1 rules want="" clients="" norm key line
    local l0 l1 lo n0 n1 t o keep="" j
    local i=0 rc=0 pre0=0 pre1=0 sub0=0 sub1=0 first=0
    local -a add=() sel=() held_t=()
    prefs=$(guard_owner_prefs "$owner") || return 1
    read -r p0 p1 <<< "$prefs"
    # What this sync leaves in place is what the owner's guards hold (guard_held).
    guard_held_reset "$owner.guards"
    if ! rules=$(ip rule show 2>/dev/null); then
        log -l ERROR "Guards of $owner: cannot list the ip rules; the guards stay as they are"
        return 1
    fi
    while IFS= read -r line; do
        _guard_norm norm "$line"
        [[ -n $norm && $'\n'$want != *$'\n'"$norm"$'\n'* ]] || continue
        want+="$norm"$'\n'
        _guard_client key "$norm"
        clients+="$key"$'\n'
        add+=("$line")
    done <<< "$lines"
    _guard_listed l0 "$p0" "$rules" guard
    _guard_listed l1 "$p1" "$rules" guard

    if [[ $l0 == "$want" ]]; then
        # 1. In place already: the first preference...
        t=$p0 o=$p1 lo=$l1 i=${#add[@]}
    elif [[ $l1 == "$want" ]]; then
        # ...or the second.
        t=$p1 o=$p0 lo=$l0 i=${#add[@]}
    else
        # How many rules each preference holds: a newline ends each.
        n0=${l0//[!$'\n']/} n1=${l1//[!$'\n']/}
        n0=${#n0} n1=${#n1}
        if [[ $want == "$l0"* ]]; then
            pre0=1
        fi
        if [[ $want == "$l1"* ]]; then
            pre1=1
        fi
        if (( pre0 && (!pre1 || n0 >= n1) )); then
            # 2. The rest appended where the start is: the first preference...
            t=$p0 o=$p1 lo=$l1 i=$n0
        elif (( pre1 )); then
            # ...or the second.
            t=$p1 o=$p0 lo=$l0 i=$n1
        else
            # 3. Written anew where a part of it is, or where fewer rules are.
            if _guard_in_order "$l0" "$want"; then
                sub0=1
            fi
            if _guard_in_order "$l1" "$want"; then
                sub1=1
            fi
            if (( sub0 != sub1 )); then
                first=$sub0
            elif (( n0 < n1 )); then
                first=1
            fi
            if (( first )); then
                t=$p0 o=$p1 lo=$l1
            else
                t=$p1 o=$p0 lo=$l0
            fi
            _guard_pref_clear "$t" "$rules" guard
        fi
    fi

    # The start of the list that is in place at t already: all of it (1.), the part 2. appends to.
    for (( j = 0; j < i; j++ )); do
        held_t+=("${add[j]}")
    done
    if (( i < ${#add[@]} && t >= 32766 )); then
        log -l WARN "Guards of $owner not installed: pref $t reaches main's rule (32766)"
        rc=1
    else
        for (( ; i < ${#add[@]}; i++ )); do
            read -ra sel <<< "${add[i]}"
            if ! ip rule add pref "$t" "${sel[@]}" 2>/dev/null; then
                log -l ERROR "Guard of $owner not installed at pref $t: ${sel[*]}"
                rc=1
            else
                held_t+=("${add[i]}")
            fi
        done
    fi
    for line in ${held_t[@]+"${held_t[@]}"}; do
        guard_held_add "$owner.guards" "$t" "$line"
    done
    if [[ $rc -ne 0 ]]; then
        while IFS= read -r norm; do
            [[ -n $norm ]] || continue
            _guard_client key "$norm"
            [[ $'\n'$clients != *$'\n'"$key"$'\n'* ]] || keep+="$norm"$'\n'
        done <<< "$lo"
        _guard_pref_clear "$o" "$rules" guard "$keep"
        while IFS= read -r norm; do
            [[ -z $norm ]] || guard_held_add "$owner.guards" "$o" "$norm"
        done <<< "$keep"
        return 1
    fi
    _guard_pref_clear "$o" "$rules" guard
    _guard_release_former "$owner" guard "$rules"
    _guard_record_set "$owner" "$p0 $p1"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_clear <owner> - remove an owner's guards
# -------------------------------------------------------------------------------------------------
# Every guard at the owner's two preferences and at those its record names (_guard_release_former),
# each by its full selector (_guard_pref_clear), then the record. A rule of another shape stays, and
# so does every rule at any other preference, the direct rule too (guard_direct_release). A listing
# that fails removes nothing, the record neither. Returns 0.
# -------------------------------------------------------------------------------------------------
guard_clear() {
    local prefs p0 p1 rules
    prefs=$(guard_owner_prefs "${1:-}") || return 1
    read -r p0 p1 <<< "$prefs"
    guard_held_reset "$1.guards"
    if ! rules=$(ip rule show 2>/dev/null); then
        log -l WARN "Guards of $1: cannot list the ip rules; none removed"
        return 0
    fi
    _guard_pref_clear "$p0" "$rules" guard
    _guard_pref_clear "$p1" "$rules" guard
    _guard_release_former "$1" guard "$rules"
    _guard_record_drop "$1"
    # The fuse follows the guards: the pairs of the clients only this owner guarded go, and the
    # anchor with the last of them.
    guard_fuse_clear "$1"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_list <owner> - print an owner's guards as "ip rule show" lists them
# -------------------------------------------------------------------------------------------------
# The guards at the owner's two preferences, in the order listed, for a status: a rule of another
# shape there is none, and nothing from 32766 on is listed.
# -------------------------------------------------------------------------------------------------
guard_list() {
    local prefs p0 p1 rules line
    prefs=$(guard_owner_prefs "${1:-}") || return 1
    read -r p0 p1 <<< "$prefs"
    rules=$(ip rule show 2>/dev/null) || return 0
    while IFS= read -r line; do
        [[ $line == "$p0:"* || $line == "$p1:"* ]] || continue
        (( ${line%%:*} < 32766 )) || continue
        _guard_is guard "${line#*:}" || continue
        printf '%s\n' "$line"
    done <<< "$rules"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_sync_svcroute <lines> - make VPN-only forced service routes exactly <lines>, make before break
# -------------------------------------------------------------------------------------------------
# <lines>: ip rule selectors, one per line, in the order they are to match - such as
# "from all to 153.61.0.0/16 lookup 2000" followed by "from all to 153.61.0.0/16 prohibit".
# Uses the same 2-pref make-before-break swap as guard_sync across guard_svcroute_prefs (default
# 16382 and 16383). Deduplicates lines after _guard_norm (preserving first occurrence order).
# Records the active preference pair in $GUARD_STATE_DIR/svcroute and exact "<pref>: <norm>"
# lines in $GUARD_STATE_DIR/svcroute.lines, then releases any former prefs recorded in svcroute.
# Deliberately excluded from the Merlin fuse (_GUARD_FUSE_PARTS / guard_held).
# Written anew at a preference (neither preference holds <lines> or a start of it), that
# preference's owned rules go first. One that does not go would stay ahead of the new rules: then
# nothing is added there and the other preference is not touched, svcroute.lines keeps every owned
# line at another preference plus the lines that did not go, the preference record stays as
# persisted, and it logs ERROR naming the preference and returns 1.
# On partial ip rule add failure: logs ERROR, rolls back rules added in this call (in reverse
# order) so the live preference stays intact and unshadowed, and returns 1. A rollback that went
# through puts the preference record back and records the owned lines - less those of a preference
# written anew, whose rules the clear took away; one that did not adds the rules it left to
# svcroute.lines.
# An empty <lines> clears both current prefs and any former recorded prefs, and drops svcroute
# and svcroute.lines.
# -------------------------------------------------------------------------------------------------
guard_sync_svcroute() {
    local lines="${1:-}" prefs p0 p1 rules want="" norm line rec_lines=""
    local l0 l1 n0 n1 t o prev_rec="" pre_rec="" p
    local i=0 k=0 rc=0 pre0=0 pre1=0 sub0=0 sub1=0 first=0
    local clear_t_fail=0 clear_o_fail=0 failed_former=""
    local -a add=() norms=() sel=() added_now=()
    prefs=$(guard_svcroute_prefs) || return 1
    read -r p0 p1 <<< "$prefs"
    while IFS= read -r line; do
        _guard_norm norm "$line"
        [[ -n $norm && $'\n'$want != *$'\n'"$norm"$'\n'* ]] || continue
        want+="$norm"$'\n'
        add+=("$line")
        norms+=("$norm")
    done <<< "$lines"

    if [[ -z $want ]]; then
        guard_clear_svcroute
        return $?
    fi

    if (( p0 <= GUARD_ANCHOR_PREF || p1 >= 32766 )); then
        log -l WARN "Guards (svcroute) not installed: prefs $p0-$p1 are outside safe range ($((GUARD_ANCHOR_PREF + 1))-32765)"
        return 1
    fi

    if ! rules=$(ip rule show 2>/dev/null); then
        log -l ERROR "Guards (svcroute): cannot list the ip rules; service routes stay as they are"
        return 1
    fi

    prev_rec="$(_guard_record svcroute)"
    local rec_lines_file="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}/svcroute.lines"
    local owned_lines="" rline rpref rnorm
    if [[ -f $rec_lines_file && ! -L $rec_lines_file && -O $rec_lines_file && -s $rec_lines_file ]]; then
        while IFS= read -r rline; do
            [[ -n $rline && $rline == *:* ]] || continue
            rpref="${rline%%:*}"
            [[ $rpref =~ ^[1-9][0-9]{0,9}$ ]] || continue
            _guard_norm rnorm "${rline#*:}"
            [[ -n $rnorm ]] || continue
            owned_lines+="$rpref: $rnorm"$'\n'
        done < "$rec_lines_file"
    fi

    _guard_listed l0 "$p0" "$rules" svcroute
    _guard_listed l1 "$p1" "$rules" svcroute

    # Refuse to overwrite or clear ANY unowned svcroute-shaped rule occupying p0/p1 (even if the
    # pref number itself was previously recorded in svcroute, e.g. an admin later added a rule on
    # the standby pref). Per-rule ownership is proven exclusively by svcroute.lines.
    local chk_p chk_list chk_norm
    for chk_p in "$p0" "$p1"; do
        if [[ $chk_p == "$p0" ]]; then
            chk_list="$l0"
        else
            chk_list="$l1"
        fi
        [[ -n $chk_list ]] || continue
        while IFS= read -r chk_norm; do
            [[ -n $chk_norm ]] || continue
            if [[ $'\n'$owned_lines != *$'\n'"$chk_p: $chk_norm"$'\n'* ]]; then
                log -l ERROR "Guard (svcroute): foreign ip rule at pref $chk_p ($chk_norm) conflicts with VPN-only service routes; change advanced.tunnel_director.pref_base or remove the conflicting rule"
                return 1
            fi
        done <<< "$chk_list"
    done

    pre_rec="$p0 $p1"
    for p in $prev_rec; do
        [[ " $pre_rec " == *" $p "* ]] || pre_rec+=" $p"
    done

    local need_clear_t=0
    if [[ $l0 == "$want" ]]; then
        # 1. In place already: the first preference...
        t=$p0 o=$p1 i=${#add[@]}
    elif [[ $l1 == "$want" ]]; then
        # ...or the second.
        t=$p1 o=$p0 i=${#add[@]}
    else
        n0=${l0//[!$'\n']/} n1=${l1//[!$'\n']/}
        n0=${#n0} n1=${#n1}
        if [[ $want == "$l0"* ]]; then
            pre0=1
        fi
        if [[ $want == "$l1"* ]]; then
            pre1=1
        fi
        if (( pre0 && (!pre1 || n0 >= n1) )); then
            # 2. The rest appended where the start is: the first preference...
            t=$p0 o=$p1 i=$n0
        elif (( pre1 )); then
            # ...or the second.
            t=$p1 o=$p0 i=$n1
        else
            # 3. Written anew where a part of it is, or where fewer rules are.
            if _guard_in_order "$l0" "$want"; then
                sub0=1
            fi
            if _guard_in_order "$l1" "$want"; then
                sub1=1
            fi
            if (( sub0 != sub1 )); then
                first=$sub0
            elif (( n0 < n1 )); then
                first=1
            fi
            if (( first )); then
                t=$p0 o=$p1
            else
                t=$p1 o=$p0
            fi
            need_clear_t=1
        fi
    fi

    for norm in ${norms[@]+"${norms[@]}"}; do
        rec_lines+="$t: $norm"$'\n'
    done

    # Persist ownership records (superset of existing owned rules + planned new rules at t) BEFORE
    # mutating any ip rules. If recording fails, abort without touching kernel rules so a later
    # apply/stop never sees unowned rules.
    local pre_owned_lines="$owned_lines" entry
    for norm in ${norms[@]+"${norms[@]}"}; do
        entry="$t: $norm"
        if [[ $'\n'$pre_owned_lines != *$'\n'"$entry"$'\n'* ]]; then
            pre_owned_lines+="$entry"$'\n'
        fi
    done

    if (( need_clear_t == 1 || i < ${#add[@]} )); then
        if ! _guard_record_set_strict svcroute "$pre_rec" ||
           ! _guard_svcroute_lines_write "$pre_owned_lines"; then
            log -l ERROR "Guard (svcroute): cannot persist ownership records; ip rules left untouched"
            return 1
        fi
    fi

    _GUARD_SVCROUTE_FAILED_LINES=""
    if (( need_clear_t == 1 )); then
        _guard_svcroute_clear_owned "$t" "$rules" "$owned_lines"
        clear_t_fail=$_GUARD_PREF_CLEAR_FAILED
        if (( clear_t_fail == 1 )); then
            # A rule of ours left at t would come ahead of the new ones: add nothing there and
            # leave o, which keeps routing. The record names what is still there: every owned
            # rule at another preference, and the rules at t that did not go.
            local ct_keep="" ct_line
            while IFS= read -r ct_line; do
                [[ -n $ct_line && ${ct_line%%:*} != "$t" ]] || continue
                [[ $'\n'$ct_keep == *$'\n'"$ct_line"$'\n'* ]] || ct_keep+="$ct_line"$'\n'
            done <<< "$owned_lines"
            while IFS= read -r ct_line; do
                [[ -n $ct_line ]] || continue
                [[ $'\n'$ct_keep == *$'\n'"$ct_line"$'\n'* ]] || ct_keep+="$ct_line"$'\n'
            done <<< "$_GUARD_SVCROUTE_FAILED_LINES"
            _guard_svcroute_lines_write "$ct_keep" || true
            log -l ERROR "Guard (svcroute) failed to clear stale ip rules at pref $t; service routes not changed"
            return 1
        fi
    fi

    for (( ; i < ${#add[@]}; i++ )); do
        read -ra sel <<< "${add[i]}"
        if ! ip rule add pref "$t" "${sel[@]}" 2>/dev/null; then
            log -l ERROR "Guard (svcroute) not installed at pref $t: ${sel[*]}"
            rc=1
            break
        fi
        added_now+=("${add[i]}")
    done

    if [[ $rc -ne 0 ]]; then
        local rb_fail=0 rb_rules="" rb_norm="" rb_kept_lines="" rb_line rb_rnorm rb_ln rb_found_ln rb_blocker
        if ! rb_rules="$(ip rule show 2>/dev/null)"; then
            rb_fail=1
            for (( k = 0; k < ${#added_now[@]}; k++ )); do
                _guard_norm rb_norm "${added_now[k]}"
                if [[ $'\n'$rb_kept_lines != *$'\n'"$t: $rb_norm"$'\n'* ]]; then
                    rb_kept_lines+="$t: $rb_norm"$'\n'
                fi
            done
        else
            for (( k = ${#added_now[@]} - 1; k >= 0; k-- )); do
                _guard_norm rb_norm "${added_now[k]}"
                rb_ln=0
                rb_found_ln=0
                while IFS= read -r rb_line; do
                    rb_ln=$((rb_ln + 1))
                    [[ $rb_line == "${t}:"* ]] || continue
                    _guard_norm rb_rnorm "${rb_line#*:}"
                    if [[ $rb_rnorm == "$rb_norm" ]]; then
                        rb_found_ln=$rb_ln
                    fi
                done <<< "$rb_rules"
                if (( rb_found_ln > 0 )) &&
                   rb_blocker="$(_guard_svcroute_del_ambiguous "$t" "$rb_rules" "$rb_norm" "$rb_found_ln")"; then
                    log -l ERROR "Guard (svcroute): refusing ambiguous rollback ip rule del at pref $t for '$rb_norm' (earlier rule '$rb_blocker' would be matched first)"
                    rb_fail=1
                    if [[ $'\n'$rb_kept_lines != *$'\n'"$t: $rb_norm"$'\n'* ]]; then
                        rb_kept_lines+="$t: $rb_norm"$'\n'
                    fi
                    continue
                fi
                read -ra sel <<< "${added_now[k]}"
                if ! ip rule del pref "$t" "${sel[@]}" 2>/dev/null; then
                    rb_fail=1
                    if [[ $'\n'$rb_kept_lines != *$'\n'"$t: $rb_norm"$'\n'* ]]; then
                        rb_kept_lines+="$t: $rb_norm"$'\n'
                    fi
                fi
            done
        fi
        if (( rb_fail == 0 && clear_t_fail == 0 )); then
            if [[ -n $prev_rec ]]; then
                _guard_record_set svcroute "$prev_rec"
            else
                _guard_record_drop svcroute
            fi
            # Written anew, t lost its owned rules to the clear before the adds: none is left to
            # record there.
            local rb_owned="$owned_lines" rb_oline
            if (( need_clear_t == 1 )); then
                rb_owned=""
                while IFS= read -r rb_oline; do
                    [[ -n $rb_oline && ${rb_oline%%:*} != "$t" ]] || continue
                    rb_owned+="$rb_oline"$'\n'
                done <<< "$owned_lines"
            fi
            if [[ -n $rb_owned ]]; then
                _guard_svcroute_lines_write "$rb_owned" || true
            else
                _guard_record_drop svcroute.lines
            fi
        elif [[ -n $rb_kept_lines ]]; then
            local rb_keep_all="$owned_lines" rb_entry
            while IFS= read -r rb_entry; do
                [[ -n $rb_entry ]] || continue
                if [[ $'\n'$rb_keep_all != *$'\n'"$rb_entry"$'\n'* ]]; then
                    rb_keep_all+="$rb_entry"$'\n'
                fi
            done <<< "$rb_kept_lines"
            _guard_svcroute_lines_write "$rb_keep_all" || true
        fi
        return 1
    fi

    _guard_svcroute_clear_owned "$o" "$rules" "$owned_lines"
    clear_o_fail=$_GUARD_PREF_CLEAR_FAILED

    local former_p
    for former_p in $prev_rec; do
        [[ $former_p != "$p0" && $former_p != "$p1" ]] || continue
        _guard_svcroute_clear_owned "$former_p" "$rules" "$owned_lines"
        if (( _GUARD_PREF_CLEAR_FAILED == 1 )); then
            [[ " $failed_former " == *" $former_p "* ]] || failed_former+="${failed_former:+ }$former_p"
        fi
    done

    if (( clear_t_fail == 1 || clear_o_fail == 1 )) || [[ -n $failed_former ]]; then
        local keep_prefs="$p0 $p1" fp lingering="" keep_lines="$rec_lines" fline
        for fp in $failed_former; do
            [[ " $keep_prefs " == *" $fp "* ]] || keep_prefs+=" $fp"
        done
        while IFS= read -r fline; do
            [[ -n $fline ]] || continue
            if [[ $'\n'$keep_lines != *$'\n'"$fline"$'\n'* ]]; then
                keep_lines+="$fline"$'\n'
            fi
        done <<< "$_GUARD_SVCROUTE_FAILED_LINES"
        _guard_record_set svcroute "$keep_prefs"
        _guard_svcroute_lines_write "$keep_lines" || true
        (( clear_t_fail == 1 )) && lingering+="${lingering:+ }$t"
        (( clear_o_fail == 1 )) && [[ " $lingering " != *" $o "* ]] && lingering+="${lingering:+ }$o"
        for fp in $failed_former; do
            [[ " $lingering " != *" $fp "* ]] && lingering+="${lingering:+ }$fp"
        done
        log -l ERROR "Guard (svcroute) failed to clear stale ip rules at pref(s): $lingering"
        return 1
    fi

    if ! _guard_record_set_strict svcroute "$p0 $p1" ||
       ! _guard_svcroute_lines_write "$rec_lines"; then
        log -l ERROR "Guard (svcroute): cannot update ownership records after sync"
        return 1
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_clear_svcroute - remove owned VPN-only forced service route rules and records
# -------------------------------------------------------------------------------------------------
# Only removes rules explicitly recorded in $GUARD_STATE_DIR/svcroute.lines so turning off
# block-only mode or stopping never deletes an admin's unrelated ip rules even on a previously
# recorded standby pref. Does not require config.sh. When ip rule show or any ip rule del fails,
# preserves the uncleaned prefs (in svcroute), remaining svcroute.lines, and svcroute.tables and
# returns 1 so callers and ensure-routes can retry until clear. Returns 0 when clean.
# -------------------------------------------------------------------------------------------------
guard_clear_svcroute() {
    local gdir="${GUARD_STATE_DIR:-/tmp/vpn-director/guards}"
    local lines_file="$gdir/svcroute.lines"
    local rec_prefs="" line pref norm rules failed_prefs=""
    local -a rec_lines=() sel=()

    rec_prefs="$(_guard_record svcroute)"
    if [[ -f $lines_file && ! -L $lines_file && -O $lines_file && -s $lines_file ]]; then
        while IFS= read -r line; do
            [[ -n $line && $line == *:* ]] || continue
            pref="${line%%:*}"
            [[ $pref =~ ^[1-9][0-9]{0,9}$ ]] || continue
            _guard_norm norm "${line#*:}"
            [[ -n $norm ]] || continue
            rec_lines+=("$pref: $norm")
        done < "$lines_file"
    fi

    if (( ${#rec_lines[@]} == 0 )); then
        if [[ -n $rec_prefs ]]; then
            if ! rules=$(ip rule show 2>/dev/null); then
                log -l ERROR "Guards (svcroute): cannot list the ip rules while svcroute.lines is missing; keeping records"
                return 1
            fi
            local unverified_prefs="" p rline
            for p in $rec_prefs; do
                [[ $p =~ ^[1-9][0-9]{0,9}$ ]] || continue
                (( 10#$p > GUARD_ANCHOR_PREF && 10#$p < 32766 )) || continue
                while IFS= read -r rline; do
                    [[ $rline == "${p}:"* ]] || continue
                    if _guard_is svcroute "${rline#*:}"; then
                        [[ " $unverified_prefs " == *" $p "* ]] || unverified_prefs+="${unverified_prefs:+ }$p"
                        break
                    fi
                done <<< "$rules"
            done
            if [[ -n $unverified_prefs ]]; then
                log -l ERROR "Guard (svcroute): svcroute.lines is missing or empty while unverified svcroute-shaped ip rules remain at recorded pref(s): $unverified_prefs; keeping metadata and refusing to confirm clear"
                return 1
            fi
        fi
        _guard_record_drop svcroute
        _guard_record_drop svcroute.lines
        _guard_record_drop svcroute.tables
        return 0
    fi

    if ! rules=$(ip rule show 2>/dev/null); then
        log -l ERROR "Guards (svcroute): cannot list the ip rules; keeping records and none removed"
        return 1
    fi

    local failed_lines="" failed_seen=" " rule_line rule_norm matched_line blocker ln
    for matched_line in "${rec_lines[@]}"; do
        pref="${matched_line%%:*}"
        norm="${matched_line#*: }"
        (( 10#$pref > GUARD_ANCHOR_PREF && 10#$pref < 32766 )) || continue
        ln=0
        while IFS= read -r rule_line; do
            ln=$((ln + 1))
            [[ $rule_line == "${pref}:"* ]] || continue
            _guard_norm rule_norm "${rule_line#*:}"
            [[ $rule_norm == "$norm" ]] || continue
            if blocker="$(_guard_svcroute_del_ambiguous "$pref" "$rules" "$norm" "$ln")"; then
                log -l ERROR "Guard (svcroute): refusing ambiguous ip rule del at pref $pref for '$norm' (earlier rule '$blocker' would be matched first)"
                if [[ $'\n'$failed_lines != *$'\n'"$matched_line"$'\n'* ]]; then
                    failed_lines+="$matched_line"$'\n'
                fi
                if [[ $failed_seen != *" $pref "* ]]; then
                    failed_seen+="$pref "
                    failed_prefs+="${failed_prefs:+ }$pref"
                fi
                continue
            fi
            read -ra sel <<< "${rule_line#*:}"
            if ! ip rule del pref "$pref" "${sel[@]}" 2>/dev/null; then
                log -l WARN "The ip rule at pref $pref did not go: ${sel[*]}"
                if [[ $'\n'$failed_lines != *$'\n'"$matched_line"$'\n'* ]]; then
                    failed_lines+="$matched_line"$'\n'
                fi
                if [[ $failed_seen != *" $pref "* ]]; then
                    failed_seen+="$pref "
                    failed_prefs+="${failed_prefs:+ }$pref"
                fi
            fi
        done <<< "$rules"
    done
    if [[ -n $failed_prefs ]]; then
        _guard_record_set svcroute "$failed_prefs"
        _guard_svcroute_lines_write "$failed_lines" || true
        log -l ERROR "Guard (svcroute) failed to clear recorded ip rules at pref(s): $failed_prefs"
        return 1
    fi

    _guard_record_drop svcroute
    _guard_record_drop svcroute.lines
    _guard_record_drop svcroute.tables
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_list_svcroute - print live VPN-only service route rules as "ip rule show" lists them
# -------------------------------------------------------------------------------------------------
# The svcroute rules at guard_svcroute_prefs, in the order listed, for status output: rules of
# another shape there are omitted, and nothing at or below GUARD_ANCHOR_PREF or from 32766 on
# is listed.
# -------------------------------------------------------------------------------------------------
guard_list_svcroute() {
    local prefs p0 p1 rules line
    prefs=$(guard_svcroute_prefs) || return 1
    read -r p0 p1 <<< "$prefs"
    rules=$(ip rule show 2>/dev/null) || return 0
    while IFS= read -r line; do
        [[ $line == "$p0:"* || $line == "$p1:"* ]] || continue
        (( ${line%%:*} > GUARD_ANCHOR_PREF && ${line%%:*} < 32766 )) || continue
        _guard_is svcroute "${line#*:}" || continue
        printf '%s\n' "$line"
    done <<< "$rules"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_status <owner> - the body of a status's guards section, for tunnel or xray
# -------------------------------------------------------------------------------------------------
# The direct rule as "ip rule show" lists it, when there is one: the line at guard_direct_pref.
# Then the owner's guards as guard_list prints them, from the same listing, read once and whole -
# or, with GUARD_STATUS_BRIEF=1, a line per preference of the owner that holds guards, with their
# number, and one naming the status that lists them. The full status takes the brief form: it
# prints Tunnel Director's section before Xray's, the guards of a few Xray clients run to dozens of
# lines, and the bot's /status keeps the tail of it. "No guards found." with neither a direct rule
# nor a guard. Nothing from main's rule (32766) on is printed. rc 0; rc 1 for an owner that is
# neither.
# -------------------------------------------------------------------------------------------------
guard_status() {
    guard_owner_prefs "${1:-}" >/dev/null || return 1
    _guard_status_guards "$1"
    guard_fuse_status "$1"
}

# _guard_status_guards <owner> - the direct rule and the owner's guards of guard_status.
_guard_status_guards() {
    local owner="${1:-}" prefs p0 p1 direct_pref rules line pref direct="" guards=""
    local n0=0 n1=0 n word
    prefs=$(guard_owner_prefs "$owner") || return 1
    read -r p0 p1 <<< "$prefs"
    direct_pref=$(guard_direct_pref)
    rules=$(ip rule show 2>/dev/null) || rules=""
    while IFS= read -r line; do
        pref=${line%%:*}
        [[ $pref =~ ^[0-9]+$ ]] && (( pref < 32766 )) || continue
        if [[ $pref == "$direct_pref" ]]; then
            direct+="$line"$'\n'
        elif [[ $pref == "$p0" || $pref == "$p1" ]] && _guard_is guard "${line#*:}"; then
            guards+="$line"$'\n'
            if [[ $pref == "$p0" ]]; then
                n0=$((n0 + 1))
            else
                n1=$((n1 + 1))
            fi
        fi
    done <<< "$rules"
    if [[ -z $direct && -z $guards ]]; then
        printf '%s\n' "No guards found."
        return 0
    fi
    [[ -z $direct ]] || printf '%s' "$direct"
    [[ -n $guards ]] || return 0
    if [[ ${GUARD_STATUS_BRIEF:-0} != 1 ]]; then
        printf '%s' "$guards"
        return 0
    fi
    for pref in "$p0" "$p1"; do
        n=$n0
        [[ $pref == "$p0" ]] || n=$n1
        (( n > 0 )) || continue
        word=guards
        (( n != 1 )) || word=guard
        printf 'Pref %s: %d %s\n' "$pref" "$n" "$word"
    done
    printf '%s\n' "\"vpn-director.sh status $owner\" lists them"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_on - is the fuse on here? rc 0 where the platform says the firmware flushes the ip rule
# list (platform_rule_fuse): Asuswrt-Merlin. Everywhere else every guard_fuse_* function is a no-op.
# -------------------------------------------------------------------------------------------------
guard_fuse_on() {
    platform_rule_fuse 2>/dev/null
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_sync - one pair of the fuse at pref 0 per protected client and LAN interface
# -------------------------------------------------------------------------------------------------
# The firmware's "ip rule flush" (a WAN coming up on Asuswrt-Merlin) deletes every rule the kernel
# dumps with a priority, and it dumps none for a rule at pref 0: the flush takes every rule of ours
# but these. Per client the guards of either owner are written for (_guard_fuse_clients):
#
#   0: from <client> iif <lan> goto 1      while the anchor "1: from all nop" is there, on through
#                                          the rule list as without the fuse
#   0: from <client> iif <lan> prohibit    once the flush took the anchor: refused
#
# A client no owner guards any more loses its pair, its goto first. A pair out of order or half is
# rebuilt (_guard_fuse_fix). Every other rule at pref 0 - the local rule, one somebody added without
# a pref - is left alone: a rule is the fuse's only in the shape _guard_is fuse names. Holds the
# pairs in place (guard_held pairs). rc 1, with an ERROR, when a pair did not go in or the rules
# cannot be listed.
# -------------------------------------------------------------------------------------------------
guard_fuse_sync() {
    local wanted rules from iif rc=0
    guard_fuse_on || return 0
    guard_held_reset pairs
    wanted=$(_guard_fuse_clients)
    if ! rules=$(ip rule show 2>/dev/null); then
        log -l ERROR "Fuse: cannot list the ip rules; the pairs stay as they are"
        return 1
    fi
    _guard_fuse_drop_unwanted "$wanted" "$rules"
    while read -r from iif; do
        [[ -n $from ]] || continue
        if _guard_fuse_fix "$from" "$iif"; then
            guard_held_add pairs 0 from "$from" iif "$iif" goto "$GUARD_ANCHOR_PREF"
            guard_held_add pairs 0 from "$from" iif "$iif" prohibit
        else
            log -l ERROR "Fuse: the pair of $from on $iif did not go in; the firmware's flush of the ip rules would let it through"
            rc=1
        fi
    done <<< "$wanted"
    return "$rc"
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_clear [<owner>] - take the fuse away from what a stop leaves unprotected
# -------------------------------------------------------------------------------------------------
# With an owner (its stop, through guard_clear): that owner's records go - its guards and its rules,
# Tunnel Director's slots or Xray's rule - and the pairs follow the clients the other owner still
# guards. Without one (a full stop): every pair. Once no pair is left, the anchor goes and every
# record of the fuse with it. A listing that fails leaves the anchor where it is: the pairs it could
# not see would refuse their clients without it. Returns 0.
# -------------------------------------------------------------------------------------------------
guard_fuse_clear() {
    local owner="${1:-}" part rules
    guard_fuse_on || return 0
    if [[ -n $owner ]]; then
        guard_held_reset "$owner.guards"
        _guard_fuse_record_drop "$owner.guards"
        if [[ $owner == tunnel ]]; then
            _guard_fuse_record_drop tunnel.slots
        else
            _guard_fuse_record_drop xray.rule
        fi
    else
        for part in tunnel xray; do
            guard_held_reset "$part.guards"
            _guard_fuse_record_drop "$part.guards"
        done
    fi
    # Removal only: a stop puts no pair in - without the anchor a new one would refuse its client.
    rules=$(ip rule show 2>/dev/null) || return 0
    _guard_fuse_drop_unwanted "$(_guard_fuse_clients)" "$rules"
    rules=$(ip rule show 2>/dev/null) || return 0
    if [[ -n $(_guard_fuse_listed_clients "$rules") ]]; then
        _guard_fuse_record_write pairs "$(_guard_fuse_listed_lines "$rules")"
        return 0
    fi
    _guard_fuse_anchor_del "$rules"
    for part in direct tunnel.slots tunnel.guards xray.rule xray.guards pairs off; do
        _guard_fuse_record_drop "$part"
    done
    return 0
}

# _guard_listing_norm <rules> - the listing <rules> as "<pref>: <selectors>" lines, the selectors as
# _guard_norm writes them and a trailing "[unresolved]" dropped: what the rules held
# (guard_held) and the fuse's records are compared with.
_guard_listing_norm() {
    local line rule
    while IFS= read -r line; do
        [[ ${line%%:*} =~ ^[0-9]+$ ]] || continue
        _guard_fuse_rule rule "$line"
        printf '%s: %s\n' "${line%%:*}" "$rule"
    done <<< "$1"
}

# _guard_lines_listed <lines> <norm> - is every line of <lines> ("<pref>: <selectors>" per line) a
# line of the normalized listing <norm>?
_guard_lines_listed() {
    local line
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        [[ $'\n'$2$'\n' == *$'\n'"$line"$'\n'* ]] || return 1
    done <<< "$1"
    return 0
}

# _guard_anchor_listed <norm> - is the anchor, "<anchor pref>: from all nop", in the normalized
# listing <norm>?
_guard_anchor_listed() {
    [[ $'\n'$1$'\n' == *$'\n'"$GUARD_ANCHOR_PREF: from all nop"$'\n'* ]]
}

# _guard_anchor_foreign <norm> - print the selectors of the first rule at the anchor's preference
# that is not the anchor: another owner's, which would resolve the gotos after a flush.
_guard_anchor_foreign() {
    local line
    while IFS= read -r line; do
        [[ $line == "$GUARD_ANCHOR_PREF: "* && $line != "$GUARD_ANCHOR_PREF: from all nop" ]] || continue
        printf '%s\n' "${line#*: }"
        return 0
    done <<< "$1"
}

# The parts of the fuse's records: a module's rules, its guards, the direct rule, the pairs.
_GUARD_FUSE_PARTS="direct tunnel.slots tunnel.guards xray.rule xray.guards pairs"

# -------------------------------------------------------------------------------------------------
# guard_fuse_blown - is the anchor gone from a fuse that has to be there? rc 0 when the listing holds
# no anchor and a pair of the fuse is listed at pref 0 - the firmware's flush took the anchor, the
# protected clients are refused, and the other component's rules went with the flush - or the pairs
# are on record and none is listed: the firmware's deletes by selector ("ip rule del iif br0") took
# them, and the minute check the anchor after them. Either way an apply of one component runs in
# full. rc 1 otherwise, a listing that fails included, and where the fuse is off.
# -------------------------------------------------------------------------------------------------
guard_fuse_blown() {
    local rules
    guard_fuse_on || return 1
    rules=$(ip rule show 2>/dev/null) || return 1
    _guard_fuse_wanted "$rules" || return 1
    ! _guard_anchor_listed "$(_guard_listing_norm "$rules")"
}

# _guard_fuse_wanted <rules> - should the fuse be in place: a pair listed in <rules>, or the pairs
# on record?
_guard_fuse_wanted() {
    [[ -n $(_guard_fuse_listed_clients "$1") || -n $(_guard_fuse_record pairs) ]]
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_commit - the anchor, over a whole layout (the end of a full apply)
# -------------------------------------------------------------------------------------------------
# A firmware flush can land in the middle of an apply - at a WAN coming up, the hooks' apply runs
# while the firmware starts its firewall and then flushes the rule list - and take rules the apply
# put in or found in place before it. An anchor put in over that layout would send the protected
# clients into a rule list with holes. So the rules this apply holds (guard_held, every part but
# the pairs) have to be listed first; then the pairs (guard_fuse_sync); then the anchor; then one
# more listing has to hold all of them, or the anchor comes out again. Records of every part follow.
#
# A rule of another owner at the anchor's preference would resolve the gotos after a flush and let
# the clients through: the fuse is off then - every pair and our anchor go, the record "off" holds
# the rule for the status and the minute check, and an ERROR names it. No protected client: no
# pair, no anchor, no record.
#
# rc 0: committed, nothing to commit, or the fuse off; rc 2: the layout is not whole, or the rules
# cannot be listed - the caller applies the routing again.
# -------------------------------------------------------------------------------------------------
guard_fuse_commit() {
    local rules norm foreign held all part
    guard_fuse_on || return 0
    if ! rules=$(ip rule show 2>/dev/null); then
        log -l WARN "Fuse: cannot list the ip rules; the anchor waits"
        return 2
    fi
    norm=$(_guard_listing_norm "$rules")
    foreign=$(_guard_anchor_foreign "$norm")
    if [[ -n $foreign ]]; then
        log -l ERROR "The fuse is off: pref $GUARD_ANCHOR_PREF holds a rule that is not its anchor: $foreign"
        _guard_fuse_drop_unwanted "" "$rules"
        _guard_fuse_anchor_del "$rules"
        for part in $_GUARD_FUSE_PARTS; do
            _guard_fuse_record_drop "$part"
        done
        _guard_fuse_record_write off "$foreign"
        return 0
    fi
    _guard_fuse_record_drop off

    held=$(guard_held direct tunnel.slots tunnel.guards xray.rule xray.guards)
    _guard_lines_listed "$held" "$norm" || return 2
    guard_fuse_sync || return 2
    if [[ -z $(guard_held pairs) ]]; then
        rules=$(ip rule show 2>/dev/null) || return 2
        _guard_fuse_anchor_del "$rules"
        for part in $_GUARD_FUSE_PARTS; do
            _guard_fuse_record_drop "$part"
        done
        return 0
    fi

    rules=$(ip rule show 2>/dev/null) || return 2
    if ! _guard_anchor_listed "$(_guard_listing_norm "$rules")"; then
        if ! ip rule add pref "$GUARD_ANCHOR_PREF" nop 2>/dev/null; then
            log -l ERROR "Fuse: the anchor did not go in (pref $GUARD_ANCHOR_PREF)"
            return 2
        fi
    fi
    all="$held"$'\n'"$(guard_held pairs)"$'\n'"$GUARD_ANCHOR_PREF: from all nop"
    if ! rules=$(ip rule show 2>/dev/null) || ! _guard_lines_listed "$all" "$(_guard_listing_norm "$rules")"; then
        # A flush that was still deleting, or a rule of ours gone since the first check.
        ip rule del pref "$GUARD_ANCHOR_PREF" nop 2>/dev/null || true
        return 2
    fi
    # A part this process did not touch - a rebuild whose swap did not finish syncs no guard - keeps
    # the record of the last commit, the only word on its rules (_guard_fuse_clients reads it).
    for part in $_GUARD_FUSE_PARTS; do
        guard_held_touched "$part" || continue
        _guard_fuse_record_write "$part" "$(guard_held "$part")"
    done
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_withdraw - take the anchor out (a full apply whose commit never went through)
# -------------------------------------------------------------------------------------------------
# The pairs stay and refuse the protected clients until an apply commits the anchor again - the
# minute check's, at the latest: an anchor an earlier commit left would lead them on through a rule
# list this apply could not check whole. Every copy the listing holds goes, and nothing goes over a
# listing that fails. Returns 0.
# -------------------------------------------------------------------------------------------------
guard_fuse_withdraw() {
    local rules
    guard_fuse_on || return 0
    rules=$(ip rule show 2>/dev/null) || return 0
    _guard_fuse_anchor_del "$rules"
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_settle <owner> - an apply of one component, with the anchor in place
# -------------------------------------------------------------------------------------------------
# Only a full apply commits the anchor. With the anchor listed, an apply of one component gives the
# clients it added their pairs and takes away those of the clients it let go (guard_fuse_sync),
# then checks the rules it holds - the owner's rule or slots, its guards, the direct rule - and the
# pairs: all listed, their records are written; one missing pulls the anchor with a WARN, and the
# minute check's full apply puts it back over a whole layout. Without the anchor - after a stop, on
# a router no full apply has reached since an update, or a listing that fails - it writes nothing
# and adds no pair: one without the anchor would refuse its client. Returns 0.
# -------------------------------------------------------------------------------------------------
guard_fuse_settle() {
    local owner="${1:-}" rules parts lines part
    guard_fuse_on || return 0
    rules=$(ip rule show 2>/dev/null) || return 0
    _guard_anchor_listed "$(_guard_listing_norm "$rules")" || return 0
    guard_fuse_sync || true
    if [[ $owner == tunnel ]]; then
        parts="tunnel.slots tunnel.guards direct"
    else
        parts="xray.rule xray.guards direct"
    fi
    # shellcheck disable=SC2086
    lines=$(guard_held $parts pairs)
    rules=$(ip rule show 2>/dev/null) || return 0
    if ! _guard_lines_listed "$lines" "$(_guard_listing_norm "$rules")"; then
        log -l WARN "Fuse: a rule of ours is not in place under the anchor; the anchor goes until a full apply puts it back, and the protected clients are refused meanwhile"
        _guard_fuse_anchor_del "$rules"
        return 0
    fi
    for part in $parts pairs; do
        guard_held_touched "$part" || continue
        _guard_fuse_record_write "$part" "$(guard_held "$part")"
    done
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_check [--look] - does the fuse need a full apply? (the minute check)
# -------------------------------------------------------------------------------------------------
# rc 1 when it does: no anchor while pairs are listed - the firmware flushed the rule list - or on
# record (guard_fuse_blown); or the anchor listed while a rule its records name is not - a flush
# still deleting when the commit checked, or a rule deleted since (the firmware's "ip rule del iif
# br0" takes the first rule with that iif, a pair's goto among them): the anchor goes first, so that
# the clients are refused rather than routed through the holes. With --look nothing goes: the
# minute check looks without the lock, and pulls the anchor only under it, after a second look. rc 0
# otherwise: nothing on record, the record "off", a listing that fails - a listing that fails says
# nothing, and pulls no anchor - and where the fuse is off.
# -------------------------------------------------------------------------------------------------
guard_fuse_check() {
    local look=0 rules norm lines part
    [[ ${1:-} != --look ]] || look=1
    guard_fuse_on || return 0
    [[ -z $(_guard_fuse_record off) ]] || return 0
    rules=$(ip rule show 2>/dev/null) || return 0
    norm=$(_guard_listing_norm "$rules")
    if ! _guard_anchor_listed "$norm"; then
        ! _guard_fuse_wanted "$rules" || return 1
        return 0
    fi
    lines=""
    for part in $_GUARD_FUSE_PARTS; do
        lines+="$(_guard_fuse_record "$part")"$'\n'
    done
    if ! _guard_lines_listed "$lines" "$norm"; then
        [[ $look -eq 0 ]] || return 1
        log -l WARN "Fuse: a rule its records name is gone while the anchor stands; the anchor goes until a full apply puts it back"
        _guard_fuse_anchor_del "$rules"
        return 1
    fi
    return 0
}

# -------------------------------------------------------------------------------------------------
# guard_fuse_status [<owner>] - the fuse's lines of a status
# -------------------------------------------------------------------------------------------------
# "Fuse: on (<N> pairs)", "Fuse: blown - ..." while pairs are listed without the anchor, or the pairs
# on record are gone with it, or "Fuse: off - <why>": the platform, or the rule of another owner at
# the anchor's preference. Then a
# line for each rule at pref 0 that is neither the local rule nor the fuse's - one somebody added
# without a pref lands there once the fuse is in. With an owner, unless GUARD_STATUS_BRIEF=1, the
# pairs of the clients that owner guards, as listed. Returns 0.
# -------------------------------------------------------------------------------------------------
guard_fuse_status() {
    local owner="${1:-}" rules off pairs n=0 line rule key clients="" word
    if ! guard_fuse_on; then
        printf '%s\n' "Fuse: off - the firmware here is not known to flush the ip rule list"
        return 0
    fi
    rules=$(ip rule show 2>/dev/null) || rules=""
    off=$(_guard_fuse_record off)
    pairs=$(_guard_fuse_listed_lines "$rules")
    while IFS= read -r line; do
        [[ $line != *" goto "* ]] || n=$((n + 1))
    done <<< "$pairs"
    if [[ -n $off ]]; then
        printf 'Fuse: off - pref %s holds a rule that is not its anchor: %s\n' "$GUARD_ANCHOR_PREF" "$off"
    elif [[ -n $pairs ]] && ! _guard_anchor_listed "$(_guard_listing_norm "$rules")"; then
        printf 'Fuse: blown - the anchor at pref %s is gone; protected clients are refused until the next full apply\n' \
            "$GUARD_ANCHOR_PREF"
    elif [[ -n $(_guard_fuse_record pairs) ]] && ! _guard_anchor_listed "$(_guard_listing_norm "$rules")"; then
        printf 'Fuse: blown - the anchor at pref %s and the pairs on record are gone; the next full apply puts them back\n' \
            "$GUARD_ANCHOR_PREF"
    else
        word=pairs
        (( n != 1 )) || word=pair
        printf 'Fuse: on (%d %s)\n' "$n" "$word"
    fi
    while IFS= read -r line; do
        [[ $line == "0:"* ]] || continue
        _guard_fuse_rule rule "$line"
        [[ $rule != "from all lookup local" ]] || continue
        ! _guard_is fuse "$rule" || continue
        printf 'Pref 0 holds a rule that is neither the local rule nor the fuse: %s\n' "$rule"
    done <<< "$rules"
    [[ -n $owner && ${GUARD_STATUS_BRIEF:-0} != 1 ]] || return 0
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        _guard_client key "${line#*: }"
        clients+="$key"$'\n'
    done <<< "$(_guard_fuse_record "$owner.guards")"
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        _guard_client key "${line#0: }"
        [[ $'\n'$clients == *$'\n'"$key"$'\n'* ]] || continue
        printf '%s\n' "$line"
    done <<< "$pairs"
    return 0
}
