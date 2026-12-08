#!/usr/bin/env bats

# test/integration/vpn_director.bats
# Integration tests for vpn-director.sh CLI

# The platform tests below pass a flag to `run`, which bats only guarantees
# from 1.5.0; without this the suite prints a BW02 warning for each of them.
bats_require_minimum_version 1.5.0

load '../test_helper'

setup() {
    export PATH="$TEST_ROOT/mocks:$PATH"
    export VPD_CONFIG_FILE="$TEST_ROOT/fixtures/vpn-director.json"
    export LOG_FILE="/tmp/bats_test_vpn_director.log"
    export TEST_MODE=1
    # This setup() overrides the helper's, so the fixture path it exports has to
    # be repeated here: without it platform_tunnels reads the real
    # /etc/iproute2/rt_tables, which the machine running the suite need not have.
    export RT_TABLES_FILE="$TEST_ROOT/fixtures/rt_tables"
    # And the ready marker: tproxy_apply would otherwise write the machine's own
    # /tmp/xray_tproxy/ready. So would guard.sh its record of the preferences
    # its rules went in at, under /tmp/vpn-director/guards, and every apply its
    # snapshot of the rules, under /tmp/vpn-director/fwsnap.
    export XRAY_TPROXY_READY="$BATS_TEST_TMPDIR/xray_tproxy_ready"
    export GUARD_STATE_DIR="$BATS_TEST_TMPDIR/guards"
    export FWSNAP_DIR="$BATS_TEST_TMPDIR/fwsnap"
    export VPN_ONLY_STATE_FILE="$BATS_TEST_TMPDIR/vpn_only.state"
    export VPN_ONLY_EXEMPT_FILE="$BATS_TEST_TMPDIR/vpn_only.exempt"
    export TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/tun_stopped"
    export TUN_DIR_STARTED_FILE="$BATS_TEST_TMPDIR/tun_started"
    # And the firmware's shared hooks (Asuswrt-Merlin): `hooks` and the full
    # status would write and read the machine's /jffs/scripts, and the line
    # would call the hooks of an install rather than the tree's.
    export VPD_JFFS_SCRIPTS_DIR="$BATS_TEST_TMPDIR/jffs-scripts"
    export VPD_HOOKS_DIR="$PROJECT_ROOT/opt/vpn-director/hooks"
    : > "$LOG_FILE"
}

# ============================================================================
# Help and basic CLI tests
# ============================================================================

@test "vpn-director: shows help with no args" {
    run "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "Usage:"
}

@test "vpn-director: --help shows usage" {
    run "$SCRIPTS_DIR/vpn-director.sh" --help
    assert_success
    assert_output --partial "Usage:"
    assert_output --partial "Commands:"
    assert_output --partial "Options:"
}

@test "vpn-director: -h shows usage" {
    run "$SCRIPTS_DIR/vpn-director.sh" -h
    assert_success
    assert_output --partial "Usage:"
}

@test "vpn-director: unknown command fails" {
    run "$SCRIPTS_DIR/vpn-director.sh" unknown
    assert_failure
    assert_output --partial "Unknown command"
}

@test "vpn-director: unknown option fails" {
    run "$SCRIPTS_DIR/vpn-director.sh" --badoption
    assert_failure
    assert_output --partial "Unknown option"
}

# A router a partially copied update left without lib/guard.sh died on bash's bare "No such file
# or directory" in every command. The CLI names the missing library and the way out, and fails.
@test "vpn-director: a router tree without lib/guard.sh names it and fails" {
    local tree="$BATS_TEST_TMPDIR/vpn-director"
    cp -R "$SCRIPTS_DIR" "$tree"
    rm "$tree/lib/guard.sh"
    run "$tree/vpn-director.sh" status
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "Guard library not found: $tree/lib/guard.sh - re-run install.sh to reinstall it"
    refute_output --partial "No such file or directory"
}

# ============================================================================
# Status command tests
# ============================================================================

@test "vpn-director: status command works" {
    run "$SCRIPTS_DIR/vpn-director.sh" status
    assert_success
    assert_output --partial "IPSet Status"
    assert_output --partial "Tunnel Director Status"
    assert_output --partial "Xray TPROXY Status"
}

@test "vpn-director: status ipset shows only ipset" {
    run "$SCRIPTS_DIR/vpn-director.sh" status ipset
    assert_success
    assert_output --partial "IPSet Status"
    refute_output --partial "Tunnel Director"
    refute_output --partial "Xray TPROXY"
}

@test "vpn-director: status tunnel shows only tunnel" {
    run "$SCRIPTS_DIR/vpn-director.sh" status tunnel
    assert_success
    assert_output --partial "Tunnel Director Status"
    refute_output --partial "IPSet Status"
    refute_output --partial "Xray TPROXY"
}

@test "vpn-director: status xray shows only tproxy" {
    run "$SCRIPTS_DIR/vpn-director.sh" status xray
    assert_success
    assert_output --partial "Xray TPROXY Status"
    refute_output --partial "IPSet Status"
    refute_output --partial "Tunnel Director"
}

@test "vpn-director: status tproxy alias works" {
    run "$SCRIPTS_DIR/vpn-director.sh" status tproxy
    assert_success
    assert_output --partial "Xray TPROXY Status"
}

@test "vpn-director: status unknown component fails" {
    run "$SCRIPTS_DIR/vpn-director.sh" status badcomp
    assert_failure
    assert_output --partial "Unknown component"
}

# The bot's /status keeps the tail of the full status, and the guards of a few Xray clients, every
# one listed, pushed Tunnel Director's section out of it. The full status counts them per
# preference (run_cli: the real modules on the stateful mocks, after an apply of the fixture);
# the status of a component lists them.
@test "vpn-director: the full status counts the guards per preference, status xray lists them" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success

    run_cli status
    assert_success
    assert_output --partial $'--- Guards (ip rules by source) ---\n16894:\tfrom all fwmark 0x200/0x200 lookup main\nPref 16895: 2 guards\n"vpn-director.sh status tunnel" lists them\n'
    assert_output --partial $'--- Guards (ip rules by source) ---\n16894:\tfrom all fwmark 0x200/0x200 lookup main\nPref 16897: 8 guards\n"vpn-director.sh status xray" lists them\n'
    refute_output --partial $'16897:\tfrom 192.168.1.100 iif br0 prohibit'

    run_cli status xray
    assert_success
    assert_output --partial $'16897:\tfrom 192.168.1.100 iif br0 prohibit'
    refute_output --partial 'Pref 16897'
}

# The fuse end to end, on the real modules and the stateful mocks: the full apply's commit finds
# every rule it held in the listing as the ip mock prints it, and puts the anchor in; the firmware's
# flush blows it; the minute check's full apply mends it.
@test "vpn-director: the fuse end to end - a full apply commits it, a flush blows it, ensure-routes mends it" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    refute_output --partial "The ip rules changed under the apply"
    run ip rule show
    assert_line $'0:\tfrom 192.168.50.0/24 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 goto 1'
    assert_line $'1:\tfrom all nop'
    [ -s "$GUARD_STATE_DIR/fuse/pairs" ]
    [ -s "$GUARD_STATE_DIR/fuse/xray.rule" ]
    [ -s "$GUARD_STATE_DIR/fuse/tunnel.slots" ]

    ip rule flush
    run_cli status
    assert_output --partial "Fuse: blown - the anchor at pref 1 is gone"

    run_cli ensure-routes
    assert_success
    assert_output --partial "The fuse's anchor is gone (a firmware flush?); applying"
    refute_output --partial "The ip rules changed under the apply"
    run ip rule show
    assert_line $'1:\tfrom all nop'
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    run_cli status
    assert_output --partial "Fuse: on (2 pairs)"
}

# The spec's case: "stop tunnel" leaves Xray's clients their fuse, and the minute check reads the
# anchor that stays as no flush - no apply brings Tunnel Director back.
@test "vpn-director: stop tunnel, then the minute check - Xray's fuse stays, Tunnel Director stays stopped" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    run_cli stop tunnel
    assert_success
    run ip rule show
    assert_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 goto 1'
    refute_line --partial 'from 192.168.50.0/24 iif br0'

    run_cli ensure-routes
    assert_success
    refute_output --partial "applying"
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run ip rule show
    assert_line $'1:\tfrom all nop'
}

# ============================================================================
# apply command tests
# ============================================================================

@test "vpn-director: apply --dry-run shows plan without applying" {
    run "$SCRIPTS_DIR/vpn-director.sh" apply --dry-run
    assert_success
    assert_output --partial "DRY-RUN"
    assert_output --partial "would apply"
}

@test "vpn-director: apply tunnel --dry-run shows tunnel ipsets" {
    run "$SCRIPTS_DIR/vpn-director.sh" apply tunnel --dry-run
    assert_success
    assert_output --partial "DRY-RUN"
    assert_output --partial "tunnel ipsets"
}

@test "vpn-director: apply xray --dry-run shows tproxy ipsets" {
    run "$SCRIPTS_DIR/vpn-director.sh" apply xray --dry-run
    assert_success
    assert_output --partial "DRY-RUN"
    assert_output --partial "tproxy ipsets"
}

# stop leaves a marker the Telegram bot's subscription watch honours, and apply
# hands routing back to the watch by removing it. A dry run changes nothing, so
# the watch must stay paused: otherwise it could apply a failover on a router
# the user stopped.
@test "vpn-director: apply --dry-run keeps the stopped marker" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run "$SCRIPTS_DIR/vpn-director.sh" apply --dry-run
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
}

# run_stubbed_cli <arguments...> runs the command the CLI parses from its
# arguments with the lock, the boot wait and the ipsets stubbed. Each module call
# that would change routing appends its name to $BATS_TEST_TMPDIR/calls instead;
# tunnel_apply appends " forced" under TUN_DIR_FORCE_REBUILD, reports the clients
# in $TUNNEL_UNCARRIED_STUB as not carried and returns $TUNNEL_APPLY_RC;
# tproxy_prune appends the addresses it is told to keep.
run_stubbed_cli() {
    # cmd_apply and cmd_update remove the stopped marker: never the one of the
    # machine running the suite.
    export VPD_STOPPED_FILE="${VPD_STOPPED_FILE:-$BATS_TEST_TMPDIR/stopped}"
    run bash -c '
        script=$1 calls=$2
        shift 2
        source "$script" --source-only "$@"
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() { :; }
        # The country lists: _ensure_ipsets writes a file of its own, so the calls file of every
        # apply stays as the tests below expect it.
        _ensure_ipsets() { echo "ensure${IPSET_FORCE_UPDATE:+ download}${IPSET_ACCEPT_SMALLER:+ smaller}" >> "$calls.ensure"; }
        ipset_update_all() {
            echo "ipset_update_all${IPSET_ACCEPT_SMALLER:+ smaller}${IPSET_ACCEPT:+ accept=$IPSET_ACCEPT}" >> "$calls"
            read -ra IPSET_NOT_UPDATED <<< "${IPSET_NOT_UPDATED_STUB:-}"
            read -ra IPSET_MISSING <<< "${IPSET_MISSING_STUB:-}"
            if [[ -n ${IPSET_ACCEPT_RESULT_STUB:-} ]]; then
                IPSET_ACCEPT_RESULT[${IPSET_ACCEPT_RESULT_STUB%%=*}]="${IPSET_ACCEPT_RESULT_STUB#*=}"
            fi
        }
        ipset_facts_prune() { :; }
        ipset_verdict_write() {
            echo ipset_verdict_write >> "$calls"
            IPSET_REASONS=()
            [[ -z ${IPSET_REASONS_STUB:-} ]] || IPSET_REASONS=("$IPSET_REASONS_STUB")
            IPSET_REASONS_TOTAL="${IPSET_REASONS_TOTAL_STUB:-${#IPSET_REASONS[@]}}"
        }
        tproxy_restart_process() { echo tproxy_restart_process >> "$calls"; }
        tproxy_stop() { echo tproxy_stop >> "$calls"; }
        tunnel_stop() { echo tunnel_stop >> "$calls"; }
        tproxy_apply() { echo tproxy_apply >> "$calls"; }
        tunnel_apply() {
            echo "tunnel_apply${TUN_DIR_FORCE_REBUILD:+ forced}" >> "$calls"
            read -ra TUNNEL_UNCARRIED <<< "${TUNNEL_UNCARRIED_STUB:-}"
            return "${TUNNEL_APPLY_RC:-0}"
        }
        tproxy_prune() { echo "tproxy_prune${*:+ $*}" >> "$calls"; }
        "cmd_$COMMAND"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/calls" "$@"
}

@test "vpn-director: apply removes the stopped marker" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli apply
    assert_success
    [ ! -e "$VPD_STOPPED_FILE" ]
}

@test "vpn-director: restart removes the stopped marker" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli restart
    assert_success
    [ ! -e "$VPD_STOPPED_FILE" ]
}

# The subscription watch applies with --unless-stopped. A stop that took the lock
# ahead of it - or finished while the watch was still probing - must survive: the
# check runs under the lock, where the marker that stop left is visible.
@test "vpn-director: apply --unless-stopped leaves a stopped router stopped" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli --unless-stopped apply
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

@test "vpn-director: apply --unless-stopped applies a running router" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    run_stubbed_cli --unless-stopped apply
    assert_success
    grep -qx tproxy_apply "$BATS_TEST_TMPDIR/calls"
    grep -qx tunnel_apply "$BATS_TEST_TMPDIR/calls"
}

@test "vpn-director: restart xray --unless-stopped leaves a stopped router stopped" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli --unless-stopped restart xray
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

# Turning one component back on - a Web UI server switch restarts xray - does
# not undo the stop of the rest. With the marker gone the watch would read the
# router as running, and its next failover apply would bring everything back.
@test "vpn-director: apply or restart of one component keeps the stopped marker" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli apply tunnel
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    run_stubbed_cli restart xray
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
}

# The watch checks the marker under the config lock before every write it
# makes. A stop that only wrote it after the teardown left that whole teardown
# as a window in which a watch write still went through - onto a router about
# to be stopped, taking effect on its next manual apply.
@test "vpn-director: stop leaves its marker before it tears anything down" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    run bash -c '
        script=$1 calls=$2
        shift 2
        source "$script" --source-only "$@"
        _load_modules
        acquire_lock() { :; }
        seen() { if [[ -e $VPD_STOPPED_FILE ]]; then echo "$1 after the marker"; else echo "$1"; fi; }
        tproxy_stop() { seen tproxy_stop >> "$calls"; }
        tunnel_stop() { seen tunnel_stop >> "$calls"; }
        "cmd_$COMMAND"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/calls" stop
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_stop after the marker\ntunnel_stop after the marker'
}

# The marker's directory is also watchd's runtime directory, and watchd refuses
# one that group or others can write to. Whoever runs stop - the bot, the Web
# UI, an init script - brings its own umask, so the mode must not follow it.
@test "vpn-director: stop creates the marker's directory 0755 whatever the umask" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/run/stopped"
    run bash -c '
        script=$1
        shift
        umask 000
        source "$script" --source-only "$@"
        _load_modules
        acquire_lock() { :; }
        tproxy_stop() { :; }
        tunnel_stop() { :; }
        "cmd_$COMMAND"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" stop
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    run stat -c %a "$BATS_TEST_TMPDIR/run"
    assert_output "755"
}

# The hooks restore the snapshot of the rules after a firewall rebuild. A stop takes it away
# first, whichever component it stops: a rebuild during the teardown would bring back what the stop
# takes away. A full stop leaves none; a component's stop then writes one of what keeps running
# ("a component's stop leaves the snapshot of what keeps running" below). A component it does not
# know stops nothing, and the snapshot stays.
@test "vpn-director: stop removes the snapshot before it tears anything down" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    local args
    for args in stop "stop tunnel" "stop xray" "stop badcomp"; do
        mkdir -p "$FWSNAP_DIR"
        printf '*mangle\n:TUN_DIR - [0:0]\nCOMMIT\n' > "$FWSNAP_DIR/mangle.rules"
        printf -- '-o awg1 -j MASQUERADE\n' > "$FWSNAP_DIR/nat.rules"
        rm -f "$BATS_TEST_TMPDIR/calls"
        # shellcheck disable=SC2086
        run bash -c '
            script=$1 calls=$2
            shift 2
            source "$script" --source-only "$@"
            _load_modules
            acquire_lock() { :; }
            seen() {
                if [[ -e $FWSNAP_DIR/mangle.rules || -e $FWSNAP_DIR/nat.rules ]]; then
                    echo "$1 with the snapshot"
                else
                    echo "$1"
                fi
            }
            tproxy_stop() { seen tproxy_stop >> "$calls"; }
            tunnel_stop() { seen tunnel_stop >> "$calls"; }
            "cmd_$COMMAND"
        ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/calls" $args
        if [[ $args == "stop badcomp" ]]; then
            assert_failure
            [ -f "$FWSNAP_DIR/mangle.rules" ]
            [ -f "$FWSNAP_DIR/nat.rules" ]
            continue
        fi
        assert_success
        if [[ $args == stop ]]; then
            [ ! -e "$FWSNAP_DIR/mangle.rules" ]
            [ ! -e "$FWSNAP_DIR/nat.rules" ]
        fi
        run cat "$BATS_TEST_TMPDIR/calls"
        assert_success
        refute_output --partial "with the snapshot"
    done
}

# The subscription watch writes config.json for each server it tries and needs
# only the process to pick it up. "restart xray" would apply the TPROXY rules
# again after each one for nothing.
@test "vpn-director: restart xray-process restarts the Xray process and nothing else" {
    run_stubbed_cli restart xray-process
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output "tproxy_restart_process"
}

@test "vpn-director: restart xray-process --unless-stopped leaves a stopped router alone" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli --unless-stopped restart xray-process
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

# A restart stops nothing, so it leaves no marker of its own: the apply it runs
# removes the one a stop left, as an apply does.
@test "vpn-director: restart --unless-stopped re-applies a running router" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    run_stubbed_cli --unless-stopped restart
    assert_success
    grep -qx tproxy_apply "$BATS_TEST_TMPDIR/calls"
    grep -qx "tunnel_apply forced" "$BATS_TEST_TMPDIR/calls"
    [ ! -e "$VPD_STOPPED_FILE" ]
}

# Make before break: a client moving from Xray to a tunnel stays proxied until
# Tunnel Director carries it, so the prune that lets it go runs last.
@test "vpn-director: a full apply adds for Xray, applies Tunnel Director, then prunes" {
    run_stubbed_cli apply
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_apply\ntunnel_apply\ntproxy_prune'
}

@test "vpn-director: update judges the lists before it applies, in the same order" {
    run_stubbed_cli update
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'ipset_update_all\nipset_verdict_write\ntproxy_apply\ntunnel_apply\ntproxy_prune'
}

@test "vpn-director: update with a country without a list applies nothing and fails" {
    IPSET_MISSING_STUB=by run_stubbed_cli update
    assert_failure
    assert_output --partial "No country list for by; nothing applied"
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'ipset_update_all\nipset_verdict_write'
}

@test "vpn-director: update that kept a list applies, then fails naming it" {
    IPSET_NOT_UPDATED_STUB="by kz" run_stubbed_cli update
    assert_failure
    [[ ${lines[-1]} == *"Country lists not updated: by, kz" ]]
    grep -qx tproxy_prune "$BATS_TEST_TMPDIR/calls"
}

@test "vpn-director: update with stale lists applies, then fails with the first reason" {
    IPSET_REASONS_STUB="ru: unchanged at Loyalsoldier since 2026-01-16" run_stubbed_cli update
    assert_failure
    [[ ${lines[-1]} == *"Country lists out of date: ru: unchanged at Loyalsoldier since 2026-01-16" ]]
    grep -qx tproxy_prune "$BATS_TEST_TMPDIR/calls"
}

@test "vpn-director: update counts every reason, not only those under the cap" {
    IPSET_REASONS_STUB="ru: no list" IPSET_REASONS_TOTAL_STUB=21 run_stubbed_cli update
    assert_failure
    [[ ${lines[-1]} == *"Country lists out of date: ru: no list (and 20 more)" ]]
}

@test "vpn-director: update --force accepts a list that shrank; apply --force downloads with the check" {
    run_stubbed_cli update --force
    grep -qx "ipset_update_all smaller" "$BATS_TEST_TMPDIR/calls"
    run_stubbed_cli apply --force
    run cat "$BATS_TEST_TMPDIR/calls.ensure"
    assert_output "ensure download"
}

# A fingerprint of the form update --accept takes; made up.
FP=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

@test "vpn-director: update --accept hands the named file to the fetch" {
    IPSET_ACCEPT_RESULT_STUB=ru=taken run_stubbed_cli update --accept "ru=$FP"
    assert_success
    grep -qx "ipset_update_all accept=ru=$FP" "$BATS_TEST_TMPDIR/calls"
    rm -f "$BATS_TEST_TMPDIR/calls"
    IPSET_ACCEPT_RESULT_STUB=ru=taken run_stubbed_cli update "--accept=ru=$FP"
    grep -qx "ipset_update_all accept=ru=$FP" "$BATS_TEST_TMPDIR/calls"
}

@test "vpn-director: update --accept with a malformed value or a country not required downloads nothing" {
    local v
    for v in ru "ru=xyz" "RU=$FP" "by=$FP"; do
        rm -f "$BATS_TEST_TMPDIR/calls"
        run_stubbed_cli update --accept "$v"
        assert_failure 2
        ! grep -q ipset_update_all "$BATS_TEST_TMPDIR/calls" 2>/dev/null
    done
}

@test "vpn-director: update --accept leaves a stopped VPN Director stopped and takes nothing" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    run_stubbed_cli update --accept "ru=$FP"
    assert_failure 3
    [[ ${lines[-1]} == *"Not accepted: ru: VPN Director is stopped" ]]
    [ -e "$VPD_STOPPED_FILE" ]
    ! grep -q ipset_update_all "$BATS_TEST_TMPDIR/calls" 2>/dev/null
}

@test "vpn-director: update --accept ends with 3 and the reason when the file was not taken" {
    IPSET_ACCEPT_RESULT_STUB="ru=Loyalsoldier was not downloaded" run_stubbed_cli update --accept "ru=$FP"
    assert_failure 3
    [[ ${lines[-1]} == *"Not accepted: ru: Loyalsoldier was not downloaded" ]]
    IPSET_MISSING_STUB=ru IPSET_ACCEPT_RESULT_STUB="ru=Loyalsoldier was not downloaded" run_stubbed_cli update --accept "ru=$FP"
    assert_failure 3
}

@test "vpn-director: update --accept says which files it took, ahead of the summary" {
    IPSET_ACCEPT_RESULT_STUB=ru=taken IPSET_REASONS_STUB="ru: unchanged at Loyalsoldier since 2026-01-01" \
        run_stubbed_cli update --accept "ru=$FP"
    assert_failure 1
    assert_line --partial "Accepted: ru"
    [[ ${lines[-1]} == *"Country lists out of date: ru: unchanged"* ]]
    IPSET_ACCEPT_RESULT_STUB=ru=taken run_stubbed_cli update --accept "ru=$FP"
    assert_success
    assert_line --partial "Accepted: ru"
    IPSET_ACCEPT_RESULT_STUB="ru=Loyalsoldier was not downloaded" run_stubbed_cli update --accept "ru=$FP"
    refute_line --partial "Accepted: ru"
}

@test "vpn-director: update --accept says it took the file before an apply that ends the run" {
    TUNNEL_APPLY_RC=1 IPSET_ACCEPT_RESULT_STUB=ru=taken run_stubbed_cli update --accept "ru=$FP"
    assert_failure 1
    assert_line --partial "Accepted: ru"
}

@test "vpn-director: --accept goes with update alone, and names a country once" {
    run_stubbed_cli apply --accept "ru=$FP"
    assert_failure 1
    assert_output --partial "--accept goes with update"
    run_stubbed_cli update --accept "ru=$FP" --accept "ru=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    assert_failure 2
    ! grep -q ipset_update_all "$BATS_TEST_TMPDIR/calls" 2>/dev/null
}

@test "vpn-director: update --accept with the file taken keeps the usual status" {
    IPSET_ACCEPT_RESULT_STUB=ru=taken IPSET_REASONS_STUB="ru: unchanged at Loyalsoldier since 2026-01-01" \
        run_stubbed_cli update --accept "ru=$FP"
    assert_failure 1
    [[ ${lines[-1]} == *"Country lists out of date: ru: unchanged"* ]]
}

@test "vpn-director: status shows the country lists and their verdict" {
    export VPD_NOW=1769817600
    mkdir -p /tmp/bats_test_data/ipsets
    jq -n '{version: 1, since: 1769731200, source: "Loyalsoldier", accepted: 1769731200, addresses: 1024,
            sources: {Loyalsoldier: {hash: "aaa", changed: 1769731200, accepted: 1769731200, addresses: 1024,
                                     outcome: "accepted", at: 1769731200, why: ""}}}' \
        > /tmp/bats_test_data/ipsets/ru.facts.json
    run_cli status ipset
    assert_success
    assert_output --partial "Country lists (last update: never):"
    assert_output --partial "  ru  Loyalsoldier  accepted 2026-01-30  changed 2026-01-30"
    assert_output --partial "Verdict: fresh"
}

# apply xray runs no Tunnel Director, so the prune keeps every client the config
# puts on a tunnel - the fixture's wgc1 holds 192.168.50.0/24 - while Xray has it.
@test "vpn-director: apply xray adds and prunes, apply tunnel applies Tunnel Director alone" {
    run_stubbed_cli apply xray
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_apply\ntproxy_prune 192.168.50.0/24'
    rm -f "$BATS_TEST_TMPDIR/calls"
    run_stubbed_cli apply tunnel
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output 'tunnel_apply'
}

# tunnel_apply hard-fails under errexit. The run ends there, before the prune:
# the clients that left Xray stay proxied rather than leave through the WAN.
@test "vpn-director: a Tunnel Director failure ends the apply before the prune" {
    export TUNNEL_APPLY_RC=1
    run_stubbed_cli apply
    assert_failure
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_apply\ntunnel_apply'
}

# An apply that ends part-way writes no snapshot of the rules it left half-changed: the one of an
# earlier apply stays, and the apply the hooks queue after restoring it reconciles what is stale.
# A snapshot written here would have gone instead: the stateless iptables lists no chain of ours.
@test "vpn-director: an apply that fails part-way leaves the snapshot of an earlier one" {
    mkdir -p "$FWSNAP_DIR"
    printf '*mangle\n:TUN_DIR - [0:0]\nCOMMIT\n' > "$FWSNAP_DIR/mangle.rules"
    export TUNNEL_APPLY_RC=1
    local args
    for args in apply update "restart tunnel"; do
        # shellcheck disable=SC2086
        run_stubbed_cli $args
        assert_failure
        assert_equal "$(cat "$FWSNAP_DIR/mangle.rules")" $'*mangle\n:TUN_DIR - [0:0]\nCOMMIT'
    done
}

# C1: tunnel_apply soft-fails with 0 - a refused rule, a tunnel the platform
# does not list - and reports the clients the live TUN_DIR does not carry. The
# prune is told to keep each of them: every full apply, update and restart.
@test "vpn-director: a full apply hands the prune what Tunnel Director did not carry" {
    export TUNNEL_UNCARRIED_STUB='192.168.1.100 10.0.0.0/24'
    run_stubbed_cli apply
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_apply\ntunnel_apply\ntproxy_prune 192.168.1.100 10.0.0.0/24'
    rm -f "$BATS_TEST_TMPDIR/calls"
    run_stubbed_cli update
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'ipset_update_all\nipset_verdict_write\ntproxy_apply\ntunnel_apply\ntproxy_prune 192.168.1.100 10.0.0.0/24'
    rm -f "$BATS_TEST_TMPDIR/calls"
    run_stubbed_cli restart
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_restart_process\ntproxy_apply\ntunnel_apply forced\ntproxy_prune 192.168.1.100 10.0.0.0/24'
}

# The clients of every tunnel, less paused_clients: the ones tunnel_apply would
# carry. config.sh subtracts the paused ones. main is no tunnel - a client of it
# that Tunnel Director does not mark still goes direct - and its clients are
# left out.
@test "vpn-director: apply xray keeps every effective Tunnel Director client but main's" {
    local cfg="$BATS_TEST_TMPDIR/vpn-director.json"
    jq '.tunnel_director.tunnels.wgc1.clients += ["192.168.50.9"]
        | .tunnel_director.tunnels.main = {"clients": ["192.168.50.20"]}
        | .paused_clients = ["192.168.50.9"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$cfg"
    export VPD_CONFIG_FILE="$cfg"
    run_stubbed_cli apply xray
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_apply\ntproxy_prune 192.168.50.0/24'
}

# ============================================================================
# Option parsing (both positions)
# ============================================================================

@test "vpn-director: options work before command" {
    run "$SCRIPTS_DIR/vpn-director.sh" --dry-run apply
    assert_success
    assert_output --partial "DRY-RUN"
}

@test "vpn-director: options work after command" {
    run "$SCRIPTS_DIR/vpn-director.sh" apply --dry-run
    assert_success
    assert_output --partial "DRY-RUN"
}

@test "vpn-director: options work after component" {
    run "$SCRIPTS_DIR/vpn-director.sh" apply tunnel --dry-run
    assert_success
    assert_output --partial "DRY-RUN"
}

@test "vpn-director: multiple options work together" {
    run "$SCRIPTS_DIR/vpn-director.sh" --force apply --dry-run
    assert_success
    assert_output --partial "DRY-RUN"
}

@test "vpn-director: component argument parsed correctly" {
    run "$SCRIPTS_DIR/vpn-director.sh" status tunnel
    assert_success
    assert_output --partial "Tunnel Director Status"
    refute_output --partial "IPSet Status"
}

# ============================================================================
# stop command tests
# ============================================================================

@test "vpn-director: stop unknown component fails" {
    run "$SCRIPTS_DIR/vpn-director.sh" stop badcomp
    assert_failure
    assert_output --partial "Unknown component"
}

# ============================================================================
# restart command tests
# ============================================================================

@test "vpn-director: restart unknown component fails" {
    run "$SCRIPTS_DIR/vpn-director.sh" restart badcomp
    assert_failure
    assert_output --partial "Unknown component"
}

# ============================================================================
# Verbose mode tests
# ============================================================================

@test "vpn-director: -v enables verbose mode" {
    run "$SCRIPTS_DIR/vpn-director.sh" -v --help
    assert_success
    assert_output --partial "Usage:"
}

@test "vpn-director: --verbose enables verbose mode" {
    run "$SCRIPTS_DIR/vpn-director.sh" --verbose --help
    assert_success
    assert_output --partial "Usage:"
}

# ============================================================================
# --source-only mode tests
# ============================================================================

@test "vpn-director: --source-only loads functions without executing" {
    run bash -c 'source "$1" --source-only && echo "sourced ok"' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output "sourced ok"
}

@test "vpn-director: --source-only exports cmd functions" {
    run bash -c 'source "$1" --source-only && type cmd_status' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "function"
}

@test "vpn-director: --source-only exports cmd_apply function" {
    run bash -c 'source "$1" --source-only && type cmd_apply' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "function"
}

# ============================================================================
# Quiet mode tests
# ============================================================================

@test "vpn-director: -q option is parsed" {
    run "$SCRIPTS_DIR/vpn-director.sh" -q --help
    assert_success
    assert_output --partial "Usage:"
}

@test "vpn-director: --quiet option is parsed" {
    run "$SCRIPTS_DIR/vpn-director.sh" --quiet --help
    assert_success
    assert_output --partial "Usage:"
}

# ============================================================================
# Force option tests
# ============================================================================

@test "vpn-director: -f option is parsed" {
    run "$SCRIPTS_DIR/vpn-director.sh" -f --help
    assert_success
    assert_output --partial "Usage:"
}

@test "vpn-director: --force option is parsed" {
    run "$SCRIPTS_DIR/vpn-director.sh" --force --help
    assert_success
    assert_output --partial "Usage:"
}

# ============================================================================
# --wait option
# ============================================================================

# A queued apply must work from the config as it is when the lock is granted.
# Reading it first applies a snapshot the waiting time has already made stale,
# and two queued applies can then commit in either order while both report
# success. The test holds the lock on FD 201, edits the config while the apply
# waits, and asserts the plan reflects the edit.
@test "vpn-director: a waiting apply reads the config it was granted" {
    local cfg="$BATS_TEST_TMPDIR/vpn-director.json"
    jq '.tunnel_director.tunnels.wgc1.exclude = ["de"]' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$cfg"

    exec 201>"/var/lock/vpn-director.lock"
    flock -n 201

    VPD_CONFIG_FILE="$cfg" "$SCRIPTS_DIR/vpn-director.sh" --wait=20 apply tunnel --dry-run \
        > "$BATS_TEST_TMPDIR/out" 2>&1 &
    local waiter=$!

    # Let it reach the lock, then supersede the config it would have read.
    sleep 2
    jq '.tunnel_director.tunnels.wgc1.exclude = ["fr"]' "$cfg" > "$cfg.new"
    mv "$cfg.new" "$cfg"
    flock -u 201
    wait "$waiter"

    run cat "$BATS_TEST_TMPDIR/out"
    assert_output --partial "ipsets needed: fr"
    refute_output --partial "ipsets needed: de"
}

@test "vpn-director: --wait exports VPD_LOCK_WAIT=120 by default" {
    run bash -c 'source "$1" --source-only --wait apply && echo "wait=$VPD_LOCK_WAIT cmd=$COMMAND"' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output "wait=120 cmd=apply"
}

@test "vpn-director: --wait=SEC exports the given number of seconds" {
    run bash -c 'source "$1" --source-only --wait=30 apply && echo "wait=$VPD_LOCK_WAIT"' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output "wait=30"
}

@test "vpn-director: --wait with a non-numeric value fails" {
    run "$SCRIPTS_DIR/vpn-director.sh" --wait=abc apply
    assert_failure
    assert_output --partial "Invalid --wait value"
}

@test "vpn-director: --help documents --wait" {
    run "$SCRIPTS_DIR/vpn-director.sh" --help
    assert_success
    assert_output --partial "--wait"
}

# ============================================================================
# platform subcommand
# ============================================================================

# log() writes to stderr, which bats folds into $output unless the streams are
# kept apart. --separate-stderr leaves $output as stdout alone, so a WARN about
# one tunnel could never break jq's parse of the document.

@test "vpn-director: platform prints the platform facts as JSON" {
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '.platform == "merlin"' >/dev/null
    echo "$output" | jq -e '.password_file == "/etc/shadow"' >/dev/null
    echo "$output" | jq -e '.lan_ifaces == ["br0"]' >/dev/null
    echo "$output" | jq -e '.wan_if == "eth0"' >/dev/null
    echo "$output" | jq -e '.arch | length > 0' >/dev/null
}

@test "vpn-director: platform lists every tunnel except main" {
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '[.tunnels[].id] == ["wgc1","wgc2","ovpnc1","ovpnc2"]' >/dev/null
    echo "$output" | jq -e '.tunnels[0] == {id:"wgc1", iface:"wgc1", type:"wireguard", connected:false, description:"Office WG"}' >/dev/null
    echo "$output" | jq -e '.tunnels[2] == {id:"ovpnc1", iface:"tun11", type:"openvpn", connected:false, description:"Office OVPN"}' >/dev/null
}

@test "vpn-director: platform lists the interfaces of tunnel_director.interfaces after the firmware's tunnels" {
    local cfg="$BATS_TEST_TMPDIR/vpn-director.json"
    jq '.tunnel_director.interfaces = ["awg1", "awg2"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$cfg"
    export VPD_CONFIG_FILE="$cfg"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '[.tunnels[].id] == ["wgc1","wgc2","ovpnc1","ovpnc2","awg1","awg2"]' >/dev/null
    echo "$output" | jq -e '.tunnels[4] == {id:"awg1", iface:"awg1", type:"interface", connected:true, description:""}' >/dev/null
    echo "$output" | jq -e '.tunnels[5] == {id:"awg2", iface:"awg2", type:"interface", connected:false, description:""}' >/dev/null
}

# An OpenVPN client in "No" or "Yes (all)" routes the whole router through its
# table, so the platform leaves it out. vpn_client1_rgw is 0 here; every other
# key comes from the standard mock, and the fixture rt_tables names ovpnc1 and
# ovpnc2.
@test "vpn-director: platform leaves out an OpenVPN client that is not in VPN Director mode" {
    mkdir -p "$BATS_TEST_TMPDIR/mock"
    printf '#!/bin/bash\n[ "$*" = "get vpn_client1_rgw" ] && { echo 0; exit 0; }\nexec "$TEST_ROOT/mocks/nvram" "$@"\n' \
        > "$BATS_TEST_TMPDIR/mock/nvram"
    chmod +x "$BATS_TEST_TMPDIR/mock/nvram"
    PATH="$BATS_TEST_TMPDIR/mock:$PATH" run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '[.tunnels[].id] == ["wgc1","wgc2","ovpnc2"]' >/dev/null
}

# While RCI does not answer, KeeneticOS lists no firmware tunnel and keeps rc 0 (spec 13); the
# interfaces of tunnel_director.interfaces are listed whatever the firmware says, so an interface
# tunnel stays a fallback the failover watch can see through the outage.
@test "vpn-director: platform on Keenetic without RCI still lists the interface tunnels" {
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    jq '.tunnel_director.interfaces = ["awg1"]' "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"
    VPD_PLATFORM=keenetic BATS_RCI_DOWN=1 PATH="$TEST_ROOT/mocks/keenetic:$PATH" \
        run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '[.tunnels[].id] == ["awg1"]' >/dev/null
    echo "$output" | jq -e '.tunnels[0].iface == "awg1" and .tunnels[0].connected == true' >/dev/null
}

@test "vpn-director: platform refuses an incomplete Merlin tunnel inventory" {
    RT_TABLES_FILE="$BATS_TEST_TMPDIR/absent" \
        run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_failure
    refute_output
}

@test "vpn-director: platform accepts a readable Merlin table with no tunnels" {
    : > "$BATS_TEST_TMPDIR/empty_rt_tables"
    RT_TABLES_FILE="$BATS_TEST_TMPDIR/empty_rt_tables" \
        run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '.platform == "merlin" and .tunnels == []' >/dev/null
}

@test "vpn-director: platform reports wan_if as empty when the platform has no answer" {
    mkdir -p "$BATS_TEST_TMPDIR/mock"
    printf '#!/bin/bash\necho ""\n' > "$BATS_TEST_TMPDIR/mock/nvram"
    chmod +x "$BATS_TEST_TMPDIR/mock/nvram"
    PATH="$BATS_TEST_TMPDIR/mock:$PATH" run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    echo "$output" | jq -e '.wan_if == ""' >/dev/null
    # With no redirect mode to read, no OpenVPN client is routable; the
    # WireGuard tables do not depend on nvram.
    echo "$output" | jq -e '[.tunnels[].id] == ["wgc1","wgc2"]' >/dev/null
}

@test "vpn-director: platform on Keenetic lists NDM's tunnels with their Linux interfaces" {
    VPD_PLATFORM=keenetic PATH="$TEST_ROOT/mocks/keenetic:$PATH" \
        run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" platform
    assert_success
    # One line: the daemons read the last line of the combined output (C10).
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '.platform == "keenetic"' >/dev/null
    echo "$output" | jq -e '.password_file == "/opt/etc/passwd"' >/dev/null
    echo "$output" | jq -e '.lan_ifaces == ["br0"]' >/dev/null
    echo "$output" | jq -e '.wan_if == "eth2.4"' >/dev/null
    echo "$output" | jq -e '[.tunnels[].id] == ["OpenVPN0","OpenVPN2","Wireguard1"]' >/dev/null
    echo "$output" | jq -e '.tunnels[0] == {id:"OpenVPN0", iface:"ovpn_br0", type:"openvpn", connected:true, description:"office-ovpn"}' >/dev/null
    echo "$output" | jq -e '.tunnels[1] == {id:"OpenVPN2", iface:"ovpn_br2", type:"openvpn", connected:false, description:"spare-ovpn"}' >/dev/null
    echo "$output" | jq -e '.tunnels[2] == {id:"Wireguard1", iface:"nwg1", type:"wireguard", connected:true, description:"wg-home"}' >/dev/null
}

# ============================================================================
# cron subcommand
# ============================================================================

@test "vpn-director: cron install schedules the daily update through the platform" {
    : > /tmp/bats_cru_calls.log
    run "$SCRIPTS_DIR/vpn-director.sh" cron install
    assert_success
    # The CLI resolves its own directory with pwd; SCRIPTS_DIR still contains "test/.."
    local vpd_dir
    vpd_dir="$(cd "$SCRIPTS_DIR" && pwd)"
    grep -qF "cru a vpn_director_update 0 3 * * * $vpd_dir/vpn-director.sh update" /tmp/bats_cru_calls.log
    # The job name of the versions before the unified CLI: dropped on every
    # install, or a router upgraded from one of them keeps two jobs.
    grep -qF "cru d update_ipsets" /tmp/bats_cru_calls.log
}

# cmd_cron called platform_cron_add bare under errexit: on a platform whose
# cron is not there the CLI died with the function's exit status and no
# output at all, leaving nothing to act on.
@test "vpn-director: cron install reports a platform cron that failed" {
    : > /tmp/bats_cru_calls.log
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    printf '#!/bin/bash\nexit 1\n' > "$BATS_TEST_TMPDIR/bin/cru"
    chmod +x "$BATS_TEST_TMPDIR/bin/cru"
    PATH="$BATS_TEST_TMPDIR/bin:$PATH" run "$SCRIPTS_DIR/vpn-director.sh" cron install
    assert_failure
    assert_output --partial "Failed to schedule the daily ipset update"
    # Merlin requires nothing: no Entware advice on a router that has no opkg.
    refute_output --partial "opkg"
}

# The other half of the same seam: what the platform requires is the platform's
# answer, and cmd_cron is what logs it.
@test "vpn-director: cron install on Keenetic names the missing cron package" {
    VPD_PLATFORM=keenetic PATH="$TEST_ROOT/mocks/keenetic:$PATH" \
        VPD_CRON_D="$BATS_TEST_TMPDIR/cron.d" \
        VPD_CRON_INIT="$BATS_TEST_TMPDIR/no-such-S10cron" \
        run "$SCRIPTS_DIR/vpn-director.sh" cron install
    assert_failure
    assert_output --partial "Failed to schedule the daily ipset update"
    assert_output --partial "opkg install cron"
    [ -f "$BATS_TEST_TMPDIR/cron.d/vpn_director_update" ]
}

@test "vpn-director: cron remove drops the job" {
    : > /tmp/bats_cru_calls.log
    run "$SCRIPTS_DIR/vpn-director.sh" cron remove
    assert_success
    grep -qF "cru d vpn_director_update" /tmp/bats_cru_calls.log
    grep -qF "cru d update_ipsets" /tmp/bats_cru_calls.log
}

@test "vpn-director: cron without install|remove fails with usage" {
    run "$SCRIPTS_DIR/vpn-director.sh" cron
    assert_failure
    assert_output --partial "cron install|remove"
}

@test "vpn-director: help lists platform and cron" {
    run "$SCRIPTS_DIR/vpn-director.sh" --help
    assert_output --partial "platform"
    assert_output --partial "cron install|remove"
}

@test "vpn-director: help lists ensure-routes" {
    run "$SCRIPTS_DIR/vpn-director.sh" --help
    assert_output --partial "ensure-routes"
}

# ============================================================================
# ensure-routes: the route an interface tunnel lost comes back within a minute
# ============================================================================

# run_ensure_routes - cmd_ensure_routes with cmd_apply noting what it was asked
# for; the record of the applied interface tunnels, the links and the routes are
# the test's.
run_ensure_routes() {
    export VPD_STOPPED_FILE="${VPD_STOPPED_FILE:-$BATS_TEST_TMPDIR/stopped}"
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    run bash -c '
        script=$1 calls=$2
        shift 2
        source "$script" --source-only "$@"
        cmd_apply() { echo "cmd_apply COMPONENT=$COMPONENT UNLESS_STOPPED=$UNLESS_STOPPED" >> "$calls"; }
        cmd_ensure_routes
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/calls" ensure-routes
}

@test "vpn-director: ensure-routes is quiet when no interface tunnel is applied" {
    run_ensure_routes
    assert_success
    refute_output
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

@test "vpn-director: ensure-routes applies Tunnel Director when an interface is UP without its route" {
    printf 'awg1 2001\n' > "$BATS_TEST_TMPDIR/iftunnels"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    run_ensure_routes
    assert_success
    assert_output --partial "Tunnel interface back without its route: awg1; applying Tunnel Director"
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output "cmd_apply COMPONENT=tunnel UNLESS_STOPPED=1"
}

@test "vpn-director: ensure-routes leaves a route that is in place alone" {
    printf 'awg1 2001\n' > "$BATS_TEST_TMPDIR/iftunnels"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    ip route replace default dev awg1 table 2001
    run_ensure_routes
    assert_success
    refute_output
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

# Review Focus 4: S51awg1 sets the interface UP last, and a route through it is
# refused until then; the next minute finds it UP.
@test "vpn-director: ensure-routes waits for an interface that is not UP yet" {
    printf 'awg1 2001\n' > "$BATS_TEST_TMPDIR/iftunnels"
    ip_links "awg1 <POINTOPOINT,NOARP> 1280"
    run_ensure_routes
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

@test "vpn-director: ensure-routes does nothing once stop has run" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf '1\n' > "$VPD_STOPPED_FILE"
    printf 'awg1 2001\n' > "$BATS_TEST_TMPDIR/iftunnels"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    run_ensure_routes
    assert_success
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
}

# ensure-routes does not queue behind whoever holds the lock: a Tunnel Director
# apply does the same work, and with any other holder the route waits for the
# next minute. The test holds the CLI's lock on FD 201.
@test "vpn-director: ensure-routes leaves the work to an apply that holds the lock" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    printf 'awg1 2001\n' > "$IFTUNNEL_STATE_FILE"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    exec 201>"/var/lock/vpn-director.lock"
    flock -n 201
    run "$SCRIPTS_DIR/vpn-director.sh" ensure-routes
    flock -u 201
    assert_success
    assert_output --partial "Another instance is already running"
}

# ============================================================================
# The cron job of ensure-routes follows the interface tunnels
# ============================================================================

@test "vpn-director: an apply with an interface tunnel schedules ensure-routes every minute, once" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    printf 'awg1 2001\n' > "$IFTUNNEL_STATE_FILE"
    : > /tmp/bats_cru_calls.log
    run_stubbed_cli apply
    assert_success
    local vpd_dir
    vpd_dir="$(cd "$SCRIPTS_DIR" && pwd)"
    grep -qF "cru a vpn_director_routes * * * * * $vpd_dir/vpn-director.sh ensure-routes" /tmp/bats_cru_calls.log
    [ -e "$IFTUNNEL_CRON_MARKER" ]

    : > /tmp/bats_cru_calls.log
    run_stubbed_cli apply tunnel
    assert_success
    refute grep -q 'vpn_director_routes' /tmp/bats_cru_calls.log
}

@test "vpn-director: an apply with no interface tunnel left drops the route check" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    : > "$IFTUNNEL_CRON_MARKER"
    : > /tmp/bats_cru_calls.log
    run_stubbed_cli update
    assert_success
    grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]
}

@test "vpn-director: a cron that refuses the route check costs a WARN, not the apply" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    printf 'awg1 2001\n' > "$IFTUNNEL_STATE_FILE"
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    printf '#!/bin/bash\nexit 1\n' > "$BATS_TEST_TMPDIR/bin/cru"
    chmod +x "$BATS_TEST_TMPDIR/bin/cru"
    PATH="$BATS_TEST_TMPDIR/bin:$PATH" run_stubbed_cli apply
    assert_success
    assert_output --partial "Could not schedule the route check;"
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]
}

# The marker's directory is a regular file: neither mkdir -p nor the write goes through.
@test "vpn-director: a marker of the route check that cannot be written costs a WARN, not the apply" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    : > "$BATS_TEST_TMPDIR/not_a_dir"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/not_a_dir/routes_cron"
    printf 'awg1 2001\n' > "$IFTUNNEL_STATE_FILE"
    run_stubbed_cli apply
    assert_success
    assert_output --partial "Scheduled the route check, but cannot write $IFTUNNEL_CRON_MARKER; the next apply schedules it again"
}

@test "vpn-director: cron remove drops the route check with the daily update" {
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    : > "$IFTUNNEL_CRON_MARKER"
    : > /tmp/bats_cru_calls.log
    run "$SCRIPTS_DIR/vpn-director.sh" cron remove
    assert_success
    grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log
    grep -qF "cru d vpn_director_update" /tmp/bats_cru_calls.log
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]
}

# A restart stops nothing: every apply swaps its chains and sets in whole, where
# a stop took the routing away until the apply put it back.
@test "vpn-director: restart rebuilds in place and stops nothing" {
    run_stubbed_cli restart
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_restart_process\ntproxy_apply\ntunnel_apply forced\ntproxy_prune'
}

# A server switch (the Web UI, /xray, the wizard) runs "restart xray". The TPROXY
# rules stay in place while the process restarts: its clients wait for it
# instead of leaving through the WAN.
@test "vpn-director: restart xray restarts the process and re-applies Xray without a stop" {
    run_stubbed_cli restart xray
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output $'tproxy_restart_process\ntproxy_apply\ntproxy_prune 192.168.50.0/24'
}

@test "vpn-director: restart tunnel rebuilds Tunnel Director in place" {
    run_stubbed_cli restart tunnel
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output 'tunnel_apply forced'
}

# ============================================================================
# A component command after a move made by hand (I2)
# ============================================================================

# run_cli <arguments...> runs the command the CLI parses from its arguments with
# the real modules, on the stateful mocks the test turned on; only the lock, the
# boot wait and the download of the country sets are stubbed.
run_cli() {
    export VPD_STOPPED_FILE="${VPD_STOPPED_FILE:-$BATS_TEST_TMPDIR/stopped}"
    export XRAY_INIT_DIR="$BATS_TEST_TMPDIR/init.d"
    mkdir -p "$XRAY_INIT_DIR"
    run bash -c '
        script=$1
        shift
        source "$script" --source-only "$@"
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() { :; }
        _ensure_ipsets() { :; }
        ipset_update_all() { IPSET_NOT_UPDATED=(); IPSET_MISSING=(); }
        ipset_facts_prune() { :; }
        ipset_verdict_write() { IPSET_REASONS=(); IPSET_REASONS_TOTAL=0; }
        "cmd_${COMMAND//-/_}"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$@"
}

# applied_then_moved_by_hand - 192.168.1.100 and 192.168.1.101 on Xray, applied
# in full; then, by hand in vpn-director.json, 192.168.1.100 moved to wgc1 and
# 192.168.1.101 deleted.
applied_then_moved_by_hand() {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    jq '.xray.clients = ["192.168.1.100", "192.168.1.101"]' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"
    run_cli apply
    assert_success
    ipset test XRAY_CLIENTS 192.168.1.100 2>/dev/null
    ipset test XRAY_CLIENTS 192.168.1.101 2>/dev/null
    jq '.xray.clients = [] | .tunnel_director.tunnels.wgc1.clients += ["192.168.1.100"]' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"
}

# apply xray runs no Tunnel Director, so nothing marks the moved client yet: its
# prune let it go to the WAN until the next full apply. It now keeps every live
# member the config puts on a tunnel and lets go only of the client that left
# Xray for direct. The full apply that marks the moved client lets it go.
@test "vpn-director: apply xray keeps a client moved to a tunnel proxied and lets a deleted one go" {
    applied_then_moved_by_hand

    run_cli apply xray
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success
    run ipset test XRAY_CLIENTS 192.168.1.101
    assert_failure

    run_cli apply
    assert_success
    run iptables -t mangle -S TUN_DIR
    assert_line '-A TUN_DIR -s 192.168.1.100 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_failure
}

# The server switch of the Web UI and /xray runs exactly this.
@test "vpn-director: restart xray keeps a client moved to a tunnel proxied and lets a deleted one go" {
    applied_then_moved_by_hand

    run_cli restart xray
    assert_success
    assert_output --partial "Kept in XRAY_CLIENTS: 192.168.1.100 - they stay proxied"
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_success
    run ipset test XRAY_CLIENTS 192.168.1.101
    assert_failure
}

# main is no tunnel: a client of it that Tunnel Director does not mark still goes
# direct, which is what main means. One moved by hand from Xray to main left Xray
# for direct, and apply xray lets it go at once rather than keep it proxied until
# a full apply.
@test "vpn-director: apply xray lets go of a client moved from Xray to main" {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    jq '.xray.clients = ["192.168.1.100", "192.168.1.101"]' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"
    run_cli apply
    assert_success
    ipset test XRAY_CLIENTS 192.168.1.100 2>/dev/null
    jq '.xray.clients = ["192.168.1.101"] | .tunnel_director.tunnels.main = {"clients": ["192.168.1.100"]}' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"

    run_cli apply xray
    assert_success
    refute_output --partial "Kept in"
    run ipset test XRAY_CLIENTS 192.168.1.100
    assert_failure
    run ipset test XRAY_CLIENTS 192.168.1.101
    assert_success
}

# pref_base lowered by hand, then a server switch: apply xray alone would move the direct rule from
# 16894 to 15510, ahead of Tunnel Director's lookup rules still at 16384, and send what Xray lets
# through of a client on a tunnel too to main. It runs in full instead, with a WARN, and Tunnel
# Director's rules move with the direct rule: nothing is left at the former preferences.
@test "vpn-director: apply xray after the direct rule moved runs in full, with a WARN" {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    cp "$TEST_ROOT/fixtures/vpn-director.json" "$VPD_CONFIG_FILE"
    run_cli apply
    assert_success
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    jq '.advanced.tunnel_director.pref_base = 15000' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"

    run_cli apply xray
    assert_success
    assert_output --partial "WARN"
    assert_output --partial "pref_base, mark_mask or mark_shift moved the direct rule from preference 16894 to 15510 since the last apply; Tunnel Director's rules have to move with it, so this apply runs in full"
    assert_output --regexp 'up-to-date|[Rr]ebuilding'
    run ip rule show
    assert_line $'15000:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'15510:\tfrom all fwmark 0x200/0x200 lookup main'
    refute_line --regexp '^16[0-9]{3}:'
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 15510
}

# With the direct rule where the configuration puts it, apply xray stays Xray's alone: no WARN, and
# no tunnel_apply, which logs either way whether it rebuilds or finds its rules up to date.
@test "vpn-director: apply xray with the direct rule in place stays Xray's alone" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894

    run_cli apply xray
    assert_success
    refute_output --partial "moved the direct rule"
    refute_output --regexp 'up-to-date|[Rr]ebuilding'
}

# direct_mark changed by hand, then a server switch: apply xray alone would put the direct rule's
# new mark in place of the former one while TUN_DIR still sets the former bit on its exclusions,
# which would then meet the guards and go into the tunnel. It runs in full instead, with a WARN,
# and TUN_DIR is rebuilt with the new bit.
@test "vpn-director: apply xray after the direct mark changed runs in full, with a WARN" {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    cp "$TEST_ROOT/fixtures/vpn-director.json" "$VPD_CONFIG_FILE"
    run_cli apply
    assert_success
    jq '.advanced.tunnel_director.direct_mark = "0x400"' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"

    run_cli apply xray
    assert_success
    assert_output --partial "direct_mark or a mark mask changed the direct mark from 0x200 to 0x400 since the last apply; Tunnel Director's rules have to move with it, so this apply runs in full"
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x400/0x400 lookup main'
    run iptables -t mangle -S TUN_DIR
    assert_output --partial "MARK --set-xmark 0x400/0x400"
    refute_output --partial "MARK --set-xmark 0x200/0x200"
}

# The other way: apply tunnel alone would rebuild TUN_DIR with the new bit and move the direct rule
# to it, while XRAY_TPROXY still sets the former one on what it lets go direct, which Xray's guards
# would then refuse.
@test "vpn-director: apply tunnel after the direct mark changed runs in full, with a WARN" {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    cp "$TEST_ROOT/fixtures/vpn-director.json" "$VPD_CONFIG_FILE"
    run_cli apply
    assert_success
    jq '.advanced.tunnel_director.direct_mark = "0x400"' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"

    run_cli apply tunnel
    assert_success
    assert_output --partial "direct_mark or a mark mask changed the direct mark from 0x200 to 0x400 since the last apply; Xray's rules have to move with it, so this apply runs in full"
    run iptables -t mangle -S XRAY_TPROXY
    assert_output --partial "MARK --set-xmark 0x400/0x400"
    refute_output --partial "MARK --set-xmark 0x200/0x200"
}

# pref_base raised by hand, then apply tunnel: Tunnel Director's rules and the direct rule would move
# up, and Xray's guards left at the former preferences would come ahead of the direct rule and refuse
# what XRAY_TPROXY lets go direct. It runs in full instead: nothing is left at the former ones.
@test "vpn-director: apply tunnel after the direct rule moved runs in full, with a WARN" {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/vpn-director.json"
    cp "$TEST_ROOT/fixtures/vpn-director.json" "$VPD_CONFIG_FILE"
    run_cli apply
    assert_success
    jq '.advanced.tunnel_director.pref_base = 17000' \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$VPD_CONFIG_FILE"

    run_cli apply tunnel
    assert_success
    assert_output --partial "pref_base, mark_mask or mark_shift moved the direct rule from preference 16894 to 17510 since the last apply; Xray's rules have to move with it, so this apply runs in full"
    run ip rule show
    assert_line $'17510:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line --regexp '^1751[34]:	from 192\.168\.1\.100 iif br0 prohibit$'
    refute_line --regexp '^16[0-9]{3}:'
}

# With the direct rule as the configuration gives it, apply tunnel stays Tunnel Director's alone: no
# WARN, and no tproxy_apply, which logs that it starts Xray's routing.
@test "vpn-director: apply tunnel with the direct rule in place stays Tunnel Director's alone" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success

    run_cli apply tunnel
    assert_success
    refute_output --partial "runs in full"
    refute_output --partial "Xray TPROXY routing"
}

# ============================================================================
# The snapshot of the rules, for the hooks to restore after a firewall rebuild
# ============================================================================

# Every apply that gets to its end leaves the snapshot of the rules it put in place: in full, of
# one component, the update and the restart. The fixture's: Xray's client from br0 at 1, TUN_DIR
# for wgc1 behind it.
@test "vpn-director: every apply writes the snapshot of the rules it leaves" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    run cat "$FWSNAP_DIR/mangle.rules"
    assert_success
    assert_line --index 0 '*mangle'
    assert_line --index 1 ':XRAY_TPROXY - [0:0]'
    assert_line --index 2 ':TUN_DIR - [0:0]'
    assert_line '-A XRAY_TPROXY -m set ! --match-set XRAY_CLIENTS src -j RETURN'
    assert_line '-A TUN_DIR -s 192.168.50.0/24 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x10000/0xff0000'
    assert_line '-I PREROUTING 1 -i br0 -j XRAY_TPROXY'
    assert_line '-I PREROUTING 2 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR'
    assert_equal "${lines[-1]}" COMMIT

    local args
    for args in "apply tunnel" "apply xray" update restart "restart tunnel" "restart xray"; do
        rm -f "$FWSNAP_DIR/mangle.rules"
        # shellcheck disable=SC2086
        run_cli $args
        assert_success
        [ -f "$FWSNAP_DIR/mangle.rules" ]
    done
}

# What an apply leaves and a stop takes, through the CLI with the real modules on the stateful
# mocks: the fixture's client of wgc1 and its Xray client. The apply puts in both chains, the
# direct rule, both owners' guards, their records and the snapshot. An older release knows none of
# them, so going back to one starts with this stop: afterwards nothing is at 16894-16898, neither
# chain exists, and no snapshot or record is left.
@test "vpn-director: stop takes away what an apply put in: chains, direct rule, guards, records, snapshot" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    iptables -t mangle -S XRAY_TPROXY >/dev/null
    iptables -t mangle -S TUN_DIR >/dev/null
    run ip rule show
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line --regexp '^16895:	from 192\.168\.50\.0/24 iif br0 '
    assert_line --regexp '^16897:	from 192\.168\.1\.100 iif br0 prohibit$'
    [ -f "$GUARD_STATE_DIR/direct" ]
    [ -f "$GUARD_STATE_DIR/tunnel" ]
    [ -f "$GUARD_STATE_DIR/xray" ]
    [ -f "$FWSNAP_DIR/mangle.rules" ]

    run_cli stop
    assert_success
    run ip rule show
    refute_line --regexp '^1689[4-8]:'
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    run iptables -t mangle -S TUN_DIR
    assert_failure
    [ -z "$(find "$FWSNAP_DIR" "$GUARD_STATE_DIR" -type f 2>/dev/null)" ]
}

# A stop of one component leaves the other running, and a firewall rebuild after it would leave
# that one's clients on their guards until the hook's apply without a snapshot: Xray's refused, a
# tunnel client's excluded countries through its tunnel. The stop removes the snapshot before its
# teardown, then writes one of what keeps running; the stopped chain is gone by then. The full stop
# leaves none.
@test "vpn-director: a component's stop leaves the snapshot of what keeps running" {
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    run_cli stop xray
    assert_success
    run cat "$FWSNAP_DIR/mangle.rules"
    assert_success
    assert_line ':TUN_DIR - [0:0]'
    assert_line '-I PREROUTING 1 -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR'
    refute_output --partial 'XRAY_TPROXY'

    run_cli apply
    assert_success
    run_cli stop tunnel
    assert_success
    run cat "$FWSNAP_DIR/mangle.rules"
    assert_success
    assert_line ':XRAY_TPROXY - [0:0]'
    assert_line '-I PREROUTING 1 -i br0 -j XRAY_TPROXY'
    refute_output --partial 'TUN_DIR'

    run_cli apply
    assert_success
    run_cli stop
    assert_success
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]
    [ ! -e "$FWSNAP_DIR/nat.rules" ]
}

# Only path declarations are rehomed; init control flow remains production code.
watchd_init_sandbox() {
    export WATCHD_TEST_BIN="$BATS_TEST_TMPDIR/watchd-bin"
    export WATCHD_TEST_PATH="$BATS_TEST_TMPDIR/vpn-director-watchd"
    export WATCHD_TEST_CONFIG="$BATS_TEST_TMPDIR/vpn-director.json"
    export WATCHD_INIT_SURVIVES=0 WATCHD_INIT_FORCE_SURVIVES=0 WATCHD_INIT_EXITS_AFTER=
    mkdir -p "$WATCHD_TEST_BIN"
    printf '{}\n' > "$WATCHD_TEST_CONFIG"
    chmod 600 "$WATCHD_TEST_CONFIG"
    cat > "$WATCHD_TEST_PATH" <<'EOF'
#!/bin/sh
[ "$#" = 2 ] && [ "$1" = --config ] && [ "$2" = "$WATCHD_TEST_CONFIG" ] || exit 99
printf 'first-owner-4242\n' > "$BATS_TEST_TMPDIR/watchd.running"
EOF
    chmod 700 "$WATCHD_TEST_PATH"
    cat > "$WATCHD_TEST_BIN/pidof" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = vpn-director-watchd ] || exit 99
[ -f "$BATS_TEST_TMPDIR/watchd.running" ] || exit 1
printf '4242\n'
EOF
    cat > "$WATCHD_TEST_BIN/killall" <<'EOF'
#!/bin/sh
printf 'killall %s\n' "$*" >> "$BATS_TEST_TMPDIR/watchd-init.events"
case "$*" in
    vpn-director-watchd) survives="$WATCHD_INIT_SURVIVES" ;;
    '-9 vpn-director-watchd') survives="$WATCHD_INIT_FORCE_SURVIVES" ;;
    *) exit 99 ;;
esac
[ "$survives" = 1 ] || /bin/rm -f "$BATS_TEST_TMPDIR/watchd.running"
EOF
    cat > "$WATCHD_TEST_BIN/nohup" <<'EOF'
#!/bin/sh
[ "$#" = 3 ] && [ "$1" = "$WATCHD_TEST_PATH" ] && [ "$2" = --config ] && [ "$3" = "$WATCHD_TEST_CONFIG" ] || exit 99
printf 'nohup %s\n' "$*" >> "$BATS_TEST_TMPDIR/watchd-init.events"
exec "$@"
EOF
    cat > "$WATCHD_TEST_BIN/sleep" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] || exit 99
printf 'sleep %s\n' "$1" >> "$BATS_TEST_TMPDIR/watchd-init.events"
case "$1" in
    1)
        # A watchd that ignored SIGTERM exits by itself after this many seconds.
        if [ -n "$WATCHD_INIT_EXITS_AFTER" ] &&
            [ "$(grep -c '^sleep 1$' "$BATS_TEST_TMPDIR/watchd-init.events")" -ge "$WATCHD_INIT_EXITS_AFTER" ]; then
            /bin/rm -f "$BATS_TEST_TMPDIR/watchd.running"
        fi
        exit 0
        ;;
    2)
        count=0
        while [ ! -f "$BATS_TEST_TMPDIR/watchd.running" ] && [ "$count" -lt 100 ]; do
            /bin/sleep 0.01
            count=$((count + 1))
        done
        [ -f "$BATS_TEST_TMPDIR/watchd.running" ]
        ;;
    *) exit 99 ;;
esac
EOF
    cat > "$WATCHD_TEST_BIN/logger" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$BATS_TEST_TMPDIR/watchd-init.syslog"
EOF
    chmod +x "$WATCHD_TEST_BIN/"{pidof,killall,nohup,sleep,logger}
    sed -e "s#^PATH=.*#PATH=$WATCHD_TEST_BIN:/usr/bin:/bin#" \
        -e "s#^WATCHD_PATH=.*#WATCHD_PATH=\"$WATCHD_TEST_PATH\"#" \
        -e "s#^WATCHD_CONFIG=.*#WATCHD_CONFIG=\"$WATCHD_TEST_CONFIG\"#" \
        "$PROJECT_ROOT/opt/etc/init.d/S98vpn-director-watchd" > "$BATS_TEST_TMPDIR/watchd-init.sh"
    local file
    for file in xray.running xray.ready stopped failover_ready; do
        printf 'preserve %s\n' "$file" > "$BATS_TEST_TMPDIR/$file"
        chmod 600 "$BATS_TEST_TMPDIR/$file"
    done
    WATCHD_PROTECTED_IDENTITY="$(stat -c '%d:%i:%s:%a:%Y' "$WATCHD_TEST_CONFIG" \
        "$BATS_TEST_TMPDIR/"{xray.running,xray.ready,stopped,failover_ready})"
}

assert_watchd_init_preserves_routing() {
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$WATCHD_TEST_CONFIG" \
        "$BATS_TEST_TMPDIR/"{xray.running,xray.ready,stopped,failover_ready})" "$WATCHD_PROTECTED_IDENTITY"
    local file
    for file in xray.running xray.ready stopped failover_ready; do
        assert_equal "$(cat "$BATS_TEST_TMPDIR/$file")" "preserve $file"
    done
    assert_equal "$(cat "$WATCHD_TEST_CONFIG")" '{}'
}

@test "watchd init: shutdown keeps main Xray and routing markers" {
    watchd_init_sandbox
    printf 'first-owner-4242\n' > "$BATS_TEST_TMPDIR/watchd.running"

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" stop

    assert_success
    assert_output --partial "stopped"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd-init.events")" "killall vpn-director-watchd"
    assert_watchd_init_preserves_routing

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" check
    assert_failure
    assert_output --partial "not running"
}

@test "watchd init: second start preserves the first instance without spawning another" {
    watchd_init_sandbox

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" start
    assert_success
    assert_output --partial "started"
    local first_identity first_events
    first_identity="$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/watchd.running")"
    first_events="$(cat "$BATS_TEST_TMPDIR/watchd-init.events")"
    [[ $first_events == *"nohup $WATCHD_TEST_PATH --config $WATCHD_TEST_CONFIG"* ]]

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" start

    assert_success
    assert_output --partial "already running"
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/watchd.running")" "$first_identity"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.running")" "first-owner-4242"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd-init.events")" "$first_events"
    assert_watchd_init_preserves_routing
    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" check
    assert_success
    assert_output --partial "is running"
}

@test "watchd init: force cleanup is bounded and targets only watchd" {
    watchd_init_sandbox
    export WATCHD_INIT_SURVIVES=1
    printf 'first-owner-4242\n' > "$BATS_TEST_TMPDIR/watchd.running"

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" stop

    assert_success
    assert_output --partial "may be finishing"
    assert_output --partial "Force killing"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
    assert_equal "$(grep -c '^sleep 1$' "$BATS_TEST_TMPDIR/watchd-init.events")" 321
    assert_equal "$(grep '^killall ' "$BATS_TEST_TMPDIR/watchd-init.events")" \
        $'killall vpn-director-watchd\nkillall -9 vpn-director-watchd'
    assert_watchd_init_preserves_routing
}

# watchd waits for an automatic apply or Xray restart already running (up to
# ApplyTimeout) before it exits; a SIGKILL after 10 s would orphan that command.
@test "watchd init: stop waits out an automatic apply before force killing" {
    watchd_init_sandbox
    export WATCHD_INIT_SURVIVES=1 WATCHD_INIT_EXITS_AFTER=45
    printf 'first-owner-4242\n' > "$BATS_TEST_TMPDIR/watchd.running"

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" stop

    assert_success
    assert_output --partial "may be finishing"
    assert_output --partial "server monitor stopped"
    refute_output --partial "Force killing"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
    assert_equal "$(grep -c '^sleep 1$' "$BATS_TEST_TMPDIR/watchd-init.events")" 45
    assert_equal "$(grep '^killall ' "$BATS_TEST_TMPDIR/watchd-init.events")" 'killall vpn-director-watchd'
    assert_watchd_init_preserves_routing
}

@test "watchd init: surviving force cleanup refuses restart and preserves the owner" {
    watchd_init_sandbox
    export WATCHD_INIT_SURVIVES=1 WATCHD_INIT_FORCE_SURVIVES=1
    printf 'first-owner-4242\n' > "$BATS_TEST_TMPDIR/watchd.running"
    local first_identity
    first_identity="$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/watchd.running")"

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" restart

    assert_failure
    assert_output --partial "Failed to stop"
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/watchd.running")" "$first_identity"
    assert_equal "$(grep -c '^sleep 1$' "$BATS_TEST_TMPDIR/watchd-init.events")" 321
    run cat "$BATS_TEST_TMPDIR/watchd-init.events"
    refute_output --partial "nohup"
    assert_watchd_init_preserves_routing
}

# A missing installed binary is not proof that the existing owner has stopped.
assert_watchd_init_partial_start_context() {
    assert_output --partial "automatic failover"
    assert_output --regexp '[Cc]annot start|[Uu]nable to start'
    assert_output --regexp '[Rr]untime state is unconfirmed|[Ww]atchd is (already |still )?running'
    assert_output --regexp '[Rr]einstall|[Rr]epair|[Rr]estore'
    refute_output --regexp '[Mm]onitoring and automatic failover are unavailable'
}

watchd_init_live_partial_case() {
    local state="$1" owner_identity routing_identity binary_identity="" binary_contents=""
    watchd_init_sandbox
    printf 'first-owner-4242\n' > "$BATS_TEST_TMPDIR/watchd.running"
    printf 'wgc1 192.168.1.8\n' > "$BATS_TEST_TMPDIR/routes.state"
    chmod 600 "$BATS_TEST_TMPDIR/routes.state"
    routing_identity="$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/routes.state")"
    case "$state" in
        missing) rm "$WATCHD_TEST_PATH" ;;
        non-executable)
            chmod 600 "$WATCHD_TEST_PATH"
            binary_identity="$(stat -c '%d:%i:%s:%a:%Y' "$WATCHD_TEST_PATH")"
            binary_contents="$(cat "$WATCHD_TEST_PATH")"
            ;;
        *) return 99 ;;
    esac
    owner_identity="$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/watchd.running")"
    local command
    for command in pkill ip iptables ip6tables ipset; do
        cat > "$WATCHD_TEST_BIN/$command" <<'EOF'
#!/bin/sh
printf 'unexpected %s %s\n' "$0" "$*" >> "$BATS_TEST_TMPDIR/watchd-init.events"
exit 99
EOF
        chmod +x "$WATCHD_TEST_BIN/$command"
    done

    run /bin/sh "$BATS_TEST_TMPDIR/watchd-init.sh" start

    assert_success
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/watchd.running")" "$owner_identity"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.running")" "first-owner-4242"
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$BATS_TEST_TMPDIR/routes.state")" "$routing_identity"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/routes.state")" "wgc1 192.168.1.8"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd-init.events" ]]
    assert_watchd_init_preserves_routing
    case "$state" in
        missing) [[ ! -e "$WATCHD_TEST_PATH" ]] ;;
        non-executable)
            assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$WATCHD_TEST_PATH")" "$binary_identity"
            assert_equal "$(cat "$WATCHD_TEST_PATH")" "$binary_contents"
            [[ ! -x "$WATCHD_TEST_PATH" ]]
            ;;
    esac
    assert_watchd_init_partial_start_context
    assert_output --partial "$WATCHD_TEST_PATH"
    assert_output --partial "$BATS_TEST_TMPDIR/watchd-init.sh start"
    refute_output --partial "server monitor started"

    run cat "$BATS_TEST_TMPDIR/watchd-init.syslog"

    assert_success
    assert_watchd_init_partial_start_context
    assert_output --partial "$WATCHD_TEST_PATH"
}

@test "watchd init: missing binary preserves a synthetic live owner and reports start-only failure" {
    watchd_init_live_partial_case missing
}

@test "watchd init: non-executable binary preserves a synthetic live owner and reports start-only failure" {
    watchd_init_live_partial_case non-executable
}

@test "watchd init: partial installation names start failure runtime uncertainty and recovery" {
    watchd_init_sandbox
    chmod -x "$WATCHD_TEST_PATH"
    local state
    for state in non-executable missing; do
        if [[ $state == missing ]]; then
            rm "$WATCHD_TEST_PATH"
        fi
        : > "$BATS_TEST_TMPDIR/watchd-init.syslog"

        run bash -c '
            /bin/sh "$1" start
            code=$?
            [[ ! -e "$BATS_TEST_TMPDIR/watchd-init.syslog" ]] || cat "$BATS_TEST_TMPDIR/watchd-init.syslog"
            exit "$code"
        ' bash "$BATS_TEST_TMPDIR/watchd-init.sh"

        assert_success
        assert_output --partial "$WATCHD_TEST_PATH"
        assert_watchd_init_partial_start_context
        assert_output --partial "$BATS_TEST_TMPDIR/watchd-init.sh start"
        [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
        [[ ! -e "$BATS_TEST_TMPDIR/watchd-init.events" ]]
        assert_watchd_init_preserves_routing
    done
}

# ============================================================================
# The firmware's shared hooks (Asuswrt-Merlin)
# ============================================================================

@test "vpn-director: hooks puts the line into each Merlin hook and says so" {
    run "$SCRIPTS_DIR/vpn-director.sh" hooks
    assert_success
    assert_output --partial "$VPD_JFFS_SCRIPTS_DIR/firewall-start: created"
    local h
    for h in firewall-start wan-event nat-start openvpn-event wgclient-start; do
        grep -qF ' # vpn-director' "$VPD_JFFS_SCRIPTS_DIR/$h"
        [ -x "$VPD_JFFS_SCRIPTS_DIR/$h" ]
    done
}

@test "vpn-director: hooks exits 1 when a hook is left without the line" {
    mkdir -p "$VPD_JFFS_SCRIPTS_DIR"
    echo 'echo hi' > "$VPD_JFFS_SCRIPTS_DIR/wan-event"
    run "$SCRIPTS_DIR/vpn-director.sh" hooks
    assert_failure
    assert_output --partial "$VPD_JFFS_SCRIPTS_DIR/wan-event: left alone"
}

@test "vpn-director: the full status lists the firmware hooks" {
    run "$SCRIPTS_DIR/vpn-director.sh" hooks
    assert_success
    run "$SCRIPTS_DIR/vpn-director.sh" status
    assert_success
    assert_line "=== Firmware Hooks ==="
    assert_line "$VPD_JFFS_SCRIPTS_DIR/nat-start: vpn-director line in place"
}

# An apply runs on every firewall start and every event: the shared hooks are
# install's and update's to write, and a line the owner took out stays out.
@test "vpn-director: apply leaves the firmware hooks alone" {
    run "$SCRIPTS_DIR/vpn-director.sh" apply --dry-run
    assert_success
    use_stateful_iptables
    use_stateful_ipset
    run_cli apply
    assert_success
    [ ! -e "$VPD_JFFS_SCRIPTS_DIR" ]
}

@test "vpn-director: on KeeneticOS hooks has nothing to put in and the status no hooks section" {
    VPD_PLATFORM=keenetic PATH="$TEST_ROOT/mocks/keenetic:$PATH" \
        run "$SCRIPTS_DIR/vpn-director.sh" hooks
    assert_success
    refute_output
    [ ! -e "$VPD_JFFS_SCRIPTS_DIR" ]
    VPD_PLATFORM=keenetic PATH="$TEST_ROOT/mocks/keenetic:$PATH" \
        run "$SCRIPTS_DIR/vpn-director.sh" status
    assert_success
    assert_output --partial "Xray TPROXY Status"
    refute_output --partial "Firmware Hooks"
}

# ============================================================================
# The fuse in the CLI: full applies commit its anchor, an apply of one component
# runs in full after the firmware's flush, a stop clears it first
# ============================================================================

# run_cli_noting <args...> - run_cli, the modules' work noted in $BATS_TEST_TMPDIR/calls instead
# of done: tproxy_apply, tunnel_apply, the prune, the fuse's commit (rc COMMIT_RC, 0 without it)
# and check (one rc of CHECK_RCS per call, 0 once they run out), sleep, the stops and the fuse's
# clear. The fuse's other functions are the real ones.
run_cli_noting() {
    export VPD_STOPPED_FILE="${VPD_STOPPED_FILE:-$BATS_TEST_TMPDIR/stopped}"
    export CALLS="$BATS_TEST_TMPDIR/calls"
    run bash -c '
        script=$1
        shift
        source "$script" --source-only "$@"
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() { :; }
        _ensure_ipsets() { :; }
        ipset_update_all() { IPSET_NOT_UPDATED=(); IPSET_MISSING=(); }
        ipset_facts_prune() { :; }
        ipset_verdict_write() { IPSET_REASONS=(); IPSET_REASONS_TOTAL=0; }
        note() { echo "$*" >> "$CALLS"; }
        tproxy_apply() { note tproxy_apply; }
        tunnel_apply() { note tunnel_apply; }
        _prune_keeping() { note prune; }
        fwsnap_save() { :; }
        fwsnap_remove() { note fwsnap_remove; }
        _routes_cron_sync() { :; }
        guard_fuse_commit() { note commit; return "${COMMIT_RC:-0}"; }
        read -ra CHECKS <<< "${CHECK_RCS:-}"
        guard_fuse_check() {
            local rc=${CHECKS[0]:-0}
            note check
            CHECKS=("${CHECKS[@]:1}")
            return "$rc"
        }
        sleep() { note "sleep $*"; }
        tproxy_stop() { note tproxy_stop; }
        tunnel_stop() { note tunnel_stop; }
        guard_fuse_clear() { note "fuse_clear $*"; }
        "cmd_$COMMAND"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$@"
}

@test "vpn-director: apply tunnel runs in full when pairs are listed and the anchor is gone" {
    ip rule add pref 0 from 192.168.50.0/24 iif br0 goto 1
    ip rule add pref 0 from 192.168.50.0/24 iif br0 prohibit
    run_cli_noting apply tunnel
    assert_success
    assert_output --partial "The firmware flushed the ip rules (the fuse's anchor at pref 1 is gone); this apply runs in full"
    run cat "$CALLS"
    assert_output $'tproxy_apply\ntunnel_apply\nprune\ncommit'
}

@test "vpn-director: apply tunnel with neither pairs nor anchor applies the tunnel alone and writes no pair" {
    run_cli_noting apply tunnel
    assert_success
    refute_output --partial "this apply runs in full"
    run cat "$CALLS"
    assert_output 'tunnel_apply'
    run ip rule show
    refute_line --regexp '^0:.*(goto|prohibit)'
    refute_line --partial 'nop'
}

@test "vpn-director: apply tunnel runs in full when the pairs on record went with the anchor" {
    mkdir -p "$GUARD_STATE_DIR/fuse"
    printf '0: from 192.168.50.0/24 iif br0 goto 1\n0: from 192.168.50.0/24 iif br0 prohibit\n' > "$GUARD_STATE_DIR/fuse/pairs"
    run_cli_noting apply tunnel
    assert_success
    assert_output --partial "this apply runs in full"
    run cat "$CALLS"
    assert_output $'tproxy_apply\ntunnel_apply\nprune\ncommit'
}

# The spec's choice for a commit that does not go through: the pairs refuse the protected clients,
# as the ERROR says - an anchor an earlier commit left would let them through rules with holes.
@test "vpn-director: a commit that never goes through takes the anchor out, the pairs left refusing" {
    ip rule add pref 0 from 192.168.1.100 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.100 iif br0 prohibit
    ip rule add pref 1 nop
    COMMIT_RC=2 run_cli_noting apply
    assert_success
    assert_output --partial "The fuse's anchor did not go in after 3 attempts"
    run ip rule show
    refute_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 prohibit'
}

@test "vpn-director: a full apply commits once" {
    run_cli_noting apply
    assert_success
    run cat "$CALLS"
    assert_output $'tproxy_apply\ntunnel_apply\nprune\ncommit'
}

@test "vpn-director: a full apply repeats the routing while the commit finds the layout incomplete, three times at most" {
    mkdir -p /tmp/tunnel_director
    : > /tmp/tunnel_director/failover_ready
    : > "$XRAY_TPROXY_READY"
    COMMIT_RC=2 run_cli_noting apply
    assert_success
    assert_output --partial "The ip rules changed under the apply; applying the routing again (attempt 2 of 3)"
    assert_output --partial "The fuse's anchor did not go in after 3 attempts; protected clients are refused until an apply puts it in"
    assert_equal "$(grep -c '^tunnel_apply$' "$CALLS")" 3
    assert_equal "$(grep -c '^commit$' "$CALLS")" 3
    [ ! -e /tmp/tunnel_director/failover_ready ]
    [ ! -e "$XRAY_TPROXY_READY" ]
}

@test "vpn-director: VPD_FUSE_RECHECK re-checks after the commit and applies again when the anchor went" {
    VPD_FUSE_RECHECK=3 CHECK_RCS=1 run_cli_noting apply
    assert_success
    run cat "$CALLS"
    assert_output $'tproxy_apply\ntunnel_apply\nprune\ncommit\nsleep 3\ncheck\ntproxy_apply\ntunnel_apply\nprune\ncommit'
}

@test "vpn-director: update commits the fuse after its apply" {
    run_cli_noting update
    run cat "$CALLS"
    assert_output $'tproxy_apply\ntunnel_apply\nprune\ncommit'
}

@test "vpn-director: stop clears the fuse before tearing the modules down" {
    run_cli_noting stop
    assert_success
    run cat "$CALLS"
    assert_output $'fwsnap_remove\nfuse_clear \ntproxy_stop\ntunnel_stop'
}

# ============================================================================
# ensure-routes: the fuse and the firmware tunnels' routes, every minute
# ============================================================================

@test "vpn-director: ensure-routes applies when the fuse is blown" {
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    run_ensure_routes
    assert_success
    assert_output --partial "The fuse's anchor is gone (a firmware flush?); applying"
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output "cmd_apply COMPONENT=all UNLESS_STOPPED=1"
}

@test "vpn-director: ensure-routes pulls the anchor over a recorded rule gone, then applies" {
    mkdir -p "$GUARD_STATE_DIR/fuse"
    printf '0: from 192.168.1.3 iif br0 goto 1\n0: from 192.168.1.3 iif br0 prohibit\n' > "$GUARD_STATE_DIR/fuse/pairs"
    # The goto went - what the firmware's "ip rule del iif br0" does - and the anchor is still in.
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule add pref 1 nop
    run_ensure_routes
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output "cmd_apply COMPONENT=all UNLESS_STOPPED=1"
    run ip rule show
    refute_line $'1:\tfrom all nop'
}

# The firmware's "ip rule del iif br0" twice took the goto and the prohibit of the only pair, and
# the anchor went with the minute check: no pair is listed to escalate on, yet the fuse is gone.
@test "vpn-director: ensure-routes applies in full when the pairs on record went with the anchor" {
    mkdir -p "$GUARD_STATE_DIR/fuse"
    printf '0: from 192.168.1.3 iif br0 goto 1\n0: from 192.168.1.3 iif br0 prohibit\n' > "$GUARD_STATE_DIR/fuse/pairs"
    run_ensure_routes
    assert_success
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output "cmd_apply COMPONENT=all UNLESS_STOPPED=1"
}

# A command that holds the lock may be moving the very rules the fuse's records name - a stop, an
# apply between its guard sync and its commit: the minute check looks without the lock, but pulls
# the anchor only under it, after a second look.
@test "vpn-director: ensure-routes pulls no anchor while another command holds the lock" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    mkdir -p "$GUARD_STATE_DIR/fuse"
    printf '0: from 192.168.1.3 iif br0 goto 1\n0: from 192.168.1.3 iif br0 prohibit\n' > "$GUARD_STATE_DIR/fuse/pairs"
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule add pref 1 nop
    exec 201>"/var/lock/vpn-director.lock"
    flock -n 201
    run "$SCRIPTS_DIR/vpn-director.sh" ensure-routes
    flock -u 201
    assert_success
    assert_output --partial "Another instance is already running"
    run ip rule show
    assert_line $'1:\tfrom all nop'
}

@test "vpn-director: ensure-routes on a tree without lib/guard.sh names it and fails" {
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    local tree="$BATS_TEST_TMPDIR/vpn-director"
    cp -R "$SCRIPTS_DIR" "$tree"
    rm "$tree/lib/guard.sh"
    run "$tree/vpn-director.sh" ensure-routes
    assert_failure
    assert_output --partial "Guard library not found: $tree/lib/guard.sh - re-run install.sh to reinstall it"
    refute_output --partial "No such file or directory"
}

@test "vpn-director: ensure-routes applies Tunnel Director when a firmware tunnel is UP without its default" {
    export TUN_DIR_ROUTES="$BATS_TEST_TMPDIR/routes"
    printf 'tun12 2001\n' > "$TUN_DIR_ROUTES"
    ip_links "tun12 <POINTOPOINT,NOARP,UP,LOWER_UP> 1500"
    run_ensure_routes
    assert_success
    assert_output --partial "Tunnel interface back without its route: tun12; applying Tunnel Director"
    run cat "$BATS_TEST_TMPDIR/calls"
    assert_output "cmd_apply COMPONENT=tunnel UNLESS_STOPPED=1"
}

@test "vpn-director: ensure-routes reads no config and runs no jq on a quiet minute" {
    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/none.json"
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    printf '#!/bin/bash\necho "jq $*" >> "%s/jq.log"\nexit 1\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/bin/jq"
    chmod +x "$BATS_TEST_TMPDIR/bin/jq"
    PATH="$BATS_TEST_TMPDIR/bin:$PATH" run_ensure_routes
    assert_success
    refute_output
    [ ! -e "$BATS_TEST_TMPDIR/calls" ]
    [ ! -e "$BATS_TEST_TMPDIR/jq.log" ]
}

# A first commit that failed three times leaves its pairs in and the anchor out, and writes no record:
# the protected clients are refused, and only an apply - the minute check's - lets them through again.
@test "vpn-director: the route check is wanted while pairs are listed without their anchor, nothing on record" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export TUN_DIR_ROUTES="$BATS_TEST_TMPDIR/routes"
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    run bash -c 'source "$1" --source-only; _load_modules; _routes_cron_wanted' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
}

@test "vpn-director: the route check is scheduled for protected clients without interface tunnels" {
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    # The fuse a full apply committed for an Xray client: the modules are stubbed, and the settle
    # reads the client from the record of Xray's guards.
    mkdir -p "$GUARD_STATE_DIR/fuse"
    printf '16897: from 192.168.1.3 iif br0 prohibit\n' > "$GUARD_STATE_DIR/fuse/xray.guards"
    printf '0: from 192.168.1.3 iif br0 goto 1\n0: from 192.168.1.3 iif br0 prohibit\n' > "$GUARD_STATE_DIR/fuse/pairs"
    ip rule add pref 0 from 192.168.1.3 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.3 iif br0 prohibit
    ip rule add pref 1 nop
    : > /tmp/bats_cru_calls.log
    run_stubbed_cli apply xray
    assert_success
    refute_output --partial "runs in full"
    grep -qF "cru a vpn_director_routes" /tmp/bats_cru_calls.log
    [ -e "$IFTUNNEL_CRON_MARKER" ]
}

# ============================================================================
# VPN-Only Services CLI integration (apply, restart, stop, update, status,
# cron remove, ensure-routes, missing library guard)
# ============================================================================

# run_cli_nolock <args...> - runs the real vpn-director.sh command path (including
# real module loading and real _ipset_boot_wait) with ONLY acquire_lock stubbed
# so tests run cleanly without /var/lock access.
run_cli_nolock() {
    export VPD_STOPPED_FILE="${VPD_STOPPED_FILE:-$BATS_TEST_TMPDIR/stopped}"
    export XRAY_INIT_DIR="$BATS_TEST_TMPDIR/init.d"
    mkdir -p "$XRAY_INIT_DIR"
    run bash -c '
        script=$1
        shift
        source "$script" --source-only "$@"
        _load_common
        acquire_lock() { :; }
        "cmd_${COMMAND//-/_}"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$@"
}

# vpnonly_cfg - write a test config with anthropic enabled (optional extra jq filter).
vpnonly_cfg() {
    local extra="${1:-.}"
    local cfg="$BATS_TEST_TMPDIR/vpn-director.json"
    jq ".vpn_only = {\"services\": [\"anthropic\"]} | ($extra)" \
        "$TEST_ROOT/fixtures/vpn-director.json" > "$cfg"
    export VPD_CONFIG_FILE="$cfg"
}

@test "vpn-director: a router tree without lib/vpnonly.sh names it and fails" {
    local tree="$BATS_TEST_TMPDIR/vpn-director"
    cp -R "$SCRIPTS_DIR" "$tree"
    rm "$tree/lib/vpnonly.sh"
    run "$tree/vpn-director.sh" status
    assert_failure
    assert_output --partial "ERROR"
    assert_output --partial "VPN-only library not found: $tree/lib/vpnonly.sh - re-run install.sh to reinstall it"
    refute_output --partial "No such file or directory"
}

@test "vpn-director: apply vpn-only installs both layers, filter.rules, and cron; skips boot wait, stopped marker, and fuse escalation" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg '.advanced.boot = {"min_time": 120, "wait_delay": 60}'
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    export VPD_PROC_UPTIME="$BATS_TEST_TMPDIR/uptime"
    export VPD_BOOT_WAIT_MARKER="$BATS_TEST_TMPDIR/boot_wait_done"
    printf '10.00 10.00\n' > "$VPD_PROC_UPTIME"
    printf '1\n' > "$VPD_STOPPED_FILE"
    : > /tmp/bats_cru_calls.log

    # Blown fuse (pref 0 pair without pref 1 anchor): must NOT escalate apply vpn-only to all.
    ip rule add pref 0 from 192.168.1.100 iif br0 goto 1
    ip rule add pref 0 from 192.168.1.100 iif br0 prohibit

    # Fail loudly if _ipset_boot_wait invokes sleep.
    mkdir -p "$BATS_TEST_TMPDIR/nosleep"
    printf '#!/bin/sh\necho "UNEXPECTED SLEEP $*" >&2\nexit 99\n' > "$BATS_TEST_TMPDIR/nosleep/sleep"
    chmod +x "$BATS_TEST_TMPDIR/nosleep/sleep"

    PATH="$BATS_TEST_TMPDIR/nosleep:$PATH" run_cli_nolock --unless-stopped apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED SLEEP"
    refute_output --partial "this apply runs in full"
    refute_output --partial "skipping"

    # Layer 1: ipset + filter chain + pos-1 FORWARD/OUTPUT jumps.
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY 160.79.104.0/21
    assert_success
    run ipset test VPD_VPN_ONLY 216.73.216.0/22
    assert_success
    run iptables -t filter -S FORWARD
    assert_output $'-P FORWARD ACCEPT\n-A FORWARD -j VPD_VPN_ONLY'
    run iptables -t filter -S OUTPUT
    assert_output $'-P OUTPUT ACCEPT\n-A OUTPUT -j VPD_VPN_ONLY'

    # Layer 2: 3 prohibit proto 199 routes in main.
    run ip -4 route show table main proto 199
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 160.79.104.0/21"
    assert_line "prohibit 216.73.216.0/22"

    # Snapshot, state, cron, stopped marker preserved, no escalation to mangle.
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]
    [ -s "$VPN_ONLY_STATE_FILE" ]
    [ -f "$VPD_STOPPED_FILE" ]
    [ -e "$IFTUNNEL_CRON_MARKER" ]
    grep -qF "cru a vpn_director_routes" /tmp/bats_cru_calls.log
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure

    # restart vpn-only with --unless-stopped also skips boot wait and preserves stopped marker.
    PATH="$BATS_TEST_TMPDIR/nosleep:$PATH" run_cli_nolock --unless-stopped restart vpn-only
    assert_success
    refute_output --partial "UNEXPECTED SLEEP"
    [ -f "$VPD_STOPPED_FILE" ]
    [ -f "$FWSNAP_DIR/filter.rules" ]
}

@test "vpn-director: full stop preserves VPN-only enforcement, filter.rules, and state file with INFO log" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"

    run_cli apply
    assert_success
    [ -f "$FWSNAP_DIR/mangle.rules" ]
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ -s "$VPN_ONLY_STATE_FILE" ]

    run_cli stop
    assert_success
    assert_output --partial "VPN-only direct block remains active"

    # Xray and Tunnel Director stopped and mangle snapshot removed.
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    run iptables -t mangle -S TUN_DIR
    assert_failure

    # VPN-only Layer 1, Layer 2, filter.rules, and state file completely preserved.
    run iptables -t filter -S FORWARD
    assert_line "-A FORWARD -j VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    assert_line "-A OUTPUT -j VPD_VPN_ONLY"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run ip -4 route show table main proto 199
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 160.79.104.0/21"
    assert_line "prohibit 216.73.216.0/22"
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ -s "$VPN_ONLY_STATE_FILE" ]
}

@test "vpn-director: stop vpn-only tears down everything even with missing or corrupt config" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export TUN_DIR_ROUTES="$BATS_TEST_TMPDIR/routes"

    # Case 1: missing config file.
    run_cli_nolock apply vpn-only
    assert_success
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ -s "$VPN_ONLY_STATE_FILE" ]
    [ -e "$IFTUNNEL_CRON_MARKER" ]

    export VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/does-not-exist.json"
    : > /tmp/bats_cru_calls.log
    run_cli_nolock stop vpn-only
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run iptables -t filter -S FORWARD
    refute_line --partial "VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    refute_line --partial "VPD_VPN_ONLY"
    run ip -4 route show table main proto 199
    refute_output
    run ipset list -n VPD_VPN_ONLY
    assert_failure
    [ ! -e "$FWSNAP_DIR/filter.rules" ]
    [ ! -e "$VPN_ONLY_STATE_FILE" ]
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]
    grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log

    # Case 2: corrupt JSON config file.
    vpnonly_cfg
    run_cli_nolock apply vpn-only
    assert_success
    printf '{corrupt json\n' > "$VPD_CONFIG_FILE"
    run_cli_nolock stop vpn-only
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run ip -4 route show table main proto 199
    refute_output
    [ ! -e "$FWSNAP_DIR/filter.rules" ]
    [ ! -e "$VPN_ONLY_STATE_FILE" ]
}

@test "vpn-director: cron remove keeps vpn_director_routes while VPN_ONLY_STATE_FILE exists and drops it after stop vpn-only" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export TUN_DIR_ROUTES="$BATS_TEST_TMPDIR/routes"

    run_cli_nolock apply vpn-only
    assert_success
    [ -s "$VPN_ONLY_STATE_FILE" ]
    [ -e "$IFTUNNEL_CRON_MARKER" ]

    : > /tmp/bats_cru_calls.log
    run "$SCRIPTS_DIR/vpn-director.sh" cron remove
    assert_success
    grep -qF "cru d vpn_director_update" /tmp/bats_cru_calls.log
    grep -qF "cru d update_ipsets" /tmp/bats_cru_calls.log
    refute grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log
    [ -e "$IFTUNNEL_CRON_MARKER" ]

    : > /tmp/bats_cru_calls.log
    run_cli_nolock stop vpn-only
    assert_success
    grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]

    : > /tmp/bats_cru_calls.log
    run "$SCRIPTS_DIR/vpn-director.sh" cron remove
    assert_success
    grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log
}

@test "vpn-director: ensure-routes with VPD_STOPPED_FILE set repairs displaced FORWARD #1 and missing proto 199 route while keeping stopped marker" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    export VPD_RESTORE_PATH="$TEST_ROOT/mocks/stateful:$TEST_ROOT/mocks:/usr/bin:/bin"

    run_cli_nolock apply vpn-only
    assert_success
    printf '1\n' > "$VPD_STOPPED_FILE"

    # Case 1: displaced FORWARD pos-1 jump repaired via lockless fwsnap-restore.sh filter
    # without reading config.sh, running jq, acquiring the lock, or touching the stopped marker.
    mkdir -p "$BATS_TEST_TMPDIR/nojq"
    printf '#!/bin/bash\necho "jq $*" >> "%s/jq.log"\nexit 1\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/nojq/jq"
    chmod +x "$BATS_TEST_TMPDIR/nojq/jq"
    iptables -t filter -I FORWARD 1 -i br0 -j ACCEPT
    VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/none.json" PATH="$BATS_TEST_TMPDIR/nojq:$PATH" \
        run "$SCRIPTS_DIR/vpn-director.sh" ensure-routes
    assert_success
    refute_output
    [ ! -e "$BATS_TEST_TMPDIR/jq.log" ]
    run iptables -t filter -S FORWARD
    assert_output $'-P FORWARD ACCEPT\n-A FORWARD -j VPD_VPN_ONLY\n-A FORWARD -i br0 -j ACCEPT'
    [ -f "$VPD_STOPPED_FILE" ]
    run iptables -t mangle -S TUN_DIR
    assert_failure

    # Quiet minute with active healthy VPN-only (even while stopped) reads no config and runs no jq.
    VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/none.json" PATH="$BATS_TEST_TMPDIR/nojq:$PATH" \
        run "$SCRIPTS_DIR/vpn-director.sh" ensure-routes
    assert_success
    refute_output
    [ ! -e "$BATS_TEST_TMPDIR/jq.log" ]

    # Case 2: missing proto 199 route + displaced FORWARD pos-1 jump repaired via COMPONENT=vpn-only cmd_apply.
    ip -4 route del prohibit 153.61.0.0/16 proto 199 table main
    rm -f "$FWSNAP_DIR/filter.rules"
    iptables -t filter -I FORWARD 1 -i br0 -j ACCEPT
    run_cli ensure-routes
    assert_success
    assert_output --partial "VPN-only direct block drifted; reapplying"
    run iptables -t filter -S FORWARD
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    run grep -c -- '^-A FORWARD -j VPD_VPN_ONLY$' <<< "$output"
    assert_output 1
    run ip -4 route show table main proto 199
    assert_line "prohibit 153.61.0.0/16"
    assert_line "prohibit 160.79.104.0/21"
    assert_line "prohibit 216.73.216.0/22"
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ -f "$VPD_STOPPED_FILE" ]
    run iptables -t mangle -S TUN_DIR
    assert_failure
}

@test "vpn-director: full apply and update run vpnonly_apply before boot wait and country ipsets; Layer 1 error soft-fails in full apply but exits 1 in apply vpn-only" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    export XRAY_INIT_DIR="$BATS_TEST_TMPDIR/init.d"
    mkdir -p "$XRAY_INIT_DIR"

    # Part 1: Full apply runs vpnonly_apply + fwsnap_save_filter BEFORE _ipset_boot_wait and BEFORE _ensure_ipsets aborts.
    run bash -c '
        script=$1
        source "$script" --source-only apply
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() {
            iptables -t filter -S VPD_VPN_ONLY >/dev/null || { echo "VPN_ONLY_NOT_READY_BEFORE_BOOT_WAIT" >&2; return 1; }
            [[ -f "$FWSNAP_DIR/filter.rules" ]] || { echo "FILTER_SNAP_MISSING_BEFORE_BOOT_WAIT" >&2; return 1; }
            echo "BOOT_WAIT_SAW_VPN_ONLY_READY"
        }
        _ensure_ipsets() { return 1; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_failure
    assert_output --partial "BOOT_WAIT_SAW_VPN_ONLY_READY"
    refute_output --partial "VPN_ONLY_NOT_READY_BEFORE_BOOT_WAIT"
    refute_output --partial "FILTER_SNAP_MISSING_BEFORE_BOOT_WAIT"
    run iptables -t filter -S FORWARD
    assert_line "-A FORWARD -j VPD_VPN_ONLY"
    run ip -4 route show table main proto 199
    assert_line "prohibit 153.61.0.0/16"
    [ -f "$FWSNAP_DIR/filter.rules" ]

    # Part 2: update with IPSET_MISSING still applies vpn-only before aborting on missing country list.
    run_cli_nolock stop vpn-only
    assert_success
    run bash -c '
        script=$1
        source "$script" --source-only update
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() {
            iptables -t filter -S VPD_VPN_ONLY >/dev/null || { echo "UPDATE_MISSING_VPN_ONLY" >&2; return 1; }
            echo "UPDATE_BOOT_WAIT_SAW_VPN_ONLY"
        }
        ipset_update_all() { IPSET_NOT_UPDATED=(); IPSET_MISSING=(ru); }
        ipset_facts_prune() { :; }
        ipset_verdict_write() { IPSET_REASONS=(); IPSET_REASONS_TOTAL=0; }
        cmd_update
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_failure
    assert_output --partial "UPDATE_BOOT_WAIT_SAW_VPN_ONLY"
    assert_output --partial "No country list for ru; nothing applied"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    [ -f "$FWSNAP_DIR/filter.rules" ]

    # Part 3: Runtime Layer 1 failure soft-fails in full apply (Xray/TD still apply) but exits 1 in apply vpn-only.
    run_cli_nolock stop vpn-only
    assert_success
    mkdir -p "$BATS_TEST_TMPDIR/fail_filter"
    cat > "$BATS_TEST_TMPDIR/fail_filter/iptables" <<EOF
#!/bin/bash
if [[ "\$*" == *"-t filter -N VPD_VPN_ONLY_NEW"* ]]; then
    exit 1
fi
exec "$TEST_ROOT/mocks/stateful/iptables" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/fail_filter/iptables"

    PATH="$BATS_TEST_TMPDIR/fail_filter:$PATH" run_cli apply
    assert_success
    assert_output --partial "VPN-only direct block apply failed; continuing with remaining components"
    run iptables -t mangle -S XRAY_TPROXY
    assert_success
    run iptables -t mangle -S TUN_DIR
    assert_success
    run ip -4 route show table main proto 199
    assert_line "prohibit 153.61.0.0/16"

    PATH="$BATS_TEST_TMPDIR/fail_filter:$PATH" run_cli apply vpn-only
    assert_failure 1
}

@test "vpn-director: apply tunnel refreshes vpnonly_apply when VPN-only is active" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    run_cli apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    refute_line --partial "-o awg1"

    vpnonly_cfg '.tunnel_director.interfaces = ["awg1"]'
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    run_cli apply tunnel
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -o awg1 -j RETURN"
    run cat "$FWSNAP_DIR/filter.rules"
    assert_line "-A VPD_VPN_ONLY -o awg1 -j RETURN"
}

@test "vpn-director: status prints compact VPN-Only section; status vpn-only --json emits valid JSON; --json refused elsewhere" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    run_cli_nolock apply vpn-only
    assert_success

    run "$SCRIPTS_DIR/vpn-director.sh" status
    assert_success
    assert_line "=== VPN-Only Direct Block ==="
    assert_line "Active: anthropic (any VPN) (3 prefixes; filter: ok, routes: 3)"
    assert_line "WARN: router IPv6 is enabled (IPv6 traffic is not blocked)"

    run "$SCRIPTS_DIR/vpn-director.sh" status vpn-only
    assert_success
    assert_line "=== VPN-Only Direct Block ==="
    assert_line "State:    Active"
    assert_line "Services: anthropic"
    assert_output --partial "Layer 1:"
    assert_output --partial "Layer 2:"

    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    [ "${#lines[@]}" -eq 1 ]
    echo "$output" | jq -e '.active == true and .services == ["anthropic"] and .layer1_ok == true and .layer2_active == true and .layer2_routes == 3 and .ipv6_enabled == true and .last_error == ""' >/dev/null
    echo "$output" | jq -e '.prefixes == ["153.61.0.0/16","160.79.104.0/21","216.73.216.0/22"]' >/dev/null

    # --json is refused for any other command or component.
    run "$SCRIPTS_DIR/vpn-director.sh" status --json
    assert_failure 1
    assert_output --partial "--json goes with status vpn-only"

    run "$SCRIPTS_DIR/vpn-director.sh" status tunnel --json
    assert_failure 1
    assert_output --partial "--json goes with status vpn-only"

    run "$SCRIPTS_DIR/vpn-director.sh" apply vpn-only --json
    assert_failure 1
    assert_output --partial "--json goes with status vpn-only"
}

@test "vpn-director: pre-boot-wait vpnonly_apply does not freeze platform_tunnels cache for tunnel_apply" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg '.tunnel_director.interfaces = ["awg1"]'
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1280"
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    export XRAY_INIT_DIR="$BATS_TEST_TMPDIR/init.d"
    mkdir -p "$XRAY_INIT_DIR"

    local phase_file="$BATS_TEST_TMPDIR/phase"
    local log_file="$BATS_TEST_TMPDIR/platform_tunnels.log"
    printf 'before_boot_wait\n' > "$phase_file"

    run bash -c '
        script=$1 phase_file=$2 log_file=$3
        source "$script" --source-only apply
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { :; }
        _ipset_boot_wait() {
            printf "after_boot_wait\n" > "$phase_file"
        }
        platform_tunnels() {
            local phase
            phase="$(cat "$phase_file")"
            printf "%s\n" "$phase" >> "$log_file"
            if [[ $phase == "before_boot_wait" ]]; then
                printf "main\n"
            else
                printf "wgc1\nmain\n"
            fi
        }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$phase_file" "$log_file"
    assert_success

    # platform_tunnels must be called before boot wait (for vpnonly_apply's iftunnel_init)
    # AND again after boot wait (for tunnel_apply, without stale pre-boot-wait cache).
    run cat "$log_file"
    assert_line "before_boot_wait"
    assert_line "after_boot_wait"

    # Both VPN-only (including awg1) and Tunnel Director (seeing post-boot wgc1) succeeded.
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -o awg1 -j RETURN"
    run iptables -t mangle -S TUN_DIR
    assert_line --partial "192.168.50.0/24"
}

@test "vpn-director: _routes_cron_wanted and _routes_cron_sync handle unset route vars and stop vpn-only works without pre-exported vars" {
    # Part 1: sourcing vpn-director.sh --source-only alone (without _load_common or _load_modules)
    # must not crash with unbound variable errors in _routes_cron_wanted or _routes_cron_sync.
    rm -f /tmp/tunnel_director/iftunnels /tmp/tunnel_director/routes /tmp/tunnel_director/routes_cron
    run bash -c '
        unset TUN_DIR_ROUTES IFTUNNEL_CRON_MARKER GUARD_STATE_DIR
        export IFTUNNEL_STATE_FILE="$2"
        export VPN_ONLY_STATE_FILE="$3"
        source "$1" --source-only
        ! _routes_cron_wanted
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/no-iftunnels" "$BATS_TEST_TMPDIR/no-vpnonly"
    assert_success
    refute_output

    run bash -c '
        unset TUN_DIR_ROUTES IFTUNNEL_STATE_FILE IFTUNNEL_CRON_MARKER GUARD_STATE_DIR
        export VPN_ONLY_STATE_FILE="$2"
        source "$1" --source-only
        ! _routes_cron_wanted
        _routes_cron_sync
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/no-vpnonly"
    assert_success
    refute_output

    # Part 2: stop vpn-only in a fresh subshell with TUN_DIR_ROUTES and IFTUNNEL_STATE_FILE unset
    # and missing config tears down VPN-only and drops vpn_director_routes without loading tunnel.sh/config.sh.
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    run_cli_nolock apply vpn-only
    assert_success
    [ -s "$VPN_ONLY_STATE_FILE" ]
    [ -e "$IFTUNNEL_CRON_MARKER" ]

    : > /tmp/bats_cru_calls.log
    run bash -c '
        unset TUN_DIR_ROUTES IFTUNNEL_STATE_FILE
        export VPD_CONFIG_FILE="$2"
        script=$1
        source "$script" --source-only stop vpn-only
        _load_common
        acquire_lock() { :; }
        cmd_stop
        ! declare -F tunnel_apply >/dev/null
        ! declare -F tproxy_apply >/dev/null
        ! declare -F ipset_ensure >/dev/null
        declare -F guard_clear_svcroute >/dev/null
        [[ -z ${TUN_DIR_TUNNELS_JSON:-} ]]
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$BATS_TEST_TMPDIR/does-not-exist.json"
    assert_success
    [ ! -e "$VPN_ONLY_STATE_FILE" ]
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]
    grep -qF "cru d vpn_director_routes" /tmp/bats_cru_calls.log
}

@test "vpn-director: failed vpnonly_apply preserves prior valid filter.rules snapshot" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"

    run_cli_nolock apply vpn-only
    assert_success
    [ -f "$FWSNAP_DIR/filter.rules" ]
    local orig_snap
    orig_snap="$(cat "$FWSNAP_DIR/filter.rules")"

    # Simulate a firewall wipe leaving VPD_VPN_ONLY absent, then fail vpnonly_apply (missing catalog).
    iptables -t filter -F
    iptables -t filter -X VPD_VPN_ONLY

    # Case 1: apply vpn-only fails -> must keep the prior valid filter.rules snapshot intact.
    VPN_ONLY_CATALOG_FILE="$BATS_TEST_TMPDIR/missing-catalog.json" run_cli_nolock apply vpn-only
    assert_failure 1
    [ -f "$FWSNAP_DIR/filter.rules" ]
    assert_equal "$(cat "$FWSNAP_DIR/filter.rules")" "$orig_snap"

    # Case 2: full apply soft-fails vpnonly_apply -> must keep prior valid filter.rules even after fwsnap_save.
    VPN_ONLY_CATALOG_FILE="$BATS_TEST_TMPDIR/missing-catalog.json" run_cli apply
    assert_success
    assert_output --partial "VPN-only direct block apply failed; continuing with remaining components"
    [ -f "$FWSNAP_DIR/filter.rules" ]
    assert_equal "$(cat "$FWSNAP_DIR/filter.rules")" "$orig_snap"
    [ -f "$FWSNAP_DIR/mangle.rules" ]
}

@test "vpn-director: ensure-routes rebuilds flushed Layer 1 and keeps filter.rules when older daemon dropped vpn_only under route_max=0" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg '.advanced.vpn_only = {"route_max": 0}'
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"

    run_cli_nolock apply vpn-only
    assert_success
    [ -f "$FWSNAP_DIR/filter.rules" ]
    local orig_snap
    orig_snap="$(cat "$FWSNAP_DIR/filter.rules")"
    run ip -4 route show table main proto 199
    assert_output ""

    # Older daemon drops .vpn_only and .advanced.vpn_only from vpn-director.json.
    vpnonly_cfg 'del(.vpn_only, .advanced.vpn_only)'
    # Firmware flushes filter table; simulate unsuccessful fast snapshot restore.
    iptables -t filter -F
    iptables -t filter -X VPD_VPN_ONLY
    local fail_restore="$BATS_TEST_TMPDIR/fail-restore.sh"
    printf '#!/bin/sh\nexit 1\n' > "$fail_restore"
    chmod +x "$fail_restore"

    # Case 1: unrecoverable recovery (missing catalog) -> apply vpn-only fails and preserves prior filter.rules.
    VPN_ONLY_CATALOG_FILE="$BATS_TEST_TMPDIR/missing-catalog.json" run_cli_nolock apply vpn-only
    assert_failure 1
    [ -f "$FWSNAP_DIR/filter.rules" ]
    assert_equal "$(cat "$FWSNAP_DIR/filter.rules")" "$orig_snap"

    # Case 2: normal catalog -> ensure-routes recovers enforcement from state, keeps route_max=0, and keeps valid filter.rules.
    : > "$LOG_FILE"
    VPD_RESTORE="$fail_restore" run_cli_nolock ensure-routes
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_success
    run iptables -t filter -S FORWARD
    assert_line --index 1 "-A FORWARD -j VPD_VPN_ONLY"
    run iptables -t filter -S OUTPUT
    assert_line --index 1 "-A OUTPUT -j VPD_VPN_ONLY"
    run ip -4 route show table main proto 199
    assert_output ""
    [ -f "$FWSNAP_DIR/filter.rules" ]
    run grep -F -- "-I FORWARD 1 -j VPD_VPN_ONLY" "$FWSNAP_DIR/filter.rules"
    assert_success
    run grep -F -- "-I OUTPUT 1 -j VPD_VPN_ONLY" "$FWSNAP_DIR/filter.rules"
    assert_success

    # Subsequent ensure-routes sees healthy enforcement and does not loop on reapplying.
    : > "$LOG_FILE"
    VPD_RESTORE="$fail_restore" run_cli_nolock ensure-routes
    assert_success
    run grep -F "VPN-only direct block drifted" "$LOG_FILE"
    assert_failure
}

# ============================================================================
# VPN-Only Services Forced-Tunnel CLI Orchestration (Task 4)
# ============================================================================

# forced_env_init - configure stateful iptables/ipset + Merlin ovpnc1/ovpnc2/wgc1 links & addrs.
forced_env_init() {
    use_stateful_iptables
    use_stateful_ipset
    export VPD_STOPPED_FILE="$BATS_TEST_TMPDIR/stopped"
    export TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/tun_stopped"
    export TUN_DIR_STARTED_FILE="$BATS_TEST_TMPDIR/tun_started"
    export IFTUNNEL_CRON_MARKER="$BATS_TEST_TMPDIR/routes_cron"
    export IFTUNNEL_STATE_FILE="$BATS_TEST_TMPDIR/iftunnels"
    export TUN_DIR_ROUTES="$BATS_TEST_TMPDIR/routes"
    export BATS_IP_ADDRS_FILE="$BATS_TEST_TMPDIR/ip_addrs"
    printf 'br0 192.168.50.1/24\ntun11 10.8.1.2/24\ntun12 10.8.2.2/24\n' > "$BATS_IP_ADDRS_FILE"
    ip_links \
        "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420" \
        "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500" \
        "tun12 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
}

# forced_cfg <jq_filter> - write test config derived from fixture with <jq_filter>.
forced_cfg() {
    local cfg="$BATS_TEST_TMPDIR/vpn-director.json"
    jq "$1" "$TEST_ROOT/fixtures/vpn-director.json" > "$cfg"
    export VPD_CONFIG_FILE="$cfg"
}

# run_cli_apply_vpnonly_no_net - run real `apply vpn-only` with acquire_lock stubbed and with
# resolve_ip, _ensure_ipsets, and tproxy_apply poisoned to fail loudly if invoked.
run_cli_apply_vpnonly_no_net() {
    export VPD_STOPPED_FILE="${VPD_STOPPED_FILE:-$BATS_TEST_TMPDIR/stopped}"
    export TUN_DIR_STOPPED_FILE="${TUN_DIR_STOPPED_FILE:-$BATS_TEST_TMPDIR/tun_stopped}"
    export TUN_DIR_STARTED_FILE="${TUN_DIR_STARTED_FILE:-$BATS_TEST_TMPDIR/tun_started}"
    export XRAY_INIT_DIR="$BATS_TEST_TMPDIR/init.d"
    mkdir -p "$XRAY_INIT_DIR"
    run bash -c '
        script=$1
        shift
        source "$script" --source-only "$@"
        _load_modules
        acquire_lock() { :; }
        resolve_ip() { echo "UNEXPECTED_RESOLVE_IP $*" >&2; return 99; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        tproxy_apply() { echo "UNEXPECTED_TPROXY_APPLY $*" >&2; return 99; }
        "cmd_${COMMAND//-/_}"
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$@"
}

@test "vpn-director: apply vpn-only transitions off -> block -> ovpnc1 -> ovpnc2 -> block -> off on 0-client router with zero DNS/network calls" {
    forced_env_init
    : > /tmp/bats_cru_calls.log

    # 1. off -> block (0-client router)
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_failure
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line --partial "-o tun1+ -j RETURN"
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]
    run iptables -t mangle -S TUN_DIR
    assert_failure
    [ -f "$FWSNAP_DIR/filter.rules" ]
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]

    # 2. block -> ovpnc1 (route-only slot 0, table 2000, svcroute at 16382, no TUN_DIR chain)
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 160.79.104.0/21
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 216.73.216.0/22
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"
    refute_line --partial "-o tun1+ -j RETURN"
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_output "0 ovpnc1"
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run ip -4 route show table 2000
    assert_line "default via 10.8.1.1 dev tun11"
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    assert_line $'16382:\tfrom all to 160.79.104.0/21 lookup 2000'
    assert_line $'16382:\tfrom all to 216.73.216.0/22 lookup 2000'
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .stopped == false and .routes.anthropic.tunnel == "ovpnc1" and .routes.anthropic.iface == "tun11" and .routes.anthropic.state == "active" and .routes.anthropic.rules_ok == true and .routes.anthropic.route_ok == true and .routes.anthropic.bypass_ok == true' >/dev/null

    # 3. ovpnc1 -> ovpnc2 (make-before-break swap to 16383, slot 1 -> table 2001, slot 0 released)
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc2"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun12 -j RETURN"
    refute_line --partial "-o tun11"
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_output "1 ovpnc2"
    run ip -4 route show table 2000
    refute_output
    run ip -4 route show table 2001
    assert_line "default via 10.8.2.1 dev tun12"
    run ip rule show
    refute_line --partial "16382:"
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line $'16383:\tfrom all to 153.61.0.0/16 prohibit'
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.tunnel == "ovpnc2" and .routes.anthropic.iface == "tun12" and .routes.anthropic.state == "active"' >/dev/null

    # 4. ovpnc2 -> block (flushes VPD_VPN_ONLY_FORCED, clears svcroute, releases route-only slot)
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run ipset list -n VPD_VPN_ONLY_FORCED
    assert_success
    run ipset list VPD_VPN_ONLY_FORCED
    assert_line "Number of entries: 0"
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]
    run ip -4 route show table 2001
    refute_output
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .routes == {}' >/dev/null

    # 5. block -> off (clean teardown; VPD_VPN_ONLY_FORCED remains empty, never destroyed)
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": [], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run ipset list -n VPD_VPN_ONLY_FORCED
    assert_success
    [ ! -e "$FWSNAP_DIR/filter.rules" ]
    [ ! -e "$VPN_ONLY_STATE_FILE" ]

    # 6. Direct ovpnc1 -> off (verifies had_forced_routes captured BEFORE Step 1 releases slot & cron)
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f /tmp/tunnel_director/tun_dir_tables ]
    [ -e "$IFTUNNEL_CRON_MARKER" ]

    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": [], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]
    [ ! -e "$TUN_DIR_ROUTES" ]
    [ ! -e "$IFTUNNEL_CRON_MARKER" ]
    run ip -4 route show table 2000
    refute_output
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
}

@test "vpn-director: apply vpn-only transitions off -> block -> ovpnc1 -> ovpnc2 -> block -> off on Xray+TD router preserving regular tunnels" {
    forced_env_init

    # Initial full apply with Xray + wgc1, vpn_only off.
    forced_cfg '.vpn_only = {"services": [], "routes": {}}'
    run_cli apply
    assert_success
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_output "0 wgc1"
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"

    # 1. off -> block
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_output "0 wgc1"
    run ip rule show
    refute_line --partial "16382:"

    # 2. block -> ovpnc1 (wgc1 keeps slot 0, ovpnc1 gets route-only slot 1 -> table 2001)
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_line "0 wgc1"
    assert_line "1 ovpnc1"
    run ip -4 route show table 2001
    assert_line "default via 10.8.1.1 dev tun11"
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    run iptables -t mangle -S TUN_DIR
    assert_line --partial "192.168.50.0/24"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active" and .routes.anthropic.tunnel == "ovpnc1" and .routes.anthropic.bypass_ok == true' >/dev/null

    # 3. ovpnc1 -> ovpnc2 (wgc1 keeps slot 0, ovpnc2 gets slot 2 -> table 2002, ovpnc1 slot 1 released)
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc2"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_line "0 wgc1"
    assert_line "2 ovpnc2"
    refute_line --partial "ovpnc1"
    run ip -4 route show table 2001
    refute_output
    run ip -4 route show table 2002
    assert_line "default via 10.8.2.1 dev tun12"
    run ip rule show
    refute_line --partial "16382:"
    assert_line $'16383:\tfrom all to 153.61.0.0/16 lookup 2002'

    # 4. ovpnc2 -> block (releases ovpnc2 slot, clears svcroute, flushes VPD_VPN_ONLY_FORCED, keeps wgc1)
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_output "0 wgc1"
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    run ipset list VPD_VPN_ONLY_FORCED
    assert_line "Number of entries: 0"
    run iptables -t mangle -S XRAY_TPROXY
    assert_success

    # 5. block -> off
    forced_cfg '.vpn_only = {"services": [], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run cat /tmp/tunnel_director/tun_dir_tables
    assert_output "0 wgc1"
}

@test "vpn-director: pre-upgrade XRAY_TPROXY without Rule 4b gets Rule 4b inserted in-place right after TPROXY_BYPASS with zero DNS and updated mangle.rules" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Apply once to build normal state, then simulate a pre-upgrade v0.27.0 XRAY_TPROXY lacking Rule 4b.
    run_cli apply
    assert_success
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    FWSNAP_SKIP_FILTER=1 bash -c '
        source "$1/lib/common.sh"
        source "$1/lib/config.sh"
        source "$1/lib/fwsnap.sh"
        fwsnap_save
    ' -- "$SCRIPTS_DIR"
    run iptables -t mangle -S XRAY_TPROXY
    refute_line --partial "VPD_VPN_ONLY_FORCED"
    run cat "$FWSNAP_DIR/mangle.rules"
    refute_line --partial "VPD_VPN_ONLY_FORCED"

    # apply vpn-only must insert Rule 4b right after TPROXY_BYPASS with zero resolve_ip / tproxy_apply calls.
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"

    run iptables -t mangle -S XRAY_TPROXY
    assert_success
    local bypass_idx=-1 forced_idx=-1 i=0
    for line in "${lines[@]}"; do
        if [[ $line == "-A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN" ]]; then
            bypass_idx=$i
        elif [[ $line == "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN" ]]; then
            forced_idx=$i
        fi
        i=$((i + 1))
    done
    [ "$bypass_idx" -ge 0 ]
    [ "$forced_idx" -eq $((bypass_idx + 1)) ]

    run cat "$FWSNAP_DIR/mangle.rules"
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.bypass_ok == true and .routes.anthropic.state == "active"' >/dev/null

    # Failure to insert Rule 4b into live XRAY_TPROXY causes apply vpn-only to exit 1.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    mkdir -p "$BATS_TEST_TMPDIR/fail_ins"
    cat > "$BATS_TEST_TMPDIR/fail_ins/iptables" <<EOF
#!/bin/bash
if [[ "\$*" == *"-t mangle -I XRAY_TPROXY "* && "\$*" == *"VPD_VPN_ONLY_FORCED"* ]]; then
    exit 1
fi
exec "$TEST_ROOT/mocks/stateful/iptables" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/fail_ins/iptables"

    PATH="$BATS_TEST_TMPDIR/fail_ins:$PATH" run_cli_apply_vpnonly_no_net apply vpn-only
    assert_failure 1
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.bypass_ok == false and .routes.anthropic.state == "degraded"' >/dev/null
}

@test "vpn-director: Option A full stop clears svcroute and tables while keeping VPD_VPN_ONLY_FORCED and filter; subsequent apply vpn-only and ensure-routes respect VPD_STOPPED_FILE" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    run_cli stop
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$TUN_DIR_STOPPED_FILE" ]
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    run ip -4 route show table 2001
    refute_output

    # Direct-WAN block, VPD_VPN_ONLY_FORCED, Layer 2 proto 199, and filter.rules stay active.
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run ip -4 route show table main proto 199
    assert_line "prohibit 153.61.0.0/16"
    [ -f "$FWSNAP_DIR/filter.rules" ]

    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .stopped == true and .routes.anthropic.state == "stopped"' >/dev/null

    # Subsequent apply vpn-only while stopped updates Layer 1 filter only and does NOT remove
    # VPD_STOPPED_FILE or reinstall svcroute.
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc2"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun12 -j RETURN"
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]

    # Subsequent ensure-routes while stopped does NOT reinstall svcroute.
    run_cli ensure-routes
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]
}

@test "vpn-director: stop tunnel writes TUN_DIR_STOPPED_FILE, clears svcroute while keeping VPD_VPN_ONLY_FORCED; ensure-routes and apply vpn-only respect it; apply tunnel restores svcroute" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    run_cli stop tunnel
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    [ ! -e "$VPD_STOPPED_FILE" ]
    [ ! -e /tmp/tunnel_director/tun_dir_tables ]
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    run iptables -t mangle -S TUN_DIR
    assert_failure
    # Xray keeps running with Rule 4b, and VPD_VPN_ONLY_FORCED stays populated (strict fail-closed).
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY 153.61.0.0/16
    assert_success

    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .stopped == false and .routes.anthropic.state == "stopped"' >/dev/null

    # ensure-routes respects TUN_DIR_STOPPED_FILE and does NOT restart Tunnel Director.
    run_cli ensure-routes
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run ip rule show
    refute_line --partial "16382:"

    # apply vpn-only respects TUN_DIR_STOPPED_FILE and updates block only without starting Tunnel Director.
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc2"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun12 -j RETURN"
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"

    # apply tunnel clears TUN_DIR_STOPPED_FILE and restores TUN_DIR + svcroute.
    run_cli apply tunnel
    assert_success
    [ ! -e "$TUN_DIR_STOPPED_FILE" ]
    run iptables -t mangle -S TUN_DIR
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active" and .routes.anthropic.tunnel == "ovpnc2"' >/dev/null

    # Full stop clears TUN_DIR_STOPPED_FILE when writing VPD_STOPPED_FILE.
    run_cli stop tunnel
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run_cli stop
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$TUN_DIR_STOPPED_FILE" ]
}

@test "vpn-director: ensure-routes recovers blown Xray fuse while TUN_DIR_STOPPED_FILE stays in place without restarting Tunnel Director" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run ip rule show
    assert_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.50.0/24 iif br0 goto 1'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    # Stop Tunnel Director alone: Xray's fuse pairs and anchor stay active while TD and svcroute stop.
    run_cli stop tunnel
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    [ ! -e "$VPD_STOPPED_FILE" ]
    run ip rule show
    assert_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 prohibit'
    refute_line --partial "192.168.50.0/24"
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    run iptables -t mangle -S TUN_DIR
    assert_failure

    # Simulate a Merlin firmware flush wiping the pref 1 anchor and ip rules while pref 0 pairs remain.
    ip rule flush
    iptables -t mangle -F XRAY_TPROXY
    run ip rule show
    refute_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 goto 1 [unresolved]'

    # ensure-routes must restore Xray (with Rule 4b), Xray's fuse pairs, and the pref 1 anchor
    # WITHOUT removing TUN_DIR_STOPPED_FILE or recreating TUN_DIR / svcroute.
    run_cli ensure-routes
    assert_success
    assert_output --partial "Tunnel Director is stopped; restoring Xray and the fuse without starting Tunnel Director"
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    [ ! -e "$VPD_STOPPED_FILE" ]

    # Tunnel Director and svcroute remain stopped.
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    refute_line --partial "192.168.50.0/24"

    # Xray chain (with Rule 4b), VPD_VPN_ONLY_FORCED, Xray fuse pairs, and pref 1 anchor are restored.
    assert_line $'1:\tfrom all nop'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 goto 1'
    assert_line $'0:\tfrom 192.168.1.100 iif br0 prohibit'
    assert_line $'200:\tfrom all fwmark 0x100/0x100 lookup wan0'
    run iptables -t mangle -S XRAY_TPROXY
    assert_success
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    assert_line "-A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100"
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .stopped == false and .routes.anthropic.state == "stopped" and .routes.anthropic.bypass_ok == true' >/dev/null
}

@test "vpn-director: stop vpn-only with corrupt config after mangle flush clears svcroute, flushes not destroys VPD_VPN_ONLY_FORCED, and fwsnap-restore mangle succeeds" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    export VPD_RESTORE_PATH="$TEST_ROOT/mocks/stateful:$TEST_ROOT/mocks:/usr/bin:/bin"

    run_cli apply
    assert_success
    [ -f "$FWSNAP_DIR/mangle.rules" ]
    [ -f "$FWSNAP_DIR/filter.rules" ]
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    # Corrupt vpn-director.json and simulate Merlin mangle table flush.
    printf '{corrupt json\n' > "$VPD_CONFIG_FILE"
    iptables -t mangle -F

    run_cli_nolock stop vpn-only
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_failure
    run ipset list -n VPD_VPN_ONLY
    assert_failure
    run ip -4 route show table main proto 199
    refute_output
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    [ ! -e "$GUARD_STATE_DIR/svcroute" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.lines" ]
    [ ! -e "$GUARD_STATE_DIR/svcroute.tables" ]
    [ ! -e "$FWSNAP_DIR/filter.rules" ]
    [ ! -e "$VPN_ONLY_STATE_FILE" ]

    # VPD_VPN_ONLY_FORCED must be flushed (0 entries), NEVER destroyed.
    run ipset list -n VPD_VPN_ONLY_FORCED
    assert_success
    run ipset list VPD_VPN_ONLY_FORCED
    assert_line "Number of entries: 0"

    # fwsnap-restore.sh mangle must succeed with rc 0 and restore XRAY_TPROXY with Rule 4b.
    run "$SCRIPTS_DIR/lib/fwsnap-restore.sh" mangle
    assert_success
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    run iptables -t mangle -S PREROUTING
    assert_line --partial "-j XRAY_TPROXY"
}

@test "vpn-director: Merlin WAN ip rule flush on 0-client router with forced tunnel is repaired by ensure-routes" {
    forced_env_init
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    run ip -4 route show table 2000
    assert_line "default via 10.8.1.1 dev tun11"

    # Simulate Merlin WAN ip rule flush + table flush.
    ip rule flush
    ip route flush table 2000
    run ip rule show
    refute_line --partial "16382:"
    run ip -4 route show table 2000
    refute_output

    run_cli ensure-routes
    assert_success
    assert_output --partial "VPN-only forced routes drifted; reapplying VPN-only routes offline"
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    run ip -4 route show table 2000
    assert_line "default via 10.8.1.1 dev tun11"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active" and .routes.anthropic.rules_ok == true and .routes.anthropic.route_ok == true' >/dev/null

    # Subsequent quiet minute takes no lock and runs no jq/config.sh.
    mkdir -p "$BATS_TEST_TMPDIR/nojq"
    printf '#!/bin/bash\necho "jq $*" >> "%s/jq.log"\nexit 1\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/nojq/jq"
    chmod +x "$BATS_TEST_TMPDIR/nojq/jq"
    VPD_CONFIG_FILE="$BATS_TEST_TMPDIR/none.json" PATH="$BATS_TEST_TMPDIR/nojq:$PATH" \
        run "$SCRIPTS_DIR/vpn-director.sh" ensure-routes
    assert_success
    refute_output
    [ ! -e "$BATS_TEST_TMPDIR/jq.log" ]
}

@test "vpn-director: apply vpn-only exits 0 on tunnel_down, exits 1 on guard_sync_svcroute failure, and aborts on hard layout failure" {
    forced_env_init
    forced_cfg '.tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Case 1: chosen tunnel is down (tun11 has no address -> vpd_tunnel_route_ensure fails/warns,
    # svcroute lookup + prohibit go in cleanly) -> rc 0 and route_state == "tunnel_down".
    printf 'br0 192.168.50.1/24\n' > "$BATS_IP_ADDRS_FILE"
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 prohibit'
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "tunnel_down" and .routes.anthropic.rules_ok == true and .routes.anthropic.route_ok == false' >/dev/null

    # Case 2: kernel refuses svcroute ip rule add -> TUNNEL_SVCROUTE_OK=0 -> apply vpn-only exits 1.
    run_cli_nolock stop vpn-only
    assert_success
    printf 'br0 192.168.50.1/24\ntun11 10.8.1.2/24\n' > "$BATS_IP_ADDRS_FILE"
    ip_links "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
    mkdir -p "$BATS_TEST_TMPDIR/fail_svcroute"
    cat > "$BATS_TEST_TMPDIR/fail_svcroute/ip" <<EOF
#!/bin/bash
if [[ "\$*" == "rule add pref 16382 "* || "\$*" == "rule add pref 16383 "* ]]; then
    exit 2
fi
exec "$TEST_ROOT/mocks/ip" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/fail_svcroute/ip"
    PATH="$BATS_TEST_TMPDIR/fail_svcroute:$PATH" run_cli_apply_vpnonly_no_net apply vpn-only
    assert_failure 1

    # Case 3: hard guard_layout_check failure in bare tunnel_apply (rule_pref=16382 collides with
    # svcroute prefs without moving direct pref) aborts via errexit and skips fwsnap_save, leaving
    # prior mangle.rules untouched (and without calling tproxy_apply).
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli apply
    assert_success
    [ -f "$FWSNAP_DIR/mangle.rules" ]
    local orig_mangle
    orig_mangle="$(cat "$FWSNAP_DIR/mangle.rules")"
    iptables -t mangle -F
    forced_cfg '.advanced.xray.rule_pref = 16382 | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_failure 1
    assert_output --partial "collides with VPN-only service routes"
    refute_output --partial "UNEXPECTED_"
    assert_equal "$(cat "$FWSNAP_DIR/mangle.rules")" "$orig_mangle"
}

@test "vpn-director: apply vpn-only escalates offline to _apply_all_routing when Merlin fuse is blown" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run ip rule show
    assert_line $'1:\tfrom all nop'

    # Blow the fuse (flush removes pref 1 anchor + svcroute + guards; pref 0 pairs remain).
    ip rule flush
    run ip rule show
    refute_line $'1:\tfrom all nop'
    refute_line --partial "16382:"

    # apply vpn-only with blown fuse must escalate to TPROXY_OFFLINE_APPLY=1 TUN_DIR_OFFLINE_APPLY=1 _apply_all_routing
    # (zero _ensure_ipsets calls and zero resolve_ip DNS calls), restoring the anchor AND svcroute.
    ipset add TPROXY_BYPASS 198.51.100.77
    run bash -c '
        script=$1
        source "$script" --source-only apply vpn-only
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        resolve_ip() { echo "UNEXPECTED_RESOLVE_IP $*" >&2; return 99; }
        platform_vpn_endpoints() { printf "vpn.example.com\n198.51.100.10\n"; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "this apply runs in full"
    assert_output --partial "Offline apply: keeping existing TPROXY_BYPASS ipset without DNS resolution"
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    refute_output --partial "UNEXPECTED_RESOLVE_IP"
    run ipset test TPROXY_BYPASS 198.51.100.77
    assert_success
    run ip rule show
    assert_line $'1:\tfrom all nop'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active"' >/dev/null

    # Escalating with TPROXY_BYPASS absent also makes zero DNS calls and populates literal endpoints.
    ip rule flush
    ipset destroy TPROXY_BYPASS
    run bash -c '
        script=$1
        source "$script" --source-only apply vpn-only
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        resolve_ip() { echo "UNEXPECTED_RESOLVE_IP $*" >&2; return 99; }
        platform_vpn_endpoints() { printf "vpn.example.com\n198.51.100.10\n"; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "Offline apply: skipping DNS resolution for VPN endpoint vpn.example.com"
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    refute_output --partial "UNEXPECTED_RESOLVE_IP"
    run ipset test TPROXY_BYPASS 198.51.100.10
    assert_success
    run ip rule show
    assert_line $'1:\tfrom all nop'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
}

@test "vpn-director: apply tunnel runs vpnonly_apply before tunnel_apply when VPN_ONLY_ROUTES is set" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    local order_log="$BATS_TEST_TMPDIR/order.log"
    run bash -c '
        script=$1 order_log=$2
        source "$script" --source-only apply tunnel
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() { :; }
        _ensure_ipsets() { :; }
        vpnonly_apply() {
            echo "vpnonly_apply" >> "$order_log"
        }
        tunnel_apply() {
            echo "tunnel_apply" >> "$order_log"
        }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$order_log"
    assert_success
    run cat "$order_log"
    assert_output $'vpnonly_apply\ntunnel_apply'

    # Case 2 hand-edited config: only .vpn_only.routes present (VPN_ONLY_SERVICES empty, no prior
    # state file) must still run vpnonly_apply before tunnel_apply.
    rm -f "$VPN_ONLY_STATE_FILE" "$order_log"
    forced_cfg '.vpn_only = {"routes": {"anthropic": "ovpnc1"}}'
    run bash -c '
        script=$1 order_log=$2
        source "$script" --source-only apply tunnel
        _load_modules
        acquire_lock() { :; }
        _ipset_boot_wait() { :; }
        _ensure_ipsets() { :; }
        [[ -z ${VPN_ONLY_SERVICES:-} && -n ${VPN_ONLY_ROUTES:-} ]] || { echo "BAD_CFG_VARS" >&2; return 1; }
        vpnonly_apply() {
            echo "vpnonly_apply" >> "$order_log"
        }
        tunnel_apply() {
            echo "tunnel_apply" >> "$order_log"
        }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$order_log"
    assert_success
    run cat "$order_log"
    assert_output $'vpnonly_apply\ntunnel_apply'
}

@test "vpn-director: stop tunnel creates 2-level /tmp subdir without chmodding /tmp, refuses /tmp root and symlink parents, and creates subdir 0755 under umask 0" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Wrap chmod so any attempt to chmod /tmp (Merlin 0777 without sticky bit) fails loudly.
    local real_chmod
    real_chmod="$(command -v chmod)"
    mkdir -p "$BATS_TEST_TMPDIR/chmod_spy"
    cat > "$BATS_TEST_TMPDIR/chmod_spy/chmod" <<EOF
#!/bin/bash
for arg in "\$@"; do
    if [[ \$arg == "/tmp" || \$arg == "/" ]]; then
        echo "UNEXPECTED_CHMOD_ON_ROOT_OR_TMP: \$*" >&2
        exit 99
    fi
done
exec "$real_chmod" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/chmod_spy/chmod"

    # 1. Default 2-level path under /tmp (/tmp/<subdir>/stopped) works without passing /tmp to
    # ensure_owned_dir (so non-root succeeds and Merlin /tmp 0777 never loses go+w).
    local tmp_sub="/tmp/bats_td_stopped_$$"
    rm -rf "$tmp_sub"
    local old_umask
    old_umask="$(umask)"
    umask 0
    PATH="$BATS_TEST_TMPDIR/chmod_spy:$PATH" TUN_DIR_STOPPED_FILE="$tmp_sub/stopped" run_cli stop tunnel
    local rc=$status
    umask "$old_umask"
    assert_equal "$rc" "0"
    refute_output --partial "UNEXPECTED_CHMOD_ON_ROOT_OR_TMP"
    refute_output --partial "Refusing to write tunnel stopped marker"
    [ -f "$tmp_sub/stopped" ]
    run stat -c '%a' "$tmp_sub"
    assert_output "755"
    rm -rf "$tmp_sub"

    # 2. 1-level path directly under /tmp (/tmp/...) refuses cleanly, exits 1, and does not stop routes or chmod /tmp.
    local one_level="/tmp/bats_test_1level_tun_stopped_$$"
    rm -f "$one_level"
    PATH="$BATS_TEST_TMPDIR/chmod_spy:$PATH" TUN_DIR_STOPPED_FILE="$one_level" run_cli stop tunnel
    assert_failure 1
    refute_output --partial "UNEXPECTED_CHMOD_ON_ROOT_OR_TMP"
    assert_output --partial "Refusing to write tunnel stopped marker in untrusted directory '/tmp'"
    [ ! -e "$one_level" ]

    # 3. Symlinked parent directory must be refused by OwnedDir vetting, exit 1, and never create target.
    local real_target="$BATS_TEST_TMPDIR/real_target"
    mkdir -p "$real_target"
    ln -s "$real_target" "$BATS_TEST_TMPDIR/sym_parent"
    TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/sym_parent/sub/stopped" run_cli stop tunnel
    assert_failure 1
    assert_output --partial "Refusing to write tunnel stopped marker in untrusted directory"
    [ ! -e "$real_target/sub/stopped" ]

    # 4. Missing subdirectory under owned non-/tmp parent is created 0755 even under umask 0.
    umask 0
    TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/fresh_sub/stopped" run_cli stop tunnel
    rc=$status
    umask "$old_umask"
    assert_equal "$rc" "0"
    [ -f "$BATS_TEST_TMPDIR/fresh_sub/stopped" ]
    run stat -c '%a' "$BATS_TEST_TMPDIR/fresh_sub"
    assert_output "755"

    # 5. Direct spy on ensure_owned_dir verifies neither /tmp nor / is ever passed to it.
    local spy_sub="/tmp/bats_td_spy_$$"
    rm -rf "$spy_sub"
    run bash -c '
        script=$1
        export TUN_DIR_STOPPED_FILE="$2"
        source "$script" --source-only stop tunnel
        _load_modules
        acquire_lock() { :; }
        eval "_orig_ensure_owned_dir() $(declare -f ensure_owned_dir | tail -n +2)"
        ensure_owned_dir() {
            if [[ $1 == "/tmp" || $1 == "/" ]]; then
                echo "ENSURE_OWNED_DIR_CALLED_ON_$1" >&2
                return 99
            fi
            _orig_ensure_owned_dir "$@"
        }
        cmd_stop
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$spy_sub/stopped"
    assert_success
    refute_output --partial "ENSURE_OWNED_DIR_CALLED_ON_"
    [ -f "$spy_sub/stopped" ]
    rm -rf "$spy_sub"
}

@test "vpn-director: stop tunnel with pre-upgrade XRAY_TPROXY reports degraded and apply vpn-only inserts Rule 4b without starting Tunnel Director" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run_cli stop tunnel
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    [ ! -e "$VPD_STOPPED_FILE" ]

    # Simulate pre-upgrade v0.27.0 XRAY_TPROXY (missing Rule 4b) still running after stop tunnel.
    iptables -t mangle -F XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set ! --match-set XRAY_CLIENTS src -j RETURN
    iptables -t mangle -A XRAY_TPROXY -j MARK --set-xmark 0x200/0x200
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -d 127.0.0.0/8 -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    FWSNAP_SKIP_FILTER=1 bash -c '
        source "$1/common.sh"
        source "$1/fwsnap.sh"
        fwsnap_save
    ' -- "$SCRIPTS_DIR/lib"
    run grep -F "VPD_VPN_ONLY_FORCED" "$FWSNAP_DIR/mangle.rules"
    assert_failure

    # 1. status vpn-only --json must report degraded (NOT stopped) while Rule 4b is missing.
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .stopped == false and .routes.anthropic.state == "degraded" and .routes.anthropic.bypass_ok == false and (.routes.anthropic.error | contains("VPD_VPN_ONLY_FORCED"))' >/dev/null

    # 2. apply vpn-only inserts Rule 4b in-place and refreshes mangle.rules, without starting TD or DNS.
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    run grep -F -- "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN" "$FWSNAP_DIR/mangle.rules"
    assert_success
    # Tunnel Director must stay stopped (no TUN_DIR chain, no svcroute rules).
    run iptables -t mangle -S TUN_DIR
    assert_failure
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"

    # 3. status vpn-only --json now reports healthy stopped state with bypass_ok == true.
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.active == true and .stopped == false and .routes.anthropic.state == "stopped" and .routes.anthropic.bypass_ok == true and .routes.anthropic.error == ""' >/dev/null

    # 4. If Rule 4b insertion fails while TUN_DIR_STOPPED_FILE is active, apply vpn-only exits 1.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    mkdir -p "$BATS_TEST_TMPDIR/fail_bypass"
    cat > "$BATS_TEST_TMPDIR/fail_bypass/iptables" <<EOF
#!/bin/bash
if [[ "\$1" == "-t" && "\$2" == "mangle" && ( "\$3" == "-I" || "\$3" == "-A" ) && "\$4" == "XRAY_TPROXY" ]]; then
    exit 1
fi
exec "$TEST_ROOT/mocks/stateful/iptables" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/fail_bypass/iptables"
    PATH="$BATS_TEST_TMPDIR/fail_bypass:$PATH" run_cli_apply_vpnonly_no_net apply vpn-only
    assert_failure 1
}

@test "vpn-director: _ensure_xray_forced_bypass_rule appends Rule 4b when TPROXY_BYPASS is the last rule in XRAY_TPROXY" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Build a minimal pre-upgrade XRAY_TPROXY whose LAST rule is TPROXY_BYPASS (3 rules total).
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set ! --match-set XRAY_CLIENTS src -j RETURN
    iptables -t mangle -A XRAY_TPROXY -j MARK --set-xmark 0x200/0x200
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN

    # Wrap stateful iptables to enforce real iptables -I bounds: pos must be <= rule count.
    mkdir -p "$BATS_TEST_TMPDIR/strict_ipt"
    cat > "$BATS_TEST_TMPDIR/strict_ipt/iptables" <<EOF
#!/bin/bash
if [[ "\$1" == "-t" && "\$2" == "mangle" && "\$3" == "-I" && "\$4" == "XRAY_TPROXY" && "\$5" =~ ^[0-9]+$ ]]; then
    n=\$(wc -l < "$BATS_IPT_DIR/mangle/XRAY_TPROXY" 2>/dev/null || echo 0)
    if (( \$5 > n )); then
        echo "iptables: Index of insertion too big." >&2
        exit 1
    fi
fi
exec "$TEST_ROOT/mocks/stateful/iptables" "\$@"
EOF
    chmod +x "$BATS_TEST_TMPDIR/strict_ipt/iptables"

    PATH="$BATS_TEST_TMPDIR/strict_ipt:$PATH" run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"

    run iptables -t mangle -S XRAY_TPROXY
    assert_success
    assert_line --index 3 "-A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN"
    assert_line --index 4 "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
}

@test "vpn-director: ensure-routes detects deleted Rule 4b in XRAY_TPROXY and restores it" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"

    # Delete Rule 4b from live XRAY_TPROXY while svcroute and VPD_VPN_ONLY_FORCED stay intact.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run iptables -t mangle -S XRAY_TPROXY
    refute_line --partial "VPD_VPN_ONLY_FORCED"

    run_cli ensure-routes
    assert_success
    assert_output --partial "VPN-only forced routes drifted; reapplying VPN-only routes offline"
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active" and .routes.anthropic.bypass_ok == true' >/dev/null
}

@test "vpn-director: _ensure_xray_forced_bypass_rule inserts Rule 4b before -j TPROXY when a misplaced copy sits after -j TPROXY" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Misplaced Rule 4b after -j TPROXY must not satisfy the check.
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set ! --match-set XRAY_CLIENTS src -j RETURN
    iptables -t mangle -A XRAY_TPROXY -j MARK --set-xmark 0x200/0x200
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -d 127.0.0.0/8 -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"

    run iptables -t mangle -S XRAY_TPROXY
    assert_success
    assert_line --index 3 "-A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN"
    assert_line --index 4 "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    assert_line --index 6 "-A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100"

    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active" and .routes.anthropic.bypass_ok == true' >/dev/null
}

@test "vpn-director: apply vpn-only escalates offline on guard_layout_moved (pref_base) and guard_direct_mark_moved (direct_mark)" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line $'16894:\tfrom all fwmark 0x200/0x200 lookup main'

    # 1. Change pref_base while XRAY_TPROXY is live -> guard_layout_moved escalates apply vpn-only
    # offline to _apply_all_routing (zero _ensure_ipsets calls), moving both Xray/TD and svcroute rules.
    forced_cfg '.advanced.tunnel_director.pref_base = 20000 | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run bash -c '
        script=$1
        source "$script" --source-only apply vpn-only
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "moved the direct rule from preference 16894 to 20510"
    assert_output --partial "this apply runs in full"
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    run ip rule show
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2001'
    assert_line $'20510:\tfrom all fwmark 0x200/0x200 lookup main'
    refute_line --partial "16382:"
    refute_line --partial "16894:"

    # 2. Change direct_mark while XRAY_TPROXY is live -> guard_direct_mark_moved escalates apply vpn-only
    # offline to _apply_all_routing so XRAY_TPROXY and the direct rule move together.
    forced_cfg '.advanced.tunnel_director.pref_base = 20000 | .advanced.tunnel_director.direct_mark = "0x400" | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run bash -c '
        script=$1
        source "$script" --source-only apply vpn-only
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "changed the direct mark from 0x200 to 0x400"
    assert_output --partial "this apply runs in full"
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    run ip rule show
    assert_line $'20510:\tfrom all fwmark 0x400/0x400 lookup main'
    run iptables -t mangle -S XRAY_TPROXY
    assert_line --partial "--set-xmark 0x400/0x400"
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
}

# A Tunnel-Director-only router (TUN_DIR in mangle, no XRAY_TPROXY: Xray stopped). apply vpn-only
# alone syncs only the service routes: after a pref_base change they would move to the new
# pref_base - 2/-1 while TUN_DIR's lookup and block rules, the direct rule and the guards stayed at
# the former base. After a direct_mark change TUN_DIR would keep setting the former bit. Both run
# in full instead, offline, with a WARN naming Tunnel Director's rules.
@test "vpn-director: apply vpn-only on a Tunnel-Director-only router escalates offline on guard_layout_moved and guard_direct_mark_moved" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run_cli stop xray
    assert_success
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    assert_equal "$(cat "$GUARD_STATE_DIR/direct")" 16894
    run ip rule show
    assert_line $'16384:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    # 1. pref_base moved: the direct rule's record (16894) is no longer the configured preference.
    forced_cfg '.advanced.tunnel_director.pref_base = 20000 | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run bash -c '
        script=$1
        source "$script" --source-only apply vpn-only
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "pref_base, mark_mask or mark_shift moved the direct rule from preference 16894 to 20510 since the last apply; Tunnel Director's rules have to move with it, so this apply rebuilds Tunnel Director"
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    # Stopped Xray must remain stopped (not restarted by TD-only layout escalation).
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    run ip rule show
    assert_line $'20000:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'20510:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2001'
    refute_line --regexp '^16[0-9]{3}:'

    # 2. direct_mark changed on the same Tunnel-Director-only router (Xray is still stopped).
    forced_cfg '.advanced.tunnel_director.pref_base = 20000 | .advanced.tunnel_director.direct_mark = "0x400" | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run bash -c '
        script=$1
        source "$script" --source-only apply vpn-only
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS $*" >&2; return 99; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    assert_output --partial "direct_mark or a mark mask changed the direct mark from 0x200 to 0x400 since the last apply; Tunnel Director's rules have to move with it, so this apply rebuilds Tunnel Director"
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    run ip rule show
    assert_line $'20510:\tfrom all fwmark 0x400/0x400 lookup main'
    run iptables -t mangle -S TUN_DIR
    assert_line --partial "--set-xmark 0x400/0x400"
    refute_line --partial "--set-xmark 0x200/0x200"
}

@test "vpn-director: ensure-routes repairs VPD_VPN_ONLY_FORCED and Rule 4b drift while TUN_DIR_STOPPED_FILE is set without starting Tunnel Director" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success

    run_cli stop tunnel
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"

    # 1. Delete Rule 4b from live XRAY_TPROXY while Tunnel Director is stopped -> ensure-routes restores it
    #    in-place (and refreshes mangle.rules) without starting Tunnel Director or clearing TUN_DIR_STOPPED_FILE.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "degraded" and .routes.anthropic.bypass_ok == false' >/dev/null

    run_cli ensure-routes
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_line --index 3 "-A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN"
    assert_line --index 4 "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    run grep -Fq -- "-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN" "$FWSNAP_DIR/mangle.rules"
    assert_success
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "stopped" and .routes.anthropic.bypass_ok == true' >/dev/null

    # 2. Flush VPD_VPN_ONLY_FORCED while Tunnel Director is stopped -> ensure-routes repopulates it
    #    without starting Tunnel Director or clearing TUN_DIR_STOPPED_FILE.
    ipset flush VPD_VPN_ONLY_FORCED
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "degraded" and .routes.anthropic.bypass_ok == false' >/dev/null

    run_cli ensure-routes
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run ipset test VPD_VPN_ONLY_FORCED 153.61.0.0/16
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 160.79.104.0/21
    assert_success
    run ipset test VPD_VPN_ONLY_FORCED 216.73.216.0/22
    assert_success
    run ip rule show
    refute_line --partial "16382:"
    refute_line --partial "16383:"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "stopped" and .routes.anthropic.bypass_ok == true' >/dev/null
}

@test "vpn-director: apply vpn-only installs Rule 4b in active XRAY_TPROXY_NEW when PREROUTING jumps to _NEW" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Simulate failed rename in swap_fw_chain: XRAY_TPROXY is absent, PREROUTING jumps to XRAY_TPROXY_NEW without Rule 4b.
    iptables -t mangle -N XRAY_TPROXY_NEW
    iptables -t mangle -A XRAY_TPROXY_NEW -m set ! --match-set XRAY_CLIENTS src -j RETURN
    iptables -t mangle -A XRAY_TPROXY_NEW -j MARK --set-xmark 0x200/0x200
    iptables -t mangle -A XRAY_TPROXY_NEW -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY_NEW -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY_NEW

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"

    run iptables -t mangle -S XRAY_TPROXY_NEW
    assert_success
    assert_line --index 3 "-A XRAY_TPROXY_NEW -m set --match-set TPROXY_BYPASS dst -j RETURN"
    assert_line --index 4 "-A XRAY_TPROXY_NEW -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    assert_line --index 5 "-A XRAY_TPROXY_NEW -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100"

    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active" and .routes.anthropic.bypass_ok == true' >/dev/null
}

# stale_xray_snapshot [<rule>...] - a mangle.rules that declares XRAY_TPROXY as an earlier apply
# left it, with <rule>s between TPROXY_BYPASS's RETURN and the TPROXY rules, then its jump.
stale_xray_snapshot() {
    mkdir -p "$FWSNAP_DIR"
    {
        printf '%s\n' '*mangle' ':XRAY_TPROXY - [0:0]' \
            '-A XRAY_TPROXY -m set ! --match-set XRAY_CLIENTS src -j RETURN' \
            '-A XRAY_TPROXY -j MARK --set-xmark 0x200/0x200' \
            '-A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN'
        [[ $# -eq 0 ]] || printf -- '-A XRAY_TPROXY %s\n' "$@"
        printf '%s\n' '-A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100' \
            '-I PREROUTING 1 -i br0 -j XRAY_TPROXY' COMMIT
    } > "$FWSNAP_DIR/mangle.rules"
}

# An interrupted swap: XRAY_TPROXY_NEW is the live chain and XRAY_TPROXY is gone, so apply vpn-only
# refreshes nat.rules alone and keeps the mangle.rules of an earlier apply. One whose XRAY_TPROXY has
# no Rule 4b would TPROXY forced-service traffic once a rebuild restored it: it goes. One that holds
# Rule 4b stays.
@test "vpn-director: apply vpn-only during an interrupted Xray swap removes a kept mangle.rules without Rule 4b and keeps one with it" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    iptables -t mangle -N XRAY_TPROXY_NEW
    iptables -t mangle -A XRAY_TPROXY_NEW -m set ! --match-set XRAY_CLIENTS src -j RETURN
    iptables -t mangle -A XRAY_TPROXY_NEW -j MARK --set-xmark 0x200/0x200
    iptables -t mangle -A XRAY_TPROXY_NEW -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY_NEW -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY_NEW
    stale_xray_snapshot

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    assert_output --partial "Firewall snapshot: mangle.rules restores XRAY_TPROXY without the forced VPN-only bypass (Rule 4b); removed"
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    run iptables -t mangle -S XRAY_TPROXY_NEW
    assert_line "-A XRAY_TPROXY_NEW -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"

    stale_xray_snapshot '-m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN'
    local want
    want="$(cat "$FWSNAP_DIR/mangle.rules")"

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    refute_output --partial "Firewall snapshot: mangle.rules restores"
    assert_equal "$(cat "$FWSNAP_DIR/mangle.rules")" "$want"
}

# Tunnel Director stopped and Rule 4b already in the live XRAY_TPROXY: apply vpn-only writes no new
# snapshot, and a kept mangle.rules whose XRAY_TPROXY has no Rule 4b goes all the same.
@test "vpn-director: apply vpn-only with Tunnel Director stopped removes a kept mangle.rules without Rule 4b" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli apply
    assert_success
    run_cli stop tunnel
    assert_success
    [ -f "$TUN_DIR_STOPPED_FILE" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
    stale_xray_snapshot

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    refute_output --partial "UNEXPECTED_"
    assert_output --partial "Firewall snapshot: mangle.rules restores XRAY_TPROXY without the forced VPN-only bypass (Rule 4b); removed"
    [ ! -e "$FWSNAP_DIR/mangle.rules" ]
    [ -f "$TUN_DIR_STOPPED_FILE" ]
}

@test "vpn-director: apply tunnel restores Rule 4b before _ensure_ipsets fails on missing country list" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success

    # Delete Rule 4b from live XRAY_TPROXY while Tunnel Director is running.
    iptables -t mangle -D XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN

    # Run cmd_apply tunnel with _ensure_ipsets failing (simulating unavailable country list download).
    run bash -c '
        script=$1
        source "$script" --source-only apply tunnel
        _load_modules
        acquire_lock() { :; }
        _ensure_ipsets() { return 1; }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_failure 1

    # Rule 4b MUST already be restored in live XRAY_TPROXY despite _ensure_ipsets failure.
    run iptables -t mangle -S XRAY_TPROXY
    assert_success
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
}

@test "vpn-director: stop -> apply tunnel -> apply vpn-only updates svcroute while preserving VPD_STOPPED_FILE" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success

    # Full stop writes VPD_STOPPED_FILE and clears TUN_DIR/svcroute.
    run_cli stop
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ ! -e "$TUN_DIR_STARTED_FILE" ]
    run ip rule show
    refute_line --partial "16382:"

    # Explicit apply tunnel brings Tunnel Director and svcroute back while keeping VPD_STOPPED_FILE for watchd.
    run_cli apply tunnel
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ -f "$TUN_DIR_STARTED_FILE" ]
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output --partial "anthropic ovpnc1"

    # Switching forced tunnel via apply vpn-only MUST update svcroute to ovpnc2 while keeping VPD_STOPPED_FILE.
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc2"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ -f "$TUN_DIR_STARTED_FILE" ]
    run cat "$GUARD_STATE_DIR/svcroute.tables"
    assert_output --partial "anthropic ovpnc2"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.stopped == true and .routes.anthropic.tunnel == "ovpnc2" and .routes.anthropic.state == "active"' >/dev/null
}

@test "vpn-director: full apply keeps early fail-closed filter before boot wait and refreshes strict egress iface once ready" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    local boot_done="$BATS_TEST_TMPDIR/boot_wait_done"
    local early_rules="$BATS_TEST_TMPDIR/early_vpd_vpn_only.txt"
    run bash -c '
        script=$1
        boot_done=$2
        early_rules=$3
        source "$script" --source-only apply
        _load_modules
        acquire_lock() { :; }
        eval "_orig_vpd_tunnel_iface() $(declare -f vpd_tunnel_iface | tail -n +2)"
        vpd_tunnel_iface() {
            if [[ ! -f $boot_done ]]; then
                return 1
            fi
            _orig_vpd_tunnel_iface "$@"
        }
        _ipset_boot_wait() {
            iptables -t filter -S VPD_VPN_ONLY > "$early_rules"
            : > "$boot_done"
        }
        cmd_apply
    ' -- "$SCRIPTS_DIR/vpn-director.sh" "$boot_done" "$early_rules"
    assert_success

    # Before boot wait: fail-closed REJECT rule was in place with NO -o tun11 -j RETURN.
    run cat "$early_rules"
    assert_line --partial "-A VPD_VPN_ONLY -d 153.61.0.0/16 -j REJECT"
    refute_line --partial "-o tun11 -j RETURN"

    # After full apply completed: filter, state, and status MUST reflect tun11 and active!
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.iface == "tun11" and .routes.anthropic.state == "active" and .routes.anthropic.route_ok == true' >/dev/null
}

@test "vpn-director: ensure-routes restores deleted strict per-CIDR allow rule in VPD_VPN_ONLY" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"

    # Delete strict allow rule while keeping VPD_VPN_ONLY chain non-empty and FORWARD/OUTPUT #1 jumps intact.
    iptables -t filter -D VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "degraded"' >/dev/null

    run_cli ensure-routes
    assert_success
    run iptables -t filter -S VPD_VPN_ONLY
    assert_line "-A VPD_VPN_ONLY -d 153.61.0.0/16 -o tun11 -j RETURN"
    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.state == "active"' >/dev/null
}

@test "vpn-director: stop tunnel refuses to tear down routes when marker cannot be written (including write error)" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    # 1. Symlinked marker target -> exit 1 and keep routes/svcroute intact.
    mkdir -p "$BATS_TEST_TMPDIR/td"
    ln -s "$BATS_TEST_TMPDIR/sym_target" "$BATS_TEST_TMPDIR/td/stopped"
    TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/td/stopped" run_cli stop tunnel
    assert_failure 1
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
    rm -f "$BATS_TEST_TMPDIR/td/stopped"

    # 2. Directory at marker path (causes printf redirection failure inside _write_safe_marker) -> exit 1 and keep routes.
    mkdir -p "$BATS_TEST_TMPDIR/td/stopped_is_dir"
    TUN_DIR_STOPPED_FILE="$BATS_TEST_TMPDIR/td/stopped_is_dir" run_cli stop tunnel
    assert_failure 1
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
    rmdir "$BATS_TEST_TMPDIR/td/stopped_is_dir"
}

@test "vpn-director: apply vpn-only inserts unconditional Rule 4b even when a restricted RETURN rule already exists before TPROXY" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Pre-populate XRAY_TPROXY with a TCP-only RETURN rule for VPD_VPN_ONLY_FORCED before TPROXY.
    ipset create -exist VPD_VPN_ONLY_FORCED hash:net family inet
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -p tcp -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x1/0x1

    run_cli apply vpn-only
    assert_success

    # Unconditional Rule 4b must have been inserted before TPROXY.
    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"
}

@test "vpn-director: apply vpn-only installs Rule 4b in PREROUTING-hooked Xray chain even after advanced.xray.chain changed in config" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}} | .advanced.xray.chain = "XRAY_CUSTOM"'

    # Legacy chain XRAY_TPROXY is still wired in mangle PREROUTING without Rule 4b;
    # new chain XRAY_CUSTOM has not been applied yet.
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY

    run_cli apply vpn-only
    assert_success

    run iptables -t mangle -S XRAY_TPROXY
    assert_line "-A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN"

    run --separate-stderr "$SCRIPTS_DIR/vpn-director.sh" status vpn-only --json
    assert_success
    echo "$output" | jq -e '.routes.anthropic.bypass_ok == true' >/dev/null
}

@test "vpn-director: apply vpn-only does not inject Rule 4b into unrelated third-party TPROXY chain in PREROUTING" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    iptables -t mangle -N CLASH_TPROXY
    iptables -t mangle -A CLASH_TPROXY -m set ! --match-set CLASH_LAN src -j RETURN
    iptables -t mangle -A CLASH_TPROXY -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1/0x1
    iptables -t mangle -I PREROUTING 1 -i br0 -j CLASH_TPROXY

    run_cli apply vpn-only
    assert_success

    run iptables -t mangle -S CLASH_TPROXY
    refute_line --partial "VPD_VPN_ONLY_FORCED"
}

@test "vpn-director: apply tunnel fails when mandatory Rule 4b insertion into live Xray chain is rejected" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    # Live XRAY_TPROXY without Rule 4b.
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY

    # Wrap iptables in PATH to reject inserting/appending Rule 4b (VPD_VPN_ONLY_FORCED) into XRAY_TPROXY.
    local wrap_dir="$BATS_TEST_TMPDIR/ipt_wrap"
    mkdir -p "$wrap_dir"
    local real_ipt
    real_ipt="$(command -v iptables)"
    cat > "$wrap_dir/iptables" <<EOF
#!/bin/bash
if [[ \$* == *"XRAY_TPROXY"* && \$* == *"VPD_VPN_ONLY_FORCED"* && ( \$* == *" -I "* || \$* == *" -A "* ) ]]; then
    exit 1
fi
exec "$real_ipt" "\$@"
EOF
    chmod +x "$wrap_dir/iptables"

    PATH="$wrap_dir:$PATH" run_cli apply tunnel
    assert_failure
}

@test "vpn-director: ensure-routes repairs drifted svcroute offline even when another tunnel's country ipset cannot be downloaded" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}} | .tunnel_director.tunnels.wgc1 = {"clients": ["192.168.1.50"], "exclude": ["ru"]}'

    ipset create -exist ru hash:net family inet
    ipset add ru 198.51.100.0/24
    run_cli apply
    assert_success
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'

    # Simulate missing country ipset + failing _ensure_ipsets while one svcroute rule drifted.
    ipset destroy ru
    ip rule del pref 16382 from all to 153.61.0.0/16 lookup 2001

    run bash -c '
        script=$1
        source "$script" --source-only ensure-routes
        _load_common
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS" >&2; return 1; }
        cmd_ensure_routes
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    run ip rule show
    assert_line --partial 'from all to 153.61.0.0/16 lookup 2001'
}

@test "vpn-director: apply vpn-only updates svcroute without rebuilding TUN_DIR when regular tunnel exclude ipset is unavailable" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": [], "routes": {}} | .tunnel_director.tunnels.wgc1 = {"clients": ["192.168.1.50"], "exclude": ["ru"]}'

    ipset create -exist ru hash:net family inet
    ipset add ru 198.51.100.0/24
    run_cli apply
    assert_success
    run iptables -t mangle -S TUN_DIR
    assert_line --partial "-m set --match-set ru dst"

    # Operator saved a new country exclude "us" for wgc1 (not downloaded yet) AND enabled forced
    # routing for anthropic via ovpnc1, then runs `apply vpn-only` while both ru/us ipsets report missing.
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}} | .tunnel_director.tunnels.wgc1 = {"clients": ["192.168.1.50"], "exclude": ["ru", "us"]}'
    local wrap_dir="$BATS_TEST_TMPDIR/ipset_missing_country"
    mkdir -p "$wrap_dir"
    local real_ipset
    real_ipset="$(command -v ipset)"
    cat > "$wrap_dir/ipset" <<EOF
#!/bin/bash
if [[ \$1 == list && ( \$* == *" ru"* || \$* == *" us"* ) ]]; then
    exit 1
fi
exec "$real_ipset" "\$@"
EOF
    chmod +x "$wrap_dir/ipset"

    PATH="$wrap_dir:$PATH" run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success

    # Live TUN_DIR must NOT have been rebuilt (ru exclusion stays intact) while svcroute is applied.
    run iptables -t mangle -S TUN_DIR
    assert_line --partial "-m set --match-set ru dst"
    refute_line --partial "-m set --match-set us dst"
    run ip rule show
    assert_line $'16382:\tfrom all to 153.61.0.0/16 lookup 2001'
}

@test "vpn-director: apply vpn-only prints failure reason on its last line when Rule 4b fails after Tunnel Director succeeds" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY

    local wrap_dir="$BATS_TEST_TMPDIR/ipt_wrap_lastline"
    mkdir -p "$wrap_dir"
    local real_ipt
    real_ipt="$(command -v iptables)"
    cat > "$wrap_dir/iptables" <<EOF
#!/bin/bash
if [[ \$* == *"XRAY_TPROXY"* && \$* == *"VPD_VPN_ONLY_FORCED"* && ( \$* == *" -I "* || \$* == *" -A "* ) ]]; then
    exit 1
fi
exec "$real_ipt" "\$@"
EOF
    chmod +x "$wrap_dir/iptables"

    PATH="$wrap_dir:$PATH" run_cli_apply_vpnonly_no_net apply vpn-only
    assert_failure 1

    local last_line
    last_line="$(printf '%s\n' "$output" | awk 'NF { line = $0 } END { print line }')"
    [[ $last_line == *"ERROR"* && $last_line == *"Rule 4b"* ]]
    [[ $last_line != *"All rules applied successfully"* ]]
}

@test "vpn-director: apply vpn-only updates nat.rules for route-only interface tunnel even when Xray is off or Rule 4b already exists" {
    forced_env_init
    export VPD_RESTORE_PATH="$TEST_ROOT/mocks/stateful:$TEST_ROOT/mocks:/usr/bin:/bin"
    ip_links "awg1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420"
    forced_cfg '.tunnel_director.interfaces = ["awg1"] | .tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "awg1"}}'

    # 1. Xray is off (_XRAY_FORCED_BYPASS_MAIN_MODIFIED=0): apply vpn-only installs MASQUERADE
    #    for route-only awg1 and MUST save nat.rules so nat-start can restore it.
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f "$FWSNAP_DIR/nat.rules" ]
    run cat "$FWSNAP_DIR/nat.rules"
    assert_output -- '-o awg1 -j MASQUERADE'

    # Simulate firmware NAT rebuild flushing POSTROUTING -> fwsnap-restore.sh nat restores MASQUERADE.
    iptables -t nat -F POSTROUTING
    run "$SCRIPTS_DIR/lib/fwsnap-restore.sh" nat
    assert_success
    run iptables -t nat -S POSTROUTING
    assert_line -- '-A POSTROUTING -o awg1 -j MASQUERADE'

    # 2. Switch awg1 -> block via apply vpn-only: nat.rules MUST be removed so stale MASQUERADE is not restored.
    forced_cfg '.tunnel_director.interfaces = ["awg1"] | .tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ ! -e "$FWSNAP_DIR/nat.rules" ]

    # 3. Xray is active and ALREADY has Rule 4b (_XRAY_FORCED_BYPASS_MAIN_MODIFIED=0):
    #    switch block -> awg1 via apply vpn-only -> nat.rules AND mangle.rules TCPMSS MUST update.
    iptables -t mangle -N XRAY_TPROXY
    iptables -t mangle -A XRAY_TPROXY -m set --match-set TPROXY_BYPASS dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -m set --match-set VPD_VPN_ONLY_FORCED dst -j RETURN
    iptables -t mangle -A XRAY_TPROXY -p tcp -j TPROXY --on-port 12345 --tproxy-mark 0x100/0x100
    iptables -t mangle -I PREROUTING 1 -i br0 -j XRAY_TPROXY

    forced_cfg '.tunnel_director.interfaces = ["awg1"] | .tunnel_director.tunnels = {} | .xray.clients = [] | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "awg1"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f "$FWSNAP_DIR/nat.rules" ]
    run cat "$FWSNAP_DIR/nat.rules"
    assert_output -- '-o awg1 -j MASQUERADE'
    [ -f "$FWSNAP_DIR/mangle.rules" ]
    run grep -F -- "-o awg1 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" "$FWSNAP_DIR/mangle.rules"
    assert_success

    # 4. Interrupted TUN_DIR rename (TUN_DIR_NEW exists without TUN_DIR): apply vpn-only refreshes
    #    nat.rules without clobbering the prior mangle.rules snapshot.
    local saved_mangle
    saved_mangle="$(cat "$FWSNAP_DIR/mangle.rules")"
    iptables -t mangle -N TUN_DIR_NEW
    iptables -t mangle -A TUN_DIR_NEW -s 192.168.1.50 -m mark --mark 0x0/0xff0000 -j MARK --set-xmark 0x20000/0xff0000
    iptables -t mangle -A PREROUTING -i br0 -m mark --mark 0x0/0xff0000 -j TUN_DIR_NEW
    rm -f "$FWSNAP_DIR/nat.rules"

    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success
    [ -f "$FWSNAP_DIR/nat.rules" ]
    run cat "$FWSNAP_DIR/nat.rules"
    assert_output -- '-o awg1 -j MASQUERADE'
    assert_equal "$(cat "$FWSNAP_DIR/mangle.rules")" "$saved_mangle"
}

@test "vpn-director: ensure-routes recovers lost default route of UP forced tunnel via offline apply vpn-only when another tunnel's country ipset fails" {
    forced_env_init
    ip_links "wgc1 <POINTOPOINT,NOARP,UP,LOWER_UP> 1420" "tun11 <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> 1500"
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}} | .tunnel_director.tunnels.wgc1 = {"clients": ["192.168.1.50"], "exclude": ["ru"]}'

    ipset create -exist ru hash:net family inet
    ipset add ru 198.51.100.0/24
    run_cli apply
    assert_success
    run ip route show table 2001
    assert_line --partial 'default'

    # Simulate tun11 coming back UP with its routing table emptied (svcroute ip rules still intact),
    # while wgc1's country ipset "ru" cannot be downloaded.
    ipset destroy ru
    ip route flush table 2001

    run bash -c '
        script=$1
        source "$script" --source-only ensure-routes
        _load_common
        acquire_lock() { :; }
        _ensure_ipsets() { echo "UNEXPECTED_ENSURE_IPSETS" >&2; return 1; }
        cmd_ensure_routes
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_success
    refute_output --partial "UNEXPECTED_ENSURE_IPSETS"
    run ip route show table 2001
    assert_line --partial 'default'
    assert_line --partial 'dev tun11'
}

# An offline VPN-only repair that fails every minute must not keep the minute check from putting
# back the route another tunnel lost. Here svcroute.lines is lost, so guard_sync_svcroute takes the
# live service routes for foreign ones and refuses ("Lost svcroute.lines", packet-flow.md), while
# wgc1 came back UP with its table emptied: the repair fails on its own, apply tunnel still runs,
# and the run reports the repair's failure after it.
@test "vpn-director: ensure-routes puts back a lost tunnel route while the offline VPN-only repair keeps failing" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    ipset create -exist ru hash:net family inet
    ipset add ru 198.51.100.0/24
    run_cli apply
    assert_success
    run ip route show table 2000
    assert_line --partial 'default dev wgc1'

    rm -f "$GUARD_STATE_DIR/svcroute.lines"
    ip route flush table 2000

    run bash -c '
        script=$1
        source "$script" --source-only ensure-routes
        _load_common
        acquire_lock() { :; }
        _ensure_ipsets() { :; }
        cmd_ensure_routes
    ' -- "$SCRIPTS_DIR/vpn-director.sh"
    assert_failure 1
    assert_output --partial "VPN-only forced routes drifted; reapplying VPN-only routes offline"
    assert_output --partial "VPN-only apply incomplete: failed to apply forced service routes (svcroute)"
    assert_output --partial "Tunnel interface back without its route: wgc1; applying Tunnel Director"
    run ip route show table 2000
    assert_line --partial 'default dev wgc1'
}

@test "vpn-director: stop -> apply tunnel -> pref_base change -> apply vpn-only moves Tunnel Director without restarting stopped Xray" {
    forced_env_init
    forced_cfg '.vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'

    run_cli apply
    assert_success
    run_cli stop
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    run_cli apply tunnel
    assert_success
    [ -f "$VPD_STOPPED_FILE" ]
    [ -f "$TUN_DIR_STARTED_FILE" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure

    # Move pref_base while Xray is stopped and only Tunnel Director is running.
    forced_cfg '.advanced.tunnel_director.pref_base = 20000 | .vpn_only = {"services": ["anthropic"], "routes": {"anthropic": "ovpnc1"}}'
    run_cli_apply_vpnonly_no_net apply vpn-only
    assert_success

    # Global stop marker stays, Xray stays stopped (not re-enabled!), and TD/svcroute moved to 20000/19998.
    [ -f "$VPD_STOPPED_FILE" ]
    run iptables -t mangle -S XRAY_TPROXY
    assert_failure
    run ip rule show
    assert_line $'20000:\tfrom all fwmark 0x10000/0xff0000 lookup 2000'
    assert_line $'20510:\tfrom all fwmark 0x200/0x200 lookup main'
    assert_line $'19998:\tfrom all to 153.61.0.0/16 lookup 2001'
    refute_line --regexp '^16[0-9]{3}:'
}

@test "vpn-director: a full apply carves a WireGuard endpoint written as an address before its first VPN-only apply" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg '.vpn_only.services = ["cloudflare"]'
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/nvram" <<EOS
#!/bin/bash
[[ "\$*" == "get wgc1_ep_addr" ]] && { echo 162.159.195.4; exit 0; }
exec "$TEST_ROOT/mocks/nvram" "\$@"
EOS
    chmod +x "$BATS_TEST_TMPDIR/bin/nvram"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"

    run_cli apply
    assert_success
    refute_output --partial "applying VPN-only again"
    run grep -Fx "162.159.195.4 vpn endpoint 162.159.195.4" "$VPN_ONLY_EXEMPT_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_failure
    run ipset test VPD_VPN_ONLY 162.159.195.5
    assert_success
}

@test "vpn-director: a full apply carves a WireGuard endpoint known by name once DNS answers, and applies vpn-only again only then" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg '.vpn_only.services = ["cloudflare"]'
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/nvram" <<EOS
#!/bin/bash
[[ "\$*" == "get wgc1_ep_addr" ]] && { echo warp.example.net; exit 0; }
exec "$TEST_ROOT/mocks/nvram" "\$@"
EOS
    cat > "$BATS_TEST_TMPDIR/bin/nslookup" <<EOS
#!/bin/bash
if [[ "\$1" == "warp.example.net" ]]; then
    printf 'Server: 8.8.8.8\nAddress: 8.8.8.8#53\n\nName: warp.example.net\nAddress: 162.159.195.4\n'
    exit 0
fi
exec "$TEST_ROOT/mocks/nslookup" "\$@"
EOS
    chmod +x "$BATS_TEST_TMPDIR/bin/nvram" "$BATS_TEST_TMPDIR/bin/nslookup"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"

    run_cli apply
    assert_success
    assert_output --partial "applying VPN-only again"
    run grep -Fx "162.159.195.4 vpn endpoint warp.example.net" "$VPN_ONLY_EXEMPT_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_failure

    # The next full apply finds the same plumbing: VPN-only runs once.
    run_cli apply
    assert_success
    refute_output --partial "applying VPN-only again"
}

@test "vpn-director: a full apply writes the carve-out list while VPN-only is off, so apply vpn-only carves at once" {
    use_stateful_iptables
    use_stateful_ipset
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/nvram" <<EOS
#!/bin/bash
[[ "\$*" == "get wgc1_ep_addr" ]] && { echo 162.159.195.4; exit 0; }
exec "$TEST_ROOT/mocks/nvram" "\$@"
EOS
    chmod +x "$BATS_TEST_TMPDIR/bin/nvram"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"

    run_cli apply
    assert_success
    run grep -Fx "162.159.195.4 vpn endpoint 162.159.195.4" "$VPN_ONLY_EXEMPT_FILE"
    assert_success

    vpnonly_cfg '.vpn_only.services = ["cloudflare"]'
    run_cli_nolock apply vpn-only
    assert_success
    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_failure
    run ipset test VPD_VPN_ONLY 162.159.195.5
    assert_success
}

@test "vpn-director: an escalated apply tunnel refreshes carve-outs before applying VPN-only" {
    use_stateful_iptables
    use_stateful_ipset
    vpnonly_cfg '.vpn_only.services = ["cloudflare"]'

    # Initial full apply without the WireGuard endpoint configured yet.
    run_cli apply
    assert_success
    run grep -Fx "162.159.195.4 vpn endpoint warp.example.net" "$VPN_ONLY_EXEMPT_FILE"
    assert_failure
    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_success

    # Configure a hostname endpoint inside Cloudflare and blow the fuse so apply tunnel runs in full.
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/nvram" <<EOS
#!/bin/bash
[[ "\$*" == "get wgc1_ep_addr" ]] && { echo warp.example.net; exit 0; }
exec "$TEST_ROOT/mocks/nvram" "\$@"
EOS
    cat > "$BATS_TEST_TMPDIR/bin/nslookup" <<EOS
#!/bin/bash
if [[ "\$1" == "warp.example.net" ]]; then
    printf 'Server: 8.8.8.8\nAddress: 8.8.8.8#53\n\nName: warp.example.net\nAddress: 162.159.195.4\n'
    exit 0
fi
exec "$TEST_ROOT/mocks/nslookup" "\$@"
EOS
    chmod +x "$BATS_TEST_TMPDIR/bin/nvram" "$BATS_TEST_TMPDIR/bin/nslookup"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    ip rule flush

    run_cli apply tunnel
    assert_success
    assert_output --partial "this apply runs in full"
    run grep -Fx "162.159.195.4 vpn endpoint warp.example.net" "$VPN_ONLY_EXEMPT_FILE"
    assert_success
    run ipset test VPD_VPN_ONLY 162.159.195.4
    assert_failure
    run ipset test VPD_VPN_ONLY 162.159.195.5
    assert_success
}
