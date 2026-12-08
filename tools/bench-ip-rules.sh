#!/bin/sh
# bench-ip-rules.sh - what a long ip rule list costs this router (a development tool, not shipped)
#
# VPN-only's forced-tunnel mode puts two ip rules per forced prefix ahead of Tunnel Director's,
# and the kernel walks the rule list for every packet it routes. This script measures that walk
# on the router itself: it adds BENCH_N dummy rules "pref BENCH_PREF to 198.<18|19>.X.0/24 prohibit"
# (the RFC 2544 benchmarking range 198.18.0.0/15, which no real traffic uses), times BENCH_M route
# lookups and `vpn-director.sh ensure-routes` with and without them, and deletes exactly those rules
# again. The rule list afterwards is compared with a snapshot taken before.
#
# Safety: it refuses to run when BENCH_PREF holds any rule or a rule mentions 198.18.0.0/15, and it
# deletes its rules on any exit. A watchdog deletes them after 10 minutes if the script is killed.
#
# Usage, as root on the router (Asuswrt-Merlin or KeeneticOS with Entware's ip-full):
#   BENCH_SRC=<a LAN client's address> sh bench-ip-rules.sh
# Optional: BENCH_IIF (LAN bridge, default br0), BENCH_N (rules, default 300), BENCH_M (lookups,
# default 20000), BENCH_PREF (default 16000), BENCH_DST (default 1.2.3.4).
#
# Reading it: (lookups with - lookups without) / BENCH_M / BENCH_N is the cost of one rule per
# routed packet (about 40 ns on an RT-AX86U). The ensure-routes difference is what the minute
# check pays for the longer list.
PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
SRC="${BENCH_SRC:-}"
IIF="${BENCH_IIF:-br0}"
N="${BENCH_N:-300}"
M="${BENCH_M:-20000}"
PREF="${BENCH_PREF:-16000}"
DST="${BENCH_DST:-1.2.3.4}"
VPD="/opt/vpn-director/vpn-director.sh"
DIR=/tmp/vpd-bench
B=$DIR/lookups.batch
DEL=$DIR/del.batch
SNAP=$DIR/rules.before
WD_FILE=/tmp/vpd-bench.watchdog.batch
WD_PID=

if [ -z "$SRC" ]; then
    echo "usage: BENCH_SRC=<a LAN client's address> sh $0" >&2
    exit 2
fi
if [ "$N" -gt 512 ] 2>/dev/null; then
    echo "ABORT: BENCH_N is at most 512 (the /24s of 198.18.0.0/15)" >&2
    exit 2
fi
if ! time true >/dev/null 2>&1; then
    echo "ABORT: no 'time' command (BusyBox's applet or Entware's time)" >&2
    exit 1
fi

rm -rf "$DIR"
mkdir -p "$DIR" || exit 1

cleanup() {
    if [ -f "$DEL" ]; then
        ip -force -batch "$DEL" >/dev/null 2>&1
    fi
    echo "cleanup: rules left at pref $PREF: $(ip rule show | grep -c "^$PREF:")"
    if [ -n "$WD_PID" ]; then
        kill "$WD_PID" 2>/dev/null
        rm -f "$WD_FILE"
    fi
    rm -rf "$DIR"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

if ip rule show | grep -q "^$PREF:"; then
    echo "ABORT: pref $PREF is in use"
    exit 1
fi
if ip rule show | grep -q "198\.1[89]\."; then
    echo "ABORT: a rule already mentions 198.18.0.0/15"
    exit 1
fi
if ! ip route get "$DST" from "$SRC" iif "$IIF"; then
    echo "ABORT: the test lookup fails (BENCH_SRC $SRC, BENCH_IIF $IIF)"
    exit 1
fi

ip rule show > "$SNAP"
i=0
while [ $i -lt "$N" ]; do
    sel="pref $PREF to 198.$((18 + i / 256)).$((i % 256)).0/24 prohibit"
    echo "ip rule add $sel || echo 'add failed: $sel' >&2" >> "$DIR/add.sh"
    echo "ip rule del $sel || echo 'del failed: $sel' >&2" >> "$DIR/del.sh"
    echo "rule del $sel" >> "$DEL"
    i=$((i + 1))
done
awk -v m="$M" -v d="$DST" -v s="$SRC" -v f="$IIF" \
    'BEGIN { for (i = 0; i < m; i++) print "route get " d " from " s " iif " f }' > "$B"

cp "$DEL" "$WD_FILE"
sh -c "trap '' HUP; sleep 600; ip -force -batch $WD_FILE >/dev/null 2>&1; rm -f $WD_FILE" \
    </dev/null >/dev/null 2>&1 &
WD_PID=$!

# t <label> <command>... - run the command, print its wall time (the time applet writes its report
# to stderr, which the redirection sends to a file).
t() {
    label=$1
    shift
    { time sh -c '"$@" >/dev/null 2>&1' sh "$@"; } 2> "$DIR/time.out"
    echo "$label: $(grep -E 'real|elapsed' "$DIR/time.out")"
}

# Start a few seconds after a minute boundary, clear of the minute cron.
while :; do
    s=$(date +%S)
    s=${s#0}
    [ "$s" -ge 3 ] && [ "$s" -le 10 ] && break
    sleep 1
done

echo "rules before: $(ip rule show | wc -l)"
t "lookups x$M baseline #1" ip -batch "$B"
t "lookups x$M baseline #2" ip -batch "$B"
t "lookups x$M baseline #3" ip -batch "$B"
if [ -x "$VPD" ]; then
    t "ensure-routes baseline #1" "$VPD" ensure-routes
    t "ensure-routes baseline #2" "$VPD" ensure-routes
fi

{ time sh "$DIR/add.sh"; } 2> "$DIR/time.out"
echo "add $N rules one process each: $(grep -E "real|elapsed|failed" "$DIR/time.out")"
echo "rules with dummies: $(ip rule show | wc -l) (at pref $PREF: $(ip rule show | grep -c "^$PREF:"))"
t "lookups x$M with $N #1" ip -batch "$B"
t "lookups x$M with $N #2" ip -batch "$B"
t "lookups x$M with $N #3" ip -batch "$B"
if [ -x "$VPD" ]; then
    t "ensure-routes with $N #1" "$VPD" ensure-routes
    t "ensure-routes with $N #2" "$VPD" ensure-routes
fi

{ time sh "$DIR/del.sh"; } 2> "$DIR/time.out"
echo "delete $N rules one process each: $(grep -E "real|elapsed|failed" "$DIR/time.out")"
echo "rules after: $(ip rule show | wc -l) (at pref $PREF: $(ip rule show | grep -c "^$PREF:"))"
t "lookups x$M after #1" ip -batch "$B"
t "lookups x$M after #2" ip -batch "$B"
t "lookups x$M after #3" ip -batch "$B"

echo "--- rule list diff (before vs now):"
ip rule show > "$DIR/rules.after"
diff "$SNAP" "$DIR/rules.after" && echo "identical"
echo "DONE"
