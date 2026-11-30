# Fresh Country Lists Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Country ipsets come from fresh geolocation lists (Loyalsoldier, the same through jsDelivr, then ipverse); a frozen, truncated or undownloadable list is never accepted silently; watchd sends a Telegram message when the lists go out of date and when they are fresh again.

**Architecture:** `lib/ipset.sh` validates every downloaded file line by line, measures it against the same source's last list, keeps per-country, per-source facts under `<data_dir>/ipsets/`, and turns them into a verdict that `update` writes to `<data_dir>/ipsets/freshness.json` before it applies. watchd reads that file once a minute (`internal/countrylists`), adds one rule of its own (no verdict for 7 days: the daily update is not running) and publishes transitions through its notification store (`ObserveCountryLists`); the bot delivers them unchanged.

**Tech Stack:** bash with POSIX awk (BusyBox 1.25 awk, gawk) and jq on the router; bats with bats-assert; Go (watchd, notifications); GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-11-30-fresh-country-lists-design.md`

## Global Constraints

- Sources, in order, as `IPSET_SOURCES` in `lib/ipset.sh`, one `<source id> <URL template>` per line, `{cc}` the country:
  - `Loyalsoldier https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/{cc}.txt`
  - `Loyalsoldier https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{cc}.txt`
  - `ipverse https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}-ipv4.txt`
- The FireHOL and ipdeny URLs and the constants that hold them go from code, tests, help and docs.
- The primary source id is `Loyalsoldier` (`IPSET_PRIMARY_SOURCE`); source ids are written as is in facts and messages.
- Size check: a file covering less than 80 % (`IPSET_MIN_SHARE=80`) of the addresses of the last list accepted from the same source is refused; a source with none is held to the list the set holds (facts `.addresses`, else the dump's count); with neither, any file with an IPv4 network passes. `IPSET_ACCEPT_SMALLER=1`, which `--force` sets on `update` and on `apply`, skips the size check; line validation always applies.
- Verdict rules: a required country with no list; no file accepted from Loyalsoldier for more than 7 days (`IPSET_STALE_DAYS=7`); every required country unchanged at its current source for more than 14 days (`IPSET_UNCHANGED_DAYS=14`). Ages are never negative.
- Clock floor (this plan's addition, see Review Focus 2): no fact and no verdict file is written while the clock reads before 2026-01-01T00:00:00Z (`IPSET_CLOCK_FLOOR=1767225600`).
- Verdict file: `<data_dir>/ipsets/freshness.json`, mode 0644, written through a temp file in the same directory and `mv`: `{"version":1,"checked":"<UTC RFC 3339>","countries":[<sorted>],"stale":<bool>,"reasons":[...]}`; at most 16 reasons of at most 200 characters, no control characters; `stale` is true exactly when `reasons` is not empty.
- watchd reads the file once a minute; a `checked` more than 7 days old is stale with `country lists not checked since <YYYY-MM-DD>: the daily update is not running`, unless `/tmp/vpn-director/stopped` exists or the router has been up less than 24 hours (then no evidence). Messages, exactly: `Country lists are out of date: <reasons joined by "; ">` and `Country lists are up to date again`.
- Awk is POSIX awk that BusyBox 1.25 awk and gawk both run: no `^` or `**`, no math function; sizes by a doubling loop, counts printed with `printf "%.0f"`.
- Shell conventions of `CLAUDE.md` and `.claude/rules/shell-conventions.md` (`[[ ]]`, `log -l`, `tmp_file`, no `cmd | grep -q` under pipefail, `tr 'A-Z' 'a-z'`). `ipset_update` runs on the left of `||`, where errexit is off: every failure in it and below it that matters is checked explicitly.
- Tests use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and private or benchmark ranges for bulk; unit tests never reach the network (a fake `download_file`).
- Builds and tests run through the `build-forge:build-runner` agent. No push, PR or router access without the owner's word. Never look at PR #74 or the branch `feat/ipset-sources`.

## Review Focus

1. A source file with a UTF-8 byte-order mark or CRLF line endings — read as the same networks, not refused (test in Task 1).
2. The router's clock not yet set when a list is accepted or a verdict is made (before NTP at boot) — nothing is recorded with that time, so no "unchanged since 1970" later (tests in Task 2 and Task 4).
3. A verdict file that cannot be written (a full or read-only `data_dir`) — a WARN, the run still applies, watchd keeps its last state (test in Task 4).
4. An HTTP 200 that is an HTML page, or a file cut in the middle of a line — refused, the next source tried, the set untouched (tests in Task 1 and Task 3).
5. A host that hangs for every country — skipped after its first timeout, so the lock is not held per country (test in Task 3).

---

### Task 1: Zone parser and address count

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (helpers, after `_print_swap_and_destroy`)
- Create: `router/test/unit/ipset_lists.bats`
- Modify: `.claude/rules/testing.md` (the tree lists `ipset_lists.bats`: "country lists of lib/ipset.sh: parsing, facts, fetching, verdict")

**Interfaces:**
- Produces:
  - `_zone_parse <in> <out>` — rc 0: `<out>` holds the IPv4 networks as `a.b.c.d/len` (a bare address is `/32`), sorted by `LC_ALL=C sort -u`; stdout `<networks> <addresses>` counted from `<out>`. rc 1: `<out>` absent; stdout one of `line <N>: not an IPv4 network`, `line <N>: not an IPv6 network`, `line <N>: bits set past the prefix`, `no IPv4 network`.
  - `_zone_count <file>` — stdout `<networks> <addresses>` of a file of `a.b.c.d[/len]` lines.
  - `_dump_addresses <dump>` — stdout the address count of the dump's `add <set> <net>` lines; rc 1 when it is missing or unreadable or has no `add` line.

- [ ] **Step 1: Write the failing tests** in `router/test/unit/ipset_lists.bats`

```bash
#!/usr/bin/env bats
load '../test_helper'

# parse <content> - writes <content> (printf %b) to a file and runs _zone_parse on it
parse() {
    printf '%b' "$1" > "$BATS_TEST_TMPDIR/zone"
    rm -f "$BATS_TEST_TMPDIR/out"
    run _zone_parse "$BATS_TEST_TMPDIR/zone" "$BATS_TEST_TMPDIR/out"
}

@test "_zone_parse: keeps IPv4 networks; skips comments, blank lines, IPv6, a BOM and CRs" {
    load_ipset_module
    parse '\xef\xbb\xbf203.0.113.0/25\r\n# list\n\n  # indented\n198.51.100.7\n2001:db8::/32\n192.0.2.0/24\n'
    assert_success
    assert_output "3 385"
    run cat "$BATS_TEST_TMPDIR/out"
    assert_output $'192.0.2.0/24\n198.51.100.7/32\n203.0.113.0/25'
}

@test "_zone_parse: one bad line refuses the whole file" {
    load_ipset_module
    local c
    for c in '192.0.2.0/24\n<html>\n|line 2: not an IPv4 network' \
             '010.0.2.0/24\n|line 1: not an IPv4 network' \
             '192.0.2.0/33\n|line 1: not an IPv4 network' \
             '192.0.2.0/0\n|line 1: not an IPv4 network' \
             '256.0.2.0/24\n|line 1: not an IPv4 network' \
             '192.0.2.0/24\n192.0.2.\n|line 2: not an IPv4 network' \
             '192.0.2.1/24\n|line 1: bits set past the prefix' \
             '2001:db8::zz/32\n|line 1: not an IPv6 network'; do
        parse "${c%%|*}"
        assert_failure
        assert_output "${c#*|}"
        [ ! -e "$BATS_TEST_TMPDIR/out" ]
    done
}

@test "_zone_parse: a file without an IPv4 network is refused" {
    load_ipset_module
    parse '# comments only\n2001:db8::/32\n'
    assert_failure
    assert_output "no IPv4 network"
}

@test "_zone_parse: a network listed twice counts once" {
    load_ipset_module
    parse '192.0.2.0/24\n192.0.2.0/24\n10.0.0.0/8\n'
    assert_success
    assert_output "2 16777472"
}

@test "_zone_parse: BusyBox awk gives the same answers" {
    command -v busybox >/dev/null 2>&1 || skip "no BusyBox on this machine"
    load_ipset_module
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    printf '#!/bin/sh\nexec busybox awk "$@"\n' > "$BATS_TEST_TMPDIR/bin/awk"
    chmod +x "$BATS_TEST_TMPDIR/bin/awk"
    PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r
    parse '\xef\xbb\xbf198.18.0.0/15\r\n192.0.2.1\n'
    assert_success
    assert_output "2 131073"
    parse '192.0.2.1/24\n'
    assert_output "line 1: bits set past the prefix"
}

@test "_dump_addresses: counts the add lines of an ipset dump" {
    load_ipset_module
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\nadd ru 198.51.100.7\n' > "$BATS_TEST_TMPDIR/ru.dump"
    run _dump_addresses "$BATS_TEST_TMPDIR/ru.dump"
    assert_success
    assert_output "257"
}

@test "_dump_addresses: fails for a missing dump and for one without an add line" {
    load_ipset_module
    run _dump_addresses "$BATS_TEST_TMPDIR/none.dump"
    assert_failure
    printf 'create ru hash:net family inet hashsize 1024 maxelem 1024\n' > "$BATS_TEST_TMPDIR/ru.dump"
    run _dump_addresses "$BATS_TEST_TMPDIR/ru.dump"
    assert_failure
}
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `bats router/test/unit/ipset_lists.bats`
Expected: every test fails with `_zone_parse: command not found` (the BusyBox test may skip).

- [ ] **Step 3: Implement `_zone_parse`, `_zone_count` and `_dump_addresses` in `lib/ipset.sh`**

One awk pass validates and normalizes into a temp file: drop a UTF-8 BOM (`\357\273\277`) at the start of line 1, a trailing CR and surrounding blanks; skip empty lines and lines starting with `#`; a line holding `:` must match `^[0-9A-Fa-f:.]+(/[0-9]+)?$` and is skipped; any other line must be four octets matching `^(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$` with an optional prefix matching `^([1-9]|[12][0-9]|3[0-2])$`, and its address modulo the network size must be 0 (size doubled from 1, 32 − prefix times). Then `LC_ALL=C sort -u` into `<out>`, and `_zone_count` sums the sizes. `_dump_addresses` feeds `$3` of the `add` lines to the same count.

- [ ] **Step 4: Run the tests to see them pass**

Run (build-runner): `bats router/test/unit/ipset_lists.bats`
Expected: all pass (the BusyBox one passes where BusyBox is installed).

- [ ] **Step 5: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset_lists.bats .claude/rules/testing.md
git commit -m "feat(ipset): validate every line of a country list and count its addresses"
```

---

### Task 2: Facts of the country lists

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (constants; a "Country list facts" section)
- Test: `router/test/unit/ipset_lists.bats`

**Interfaces:**
- Produces:
  - Constants `IPSET_PRIMARY_SOURCE='Loyalsoldier'`, `IPSET_STALE_DAYS=7`, `IPSET_UNCHANGED_DAYS=14`, `IPSET_CLOCK_FLOOR=1767225600`.
  - `_ipset_now` — stdout `${VPD_NOW:-$(date +%s)}` (`VPD_NOW` is the test seam).
  - `_ipset_dump_dir` — stdout `${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets`.
  - `_facts_read <cc>` — stdout the object in `<dump_dir>/<cc>.facts.json`; `{}` when the file is missing; `{}` and `WARN "Facts of '<cc>' cannot be read; they start over"` when it is no object with `"version": 1`.
  - `_facts_accept <cc> <source> <hash> <addresses> <now>` — rc 0 written; rc 1 not written (a WARN): a clock before `IPSET_CLOCK_FLOOR`, or a failed write.
  - `_facts_turned_down <cc> <source> <outcome> <why> <now>` — `<outcome>` is `refused` or `not downloaded`; same return codes; keeps everything else.
  - `ipset_facts_prune <cc>...` — removes the `<cc>.facts.json` of every country not given; rc 0.
  - Facts, version 1, times in epoch seconds: top level `since` (first acceptance), `source`, `accepted`, `addresses` (the set's list); `sources.<id>`: `hash`, `changed`, `accepted`, `addresses`, `outcome` (`accepted` | `refused` | `not downloaded`), `at`, `why`. `changed` moves only when `hash` differs from the source's last one.
  - A write goes through `mktemp "<dump_dir>/.<cc>.facts.XXXXXX"`, `chmod 644`, `mv -f`, after `mkdir -p <dump_dir>`.

- [ ] **Step 1: Write the failing tests** (append to `ipset_lists.bats`)

```bash
# facts <cc> <jq filter> - a field of the facts file of <cc>, compact
facts() { jq -c "$2" "$IPS_BDR_DIR/ipsets/$1.facts.json"; }

@test "_facts_accept: a new fingerprint starts the source's clock, the same one keeps it" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_accept ru Loyalsoldier aaa 1100 1767400000
    run facts ru '[.since, .source, .accepted, .addresses, .sources.Loyalsoldier.changed, .sources.Loyalsoldier.accepted, .sources.Loyalsoldier.outcome]'
    assert_output '[1767300000,"Loyalsoldier",1767400000,1100,1767300000,1767400000,"accepted"]'
    _facts_accept ru Loyalsoldier bbb 1100 1767500000
    run facts ru '.sources.Loyalsoldier.changed'
    assert_output '1767500000'
}

@test "_facts_accept: each source keeps its own clock" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_accept ru ipverse xxx 1000 1767400000
    _facts_accept ru Loyalsoldier aaa 1000 1767500000
    run facts ru '[.source, .sources.Loyalsoldier.changed, .sources.ipverse.changed]'
    assert_output '["Loyalsoldier",1767300000,1767400000]'
}

@test "_facts_turned_down: records the outcome and keeps the baseline" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_turned_down ru Loyalsoldier refused "71% of its previous list" 1767400000
    run facts ru '.sources.Loyalsoldier | [.outcome, .why, .at, .addresses, .accepted]'
    assert_output '["refused","71% of its previous list",1767400000,1000,1767300000]'
}

@test "_facts_read: a file that is no facts object counts as none" {
    load_ipset_module
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'garbage' > "$IPS_BDR_DIR/ipsets/ru.facts.json"
    [ "$(_facts_read ru 2>/dev/null)" = '{}' ]
    grep -q "Facts of 'ru' cannot be read; they start over" "$LOG_FILE"
}

@test "facts: nothing is recorded while the clock reads before 2026" {
    load_ipset_module
    run _facts_accept ru Loyalsoldier aaa 1000 1500000000
    assert_failure
    run _facts_turned_down ru Loyalsoldier "not downloaded" "" 1500000000
    assert_failure
    [ ! -e "$IPS_BDR_DIR/ipsets/ru.facts.json" ]
}

@test "ipset_facts_prune: drops the facts of countries no longer required" {
    load_ipset_module
    _facts_accept ru Loyalsoldier aaa 1000 1767300000
    _facts_accept by Loyalsoldier bbb 1000 1767300000
    ipset_facts_prune ru
    [ -e "$IPS_BDR_DIR/ipsets/ru.facts.json" ]
    [ ! -e "$IPS_BDR_DIR/ipsets/by.facts.json" ]
}
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `bats router/test/unit/ipset_lists.bats`
Expected: the six new tests fail with `_facts_accept: command not found` (or the like); Task 1's pass.

- [ ] **Step 3: Implement the constants and the functions in `lib/ipset.sh`**

jq reads the old facts (`_facts_read`) and writes the new object; the clock floor is checked first in both writers.

- [ ] **Step 4: Run the tests to see them pass**

Run (build-runner): `bats router/test/unit/ipset_lists.bats`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset_lists.bats
git commit -m "feat(ipset): keep per-country, per-source facts of the country lists"
```

---

### Task 3: Fetching from the new sources, and building

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh`: replace `GEOLITE2_GITHUB_URL`, `IPDENY_GITHUB_URL`, `IPDENY_DIRECT_URL`, `_try_download_zone` and `_download_zone_multi_source` with `IPSET_SOURCES`, `IPSET_MIN_SHARE`, `IPSET_DOWNLOAD_TIMEOUT` and `_ipset_fetch`; change `_try_manual_fallback`, `_build_country_ipset`, `ipset_ensure`, `ipset_update`; add `ipset_update_all`; the module header's function list.
- Modify: `router/test/unit/ipset.bats`: delete the five `_try_download_zone` tests, the three `_download_zone_multi_source` tests and "_try_manual_fallback: uses file from fallback path when available" (it tests an inline copy, not the module); in "ipset_ensure: returns success for existing ipset" and "ipset_ensure: normalizes uppercase input" define `download_file() { return 1; }` first, so neither reaches the network.
- Test: `router/test/unit/ipset_lists.bats`

**Interfaces:**
- Consumes: Task 1 `_zone_parse`, `_dump_addresses`; Task 2 `_ipset_now`, `_ipset_dump_dir`, `_facts_read`, `_facts_accept`, `_facts_turned_down`, `IPSET_PRIMARY_SOURCE`.
- Produces:
  - `IPSET_SOURCES` (Global Constraints), `IPSET_MIN_SHARE=80`, `IPSET_DOWNLOAD_TIMEOUT=30`, `_IPSET_DOWN_HOSTS=""` (space-separated hosts).
  - `_ipset_fetch <cc> <dest>` — tries each line of `IPSET_SOURCES`, then the interactive `_try_manual_fallback` (source `manual`). rc 0: `<dest>` holds the accepted list as `_zone_parse` writes it, and `IPSET_FETCHED_SOURCE`, `IPSET_FETCHED_HASH` (`compute_hash <dest>`), `IPSET_FETCHED_NETWORKS`, `IPSET_FETCHED_ADDRESSES` are set. rc 1: nothing accepted. For each URL:
    - its host in `_IPSET_DOWN_HOSTS`: skipped without a download;
    - every attempt records its outcome under its source id, so a source's outcome is that of the last of its URLs tried;
    - `download_file <url> <tmp> "$IPSET_DOWNLOAD_TIMEOUT"` fails: `_facts_turned_down <cc> <id> "not downloaded" ""`, a WARN; when the attempt took `IPSET_DOWNLOAD_TIMEOUT` seconds or more by `_ipset_now`, the host joins `_IPSET_DOWN_HOSTS` with `WARN "<host> did not answer; skipping it for the rest of this run"`;
    - `_zone_parse` refuses: `refused` with its message as why;
    - the size check refuses (no `IPSET_ACCEPT_SMALLER=1`): `refused` with why `<pct>% of its previous list`, pct = addresses × 100 / baseline in integer arithmetic. Baseline: facts `.sources[<id>].addresses`, else facts `.addresses`, else `_dump_addresses <dump_dir>/<cc>.dump`, else none.
  - `_try_manual_fallback <cc> <dest>` — the prompt as today; the file goes through `_zone_parse` into `<dest>` and sets the same globals with source `manual`.
  - `_build_country_ipset <cc> <dump_dir> <list> <networks>` — builds the set from an accepted list (temp set and swap, as today) and saves `<cc>.dump`; it no longer downloads; rc 0/1.
  - `ipset_update <spec>` — rc 0: updated, facts written with `_facts_accept`. rc 1: kept the list it holds, `WARN "Country list '<cc>' not updated; kept the list it holds"`, after restoring the dump (`_restore_from_cache <cc> <dump> 0`) when the set is not loaded. rc 2: `ERROR "No country list for '<cc>'"`, also for an invalid spec.
  - `ipset_ensure <spec>` — not forced: the dump restored, rc 0; forced (`IPSET_FORCE_UPDATE=1`) or no usable dump: `ipset_update`; rc 0 while a list remains (its rc 0 or 1), rc 1 for its rc 2 or an invalid spec.
  - `ipset_update_all <cc>...` — resets `_IPSET_DOWN_HOSTS`, `IPSET_NOT_UPDATED=()` and `IPSET_MISSING=()`, runs `ipset_update` for each (`|| rc=$?`); rc 1 joins `IPSET_NOT_UPDATED`, rc 2 `IPSET_MISSING`; returns 0.

- [ ] **Step 1: Write the failing tests** (append to `ipset_lists.bats`)

```bash
NOW=1769817600   # 2026-01-31T00:00:00Z
DAY=86400

# source_url <n> <cc> - URL n of IPSET_SOURCES for <cc>
source_url() { local u; u=$(sed -n "${1}p" <<< "$IPSET_SOURCES" | awk '{ print $2 }'); printf '%s\n' "${u//\{cc\}/$2}"; }
# nets <n> - n /24 networks of 10.0.0.0/16, 256 addresses each
nets() { local i; for ((i = 0; i < $1; i++)); do printf '10.0.%d.0/24\n' "$i"; done; }
# serve <url> <content> - what the fake download_file answers for <url>
serve() { mkdir -p "$BATS_TEST_TMPDIR/served"; printf '%s\n' "$2" > "$BATS_TEST_TMPDIR/served/$(printf '%s' "$1" | sha256sum | cut -c1-16)"; }
# fake_downloads - download_file answers from serve(), logs each URL, and on HANG_HOST spends
# 31 s of VPD_NOW and fails
fake_downloads() {
    export VPD_NOW=$NOW
    download_file() {
        printf '%s\n' "$1" >> "$BATS_TEST_TMPDIR/downloads"
        if [[ -n ${HANG_HOST:-} && $1 == *"://$HANG_HOST/"* ]]; then VPD_NOW=$((VPD_NOW + 31)); return 1; fi
        local f; f="$BATS_TEST_TMPDIR/served/$(printf '%s' "$1" | sha256sum | cut -c1-16)"
        [[ -f $f ]] && cp "$f" "$2"
    }
}

@test "IPSET_SOURCES: Loyalsoldier, the same through jsDelivr, then ipverse" {
    load_ipset_module
    run source_url 1 ru; assert_output "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ru.txt"
    run source_url 2 ru; assert_output "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt"
    run source_url 3 ru; assert_output "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/ru/ru-ipv4.txt"
    run awk '{ print $1 }' <<< "$IPSET_SOURCES"; assert_output $'Loyalsoldier\nLoyalsoldier\nipverse'
}

@test "_ipset_fetch: takes the first source whose file is accepted" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" "$(nets 4)"
    serve "$(source_url 3 ru)" "$(nets 8)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE $IPSET_FETCHED_NETWORKS $IPSET_FETCHED_ADDRESSES" = "Loyalsoldier 4 1024" ]
    run cat "$BATS_TEST_TMPDIR/downloads"; assert_output "$(source_url 1 ru)"
}

@test "_ipset_fetch: falls back to jsDelivr, then to ipverse" {
    load_ipset_module; fake_downloads
    serve "$(source_url 2 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    serve "$(source_url 3 by)" "$(nets 2)"
    _ipset_fetch by "$BATS_TEST_TMPDIR/list2"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    run facts by '.sources.Loyalsoldier | [.outcome, .at]'
    assert_output "[\"not downloaded\",$NOW]"
}

@test "_ipset_fetch: refuses a file under 80% of the same source's last list" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    run facts ru '.sources.Loyalsoldier | [.outcome, .why, .addresses]'
    assert_output '["refused","75% of its previous list",1024]'
}

@test "_ipset_fetch: measures a source against its own last list, not another's" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 2 * DAY))
    _facts_accept ru ipverse xxx 4096 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
}

@test "_ipset_fetch: holds a source's first file to the list the set holds" {
    load_ipset_module; fake_downloads
    _facts_accept ru ipverse xxx 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    run _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    assert_failure
    run facts ru '.sources.Loyalsoldier.why'
    assert_output '"75% of its previous list"'
}

@test "_ipset_fetch: a list from before this version is measured by its dump" {
    load_ipset_module; fake_downloads
    mkdir -p "$IPS_BDR_DIR/ipsets"
    { echo "create ru hash:net family inet hashsize 1024 maxelem 1024"; nets 4 | sed 's/^/add ru /'; } > "$IPS_BDR_DIR/ipsets/ru.dump"
    serve "$(source_url 1 ru)" "$(nets 3)"
    run _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    assert_failure
}

@test "_ipset_fetch: without a baseline any file with a network passes" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" "$(nets 1)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_ADDRESSES" = 256 ]
}

@test "_ipset_fetch: IPSET_ACCEPT_SMALLER takes a list that shrank" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    IPSET_ACCEPT_SMALLER=1 _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE $IPSET_FETCHED_ADDRESSES" = "Loyalsoldier 768" ]
}

@test "_ipset_fetch: an HTML page or a cut file is refused and the next source tried" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" '<!DOCTYPE html><html>404</html>'
    serve "$(source_url 2 ru)" "$(nets 2)"$'\n192.0.2.'
    serve "$(source_url 3 ru)" "$(nets 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    run facts ru '.sources.Loyalsoldier | [.outcome, .why]'
    assert_output '["refused","line 3: not an IPv4 network"]'
}

@test "_ipset_fetch: a host that does not answer is skipped for the rest of the run" {
    load_ipset_module; fake_downloads
    export HANG_HOST=raw.githubusercontent.com
    serve "$(source_url 2 ru)" "$(nets 2)"
    serve "$(source_url 2 by)" "$(nets 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/l1"
    _ipset_fetch by "$BATS_TEST_TMPDIR/l2"
    run cat "$BATS_TEST_TMPDIR/downloads"
    assert_output "$(source_url 1 ru)"$'\n'"$(source_url 2 ru)"$'\n'"$(source_url 2 by)"
    grep -q "raw.githubusercontent.com did not answer; skipping it for the rest of this run" "$LOG_FILE"
}

@test "_ipset_fetch: a quick failure does not skip its host" {
    load_ipset_module; fake_downloads
    serve "$(source_url 2 ru)" "$(nets 2)"
    serve "$(source_url 2 by)" "$(nets 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/l1"
    _ipset_fetch by "$BATS_TEST_TMPDIR/l2"
    run grep -c "^$(source_url 1 by)\$" "$BATS_TEST_TMPDIR/downloads"
    assert_output 1
}

@test "ipset_update: records the facts of a list it builds" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 ru)" "$(nets 4)"
    run ipset_update ru
    assert_success
    run facts ru '[.source, .addresses]'
    assert_output '["Loyalsoldier",1024]'
    [ -s "$IPS_BDR_DIR/ipsets/ru.dump" ]
}

@test "ipset_update: keeps the loaded set when no file is accepted" {
    load_ipset_module; fake_downloads
    run ipset_update ru
    assert_failure 1
    assert_output --partial "Country list 'ru' not updated; kept the list it holds"
}

@test "ipset_update: restores the dump of a set that is not loaded" {
    load_ipset_module; fake_downloads
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create by hash:net family inet hashsize 1024 maxelem 1024\nadd by 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/by.dump"
    : > /tmp/bats_ipset_calls.log
    run ipset_update by
    assert_failure 1
    grep -q '^ipset restore -!' /tmp/bats_ipset_calls.log
}

@test "ipset_update: no set, no dump and no file is no list" {
    load_ipset_module; fake_downloads
    run ipset_update by
    assert_failure 2
    assert_output --partial "No country list for 'by'"
}

@test "ipset_update_all: tries every country and sorts the failures" {
    load_ipset_module; fake_downloads
    serve "$(source_url 1 kz)" "$(nets 2)"
    ipset_update_all ru by kz
    [ "${IPSET_NOT_UPDATED[*]}" = ru ]
    [ "${IPSET_MISSING[*]}" = by ]
}

@test "ipset_ensure: a forced ensure keeps the loaded set when no file is accepted" {
    load_ipset_module; fake_downloads
    IPSET_FORCE_UPDATE=1 run ipset_ensure ru
    assert_success
}
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `bats router/test/unit/ipset_lists.bats router/test/unit/ipset.bats`
Expected: the new tests fail (`IPSET_SOURCES` empty, `_ipset_fetch: command not found`).

- [ ] **Step 3: Implement the sources, `_ipset_fetch`, the changed functions and `ipset_update_all` in `lib/ipset.sh`; remove the old constants and functions; edit `ipset.bats` as listed under Files**

A host is the part of the URL between `://` and the next `/`. A turned-down attempt never ends the fetch (`|| true` on the facts writers).

- [ ] **Step 4: Run the tests to see them pass**

Run (build-runner): `bats router/test/unit/ipset_lists.bats router/test/unit/ipset.bats`
Expected: all pass, and no test reaches the network.

- [ ] **Step 5: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset_lists.bats router/test/unit/ipset.bats
git commit -m "feat(ipset): take the country lists from Loyalsoldier and ipverse, refuse a shrunken one"
```

---

### Task 4: The verdict and its file

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (a "Verdict" section)
- Test: `router/test/unit/ipset_lists.bats`

**Interfaces:**
- Consumes: Task 2 facts functions and constants; `_ipset_exists`.
- Produces:
  - `_ipset_date <epoch>` — stdout `YYYY-MM-DD` in UTC (`jq -rn --argjson t <epoch> '$t | todate[0:10]'`).
  - `ipset_verdict <cc>...` — stdout the reasons, one per line, in the order of the countries given, rule 3's lines last; nothing when fresh; rc 0.
  - `ipset_verdict_write <cc>...` — writes `<dump_dir>/freshness.json` (Global Constraints), `countries` sorted; sets the array `IPSET_REASONS` to the capped reasons; rc 0 always: a failed write is `WARN "Cannot write <path>; watchd keeps the last verdict"`, a clock before the floor `WARN "The clock reads before 2026; the verdict of the country lists is not written"` and no write. Cap: more than 16 reasons become the first 15 and `and <N> more`; each reason is cut to 200 characters.
- Reasons, exactly (`<ls>` is `Loyalsoldier refused: <why>`, `Loyalsoldier not downloaded` or `Loyalsoldier not tried yet`, from facts `.sources.Loyalsoldier`):
  - `<cc>: no list` — no set (`_ipset_exists`) and no `<cc>.dump`;
  - `<cc>: no list accepted since <date>; <ls>` — rule 2 when nothing at all was accepted for more than 7 days;
  - `<cc>: no list from Loyalsoldier since <date>, on <source>; <ls>` — rule 2 when another source's list was accepted within 7 days;
  - `<cc>: unchanged at <source> since <date>` — rule 3, one line per country.
- Times: accepted = facts `.accepted`, else the dump's mtime (`date -r <dump> +%s`); primary = facts `.sources.Loyalsoldier.accepted`, else `.since`, else the dump's mtime. Rule 2: primary known and now − primary > 7 × 86400; its date is accepted's in the first form, primary's in the second. Rule 3: every country given has facts `.source` and `.sources[.source].changed`, each older than 14 × 86400. An age below 0 counts as 0.

- [ ] **Step 1: Write the failing tests** (append to `ipset_lists.bats`; `NOW`, `DAY`, `facts` are defined above)

```bash
@test "ipset_verdict: fresh lists give no reason" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    run ipset_verdict ru; assert_success; assert_output ""
}

@test "ipset_verdict: a required country without a set or a dump has no list" {
    load_ipset_module; export VPD_NOW=$NOW
    run ipset_verdict by; assert_output "by: no list"
}

@test "ipset_verdict: nothing accepted for more than 7 days" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 8 * DAY))
    _facts_turned_down ru Loyalsoldier "not downloaded" "" $((NOW - DAY))
    run ipset_verdict ru
    assert_output "ru: no list accepted since 2026-01-23; Loyalsoldier not downloaded"
}

@test "ipset_verdict: a week on ipverse while Loyalsoldier is refused" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 8 * DAY))
    _facts_accept ru ipverse xxx 1024 $((NOW - DAY))
    _facts_turned_down ru Loyalsoldier refused "71% of its previous list" $((NOW - DAY))
    run ipset_verdict ru
    assert_output "ru: no list from Loyalsoldier since 2026-01-23, on ipverse; Loyalsoldier refused: 71% of its previous list"
}

@test "ipset_verdict: a country Loyalsoldier never served counts from its first list" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru ipverse xxx 1024 $((NOW - 8 * DAY))
    _facts_accept ru ipverse xxx 1024 $((NOW - DAY))
    run ipset_verdict ru
    assert_output "ru: no list from Loyalsoldier since 2026-01-23, on ipverse; Loyalsoldier not tried yet"
}

@test "ipset_verdict: every list unchanged for more than 14 days" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 15 * DAY)); _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    _facts_accept us Loyalsoldier bbb 1024 $((NOW - 30 * DAY)); _facts_accept us Loyalsoldier bbb 1024 $((NOW - DAY))
    run ipset_verdict ru us
    assert_output $'ru: unchanged at Loyalsoldier since 2026-01-16\nus: unchanged at Loyalsoldier since 2026-01-01'
}

@test "ipset_verdict: a small unchanged list beside a changing one is no reason" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    _facts_accept us Loyalsoldier bbb 1024 $((NOW - 30 * DAY)); _facts_accept us Loyalsoldier bbb 1024 $((NOW - DAY))
    run ipset_verdict ru us; assert_output ""
}

@test "ipset_verdict: a country without a change history keeps rule 3 quiet" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 15 * DAY)); _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    run ipset_verdict ru us; assert_output ""
}

@test "ipset_verdict: a clock that went back counts no time" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW + 30 * DAY))
    run ipset_verdict ru; assert_output ""
}

@test "ipset_verdict: a list from before this version counts from its dump" {
    load_ipset_module; export VPD_NOW=$NOW
    mkdir -p "$IPS_BDR_DIR/ipsets"
    printf 'create us hash:net family inet hashsize 1024 maxelem 1024\nadd us 192.0.2.0/24\n' > "$IPS_BDR_DIR/ipsets/us.dump"
    touch -d "@$((NOW - 8 * DAY))" "$IPS_BDR_DIR/ipsets/us.dump"
    run ipset_verdict us
    assert_output "us: no list accepted since 2026-01-23; Loyalsoldier not tried yet"
}

@test "ipset_verdict_write: writes the verdict for watchd" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    ipset_verdict_write ru by
    run jq -c . "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output '{"version":1,"checked":"2026-01-31T00:00:00Z","countries":["by","ru"],"stale":true,"reasons":["by: no list"]}'
    run stat -c %a "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output 644
    [ "${IPSET_REASONS[*]}" = "by: no list" ]
}

@test "ipset_verdict_write: fresh lists, and none required, are not stale" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    ipset_verdict_write ru
    run jq -c '[.stale, .reasons]' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[false,[]]'
    ipset_verdict_write
    run jq -c '[.countries, .stale]' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[[],false]'
}

@test "ipset_verdict_write: at most 16 reasons of at most 200 characters" {
    load_ipset_module; export VPD_NOW=$NOW
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - 8 * DAY))
    _facts_turned_down ru Loyalsoldier refused "$(printf 'x%.0s' {1..300})" $((NOW - DAY))
    ipset_verdict_write ru ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be
    run jq -r '.reasons | length, .[15], (map(length) | max)' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output $'16\nand 6 more\n200'
}

@test "ipset_verdict_write: a verdict that cannot be written is a WARN" {
    load_ipset_module; export VPD_NOW=$NOW
    mkdir -p "$IPS_BDR_DIR/ipsets"; chmod 555 "$IPS_BDR_DIR/ipsets"
    run ipset_verdict_write ru
    chmod 755 "$IPS_BDR_DIR/ipsets"
    assert_success
    assert_output --partial "Cannot write $IPS_BDR_DIR/ipsets/freshness.json; watchd keeps the last verdict"
}

@test "ipset_verdict_write: nothing is written while the clock reads before 2026" {
    load_ipset_module; export VPD_NOW=1500000000
    run ipset_verdict_write ru
    assert_success
    [ ! -e "$IPS_BDR_DIR/ipsets/freshness.json" ]
}
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `bats router/test/unit/ipset_lists.bats`
Expected: the new tests fail with `ipset_verdict: command not found`.

- [ ] **Step 3: Implement `_ipset_date`, `ipset_verdict` and `ipset_verdict_write` in `lib/ipset.sh`**

- [ ] **Step 4: Run the tests to see them pass**

Run (build-runner): `bats router/test/unit/ipset_lists.bats`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset_lists.bats
git commit -m "feat(ipset): judge the country lists stale and write the verdict for watchd"
```

---

### Task 5: `update`, `apply --force` and `status` in the CLI; the shell's documentation

**Files:**
- Modify: `router/opt/vpn-director/vpn-director.sh` (header comment, `show_help`, `_required_ipsets`, `cmd_status`, `cmd_apply`, `cmd_update`, `_update_report`)
- Modify: `router/opt/vpn-director/lib/ipset.sh` (`ipset_status [cc...]`)
- Modify: `router/test/integration/vpn_director.bats`
- Modify: `README.md`, `README.ru.md` ("Commands", "Country IPSets"), `CLAUDE.md` ("IPSet Sources", the commands block, "Data storage", the `ipset-builder.md` line of "Modular Docs"), `.claude/rules/ipset-builder.md`

**Interfaces:**
- Consumes: `ipset_update_all`, `IPSET_NOT_UPDATED`, `IPSET_MISSING` (Task 3); `ipset_facts_prune`, `_facts_read` (Task 2); `ipset_verdict`, `ipset_verdict_write`, `IPSET_REASONS`, `_ipset_date` (Task 4).
- Produces:
  - `_required_ipsets` — stdout the sorted, unique sets of `tunnel_get_required_ipsets` and `tproxy_get_required_ipsets` on one line (the two lines `cmd_apply` and `cmd_update` carry today, which then call it).
  - `cmd_update`: lock, modules, the stopped marker removed, `_ipset_boot_wait`, `IPSET_ACCEPT_SMALLER=1` exported under `--force`, `log "Updating ipsets: …"`, `ipset_update_all`, `ipset_facts_prune`, `ipset_verdict_write` (all three with the required sets); with `IPSET_MISSING` not empty `log -l ERROR "No country list for <cc>, <cc>; nothing applied"` and rc 1; otherwise the apply exactly as today, `log "Update complete"`, then `_update_report`.
  - `_update_report` — each of `IPSET_REASONS` as an ERROR, then one last ERROR and rc 1: `Country lists not updated: <cc>, <cc>` when `IPSET_NOT_UPDATED` is not empty; `Country lists out of date: <first reason>`, with ` (and <N> more)` for more, when `IPSET_REASONS` is not empty; both joined as `Country lists not updated: <cc>, <cc>; out of date: <first reason>[ (and <N> more)]`. Nothing and rc 0 when both are empty.
  - `cmd_apply`: `--force` exports `IPSET_ACCEPT_SMALLER=1` beside `IPSET_FORCE_UPDATE=1`.
  - `cmd_status`: `ipset_status $(_required_ipsets)` in `all` and `ipset`.
  - `ipset_status [cc...]` — the table as today; with countries, then `Country lists (last update: <freshness.json .checked, or never>):`, a line per country `  <cc>  <source>  accepted <date>  changed <date>` (or `  <cc>  no facts yet`), followed by `    Loyalsoldier <outcome>[: <why>]` when that outcome is not `accepted`; then `Verdict: fresh`, or `Verdict: out of date` and `  - <reason>` per reason (`ipset_verdict`).
  - Help, exactly: the `update` line `  update                      Download fresh country lists and reapply all`; the option `  -f, --force       Force operation (ignore hash checks); with update or apply, accept a country list that shrank`; the example `  vpn-director update              # Download fresh country lists and reapply`. The header comment says the same.

- [ ] **Step 1: Write the failing tests** in `router/test/integration/vpn_director.bats`

In `run_stubbed_cli`, beside the other stubs, record the country-list calls; in `run_cli`, stub them silently. `_ensure_ipsets` writes to a file of its own, so the calls file of every `apply` stays as the existing tests expect:

```bash
        _ensure_ipsets() { echo "${IPSET_ACCEPT_SMALLER:+smaller}" >> "$calls.ensure"; }
        ipset_update_all() {
            echo "ipset_update_all${IPSET_ACCEPT_SMALLER:+ smaller}" >> "$calls"
            read -ra IPSET_NOT_UPDATED <<< "${IPSET_NOT_UPDATED_STUB:-}"
            read -ra IPSET_MISSING <<< "${IPSET_MISSING_STUB:-}"
        }
        ipset_facts_prune() { :; }
        ipset_verdict_write() {
            echo ipset_verdict_write >> "$calls"
            IPSET_REASONS=()
            [[ -z ${IPSET_REASONS_STUB:-} ]] || IPSET_REASONS=("$IPSET_REASONS_STUB")
        }
```

(`run_cli`: `ipset_update_all() { IPSET_NOT_UPDATED=(); IPSET_MISSING=(); }`, `ipset_facts_prune() { :; }`, `ipset_verdict_write() { IPSET_REASONS=(); }`.) The two tests that compare the whole calls file of an `update` gain its two leading lines: "a full apply hands the prune what Tunnel Director did not carry" expects `ipset_update_all`, `ipset_verdict_write`, then its three lines for the `update` it runs, and "update applies in the same order" becomes:

```bash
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

@test "vpn-director: update --force and apply --force accept a list that shrank" {
    run_stubbed_cli update --force
    grep -qx "ipset_update_all smaller" "$BATS_TEST_TMPDIR/calls"
    run_stubbed_cli apply --force
    grep -qx smaller "$BATS_TEST_TMPDIR/calls.ensure"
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
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `bats router/test/integration/vpn_director.bats`
Expected: the new and changed tests fail (no `ipset_update_all` call, no country-list block); the rest pass.

- [ ] **Step 3: Implement the CLI and `ipset_status` changes; update the help and the header comment**

- [ ] **Step 4: Run the tests to see them pass**

Run (build-runner): `bats router/test/*.bats router/test/unit router/test/integration`
Expected: the whole suite passes; `ipset_sources.bats` passes or skips.

- [ ] **Step 5: Update the shell's documentation**

- `.claude/rules/ipset-builder.md`: the sources table (the three URLs, the manual file); "A downloaded file" (validation, the size check, `--force`); "Facts" (path, schema, clocks, the clock floor); "Verdict" (rules, reason texts, the cap); "The verdict file" (the contract); the run of `update` (every country, the host skip, the order, the exit status and its last line); the function tables (removed and new functions).
- `CLAUDE.md`: "IPSet Sources" lists `1. Loyalsoldier (MaxMind GeoLite2) via raw.githubusercontent.com`, `2. The same via jsDelivr`, `3. ipverse (registry records)`, `4. Manual fallback (interactive)`; the commands block: `update  # Update ipsets + reapply; --force also accepts a list that shrank`; "Data storage" adds `ipsets/<cc>.facts.json` and `ipsets/freshness.json`; the `ipset-builder.md` line reads "sources, validation, freshness, dump/restore".
- `README.md` "Country IPSets", and `README.ru.md` the same in Russian: the three sources with attribution ("Loyalsoldier/geoip, CC BY-SA 4.0, includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com"; "ipverse/geo-ip-blocks, CC0"); that every line is checked and a list that shrank by more than 20 % is refused; when the lists count as out of date (the three rules); where it shows (`status`, the log, the Update IPsets button); what to do for each reason — refused: check the source, then `vpn-director.sh update --force`; not downloaded: the router's way to raw.githubusercontent.com and cdn.jsdelivr.net; unchanged: the upstream's builds. "Commands": the `update` line as in `CLAUDE.md`.

- [ ] **Step 6: Commit**

```bash
git add router/opt/vpn-director/vpn-director.sh router/opt/vpn-director/lib/ipset.sh router/test/integration/vpn_director.bats README.md README.ru.md CLAUDE.md .claude/rules/ipset-builder.md
git commit -m "feat(cli): update tries every country, writes the verdict, applies, and fails when a list is stale"
```

---

### Task 6: The network check of the sources

**Files:**
- Modify: `router/test/integration/ipset_sources.bats` (rewritten)
- Modify: `.github/workflows/ipset-sources.yml`

**Interfaces:**
- Consumes: `IPSET_SOURCES`, `_zone_parse` (Tasks 1, 3).

- [ ] **Step 1: Rewrite `ipset_sources.bats`**

```bash
#!/usr/bin/env bats
# Network: the sources of the country lists answer, in a form _zone_parse accepts, and are fresh.
load '../test_helper'

setup() {
    # GitHub-hosted runners drop ICMP: the ping that gated these tests skipped every one of them.
    curl -sS --max-time 15 -o /dev/null https://raw.githubusercontent.com/ ||
        skip "raw.githubusercontent.com is unreachable"
}

@test "sources: every URL serves ru as a list that passes validation" {
    load_ipset_module
    local n url
    for n in 1 2 3; do
        url=$(sed -n "${n}p" <<< "$IPSET_SOURCES" | awk '{ print $2 }'); url=${url//\{cc\}/ru}
        run curl -fsS --max-time 60 -o "$BATS_TEST_TMPDIR/ru.$n" "$url"
        assert_success
        run _zone_parse "$BATS_TEST_TMPDIR/ru.$n" "$BATS_TEST_TMPDIR/ru.$n.out"
        assert_success
        [ "${output%% *}" -gt 5000 ]
    done
}

@test "sources: Loyalsoldier's file holds IPv6 lines, which the parser skips" {
    load_ipset_module
    local url; url=$(sed -n 1p <<< "$IPSET_SOURCES" | awk '{ print $2 }'); url=${url//\{cc\}/ru}
    curl -fsS --max-time 60 -o "$BATS_TEST_TMPDIR/ru" "$url"
    [ "$(grep -c ':' "$BATS_TEST_TMPDIR/ru")" -gt 0 ]
    run _zone_parse "$BATS_TEST_TMPDIR/ru" "$BATS_TEST_TMPDIR/ru.out"
    assert_success
}

@test "sources: Loyalsoldier's latest release is at most 14 days old" {
    local -a auth=()
    [[ -z ${GITHUB_TOKEN:-} ]] || auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
    run curl -fsS --max-time 30 "${auth[@]}" https://api.github.com/repos/Loyalsoldier/geoip/releases/latest
    assert_success
    local published
    published=$(jq -r .published_at <<< "$output")
    [ $(( $(date +%s) - $(date -d "$published" +%s) )) -le $((14 * 86400)) ]
}
```

- [ ] **Step 2: Give the workflow's test step the token, and its failure note the new meaning**

In `.github/workflows/ipset-sources.yml`, the step "Test IPSet sources availability" gets `env: GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}`; "Notify on failure" says `One or more country-list sources may be unavailable, changed format or stopped updating`.

- [ ] **Step 3: Run the check**

Run (build-runner): `bats router/test/integration/ipset_sources.bats`
Expected: three tests pass (they skip only without the network).

- [ ] **Step 4: Commit**

```bash
git add router/test/integration/ipset_sources.bats .github/workflows/ipset-sources.yml
git commit -m "test(ipset): check the new sources over the network, and that Loyalsoldier still builds"
```

---

### Task 7: The verdict file in Go (`internal/countrylists`)

**Files:**
- Create: `server/internal/countrylists/countrylists.go`
- Create: `server/internal/countrylists/countrylists_test.go`

**Interfaces:**
- Produces:

```go
package countrylists

const (
	FileName        = "freshness.json" // under <data_dir>/ipsets/
	MaxSize         = 64 << 10
	MaxReasons      = 16
	MaxReasonRunes  = 200
	NotCheckedAfter = 7 * 24 * time.Hour
	BootGrace       = 24 * time.Hour
)

type Verdict struct {
	Checked   time.Time
	Countries []string
	Stale     bool
	Reasons   []string
}

type State struct {
	Known   bool // false: no evidence; the last known state stays
	Stale   bool
	Reasons []string
}

func Path(dataDir string) string                 // <dataDir>/ipsets/freshness.json
func Parse(data []byte) (Verdict, error)
func Load(path string) (Verdict, error)          // missing file: an error errors.Is fs.ErrNotExist
func Evaluate(v Verdict, now time.Time, stopped bool, uptime time.Duration) State
func NotCheckedReason(checked time.Time) string  // "country lists not checked since 2006-01-02: the daily update is not running"
```

- `Parse`: all five fields required (unknown fields ignored); `version` 1; `checked` by `time.RFC3339`; each country two letters `a`–`z`; at most `MaxReasons` reasons, each valid UTF-8, at most `MaxReasonRunes` runes and no rune `unicode.IsControl` reports; `stale` true exactly when `reasons` is not empty.
- `Load`: `os.Lstat` — a symlink or anything but a regular file is an error; a file over `MaxSize` is an error; then `Parse`.
- `Evaluate`: no countries — known, fresh; `Stale` — known, stale, its reasons; `now` more than `NotCheckedAfter` past `Checked` — no evidence while `stopped` or `uptime < BootGrace`, else known, stale, `[NotCheckedReason(Checked)]`; otherwise known, fresh (a `Checked` in the future included).

- [ ] **Step 1: Write the failing tests**

```go
package countrylists

const validVerdict = `{"version": 1, "checked": "2026-11-30T03:00:41Z", "countries": ["by", "ru"], "stale": true,
 "reasons": ["by: no list from Loyalsoldier since 2026-11-20, on ipverse; Loyalsoldier refused: 71% of its previous list"]}`

func TestParse_TheContract(t *testing.T) {
	v, err := Parse([]byte(validVerdict))
	// err == nil; v.Checked == time.Date(2026, 11, 30, 3, 0, 41, 0, time.UTC);
	// v.Countries == []string{"by", "ru"}; v.Stale; len(v.Reasons) == 1
}

func TestParse_Refuses(t *testing.T) {
	// one case per line, each an error:
	// `{"version": 2, ...rest of validVerdict}`; a missing "checked"; "checked": "yesterday";
	// "countries": ["RU"]; "countries": ["rus"]; 17 reasons; a reason of 201 runes;
	// a reason holding "\n"; "stale": true with "reasons": []; "stale": false with one reason;
	// "not json"; `[]`
}

func TestLoad(t *testing.T) {
	// a missing file: errors.Is(err, fs.ErrNotExist); a symlink to a valid file: an error;
	// a directory: an error; a file of MaxSize+1 bytes: an error; the valid file: no error
}

func TestEvaluate(t *testing.T) {
	checked := time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)
	// table, now / stopped / uptime → State:
	// no countries, checked 30 days ago, 48h          → {Known: true}
	// stale with ["ru: no list"]                      → {Known: true, Stale: true, Reasons: ["ru: no list"]}
	// fresh, now = checked+8d, not stopped, 48h       → {Known: true, Stale: true,
	//     Reasons: ["country lists not checked since 2026-11-30: the daily update is not running"]}
	// the same while stopped                          → {Known: false}
	// the same with uptime 1h                         → {Known: false}
	// fresh, now = checked+6d                         → {Known: true}
	// fresh, now = checked-1d                         → {Known: true}
}
```

The implementer writes each case out as a table entry with these values.

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `cd server && go test ./internal/countrylists/ -count=1`
Expected: build failure, `undefined: Parse`.

- [ ] **Step 3: Implement `server/internal/countrylists/countrylists.go`**

- [ ] **Step 4: Run the tests to see them pass**

Run (build-runner): `cd server && go vet ./internal/countrylists/ && go test ./internal/countrylists/ -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/internal/countrylists
git commit -m "feat(watchd): read the country lists' verdict file and judge it"
```

---

### Task 8: Country-list transitions in the notification store

**Files:**
- Create: `server/internal/notifications/country_lists.go`
- Create: `server/internal/notifications/country_lists_test.go`
- Modify: `server/internal/notifications/store.go` (field `countryLists *bool` in `Store`)
- Modify: `server/internal/notifications/persist.go` (`savedState.CountryLists *countryListsRecord` with tag `json:"country_lists,omitempty"`; `restore` reads it when present and requires it nowhere; `snapshotLocked` writes it while known)

**Interfaces:**
- Produces:

```go
type countryListsRecord struct {
	Stale bool `json:"stale"`
}

// ObserveCountryLists records the country lists' state and publishes its transitions.
func (s *Store) ObserveCountryLists(stale bool, reasons []string) error
```

- Texts: `"Country lists are out of date: " + strings.Join(reasons, "; ")` for fresh→stale and for stale as the first state known; `"Country lists are up to date again"` for stale→fresh; none for fresh as the first state known, and none while the state stays (new reasons included).
- As `ObserveSubscriptions`: an unopened store answers `errUnavailable`; `ensureEpoch` first; a sequence at `^uint64(0)` answers `errSequence`; when an event is due and `s.sequence >= s.reservedThrough`, release the lock, `flushForEvents(1)` and try again; the state and the event change under one lock (`revision++`), and `Flush` saves them together.

- [ ] **Step 1: Write the failing tests** (reuse `newNotificationStore`, `replaceNotificationRecipients`, `pendingNotifications`, `notificationsForChat`, `notificationTestTime`)

```go
func observeCountryLists(t *testing.T, s *Store, stale bool, reasons ...string) {
	t.Helper()
	if err := s.ObserveCountryLists(stale, reasons); err != nil {
		t.Fatalf("ObserveCountryLists: %v", err)
	}
}

func assertCountryListMessages(t *testing.T, s *Store, want ...string) {
	t.Helper()
	messages := notificationsForChat(pendingNotifications(t, s), 100)
	// len(messages) == len(want); messages[i].Text == want[i]
}

func TestCountryLists_TransitionsOnceAcrossRestarts(t *testing.T) {
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})
	out := "Country lists are out of date: ru: no list; by: no list"
	back := "Country lists are up to date again"

	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s)
	observeCountryLists(t, s, true, "ru: no list", "by: no list")
	assertCountryListMessages(t, s, out)
	observeCountryLists(t, s, true, "ru: no list")
	s = newNotificationStore(t, path, now)
	observeCountryLists(t, s, true, "ru: no list")
	assertCountryListMessages(t, s, out)
	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s, out, back)
	s = newNotificationStore(t, path, now)
	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s, out, back)
}

func TestCountryLists_StaleAsTheFirstStatePublishes(t *testing.T) {
	// a new store, one recipient; observe stale "ru: no list" →
	// one message "Country lists are out of date: ru: no list"
}

func TestCountryLists_StoreFileWithoutTheFieldStartsUnknown(t *testing.T) {
	// a store saved by ObserveSubscriptions alone: its file has no "country_lists" key;
	// reopened, observe fresh → no message; observe stale → one message
}

func TestCountryLists_SubscriptionHealthLeavesTheStateAlone(t *testing.T) {
	// observe stale; ObserveSubscriptions(nil, snapshot) with a StateOK snapshot;
	// observe stale again → still exactly one message
}

func TestCountryLists_UnopenedStoreRefuses(t *testing.T) {
	// OpenStore(func() (string, error) { return "", errors.New("no data path") }, now);
	// ObserveCountryLists(true, []string{"ru: no list"}) returns an error
}
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `cd server && go test ./internal/notifications/ -run TestCountryLists -count=1`
Expected: build failure, `s.ObserveCountryLists undefined`.

- [ ] **Step 3: Implement `ObserveCountryLists` and its persistence**

- [ ] **Step 4: Run the package's tests to see them pass**

Run (build-runner): `cd server && go vet ./internal/notifications/ && go test ./internal/notifications/ -count=1`
Expected: PASS, the existing store and subscription-health tests included.

- [ ] **Step 5: Commit**

```bash
git add server/internal/notifications
git commit -m "feat(watchd): publish the country lists' transitions through the durable queue"
```

---

### Task 9: watchd reads the verdict once a minute; watchd's documentation

**Files:**
- Modify: `server/cmd/watchd/health.go` (`countryListsInterval`, `publishCountryLists`)
- Create: `server/cmd/watchd/countrylists.go` (`countryListsReader`, `readUptime`)
- Create: `server/cmd/watchd/countrylists_test.go`
- Modify: `server/cmd/watchd/health_test.go`
- Modify: `server/cmd/watchd/runtime.go` (`runtimeDeps.CountryLists`; the producer started when it is set)
- Modify: `server/cmd/watchd/main.go` (the reader wired with `configSvc.DataDir`, `p.StoppedMarker`, `readUptime`, `time.Now`)
- Modify: `.claude/rules/watchd.md`, `CLAUDE.md` (Architecture: a row for `server/internal/countrylists/`), `README.md` and `README.ru.md` ("Country IPSets": the Telegram messages)

**Interfaces:**
- Consumes: Task 7 `countrylists.Path`, `Load`, `Evaluate`, `State`; Task 8 `(*notifications.Store).ObserveCountryLists`.
- Produces:

```go
var countryListsInterval = time.Minute

// publishCountryLists observes the country lists' state at once and then every countryListsInterval;
// a state without evidence changes nothing.
func publishCountryLists(ctx context.Context, load func() countrylists.State, queue *notifications.Store)

// countryListsReader answers the state of <dataDir>/ipsets/freshness.json: no evidence when the data
// directory is unknown or the file is missing (silently) or invalid (a WARN once per file: its error,
// size and modification time); stopped while stoppedMarker exists; an uptime that cannot be read is 0.
func countryListsReader(dataDir func() (string, error), stoppedMarker string,
	uptime func() (time.Duration, error), now func() time.Time) func() countrylists.State

func readUptime() (time.Duration, error) // the first field of /proc/uptime
```

- `runtimeDeps` gains `CountryLists func() countrylists.State`; `runRuntime` starts `publishCountryLists(ctx, deps.CountryLists, deps.Queue)` beside the subscription-health producer when it is not nil.
- A failed `ObserveCountryLists` is `slog.Warn("Country lists notification storage update failed; delivery will retry")`; the invalid file `slog.Warn("Country lists verdict file is invalid; ignoring it", "path", path, "error", err)`.

- [ ] **Step 1: Write the failing tests**

```go
// health_test.go
func TestPublishCountryLists_PublishesKnownStatesOnly(t *testing.T) {
	// countryListsInterval = time.Millisecond for the test (restored after);
	// a notifications store on a temp path with recipient 100;
	// load answers, call by call: {}, {Known: true, Stale: true, Reasons: ["ru: no list"]}, {},
	// {Known: true}, then {Known: true} for ever; wait until it has been called 5 times, cancel;
	// pending for chat 100: ["Country lists are out of date: ru: no list", "Country lists are up to date again"]
}

// countrylists_test.go
func TestCountryListsReader_MissingFileIsNoEvidence(t *testing.T)        // State{} and no WARN
func TestCountryListsReader_ReadsTheVerdict(t *testing.T)                // the spec's stale example → Known, Stale, its reason
func TestCountryListsReader_AgeRuleWaitsWhileStopped(t *testing.T)       // fresh file checked 8 days before now, uptime 48h:
                                                                         // marker present → State{}; removed → Known, Stale,
                                                                         // [NotCheckedReason(checked)]
func TestCountryListsReader_AgeRuleWaitsForADayOfUptime(t *testing.T)    // the same file, no marker, uptime 1h → State{}
func TestCountryListsReader_WarnsOncePerInvalidFile(t *testing.T)        // slog captured: two reads of one invalid file → one WARN;
                                                                         // the file rewritten (other size) → a second WARN
func TestReadUptime_ReadsProc(t *testing.T)                              // on Linux: no error, > 0
```

- [ ] **Step 2: Run the tests to see them fail**

Run (build-runner): `cd server && go test ./cmd/watchd/ -count=1`
Expected: build failure, `undefined: publishCountryLists`.

- [ ] **Step 3: Implement the producer, the reader, `readUptime` and the wiring**

- [ ] **Step 4: Run the Go suite**

Run (build-runner): `cd server && go vet ./... && go test ./... -count=1` (when `server/cmd/webui/web/dist` is missing, `make web-embed` from the repository root first)
Expected: PASS.

- [ ] **Step 5: Document watchd's part**

- `.claude/rules/watchd.md`: Layout — `health.go` "subscription-health and country-list event producers", `countrylists.go` "the reader of the country lists' verdict", `server/internal/countrylists/` "the verdict file's contract and judgement"; "Durable notifications" — a paragraph: once a minute watchd reads `<data_dir>/ipsets/freshness.json`, what is no evidence (missing, invalid with one WARN per file, the age rule while stopped or in the first 24 h of uptime), the 7-day age rule and its text, the two messages, the `country_lists` record saved with its event, no repeat after a restart.
- `CLAUDE.md` Architecture: `| server/internal/countrylists/ | The country lists' verdict file (<data_dir>/ipsets/freshness.json): contract, the not-checked rule |`.
- `README.md` "Country IPSets", and `README.ru.md` in Russian: the server monitor (watchd) sends "Country lists are out of date: …" to Telegram when they go out of date, "Country lists are up to date again" when they recover, and "… not checked since …" when the daily update has not run for a week.

- [ ] **Step 6: Commit**

```bash
git add server/cmd/watchd .claude/rules/watchd.md CLAUDE.md README.md README.ru.md
git commit -m "feat(watchd): tell Telegram when the country lists go out of date"
```

---

## Finishing (with the owner's word)

Run the whole suite through build-runner: `bats router/test/*.bats router/test/unit router/test/integration`, and `cd server && go vet ./... && go test ./... -count=1`. Before a pull request: `git rm docs/superpowers/specs/2026-11-30-fresh-country-lists-design.md docs/superpowers/plans/2026-11-30-fresh-country-lists.md` and commit. Push, the pull request, `@codex review`, the merge, the release and any router access come only with the owner's word.
