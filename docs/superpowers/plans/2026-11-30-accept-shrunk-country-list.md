# Accepting a Country List That Shrank, From Telegram - Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The day the size check refuses Loyalsoldier's list of a required country, the bot asks every
authorized chat once, with a button that accepts exactly that file for that country.

**Architecture:** The shell remembers the refused file (`refused` in the facts) and lists the
decisions waiting in `freshness.json` (`pending`); `update --accept <cc>=<fingerprint>` takes that
file past the size check and says by its exit status whether it did. A checker in the bot reads
`pending` every minute and asks; the button's handler runs the update and answers by its exit
status. watchd is not changed.

**Tech Stack:** bash + POSIX awk + jq (BusyBox 1.25.1 / gawk; Entware jq, no regex); Go 1.x with
`go-telegram-bot-api/v5`; bats, `go test`.

**Spec:** `docs/superpowers/specs/2026-11-30-accept-shrunk-country-list-design.md`

## Global Constraints

- Shell runs on BusyBox 1.25.1 awk/sort and on gawk; no jq regex builtins (`test`, `match`,
  `capture`, `sub`, `gsub`, `splits`, `scan`).
- Facts and the verdict are untrusted input: a number reaches the shell only in digits, a text
  only without a control character (#75's `_IPSET_FACT_JQ` `epoch`/`text`, `_ipset_digits`).
- `freshness.json` stays version 1; `pending` is an optional field watchd ignores.
- Telegram callback data is at most 64 bytes.
- `vpn-director.sh --wait` queues at most 120 s; `UpdateTimeout` is 15 min.
- Bot texts are English. `SendWithKeyboard` and `EditMessage` send MarkdownV2: their text goes
  through `telegram.EscapeMarkdownV2`; replies go through `SendPlain`.
- Public repository: tests use made-up fingerprints and documentation data, never owner data.
- Bats runs in the session: `bats router/test/*.bats router/test/unit router/test/integration`;
  never two bats runs at once (they share `/tmp/bats_test_*`). Go builds and tests run through
  the `build-forge:build-runner` agent: `cd server && go vet ./... && go test ./...`.
- `IPSET_PRIMARY_SOURCE` (`Loyalsoldier`) names the primary source everywhere; no literal.

## Review Focus

1. A question Telegram refuses for good (400, e.g. a missing MarkdownV2 escape) is not sent again
   every minute: it counts as asked, with an ERROR - Task 7.
2. raw.githubusercontent.com and jsDelivr serving two different shrunk files in one run: the
   newest refused file is the one asked about, and a press takes the named file from whichever URL
   gives it - Tasks 1 and 3.
3. Two presses at once (two chats, a double tap): one acceptance runs, the other is told so, and
   a press after the first succeeded is told the list no longer waits - Task 8.
4. A country dropped from the configuration while its question is open: the press reads exit 2
   and says the update failed; the next update writes no pending entry for it - Tasks 2 and 8.
5. Callback data an authorized client forged (`lists:accept:by:zzzz`, shell characters): refused,
   and only a fingerprint found in `pending` reaches the shell, as an argv element - Task 8.

---

### Task 1: The facts remember a refused file, and a mirror without a file does not erase it

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (`_facts_accept`, `_facts_turned_down`, `_ipset_fetch`)
- Test: `router/test/unit/ipset_lists.bats` (new section at the end)
- Modify: `.claude/rules/ipset-builder.md` (Facts table)

**Interfaces:**
- Produces: `_facts_turned_down <cc> <source> <outcome> <why> <now> [<hash> <addresses> <baseline> <share>]`;
  facts field `sources.<id>.refused = {hash, addresses, baseline, share}` (numbers as JSON numbers).

- [ ] **Step 1: Write the failing tests**

```bash
# ============================================================================
# A size refusal remembers its file
# ============================================================================

# list_hash <n> - the fingerprint _ipset_fetch gives the list of nets <n>
list_hash() { nets "$1" | LC_ALL=C sort -u | sha256sum | cut -c1-64; }

@test "_ipset_fetch: a size refusal records the refused file" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    run facts ru '.sources.Loyalsoldier.refused'
    assert_output "{\"hash\":\"$(list_hash 3)\",\"addresses\":768,\"baseline\":1024,\"share\":75}"
}

@test "_ipset_fetch: a mirror that gives no file leaves the size refusal standing" {
    load_ipset_module; fake_downloads
    local mirror
    for mirror in none '<html>error</html>'; do
        rm -rf "$IPS_BDR_DIR/ipsets" "$BATS_TEST_TMPDIR/served"
        _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
        serve "$(source_url 1 ru)" "$(nets 3)"
        [[ $mirror == none ]] || serve "$(source_url 2 ru)" "$mirror"
        serve "$(source_url 3 ru)" "$(nets 4)"
        _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
        run facts ru '.sources.Loyalsoldier | [.outcome, .why, .refused.hash]'
        assert_output "[\"refused\",\"75% of its previous list\",\"$(list_hash 3)\"]"
    done
}

@test "_ipset_fetch: a later size refusal of the same source replaces the earlier" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    serve "$(source_url 2 ru)" "$(nets 2)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    run facts ru '.sources.Loyalsoldier | [.why, .refused.hash, .refused.share]'
    assert_output "[\"50% of its previous list\",\"$(list_hash 2)\",50]"
}

@test "_facts_accept and every other outcome drop the refused file" {
    load_ipset_module
    local h; h=$(list_hash 3)
    local -a drops=('_facts_turned_down ru Loyalsoldier "not downloaded" "" "$NOW"'
                    '_facts_turned_down ru Loyalsoldier refused "line 2: not an IPv4 network" "$NOW"'
                    '_facts_accept ru Loyalsoldier bbb 1024 "$NOW"')
    local drop
    for drop in "${drops[@]}"; do
        _facts_turned_down ru Loyalsoldier refused "75% of its previous list" "$NOW" "$h" 768 1024 75
        run facts ru '.sources.Loyalsoldier.refused.hash'
        assert_output "\"$h\""
        eval "$drop"
        run facts ru '.sources.Loyalsoldier.refused'
        assert_output null
    done
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `bats router/test/unit/ipset_lists.bats -f 'refused file|mirror that gives no file|later size refusal|drop the refused'`
Expected: FAIL - `.refused` is null where the tests expect the refused file.

- [ ] **Step 3: Implement**

- `_facts_turned_down`: with the four extra arguments, set `.sources[$src].refused =
  {hash: $hash, addresses: $n, baseline: $b, share: $s}` (`--arg hash`, `--argjson` for the
  numbers); without them, `del(.sources[$src].refused)`.
- `_facts_accept`: `del(.sources[$src].refused)` as part of its filter.
- `_ipset_fetch`: `local size_refused=" "`. In the size-refusal branch compute
  `hash=$(compute_hash "$parsed")`, pass `"$hash" "$addresses" "$base" "$share"`, and append
  `$id` to `size_refused`. In the not-downloaded branch and the parse-refusal branch, write the
  facts only when `[[ $size_refused != *" $id "* ]]` (the log lines stay).
- Facts table in `ipset-builder.md`: add the row
  `| sources.<id>.refused | The last file the size check refused - hash, addresses, baseline, share - while that is the source's outcome; a later URL of the source without a file leaves it |`
  and change "the last URL of the source tried decides" to "the last URL of the source tried
  decides, but for a size refusal a later URL without a file leaves standing".

- [ ] **Step 4: Run the tests to verify they pass**

Run: the same `bats ... -f ...` command. Expected: 4 ok.

- [ ] **Step 5: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset_lists.bats .claude/rules/ipset-builder.md
git commit -m "feat(ipset): the facts remember the file the size check refused"
```

### Task 2: `pending` in the verdict file

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (new `_ipset_pending_json`, `ipset_verdict_write`)
- Test: `router/test/unit/ipset_lists.bats`
- Modify: `.claude/rules/ipset-builder.md` (Verdict section), `.claude/rules/watchd.md` (the field it ignores)

**Interfaces:**
- Consumes: Task 1's `sources.<id>.refused`.
- Produces: `_ipset_pending_json <cc>...` prints a compact JSON array; `freshness.json` gains
  `pending: [{country, source, fingerprint, share, addresses, baseline, refused, holding}]`,
  always present (`[]` when nothing waits).

- [ ] **Step 1: Write the failing tests**

```bash
# pending_facts <cc> <facts json> - write the facts of <cc>
pending_facts() { mkdir -p "$IPS_BDR_DIR/ipsets"; printf '%s\n' "$2" > "$IPS_BDR_DIR/ipsets/$1.facts.json"; }
# refused_facts <cc> <hash> <share> [<source of the set's list>] - facts with a size refusal of Loyalsoldier
refused_facts() {
    pending_facts "$1" "$(jq -nc --arg h "$2" --argjson s "$3" --arg held "${4:-ipverse}" --argjson t "$NOW" \
        '{version: 1, since: $t, source: $held, accepted: $t, addresses: 1024,
          sources: {Loyalsoldier: {outcome: "refused", at: $t, why: "\($s)% of its previous list",
                                   refused: {hash: $h, addresses: 768, baseline: 1024, share: $s}}}}')"
}

@test "ipset_verdict_write: a size refusal of the primary source waits as pending" {
    load_ipset_module; export VPD_NOW=$NOW
    local h; h=$(list_hash 3)
    refused_facts by "$h" 75
    ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output "[{\"country\":\"by\",\"source\":\"Loyalsoldier\",\"fingerprint\":\"$h\",\"share\":75,\"addresses\":768,\"baseline\":1024,\"refused\":\"2026-01-31T00:00:00Z\",\"holding\":\"ipverse\"}]"
}

@test "ipset_verdict_write: nothing waits for another outcome, another source, or no facts" {
    load_ipset_module; export VPD_NOW=$NOW
    pending_facts by '{"version": 1, "source": "ipverse", "sources": {"Loyalsoldier": {"outcome": "not downloaded", "at": 1769817600}}}'
    pending_facts kz '{"version": 1, "source": "Loyalsoldier", "sources": {"ipverse": {"outcome": "refused", "at": 1769817600, "refused": {"hash": "'"$(list_hash 3)"'", "addresses": 768, "baseline": 1024, "share": 75}}}}'
    ipset_verdict_write by kz ru
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output '[]'
}

@test "ipset_verdict_write: a pending entry with a malformed value is left out" {
    load_ipset_module; export VPD_NOW=$NOW
    local h; h=$(list_hash 3)
    local -a bad=("abc" "${h^^}" "${h}0")
    local f
    for f in "${bad[@]}"; do
        refused_facts by "$f" 75
        ipset_verdict_write by
        run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"
        assert_output '[]'
    done
    refused_facts by "$h" 80; ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[]'
    refused_facts by "$h" 75 $'ipv\x1fverse'; ipset_verdict_write by
    run jq -c '.pending' "$IPS_BDR_DIR/ipsets/freshness.json"; assert_output '[]'
}

@test "ipset_verdict_write: at most 16 entries pending" {
    load_ipset_module; export VPD_NOW=$NOW
    local cc; local -a ccs=()
    for cc in aa ab ac ad ae af ag ah ai aj ak al am an ao ap aq; do
        refused_facts "$cc" "$(list_hash 3)" 75; ccs+=("$cc")
    done
    ipset_verdict_write "${ccs[@]}"
    run jq '.pending | length' "$IPS_BDR_DIR/ipsets/freshness.json"
    assert_output 16
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `bats router/test/unit/ipset_lists.bats -f 'waits as pending|nothing waits|malformed value is left out|at most 16 entries pending'`
Expected: FAIL - `.pending` is `null`.

- [ ] **Step 3: Implement**

`_ipset_pending_json <cc>...`: for each country in order, one jq pass over `_facts_read` with
`_IPSET_FACT_JQ`, emitting an entry only when `.sources[$p].outcome == "refused"` and
`.sources[$p].refused` is an object whose `hash` is 64 lowercase hex digits (checked with
`explode`, no regex), `share` a whole number 0-79, `addresses` and `baseline` whole numbers
0-4294967296, `.sources[$p].at` an `epoch` (written as `todate`), and the facts' `.source` a
`text` that is not empty (`holding`). Collect, keep the first 16, print as one compact array.
`ipset_verdict_write` adds `pending` from it (`--argjson pending`). Verdict section of
`ipset-builder.md`: show `pending` in the JSON example and one paragraph on it (the rules above,
"at most 16", "written whether the lists are stale or not", "`apply` writes no verdict").
`watchd.md`: one sentence where `freshness.json` is described - watchd ignores `pending`, which
is the bot's (`telegram-bot.md`).

- [ ] **Step 4: Run the tests to verify they pass**

Run: the same command. Expected: 4 ok; then `bats router/test/unit/ipset_lists.bats` - all ok
(the existing `ipset_verdict_write` tests compare whole files or fields: adjust any that compare
the whole JSON to include `"pending":[]`).

- [ ] **Step 5: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset_lists.bats .claude/rules/ipset-builder.md .claude/rules/watchd.md
git commit -m "feat(ipset): the verdict lists the refused files that wait for the owner"
```

### Task 3: `update --accept <cc>=<fingerprint>`

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh` (module level, `_ipset_fetch`, `ipset_update_all`)
- Modify: `router/opt/vpn-director/vpn-director.sh` (option loop, help, `cmd_update`, new `_update_accept_report`)
- Test: `router/test/unit/ipset_lists.bats`, `router/test/integration/vpn_director.bats`
- Modify: `.claude/rules/ipset-builder.md` (CLI block, "The update run"), `README.md`, `README.ru.md` (CLI line), `CLAUDE.md` (commands block)

**Interfaces:**
- Consumes: Task 1.
- Produces: CLI `update --accept <cc>=<fp>` / `--accept=<cc>=<fp>`, repeatable; exit 2 (bad
  value, before downloads), exit 3 (a named file not taken; last lines
  `Not accepted: <cc>: <reason>`), else the usual status. Env `IPSET_ACCEPT="<cc>=<fp> ..."`;
  `declare -gA IPSET_ACCEPT_RESULT` (`<cc>` -> `taken` or a reason), reset by `ipset_update_all`.
  Reasons, exactly: `<primary> did not answer`, `<primary> was not downloaded`,
  `<primary>'s file was refused: <why>`, `<primary> now gives another file, <share>% of its previous list`,
  `<primary> now gives another file, which passed the size check`, `VPN Director is stopped`;
  default when nothing was recorded: `<primary> was not tried`.

- [ ] **Step 1: Write the failing fetch tests** (`ipset_lists.bats`; call `_ipset_fetch` directly, not with `run`, to read the globals)

```bash
@test "_ipset_fetch: the file the owner accepted is taken past the size check" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = taken ]
    grep -q "on the owner's acceptance" "$LOG_FILE"
}

@test "_ipset_fetch: another file of the named country is refused, and said so" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"; serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    export IPSET_ACCEPT="ru=$(list_hash 2)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier now gives another file, 75% of its previous list" ]
}

@test "_ipset_fetch: an acceptance lifts the check of its own country alone" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 3)"; serve "$(source_url 2 ru)" "$(nets 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    export IPSET_ACCEPT="by=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = ipverse ]
    [ -z "${IPSET_ACCEPT_RESULT[ru]:-}" ]
}

@test "_ipset_fetch: the named file is taken from whichever URL of the source gives it" {
    load_ipset_module; fake_downloads
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 2)"; serve "$(source_url 2 ru)" "$(nets 3)"
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = taken ]
}

@test "_ipset_fetch: a named country whose source gave no file, or a passing other one, says so" {
    load_ipset_module; fake_downloads
    export IPSET_ACCEPT="ru=$(list_hash 3)"
    serve "$(source_url 3 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier was not downloaded" ]
    _IPSET_DOWN_HOSTS=""; IPSET_ACCEPT_RESULT=()
    HANG_HOST="raw.githubusercontent.com cdn.jsdelivr.net" _ipset_fetch ru "$BATS_TEST_TMPDIR/list" || true
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier did not answer" ]
    _IPSET_DOWN_HOSTS=""; IPSET_ACCEPT_RESULT=()
    _facts_accept ru Loyalsoldier aaa 1024 $((NOW - DAY))
    serve "$(source_url 1 ru)" "$(nets 4)"
    _ipset_fetch ru "$BATS_TEST_TMPDIR/list"
    [ "$IPSET_FETCHED_SOURCE" = Loyalsoldier ]
    [ "${IPSET_ACCEPT_RESULT[ru]}" = "Loyalsoldier now gives another file, which passed the size check" ]
}
```

- [ ] **Step 2: Write the failing CLI tests** (`vpn_director.bats`). In `run_stubbed_cli`'s
  `ipset_update_all` stub, record the acceptance and set the result:

```bash
        ipset_update_all() {
            echo "ipset_update_all${IPSET_ACCEPT_SMALLER:+ smaller}${IPSET_ACCEPT:+ accept=$IPSET_ACCEPT}" >> "$calls"
            read -ra IPSET_NOT_UPDATED <<< "${IPSET_NOT_UPDATED_STUB:-}"
            read -ra IPSET_MISSING <<< "${IPSET_MISSING_STUB:-}"
            if [[ -n ${IPSET_ACCEPT_RESULT_STUB:-} ]]; then
                IPSET_ACCEPT_RESULT[${IPSET_ACCEPT_RESULT_STUB%%=*}]="${IPSET_ACCEPT_RESULT_STUB#*=}"
            fi
        }
```

```bash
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

@test "vpn-director: update --accept with the file taken keeps the usual status" {
    IPSET_ACCEPT_RESULT_STUB=ru=taken IPSET_REASONS_STUB="ru: unchanged at Loyalsoldier since 2026-01-01" \
        run_stubbed_cli update --accept "ru=$FP"
    assert_failure 1
    [[ ${lines[-1]} == *"Country lists out of date: ru: unchanged"* ]]
}
```

- [ ] **Step 3: Run them to verify they fail**

Run: `bats router/test/unit/ipset_lists.bats -f 'owner accepted|named country|its own country alone|whichever URL|gave no file, or a passing'`
then `bats router/test/integration/vpn_director.bats -f 'update --accept'`.
Expected: FAIL - `IPSET_ACCEPT_RESULT` is unset; `--accept` is "Unknown option".

- [ ] **Step 4: Implement**

- `lib/ipset.sh`, module level beside the other run state: `declare -gA IPSET_ACCEPT_RESULT=()`
  (`-g`: `_load_modules` sources the file inside a function). `ipset_update_all` resets it with
  `_IPSET_DOWN_HOSTS`.
- `_ipset_fetch`: `named=$(_ipset_accepted_fingerprint "$cc")` - the `<fp>` of the first
  `<cc>=<fp>` word of `IPSET_ACCEPT`, or empty. For the primary source of a named country only:
  record a reason in `IPSET_ACCEPT_RESULT[$cc]` on each URL's outcome (host skipped, not
  downloaded, parse refusal, size refusal with another hash, a passing file with another hash);
  a size refusal whose hash is `named` is not refused: log
  `WARN "$id: the list of '$cc' is taken at $share% of its previous list, on the owner's acceptance"`
  and go on to accept it; a file accepted whose hash is `named` sets `taken`. The reason texts are
  the Interfaces block's.
- `vpn-director.sh`: `ACCEPT_LISTS=()` beside `FORCE`; the option loop takes `--accept <v>`
  (two words; a missing value is `Missing value for --accept` on stderr, exit 1) and
  `--accept=<v>` before `parse_option`. Help, both the header comment and `show_help`:
  `--accept CC=FP     With update: take the list of country CC whose fingerprint is FP past the size check (the button of the bot's question); exit 3 when it is not taken`.
- `cmd_update`: compute `required_ipsets` right after `_load_modules`; when `ACCEPT_LISTS` is not
  empty, check each value against `^([a-z]{2})=([0-9a-f]{64})$` and the required countries
  (`log -l ERROR "--accept $v: not <country>=<fingerprint> of a required country"`, `return 2`),
  then, while `${VPD_STOPPED_FILE:-/tmp/vpn-director/stopped}` exists,
  `log -l ERROR "Not accepted: <cc>: VPN Director is stopped"` for each and `return 3` - both
  before the `rm -f` of the marker; then `export IPSET_ACCEPT="${ACCEPT_LISTS[*]}"`.
- `_update_accept_report`: for each `ACCEPT_LISTS` value whose country's result is not `taken`,
  `log -l ERROR "Not accepted: <cc>: <reason>"`; return 1 when it logged one. In `cmd_update`, the
  missing-list exit becomes `log ...; _update_accept_report || return 3; return 1`, and the end
  `local rc=0; _update_report || rc=$?; _update_accept_report || return 3; return "$rc"`.
- Docs: `ipset-builder.md` CLI block gains `vpn-director.sh update --accept CC=FP   # Take the
  refused file of CC the bot asked about (exit 3: not taken)`, and "The update run" one paragraph
  on `--accept` (the checks, exit 2 and 3, a stopped VPN Director stays stopped). README (en, ru)
  CLI block: the same line. `CLAUDE.md` commands block: `update` line mentions `--accept CC=FP`.

- [ ] **Step 5: Run the tests to verify they pass**

Run: the two commands of Step 3. Expected: all ok. Then the whole suite once:
`bats router/test/*.bats router/test/unit router/test/integration` - 0 failures.

- [ ] **Step 6: Commit**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/opt/vpn-director/vpn-director.sh router/test/unit/ipset_lists.bats router/test/integration/vpn_director.bats .claude/rules/ipset-builder.md README.md README.ru.md CLAUDE.md
git commit -m "feat(cli): update --accept takes the refused file the owner accepted, and says when it did not"
```

### Task 4: Reading `pending` in Go

**Files:**
- Create: `server/internal/countrylists/pending.go`, `server/internal/countrylists/pending_test.go`
- Modify: `server/internal/countrylists/countrylists.go` (`Load`'s file checks move to a shared reader)

**Interfaces:**
- Produces:
  ```go
  const MaxPending = 16
  type Pending struct {
      Country, Source, Fingerprint string
      Share                        int
      Addresses, Baseline          uint64
      Refused                      time.Time
      Holding                      string
  }
  func ParsePending(data []byte) (pending []Pending, skipped int, err error)
  func LoadPending(path string) ([]Pending, int, error) // a missing file errors.Is fs.ErrNotExist
  ```

- [ ] **Step 1: Write the failing tests** (`pending_test.go`, table-driven)

- `TestParsePendingTakesAWholeEntry`: the JSON of Task 2's first test parses to one `Pending`
  with every field, `Refused` = 2026-01-31T00:00:00Z.
- `TestParsePendingSkipsABadEntry`: each of country `"BY"`, `"b"`; fingerprint 63 hex, 64 with an
  uppercase, 64 with a `g`; share 80, -1, 79.5; addresses 4294967297; refused `"yesterday"`;
  source `"Loyal\u0007soldier"`; holding 65 characters - gives 0 entries, skipped 1; a good entry
  beside it still parses.
- `TestParsePendingWithoutTheField`: `{"version":1,...}` without `pending`, and with
  `"pending": null`, give 0, 0, nil.
- `TestParsePendingRefusesADocument`: not UTF-8, not a JSON object, `pending` not an array ->
  error.
- `TestParsePendingKeepsSixteen`: 17 good entries -> 16, skipped 1.
- `TestParseIgnoresPending`: `Parse` of a verdict whose `pending` is malformed still succeeds
  (watchd's contract).
- `TestLoadPendingRefusesWhatLoadRefuses`: a symlink, a file over `MaxSize` -> error; missing ->
  `errors.Is(err, fs.ErrNotExist)`.

- [ ] **Step 2: Run them to verify they fail**

Run (build-runner): `cd server && go test ./internal/countrylists/ -run 'Pending|ParseIgnoresPending'`
Expected: FAIL - undefined: `ParsePending`, `LoadPending`, `Pending`.

- [ ] **Step 3: Implement** - decode `pending` as `[]json.RawMessage`, each entry into a struct of
  pointers like `verdictFile`, take it only when every field is there and within the bounds of the
  spec (country `isCountry`, fingerprint 64 of `0-9a-f`, share 0-79 whole, counts whole up to
  2^32, `time.Parse(time.RFC3339, ...)`, source and holding 1-64 runes without control
  characters). `readVerdict(path) ([]byte, error)` holds `Load`'s Lstat/SameFile/MaxSize checks
  for both loaders.

- [ ] **Step 4: Run the tests to verify they pass** - same command, plus the package's existing
  tests: `go test ./internal/countrylists/`. Expected: ok.

- [ ] **Step 5: Commit**

```bash
git add server/internal/countrylists/
git commit -m "feat(countrylists): read the refused files waiting for the owner, for the bot"
```

### Task 5: The chat store remembers which lists it asked about

**Files:**
- Modify: `server/internal/chatstore/store.go`, test `server/internal/chatstore/store_test.go`

**Interfaces:**
- Produces: `func (s *Store) IsAsked(username, key string) bool`,
  `func (s *Store) MarkAsked(username, key string) error`; record field
  `AskedLists []string \`json:"asked_lists,omitempty"\``, the last 20 keys; usernames normalized as
  `MarkNotified` does.

- [ ] **Step 1: Write the failing tests**: `TestMarkAskedRemembersAKey` (mark, then `IsAsked` true,
  another key false); `TestMarkAskedKeepsTwenty` (21 keys -> the first is forgotten, the 21st
  remembered); `TestMarkAskedSurvivesAReload` (a new `New` on the same file sees the key);
  `TestMarkAskedUnknownUser` (no error, `IsAsked` false); `TestMarkAskedIgnoresCase`
  (`MarkAsked("Owner", k)` then `IsAsked("owner", k)` true).
- [ ] **Step 2: Run them to verify they fail** - `cd server && go test ./internal/chatstore/ -run Asked`
  (build-runner). Expected: FAIL - undefined methods.
- [ ] **Step 3: Implement** as `MarkNotified`/`IsNotified` do, with the cap 20.
- [ ] **Step 4: Run them to verify they pass** - same command, then `go test ./internal/chatstore/`.
- [ ] **Step 5: Commit** - `git commit -m "feat(chatstore): remember the country-list questions each user was asked"`

### Task 6: Running `update --accept` from Go

**Files:**
- Modify: `server/internal/service/vpndirector.go`, `server/internal/service/interfaces.go`,
  test `server/internal/service/vpndirector_test.go`

**Interfaces:**
- Produces:
  ```go
  type AcceptResult struct { ExitCode int; Output string }
  type ListAccepter interface { UpdateAccept(country, fingerprint string) (AcceptResult, error) }
  func (s *VPNDirectorService) UpdateAccept(country, fingerprint string) (AcceptResult, error)
  ```
  `UpdateAccept` runs `vpn-director.sh --wait update --accept <country>=<fingerprint>` with
  `UpdateTimeout`; the error is the executor's (could not run, the time limit); any exit status
  comes back in the result. `VPNDirector` is not changed (its fakes stay as they are).

- [ ] **Step 1: Write the failing tests** with the fake executor `vpndirector_test.go` already
  uses: the argv after the script path is exactly `["--wait","update","--accept","by=<fp>"]`;
  exit 3 with output comes back as `AcceptResult{3, output}` and a nil error; an executor error
  comes back as the error.
- [ ] **Step 2: Run them to verify they fail** - `cd server && go test ./internal/service/ -run UpdateAccept`.
- [ ] **Step 3: Implement** with `s.run(UpdateTimeout, ...)`.
- [ ] **Step 4: Run them to verify they pass** - same, then `go test ./internal/service/`.
- [ ] **Step 5: Commit** - `git commit -m "feat(service): run update --accept and hand back its exit status"`

### Task 7: The bot asks

**Files:**
- Create: `server/internal/listasks/listasks.go`, `server/internal/listasks/listasks_test.go`
- Modify: `server/internal/telegram/sender.go` (+ test): `IsBlockedError` moves here from
  `updatechecker` (which then calls it), and `IsBadRequest(err error) bool` (a `*tgbotapi.Error`
  with code 400)

**Interfaces:**
- Consumes: Task 4 (`LoadPending`, `Path`), Task 5 (`IsAsked`, `MarkAsked`).
- Produces:
  ```go
  const Interval = time.Minute
  type Store interface {
      GetActiveUsers() ([]chatstore.UserChat, error)
      IsAsked(username, key string) bool
      MarkAsked(username, key string) error
      SetInactive(username string) error
  }
  type Sender interface { SendWithKeyboard(chatID int64, text string, kb tgbotapi.InlineKeyboardMarkup) error }
  type Authorizer interface { IsAuthorized(username string) bool }
  func New(dataDir func() (string, error), store Store, sender Sender, auth Authorizer) *Checker
  func (c *Checker) Run(ctx context.Context, interval time.Duration)
  func (c *Checker) CheckOnce(ctx context.Context)
  func Key(p countrylists.Pending) string                  // "<country>:<fingerprint>"
  func CallbackData(p countrylists.Pending) string         // "lists:accept:<country>:<fingerprint[:16]>"
  func ParseCallback(data string) (country, prefix string, ok bool)
  func Question(p countrylists.Pending) (text string, kb tgbotapi.InlineKeyboardMarkup)
  ```
  The question's plain text, before `telegram.EscapeMarkdownV2`:
  `Country list by: Loyalsoldier's new list covers 79% of the addresses of the last one (1,489,000 of 1,887,613), and the size check refused it. Until you decide, by uses ipverse's list. Accept it if the country really shrank; leave it, and the out-of-date alert follows in 7 days.`
  With `Holding == Source`: `Until you decide, by keeps its previous list from Loyalsoldier.`
  The button: `Accept by (79%)`. Counts with thousands separators.

- [ ] **Step 1: Write the failing tests** (fakes for the three interfaces; a temp data dir with an
  `ipsets/freshness.json`):
  - `TestCheckOnceAsksEachAuthorizedChatOnce`: two active users, one authorized -> one
    `SendWithKeyboard` to its chat, `MarkAsked` with `Key`; a second `CheckOnce` sends nothing.
  - `TestCheckOnceAsksAgainOnlyForAnotherFile`: the same country with a new fingerprint -> a new
    message.
  - `TestCheckOnceAfterARestart`: a real `chatstore.Store` on a temp file; a new `Checker` and a
    reloaded store send nothing for a key already asked.
  - `TestCheckOnceRetriesAFailedSend`: the sender fails once (not 400/403) -> not marked; the next
    `CheckOnce` sends and marks.
  - `TestCheckOnceGivesUpOnARefusal`: a 400 -> marked asked, nothing on the next tick.
  - `TestCheckOnceMarksABlockedChatInactive`: a "bot was blocked" error -> `SetInactive`.
  - `TestCheckOnceWithoutAVerdict`: no file, an unreadable data dir -> no sends, no panic.
  - `TestQuestionText`: the plain text and button of the spec for `holding: "ipverse"` and for
    `holding: "Loyalsoldier"`; the sent text equals `telegram.EscapeMarkdownV2(plain)`.
  - `TestCallbackData`: `CallbackData` is at most 64 bytes, starts with `lists:accept:by:` and ends
    with the fingerprint's first 16 hex digits; `ParseCallback` takes it back; it refuses
    `lists:accept:BY:...`, a prefix of 15 or 17 or non-hex characters, `lists:accept:by`, and
    `lists:accept:by:0123456789abcdef;rm`.
- [ ] **Step 2: Run them to verify they fail** - `cd server && go test ./internal/listasks/ ./internal/telegram/`.
- [ ] **Step 3: Implement** after `updatechecker`: `Run` ticks `CheckOnce`; `CheckOnce` loads
  `countrylists.LoadPending(countrylists.Path(dataDir))` (a missing file is no question; another
  error a WARN once per distinct message), then for each entry and each active user: skip if not
  authorized or asked; send; on success `MarkAsked`; `telegram.IsBlockedError` -> `SetInactive`;
  `telegram.IsBadRequest` -> `MarkAsked` and an ERROR; any other error -> retry next tick.
- [ ] **Step 4: Run them to verify they pass** - same command, plus `go test ./internal/updatechecker/`.
- [ ] **Step 5: Commit** - `git commit -m "feat(bot): ask in Telegram about a country list the size check refused"`

### Task 8: The button, the router and the wiring

**Files:**
- Create: `server/internal/handler/lists.go`, `server/internal/handler/lists_test.go`
- Modify: `server/internal/bot/router.go` (+ `router_test.go`), `server/internal/bot/bot.go`,
  `server/cmd/bot/main.go`
- Modify: `.claude/rules/telegram-bot.md` (a section "Country list questions"), `CLAUDE.md`
  (architecture row for `server/internal/listasks/`), `README.md`, `README.ru.md` ("Country
  IPSets": what to do with the question)

**Interfaces:**
- Consumes: Tasks 4, 6, 7 (`ParseCallback`, `LoadPending`, `ListAccepter`).
- Produces:
  ```go
  func NewListsHandler(sender telegram.MessageSender, dataDir func() (string, error), accepter service.ListAccepter) *ListsHandler
  func (h *ListsHandler) HandleCallback(cb *tgbotapi.CallbackQuery)
  ```
  `ListsHandler` has a field `spawn func(func())` (default `func(f func()) { go f() }`; tests run
  it inline). Router: `type ListsRouterHandler interface { HandleCallback(cb *tgbotapi.CallbackQuery) }`,
  a last `NewRouter` parameter, and `lists:` routed before the wizard.
  Replies (`SendPlain`), exactly: `Accepting by's list; the update takes a few minutes`;
  `by: this list is no longer waiting for a decision`; `An acceptance is already running`;
  `by: Loyalsoldier's list accepted (79% of the last one)` (exit 1: a newline and the run's last
  line after it); `by: not accepted: <reason>` (the text after `Not accepted: by: ` in the
  output); `by: the update failed: <last line, or the error>`.

- [ ] **Step 1: Write the failing tests** (`lists_test.go`, a recording sender fake, a fake
  `ListAccepter`, a temp data dir):
  - `TestListsAcceptRunsTheNamedFile`: a pending `by` entry; data `lists:accept:by:<16>` -> the
    accepter gets `("by", <full fingerprint>)`; replies "Accepting..." then "accepted (79% ...)";
    `EditMessage` on the pressed message with an empty keyboard and the escaped message text.
  - `TestListsAcceptExitOneAddsTheLastLine`: exit 1 -> accepted text plus the last line.
  - `TestListsAcceptNotTaken`: exit 3 with output `... ERROR [vpn-director] - Not accepted: by: Loyalsoldier was not downloaded`
    -> `by: not accepted: Loyalsoldier was not downloaded`; no `EditMessage`.
  - `TestListsAcceptFailed`: exit 2, exit 124 and an accepter error -> `by: the update failed:
    <last line, or the error>`; no `EditMessage`.
  - `TestListsAcceptNoLongerWaiting`: no pending entry, or one whose fingerprint does not start
    with the prefix -> `no longer waiting`, the accepter not called.
  - `TestListsAcceptOneAtATime`: `spawn` holds the first run; a second press -> `An acceptance is
    already running`; after the first ends, a press runs again.
  - `TestListsAcceptRefusesForgedData`: `lists:accept:by:zzzz`, `lists:accept:by:0123456789abcdef;rm`,
    `lists:accept:BY:...` -> the callback acknowledged, nothing run, nothing sent.
  - `router_test.go`: `lists:accept:...` reaches the lists handler, not the wizard.
- [ ] **Step 2: Run them to verify they fail** - `cd server && go test ./internal/handler/ ./internal/bot/ -run 'Lists|Route'`.
- [ ] **Step 3: Implement**
  - `HandleCallback`: `AckCallback`; `listasks.ParseCallback` (malformed: return); load pending,
    find the entry; check-and-set `running` under a mutex; reply "Accepting..."; `spawn` the run:
    `UpdateAccept`, reply by exit status as the Interfaces block says, `EditMessage` with an empty
    keyboard on acceptance only; clear `running`.
  - `bot.go`: `listsHandler := handler.NewListsHandler(sender, configSvc.DataDir, vpnSvc)`, passed
    to `NewRouter`.
  - `main.go`: beside the update checker, `if store != nil && !*devFlag` start
    `listasks.New(service.NewConfigService(p.ScriptsDir, p.DefaultDataDir).DataDir, store, b.Sender(), b.Auth())`
    with `go asker.Run(ctx, listasks.Interval)`.
  - Docs: `telegram-bot.md` "Country list questions" - when the question comes, once per file and
    chat (`asked_lists`), the button and its replies, one acceptance at a time, a stopped VPN
    Director, dev mode without the checker; `CLAUDE.md` row; README en/ru: under the
    `refused: N% of its previous list` advice, "the bot asks the same day; its button accepts the
    file it names (`update --accept`), `update --force` accepts every country's".
- [ ] **Step 4: Run them to verify they pass** - same command; then the whole Go suite through
  build-runner: `cd server && go vet ./... && go test ./...`; then the whole bats suite.
- [ ] **Step 5: Commit** - `git commit -m "feat(bot): the question's button accepts the refused file"`

## After the tasks

- Final whole-branch review on the most capable model (`opus`), then the fixes.
- `git rm -r docs/superpowers/` and commit, before the pull request (base:
  `feat/fresh-country-lists`, retargeted to `master` once #75 is merged).
