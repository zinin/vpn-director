# Country IPSet Sources, Integrity Checks, and Freshness Monitoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace stale FireHOL/ipdeny country ipset sources with Loyalsoldier/geoip and ipverse/geo-ip-blocks, add IPv6 filtering, 80% unique-IPv4 truncation protection, per-source content-freshness tracking (`state.json`), routing-isolated updates, `status` warnings, and transition-based Telegram alerts via `vpn-director-watchd`.

**Architecture:** Shell (`lib/ipset.sh` and `vpn-director.sh`) stays fully standalone: it downloads, validates, merges IPv4 CIDRs via POSIX `awk | LC_ALL=C sort | awk`, writes `<cc>.dump` and `<data_dir>/ipsets/state.json` atomically, isolates per-country failures in `cmd_update`, and prints health warnings in `ipset_status`. `vpn-director-watchd` independently evaluates `<data_dir>/ipsets/` via a new `server/internal/ipsethealth` package and publishes debounced healthy ↔ unhealthy transitions through `notifications.Store` using a dedicated optional `ipset_health` field in `watchd-notifications.json`. Shell and Go health-evaluation parity is pinned by shared synthetic fixtures under `testdata/ipset_health/`.

**Tech Stack:** Bash (Asuswrt-Merlin BusyBox 1.25 & KeeneticOS Entware), POSIX `awk`, `LC_ALL=C sort`, `jq` (no regex builtins), Bats (`bats-core`/`bats-assert`), Go 1.24 (`testing`, `encoding/json`, `net/netip`).

**Spec:** [docs/superpowers/specs/2026-11-29-ipset-sources-design.md](../specs/2026-11-29-ipset-sources-design.md)

## Global Constraints

- **Two router platforms:** Asuswrt-Merlin (BusyBox 1.25 `awk`/`find`/`date`/`sort`, `umask 0`, no GNU coreutils assumed) and KeeneticOS (Entware `gawk`, `jq` without regex builtins, `ip-full`, `curl`, 32-bit `arm`/`mipsle` and `arm64` CPUs).
- **32-bit arithmetic safety:** All IPv4 address-count and 80%-ratio math in shell must run in POSIX `awk` (IEEE-754 double, 53-bit exact integers up to `9e15`), never in bash `$(( ))` where `46,000,000 * 100` overflows 32-bit signed integers.
- **No gawk/GNU extensions in shell:** Avoid `asort`, `lshift`, `and`, `strtonum`, `gensub`, `strftime`, 3-arg `match`, GNU `date -d`, GNU `sort -k`, and `jq` regex builtins (`test`, `match`, `sub`, `gsub`). Use `tr 'A-Z' 'a-z'`, never `[:upper:]`/`[:lower:]`.
- **Explicit error checks inside `||`-called shell functions:** Bash disables `set -e` inside any function invoked on the left of `||`, `&&`, or `if`; check every command exit status explicitly in `lib/ipset.sh` helpers.
- **Atomic writes & permissions:** Stage `<cc>.dump` and `state.json` via `mktemp` inside `$dump_dir` (same filesystem), `chmod 644`, then `mv -f`. No group/other write (`umask 022`).
- **Exact spec constants:**
  - Sources (priority order, first accepted wins):
    1. `loyalsoldier` (raw): `https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/${cc}.txt`
    2. `loyalsoldier` (jsDelivr): `https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/${cc}.txt`
    3. `ipverse`: `https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/${cc}/${cc}-ipv4.txt`
    4. `manual`: `/tmp/${cc}.zone` (interactive TTY only)
  - `IPSET_MIN_ADDRESS_RATIO=80` (percent, unique merged IPv4 addresses).
  - `MaxDownloadAge = 7 days` (`604800` s) per configured country; `MaxUnchangedAge = 14 days` (`1209600` s) across all configured countries.
  - `watchd` publisher cadence: `1m`, unhealthy debounce: `2` consecutive ticks, immediate recovery on `1` healthy tick; freezes and resets debounce streak while `/tmp/vpn-director/stopped` exists.
- **No new `vpn-director.json` keys, no `telegram-bot` / `webui` / `watchdapi` / `install.sh` / cron changes.**
- **Public repository hygiene:** Never include private domains, hostnames, or non-documentation IPs in code, tests, fixtures, commits, or docs. Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`).

## Review Focus

1. **Colon-containing non-IPv6 error text** (`Error: 503`, `{"error": "rate limit"}`, `<title>404: Not Found</title>`) mixed with valid IPv4 lines must be rejected by `_ipset_parse_zone`, not skipped as IPv6 (pinned in Task 1).
2. **Legacy `<cc>.dump` with bare `/32` entries (`add ru 198.51.100.7`) and no `state.json`** on the first post-upgrade update must compute the exact unique IPv4 baseline so the 80% guard fires accurately on upgrade (pinned in Tasks 1 & 2).
3. **32-bit overflow boundary in truncation check** (e.g. `45,821,247` previous vs `36,657,000` pass / `36,656,997` fail) must evaluate accurately without signed 32-bit wrap-around (pinned in Task 1).
4. **Atomic preservation on mid-update failure** — if all sources fail or `ipset save` fails during `cmd_update`, existing `<cc>.dump` and `state.json` remain intact, remaining countries still update, and `tproxy_apply`/`tunnel_apply`/`fwsnap_save` still run (pinned in Tasks 2 & 3).
5. **Legacy `watchd-notifications.json` without `ipset_health` + concurrent `ObserveSubscriptions` ticks** must load cleanly without `.corrupt-*` backup, and `ObserveSubscriptions` pruning `savedState.Health` must never wipe `ipset_health` or re-emit alerts after restart (pinned in Task 5).

---

## File Structure

| File | Action | Responsibility |
|---|---|---|
| `router/opt/vpn-director/lib/ipset.sh` | Modify | New source URLs, zone parser (IPv6 filter + strict IPv4 CIDR), canonical interval analyzer (unique count + SHA-256 fingerprint), dump validator, 80% truncation guard, atomic dump & `state.json` persistence, shared health evaluator, updated `ipset_status` |
| `router/opt/vpn-director/vpn-director.sh` | Modify | Fault-isolated `cmd_update` with cache fallback, post-apply health `WARN`, exit-code split (`1` on download failure, `0` on stale warning), `apply --force` resilience, help text update (line 144) |
| `testdata/ipset_health/<case>/*` | Create | Synthetic parity fixtures (`meta.json`, `ipsets/`, `want.json`) shared by Bats and Go |
| `router/test/unit/ipset.bats` | Modify | Unit tests for all new `lib/ipset.sh` helpers, source priority, truncation, `state.json`, `ipset_status`, and `testdata/ipset_health/` parity runner |
| `router/test/integration/vpn_director.bats` | Modify | Integration tests for `cmd_update` fault isolation, cache fallback, exit codes, and `status` warnings |
| `router/test/integration/ipset_sources.bats` | Modify | Live availability & full-parse tests for Loyalsoldier raw, Loyalsoldier jsDelivr, and ipverse (remove FireHOL/ipdeny) |
| `server/internal/ipsethealth/countries.go` | Create | 249 ISO-3166-1 alpha-2 codes (`ValidCountryCode`) and `ConfiguredCountries` |
| `server/internal/ipsethealth/health.go` | Create | `Report`, `Evaluator` (with dump stat-cache), `Evaluate`, dump validator, `state.json` reader, 7d/14d/upgrade-grace logic |
| `server/internal/ipsethealth/health_test.go` | Create | Unit tests, `ALL_COUNTRY_CODES` parity check against `lib/ipset.sh`, stat-cache & edge-case tests |
| `server/internal/ipsethealth/fixtures_test.go` | Create | Runs every `testdata/ipset_health/` fixture through `Evaluator.Evaluate` |
| `server/internal/notifications/store.go` | Modify | Hold `ipsetHealth *ipsetHealthState` on `Store` |
| `server/internal/notifications/persist.go` | Modify | Optional `IPSetHealth *ipsetHealthState` (`json:"ipset_health,omitempty"`) in `savedState`, snapshot & restore |
| `server/internal/notifications/ipset_health.go` | Create | `ipsetHealthState` and `Store.ObserveIPSetHealth(ipsethealth.Report) error` |
| `server/internal/notifications/ipset_health_test.go` | Create | Transition, anti-spam, uninitialized grace, directory-wipe, legacy-JSON, and `ObserveSubscriptions` isolation tests |
| `server/cmd/watchd/health.go` | Modify | `publishIPSetHealth` with 2-tick unhealthy debounce, immediate recovery, stopped freeze |
| `server/cmd/watchd/runtime.go` | Modify | Optional `HealthIPSet` and `IPSetStopped` fields in `runtimeDeps`, goroutine startup |
| `server/cmd/watchd/main.go` | Modify | Wire `ipsethealth.NewEvaluator()` + `configSvc` + `readiness.Stopped` into `runtimeDeps` |
| `server/cmd/watchd/health_test.go` | Modify | Tests for `publishIPSetHealth` (debounce, immediate recovery, stopped freeze & streak reset, load error retention, cancellation) |
| `README.md`, `README.ru.md`, `CLAUDE.md`, `.claude/rules/ipset-builder.md`, `.claude/rules/watchd.md` | Modify | Update sources, attribution (MaxMind GeoLite2 CC BY-SA 4.0, ipverse CC0), `state.json`, `testdata/ipset_health/`, and `watchd` ipset health contract |

---

### Task 1: Zone Parser, Canonical Interval Analyzer, Dump Validator, and Truncation Math in `lib/ipset.sh`

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh`
- Test: `router/test/unit/ipset.bats`

**Interfaces:**
- Consumes: `compute_hash` from `lib/common.sh`
- Produces (in `lib/ipset.sh`):
  - `IPSET_MIN_ADDRESS_RATIO=80`
  - `_ipset_parse_zone <in_file> <out_file>` -> writes clean IPv4 CIDR lines (one per line) to `<out_file>`; rc `0` on valid non-empty result, rc `1` on empty/invalid input
  - `_ipset_analyze_cidrs <cidr_file> [--allow-bare-ipv4]` -> stdout `"<unique_ipv4_count> <64-hex-sha256>"`; rc `0` on valid non-empty input, rc `1` otherwise
  - `_ipset_validate_dump <dump_file> <set_name>` -> rc `0` if regular readable non-empty file starting with `create <set_name> ` and followed solely by valid `add <set_name> <ipv4-or-cidr>` lines (at least one `add`), else rc `1`
  - `_ipset_check_truncation <new_count> <prev_count>` -> rc `0` when `prev_count <= 0` or `new_count * 100 >= prev_count * IPSET_MIN_ADDRESS_RATIO` (via `awk`), else rc `1`

- [ ] **Step 1: Write failing Bats unit tests in `router/test/unit/ipset.bats`**

Add test cases covering:
- `_ipset_parse_zone: keeps valid IPv4 CIDRs, strips comments, CR and blanks, skips IPv6 CIDRs` (input with `# comment`, `\r\n`, `192.0.2.0/24`, `2001:db8::/32`, `::ffff:192.0.2.0/120`, `198.51.100.0/25` → succeeds, output contains only the two IPv4 CIDRs).
- `_ipset_parse_zone: rejects colon-containing error text, HTML, JSON, leading zeros, out-of-range octets, /0, and IPv6-only files` — test each invalid input separately (`Error: 503` after a valid CIDR, `{"error": "rate limit"}`, `<title>404: Not Found</title>`, `01.2.3.0/24`, `256.0.0.1/24`, `192.0.2.0/0`, `192.0.2.0/33`, `192.0.2.1` bare without prefix, IPv6-only `2001:db8::/32`) → each asserts failure.
- `_ipset_analyze_cidrs: merges nested and adjacent CIDRs and is order-invariant` — assert:
  - File A (`192.0.2.0/24` + nested `192.0.2.0/25` + `198.51.100.128/25` + `198.51.100.0/25`) gives count `512` and identical SHA-256 fingerprint as File B (`198.51.100.0/24` then `192.0.2.0/24`).
  - `--allow-bare-ipv4` accepts `203.0.113.7` as `/32` (count `1`, matches `203.0.113.7/32` fingerprint).
  - Empty file fails (rc 1).
- `_ipset_validate_dump: validates create header, add lines (including bare /32), and rejects missing/directory/empty/wrong-set/garbage dumps` — test valid dump with both `add ru 192.0.2.0/24` and `add ru 203.0.113.7`, missing file, directory, create-only (0 adds), wrong set name (`create us ...`), and garbage line.
- `_ipset_check_truncation: enforces 80% threshold safely above 32-bit signed int overflow` — assert:
  - `prev=0`, `new=1` → success.
  - `prev=45821247`, `new=36657000` (80.000005%) → success.
  - `prev=45821247`, `new=36656997` (79.999998%) → failure.
  - `prev=100`, `new=80` → success; `prev=100`, `new=79` → failure.

- [ ] **Step 2: Run the new tests to verify they fail**

Run: `bats --filter '_ipset_(parse_zone|analyze_cidrs|validate_dump|check_truncation)' router/test/unit/ipset.bats`
Expected: FAIL (command not found for all four functions).

- [ ] **Step 3: Implement the four pure helpers in `router/opt/vpn-director/lib/ipset.sh`**

Define `IPSET_MIN_ADDRESS_RATIO=80` in the constants block and add the four functions before `--source-only`:
- `_ipset_parse_zone`: single POSIX `awk` pass that strips `\r`, trims `[ \t]`, skips empty/`^#` lines, checks IPv6 skip rule (line matches `^[0-9A-Fa-f:]+(/[0-9]{1,3})?$` or IPv4-mapped `^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$` containing at least two `:` and, if `/` present, prefix `0..128` without leading zeros), otherwise validates strict IPv4 CIDR `o1.o2.o3.o4/p` (4 decimal octets `0..255` without leading zeros, prefix `1..32` without leading zeros), exits 1 immediately on any invalid line or if `count == 0`. On failure, `rm -f "$out_file"` and return 1.
- `_ipset_analyze_cidrs`: POSIX `awk` converts each validated IPv4 CIDR (and bare IPv4 as `/32` when `--allow-bare-ipv4` is passed) using `pow2[0..32]` in `BEGIN` (`size = pow2[32 - p]`, `start = int(ip / size) * size`, `end = start + size - 1`, `printf "%010.0f %010.0f\n", start, end`) → `LC_ALL=C sort` → second POSIX `awk` merges overlapping/adjacent intervals (`s <= cur_end + 1`), prints canonical `"<cur_start> <cur_end>\n"` to a temp file and prints `total` (`%.0f`) to stdout; `compute_hash` hashes the canonical temp file; outputs `"$total $fp"`. Cleans up temp file and returns 1 on empty/invalid input.
- `_ipset_validate_dump`: checks `[[ -f $dump_file && ! -d $dump_file && -r $dump_file && -s $dump_file ]]` (regular readable non-empty file; note `-f` follows symlinks to regular files, or verify `! -L`? No, check `-f && -r && -s`, matching Go `os.Stat` + `Mode().IsRegular()`), then single POSIX `awk` verifies `NR == 1` starts with `create <set_name> `, every subsequent non-empty line has `$1 == "add" && $2 == set_name && NF == 3` with `$3` a valid IPv4 address or IPv4 CIDR (`/1..32`, no leading zeros), and `adds >= 1`.
- `_ipset_check_truncation`: `awk -v n="$new_count" -v p="$prev_count" -v r="${IPSET_MIN_ADDRESS_RATIO:-80}" 'BEGIN { if (p <= 0) exit 0; exit (n * 100 >= p * r) ? 0 : 1 }'`.

- [ ] **Step 4: Run Bats tests to verify they pass**

Run: `bats router/test/unit/ipset.bats`
Expected: PASS (all existing and new tests pass).

- [ ] **Step 5: Commit Task 1**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset.bats
git commit -m "feat(ipset): add IPv4/IPv6 zone parser, interval analyzer, dump validator and 80% check"
```

---

### Task 2: New Sources, Truncation Guard, Atomic Dump & `state.json` Persistence in `lib/ipset.sh`

**Files:**
- Modify: `router/opt/vpn-director/lib/ipset.sh`
- Modify: `router/test/unit/ipset.bats`
- Modify: `router/test/integration/ipset_sources.bats`

**Interfaces:**
- Consumes (from Task 1): `_ipset_parse_zone`, `_ipset_analyze_cidrs`, `_ipset_validate_dump`, `_ipset_check_truncation`
- Produces (in `lib/ipset.sh`):
  - `LOYALSOLDIER_RAW_URL='https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text'`
  - `LOYALSOLDIER_JSDELIVR_URL='https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text'`
  - `IPVERSE_GITHUB_URL='https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country'`
  - `VPD_NOW` test seam (defaults to `$(date +%s)`)
  - `_ipset_prev_address_count <cc> <dump_dir>` -> prints baseline unique IPv4 address count (`0` when none)
  - `_ipset_state_update <dump_dir> <cc> <source_id> <fingerprint> <address_count> [now]` -> atomically updates `<dump_dir>/state.json` (`version: 1`)
  - `_download_zone_multi_source <cc> <dest> [dump_dir]` -> sets `_IPSET_LAST_SOURCE`, `_IPSET_LAST_FINGERPRINT`, `_IPSET_LAST_ADDR_COUNT` on success; rc `0` or `1`
  - Updated `_build_country_ipset <cc> <dump_dir>` -> atomic `<cc>.dump` (`mktemp` + validate + `chmod 644` + `mv -f`) and `_ipset_state_update` on success; preserves previous dump and `state.json` on failure

- [ ] **Step 1: Write failing Bats unit tests in `router/test/unit/ipset.bats`**

Update/add tests covering:
- Source URL constants: assert `LOYALSOLDIER_RAW_URL`, `LOYALSOLDIER_JSDELIVR_URL`, `IPVERSE_GITHUB_URL` match spec verbatim, and `GEOLITE2_GITHUB_URL`, `IPDENY_GITHUB_URL`, `IPDENY_DIRECT_URL` are unset.
- `_download_zone_multi_source: tries loyalsoldier raw, then jsDelivr (recording logical source "loyalsoldier"), then ipverse ("ipverse")` — verify exact URLs tried in order (`.../ru.txt`, `.../@release/text/ru.txt`, `.../country/ru/ru-ipv4.txt`) and `_IPSET_LAST_SOURCE` value in each fallback scenario.
- `_download_zone_multi_source: rejects truncated automatic source (<80%) and falls back to next source` — seed `state.json` (or legacy `ru.dump` with bare `/32` + `/24` and no `state.json`) with `1024` addresses, mock source 1 returning `512` addresses (50% → rejected with `WARN`), mock source 2 returning `1024` addresses (100% → accepted).
- `_try_manual_fallback: filters IPv6, rejects invalid text, warns but accepts below 80%`.
- `_ipset_state_update: writes valid version-1 JSON atomically, keeps last_changed_at when fingerprint unchanged, updates on fingerprint change, preserves other countries and per-source history across loyalsoldier -> ipverse -> loyalsoldier switch, recovers from corrupt state.json with WARN`.
- `_build_country_ipset: atomically writes dump (0644) and state.json; keeps previous dump and state.json intact when download fails or ipset save fails; _restore_from_cache does not modify state.json`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `bats router/test/unit/ipset.bats`
Expected: FAIL on new source URL, truncation fallback, `state.json`, and atomic dump tests.

- [ ] **Step 3: Implement source swap, truncation guard, atomic dump & `state.json` in `router/opt/vpn-director/lib/ipset.sh`**

- Replace old URL constants with `LOYALSOLDIER_RAW_URL`, `LOYALSOLDIER_JSDELIVR_URL`, `IPVERSE_GITHUB_URL`.
- Update `_try_download_zone` to call `download_file "$url" "$tmp_file" 30` followed by `_ipset_parse_zone "$tmp_file" "$dest"`, cleaning up `$tmp_file`.
- Implement `_ipset_prev_address_count <cc> <dump_dir>`:
  1. If `<dump_dir>/state.json` is valid JSON (`version == 1`) and `.countries[$cc].address_count` is a positive integer (checked via `jq` without regex), return it.
  2. Else if `_ipset_validate_dump "${dump_dir}/${cc}.dump" "$cc"`, extract `<net>` (`$3` of `^add ` lines) to a temp file and return the count field from `_ipset_analyze_cidrs "$tmp" --allow-bare-ipv4`.
  3. Else print `0`.
- Implement `_ipset_state_update <dump_dir> <cc> <source_id> <fingerprint> <address_count> [now]`:
  - `now="${6:-${VPD_NOW:-$(date +%s)}}"`.
  - Load existing `${dump_dir}/state.json` if valid (`version == 1` and `.countries | type == "object"`), else log `WARN` (if file existed) and seed `{"version":1,"countries":{}}`.
  - Use `jq` (zero regex builtins) with `--arg cc`, `--arg src`, `--arg fp`, `--argjson count`, `--argjson now` to preserve `.countries[$cc].sources[$src].last_changed_at` when `.fingerprint == $fp` and `last_changed_at` is a number `> 0`, otherwise set `last_changed_at = $now`; update `active_source`, `last_accepted_at`, `address_count`, and `sources[$src]`.
  - Stage via `mktemp "${dump_dir}/.state.json.XXXXXX"`, `chmod 644`, `mv -f` onto `${dump_dir}/state.json` (removing temp file on failure).
- Update `_download_zone_multi_source <cc> <dest> [dump_dir]`:
  - Compute `prev_count` via `_ipset_prev_address_count "$cc" "$dump_dir"` when `dump_dir` is non-empty (else `0`).
  - Try automatic sources in order:
    1. `loyalsoldier-raw` (logical ID `loyalsoldier`, URL `${LOYALSOLDIER_RAW_URL}/${cc}.txt`)
    2. `loyalsoldier-jsdelivr` (logical ID `loyalsoldier`, URL `${LOYALSOLDIER_JSDELIVR_URL}/${cc}.txt`)
    3. `ipverse` (logical ID `ipverse`, URL `${IPVERSE_GITHUB_URL}/${cc}/${cc}-ipv4.txt`)
  - For each: `_try_download_zone`, then `_ipset_analyze_cidrs "$dest"`, then `_ipset_check_truncation "$new_count" "$prev_count"`. On truncation failure, log `WARN` and continue. On success, set `_IPSET_LAST_SOURCE`, `_IPSET_LAST_FINGERPRINT`, `_IPSET_LAST_ADDR_COUNT` and return `0`.
  - On all automatic failures, call `_try_manual_fallback "$cc" "$dest"` (which uses `_ipset_parse_zone`); if accepted, analyze CIDRs, log `WARN` if `! _ipset_check_truncation "$new_count" "$prev_count"`, set `_IPSET_LAST_SOURCE="manual"`, `_IPSET_LAST_FINGERPRINT`, `_IPSET_LAST_ADDR_COUNT` and return `0`.
- Update `_build_country_ipset <cc> <dump_dir>`:
  - Pass `"$dump_dir"` as 3rd arg to `_download_zone_multi_source`.
  - After `ipset restore -!` succeeds, dump atomically to `mktemp "${dump_dir}/.${set_name}.dump.XXXXXX"`, verify `_ipset_validate_dump "$tmp_dump" "$set_name"`, `chmod 644`, `mv -f "$tmp_dump" "$dump"` (on failure, log `ERROR`, clean temp, keep previous `$dump`, return `1`).
  - Call `_ipset_state_update "$dump_dir" "$cc" "$_IPSET_LAST_SOURCE" "$_IPSET_LAST_FINGERPRINT" "$_IPSET_LAST_ADDR_COUNT"` (log `WARN` if state write fails without discarding the applied ipset).

- [ ] **Step 4: Update `router/test/integration/ipset_sources.bats`**

Replace the FireHOL and ipdeny tests with live checks for:
- `loyalsoldier-raw`: `ru` and `us` HTTP 200, and `ru` parses cleanly through `_ipset_parse_zone` (confirming IPv6 lines are stripped without error).
- `loyalsoldier-jsdelivr`: `ru` HTTP 200 and parses cleanly through `_ipset_parse_zone`.
- `ipverse`: `ru` HTTP 200 and parses cleanly through `_ipset_parse_zone`.

- [ ] **Step 5: Run Bats unit tests (and `ipset_sources.bats` if network allows, else note skip)**

Run: `bats router/test/unit/ipset.bats router/test/integration/ipset_sources.bats`
Expected: PASS (`ipset.bats` all green; `ipset_sources.bats` passes or skips cleanly offline).

- [ ] **Step 6: Commit Task 2**

```bash
git add router/opt/vpn-director/lib/ipset.sh router/test/unit/ipset.bats router/test/integration/ipset_sources.bats
git commit -m "feat(ipset): switch to Loyalsoldier/ipverse with 80% guard and atomic state.json"
```

---

### Task 3: Shared `testdata/ipset_health/` Fixtures, Shell Health Evaluator, `ipset_status`, and `cmd_update` Isolation

**Files:**
- Create: `testdata/ipset_health/<case>/{meta.json, want.json, ipsets/...}` (13 synthetic cases)
- Modify: `router/opt/vpn-director/lib/ipset.sh`
- Modify: `router/opt/vpn-director/vpn-director.sh:140-147,189-197,315-357,512-543`
- Modify: `router/test/unit/ipset.bats`
- Modify: `router/test/integration/vpn_director.bats`

**Interfaces:**
- Consumes (from Tasks 1 & 2): `_ipset_validate_dump`, `ALL_COUNTRY_CODES`, `ipset_update`, `_restore_from_cache`, `_ipset_exists`
- Produces:
  - Shared fixture contract `testdata/ipset_health/<case>/`:
    - `meta.json`: `{"now": <unix_sec>, "config": {"tunnel_director": {"tunnels": {...}}, "xray": {"exclude_sets": [...]}}, "mtimes": {"<filename>": <unix_sec>}}`
    - `ipsets/` (optional dir containing `state.json` and/or synthetic `<cc>.dump` files using RFC 5737 CIDRs)
    - `want.json`: `{"countries": [...], "initialized": <bool>, "healthy": <bool>, "reasons": [...]}`
  - In `lib/ipset.sh`:
    - `IPSET_MAX_DOWNLOAD_AGE=604800` (7d), `IPSET_MAX_UNCHANGED_AGE=1209600` (14d)
    - `_ipset_configured_countries` -> sorted unique valid codes from `TUN_DIR_TUNNELS_JSON` + `XRAY_EXCLUDE_SETS`
    - `_ipset_file_mtime <file>` -> epoch seconds via `stat -c %Y` / `date -r`, else rc 1
    - `_ipset_health_check <dump_dir> <now> [cc ...]` -> prints ordered reasons (one per line), rc `0` if healthy, rc `1` if unhealthy
    - Updated `ipset_status` -> preserves table, appends compact `Configured sets: ...` and `WARNING: <reason>` lines
  - In `vpn-director.sh`:
    - Fault-isolated `cmd_update` (loops all countries, cache-restores missing kernel set on failure, runs `tproxy_apply`/`tunnel_apply`/`_prune_keeping`/`_routes_cron_sync`/`fwsnap_save`, logs `_ipset_health_check` reasons at `WARN`, exits `1` only on download/build failure, `0` on stale warning alone).

- [ ] **Step 1: Create shared synthetic fixtures under `testdata/ipset_health/`**

Create all 13 cases using only RFC 5737 CIDRs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fixed `now = 1795900800` (2026-11-29T00:00:00Z):
1. `01_healthy_single` — `ru` in `xray.exclude_sets`, valid `ru.dump`, `state.json` downloaded 1d ago, changed 3d ago → `healthy: true`, `initialized: true`, `reasons: []`.
2. `02_healthy_multi_one_small_unchanged` — `ru` + `by`: `ru` changed 3d ago, `by` unchanged 20d ago (both downloaded 1d ago) → `healthy: true`, `reasons: []`.
3. `03_empty_configured` — no valid country codes (only IPv4 in tunnel `exclude` and unknown `"xx"` in `exclude_sets`) → `countries: []`, `healthy: true`, `reasons: []`.
4. `04_missing_dump` — `ru` configured, `ipsets/` has `state.json` (initialized) but no `ru.dump` → `healthy: false`, `reasons: ["ru: cache dump missing"]`.
5. `05_corrupt_dump` — `ru.dump` contains HTML garbage → `healthy: false`, `reasons: ["ru: cache dump unreadable or corrupt"]`.
6. `06_corrupt_state_json` — valid `ru.dump`, truncated/invalid `state.json` → `healthy: false`, `reasons: ["state.json is unreadable or corrupt"]`.
7. `07_download_too_old` — `ru` `last_accepted_at` 8d ago (691200s), `last_changed_at` 8d ago → `healthy: false`, `reasons: ["ru: no accepted download for 8d (>7d)"]`.
8. `08_all_unchanged_too_long` — `ru` + `by` downloaded 1d ago, `ru` `last_changed_at` 15d ago, `by` 20d ago → `healthy: false`, `reasons: ["country IP lists unchanged for 15d (>14d)"]`.
9. `09_source_switch_preserves_stale` — `ru` `active_source: "loyalsoldier"` (`last_changed_at` 16d ago), `sources.ipverse` (`last_changed_at` 2d ago), downloaded 1d ago → `healthy: false`, `reasons: ["country IP lists unchanged for 16d (>14d)"]`.
10. `10_upgrade_grace_recent_dump` — no `state.json`, valid `ru.dump` with `mtime` 1d ago → `initialized: true`, `healthy: true`, `reasons: []`.
11. `11_upgrade_grace_old_dump` — no `state.json`, valid `ru.dump` with `mtime` 9d ago → `initialized: true`, `healthy: false`, `reasons: ["ru: no accepted download for 9d (>7d)"]`.
12. `12_clock_skew_future_timestamps` — `last_accepted_at` and `last_changed_at` in the future relative to `now` → `healthy: true`, `reasons: []`.
13. `13_uninitialized_fresh_install` — `ru` configured, no `ipsets/` directory at all → `initialized: false`, `healthy: false`, `reasons: ["ru: cache dump missing"]`.

- [ ] **Step 2: Write failing Bats tests in `router/test/unit/ipset.bats` and `router/test/integration/vpn_director.bats`**

In `router/test/unit/ipset.bats`:
- Add parity test iterating every directory in `$PROJECT_ROOT/../testdata/ipset_health/*`: copies `ipsets/` to `$BATS_TEST_TMPDIR/case`, applies `mtimes` via `touch -d "@$ts"`, loads `TUN_DIR_TUNNELS_JSON` & `XRAY_EXCLUDE_SETS` from `meta.json`'s `config`, asserts `_ipset_configured_countries` matches `want.json.countries`, and asserts `_ipset_health_check` exit code and exact reason lines match `want.json.healthy` and `want.json.reasons`.
- Add test for directory-at-`ru.dump` and directory-at-`state.json` (fails cleanly even under root).
- Add test for `ipset_status`: verifies `Configured sets:` compact summary when healthy, `cached dump, awaiting first update` during upgrade grace, and `WARNING: <reason>` lines when unhealthy, while preserving the existing `Name / Entries / Type` table.

In `router/test/integration/vpn_director.bats`:
- Add test `vpn-director: update isolates a failing country, applies remaining countries and routing, and exits 1` — configure `by` + `ru`, stub `ipset_update` to fail on `by` and succeed on `ru`, assert `ru` was updated, `by` was restored from cache when missing from kernel, `tproxy_apply`, `tunnel_apply`, `tproxy_prune`, `fwsnap_save` all ran, and `cmd_update` exited `1`.
- Add test `vpn-director: update exits 0 and logs WARN when downloads succeed but lists are stale` — seed stale `state.json` (unchanged 16d), stub `ipset_update` to succeed, assert `cmd_update` exits `0` and `$LOG_FILE` contains `WARN` with `country IP lists unchanged for 16d (>14d)`.
- Add test `vpn-director: --help does not mention IPdeny`.

- [ ] **Step 3: Run tests to verify they fail**

Run: `bats router/test/unit/ipset.bats router/test/integration/vpn_director.bats`
Expected: FAIL on new health check, `ipset_status`, and `cmd_update` isolation tests.

- [ ] **Step 4: Implement health check & `ipset_status` in `lib/ipset.sh` and update `vpn-director.sh`**

In `router/opt/vpn-director/lib/ipset.sh`:
- Add `IPSET_MAX_DOWNLOAD_AGE=604800` and `IPSET_MAX_UNCHANGED_AGE=1209600`.
- Implement `_ipset_configured_countries`: combine `TUN_DIR_TUNNELS_JSON` (via `parse_exclude_sets_from_json`) and `XRAY_EXCLUDE_SETS` (lowercased, filtered via `_is_valid_country_code`), output sorted unique lines.
- Implement `_ipset_file_mtime`: try `stat -c %Y "$f"` then `date -r "$f" +%s`, return 1 if neither produces digits.
- Implement `_ipset_health_check <dump_dir> <now> [cc ...]`:
  - Exact rules from Spec Section 6 (dump check per country, `state.json` schema check `version == 1` & `countries` object, per-country 7d download recency with dump-mtime fallback + `find -mtime +6` fallback on stripped BusyBox, all-configured-countries 14d max `last_changed_at` freshness check, clock-skew guard `now >= ts`).
  - Print each reason on its own line; return `0` if 0 reasons, `1` otherwise.
- Update `ipset_status`: after the loaded-ipsets table, read configured countries; if non-empty, print one compact `Configured sets: ...` line (using pure-integer `Nd ago` relative ages from `state.json`, or `cached dump, awaiting first update` when no state entry exists yet) and each reason from `_ipset_health_check` prefixed with `WARNING: `. Always capture `_ipset_health_check` without letting rc `1` abort `ipset_status` under `set -e` — `ipset_status` must always return `0` so `vpn-director.sh status` still prints Tunnel Director and Xray sections when ipsets have warnings.

In `router/opt/vpn-director/vpn-director.sh`:
- Line 144: change `# Update ipsets from IPdeny` → `# Download fresh country ipsets and reapply`.
- Update `_ensure_ipsets`: when `IPSET_FORCE_UPDATE=1`, iterate every set without aborting early: call `ipset_update "$set"`; on failure, log `ERROR`, if `! _ipset_exists "$set"` try `_restore_from_cache "$set" "${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets/${set}.dump" 0` (leaving kernel set intact if already loaded), record `rc=1`, continue loop; return `$rc`. When `IPSET_FORCE_UPDATE=0`, keep existing fail-fast `ipset_ensure "$set" || return 1`.
- Update `cmd_update`: capture `local update_rc=0; _ensure_ipsets $required_ipsets || update_rc=$?`; always run `tproxy_apply`, `tunnel_apply`, `_prune_keeping "$(tunnel_uncarried)"`, `_routes_cron_sync`, `fwsnap_save`; run `_ipset_health_check "${IPS_BDR_DIR:-/opt/vpn-director/data}/ipsets" "${VPD_NOW:-$(date +%s)}" $required_ipsets` and log each returned reason at `WARN`; log `Update complete` (or `Update completed with download errors` when `update_rc != 0`); return `"$update_rc"`.
- In `cmd_apply`: when `FORCE=1` (`IPSET_FORCE_UPDATE=1`), if `_ensure_ipsets` fails on download for a country that is now present in kernel (already loaded or restored from cache), keep applying; only abort if a required set does not exist in kernel at all.

- [ ] **Step 5: Run full Bats tests to verify they pass**

Run: `bats router/test/unit/ipset.bats router/test/integration/vpn_director.bats`
Expected: PASS (every existing and new test passes).

- [ ] **Step 6: Commit Task 3**

```bash
git add testdata/ipset_health router/opt/vpn-director/lib/ipset.sh router/opt/vpn-director/vpn-director.sh router/test/unit/ipset.bats router/test/integration/vpn_director.bats
git commit -m "feat(ipset): add shared health fixtures, status warnings and fault-isolated update"
```

---

### Task 4: Go `server/internal/ipsethealth` Package with `ALL_COUNTRY_CODES` & `testdata/ipset_health/` Parity

**Files:**
- Create: `server/internal/ipsethealth/countries.go`
- Create: `server/internal/ipsethealth/health.go`
- Create: `server/internal/ipsethealth/health_test.go`
- Create: `server/internal/ipsethealth/fixtures_test.go`

**Interfaces:**
- Consumes: `vpnconfig.VPNDirectorConfig` from `server/internal/vpnconfig`, `testdata/ipset_health/` (from Task 3), `ALL_COUNTRY_CODES` in `router/opt/vpn-director/lib/ipset.sh` (parity test)
- Produces (`package ipsethealth`):
  - `const MaxDownloadAge = 7 * 24 * time.Hour`
  - `const MaxUnchangedAge = 14 * 24 * time.Hour`
  - `func ValidCountryCode(code string) bool`
  - `func ConfiguredCountries(cfg *vpnconfig.VPNDirectorConfig) []string`
  - `type Report struct { Countries []string; Initialized bool; Healthy bool; Reasons []string }`
  - `type Evaluator struct`
  - `func NewEvaluator() *Evaluator`
  - `func (e *Evaluator) Evaluate(ipsetsDir string, countries []string, now time.Time) Report`
  - `func Evaluate(ipsetsDir string, countries []string, now time.Time) Report`

- [ ] **Step 1: Write failing Go tests in `health_test.go` and `fixtures_test.go`**

In `server/internal/ipsethealth/fixtures_test.go`:
- `TestEvaluate_SharedFixtures`: reads every directory under `../../../testdata/ipset_health/`, copies `ipsets/` into `t.TempDir()`, applies `meta.json` `mtimes` via `os.Chtimes`, decodes `meta.json` `config` into `vpnconfig.VPNDirectorConfig`, asserts `ConfiguredCountries(cfg)` equals `want.Countries`, and asserts `NewEvaluator().Evaluate(ipsetsDir, countries, time.Unix(meta.Now, 0))` matches `want.Initialized`, `want.Healthy`, and exact `want.Reasons`.

In `server/internal/ipsethealth/health_test.go`:
- `TestValidCountryCode_MatchesShellList`: reads `../../../router/opt/vpn-director/lib/ipset.sh`, extracts `ALL_COUNTRY_CODES`, and asserts the Go code set is identical (249 codes, zero drift).
- `TestEvaluator_CachesDumpValidationByStat`: evaluates a valid dump twice without modifying it (asserts single file read via an internal read counter / hook), then modifies content and mtime to corrupt it and asserts immediate detection on the next call.
- `TestEvaluate_DirectoryAtDumpOrStatePath`: creates directories named `ru.dump` and `state.json` and asserts both report unreadable/corrupt without panicking.
- `TestEvaluate_DumpValidationEdgeCases`: rejects leading zeros (`01.2.3.4`), `/0`, `/33`, wrong set name, zero `add` lines, and accepts bare `/32` IPv4 alongside valid CIDRs.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/ipsethealth/...` (from `server/`)
Expected: FAIL (package does not exist / undefined symbols).

- [ ] **Step 3: Implement `countries.go` and `health.go`**

- `countries.go`:
  - Map of the exact 249 ISO-3166-1 alpha-2 codes matching `ALL_COUNTRY_CODES` in `lib/ipset.sh`.
  - `ValidCountryCode(code string) bool` (exact 2 lowercase ASCII letters in map).
  - `ConfiguredCountries(cfg *vpnconfig.VPNDirectorConfig) []string` (nil-safe; collects trimmed, lowercased entries from `cfg.TunnelDirector.Tunnels[*].Exclude` and `cfg.Xray.ExcludeSets` where `ValidCountryCode(c)` is true; deduplicated and sorted ascending).
- `health.go`:
  - `Evaluator` guarded by `sync.Mutex` holding `dumpCache map[string]dumpCacheEntry` keyed by path with `(size int64, modTime time.Time, valid bool)`.
  - Strict IPv4 / IPv4 CIDR line validation without accepting leading zeros or `/0` (check 4 octets `0..255` with `len(o)==1 || o[0]!='0'`, optional `/1..32` with `p[0]!='0'`, matching `lib/ipset.sh` verbatim).
  - `Initialized`: true iff `ipsetsDir` exists and contains `state.json` or at least one `*.dump` regular file (checked via `os.ReadDir`).
  - `state.json` strict schema decode: unmarshal into both `map[string]json.RawMessage` (verifying `version == 1` and `countries` is a JSON object, not null/array/missing) and typed struct.
  - Exact evaluation order and reason strings matching Spec Section 6 and `testdata/ipset_health/`.

- [ ] **Step 4: Run Go tests to verify they pass**

Run: `cd server && go test -v -race ./internal/ipsethealth/...`
Expected: PASS (all unit tests, shell country-code parity test, and all 13 shared fixtures pass).

- [ ] **Step 5: Commit Task 4**

```bash
git add server/internal/ipsethealth
git commit -m "feat(ipsethealth): add Go ipset health evaluator with shell parity tests"
```

---

### Task 5: `notifications.Store` IPSet Health Transitions and Durable Persistence

**Files:**
- Modify: `server/internal/notifications/store.go`
- Modify: `server/internal/notifications/persist.go`
- Create: `server/internal/notifications/ipset_health.go`
- Create: `server/internal/notifications/ipset_health_test.go`

**Interfaces:**
- Consumes (from Task 4): `ipsethealth.Report`
- Produces (in `server/internal/notifications`):
  - `func (s *Store) ObserveIPSetHealth(report ipsethealth.Report) error`
  - Optional persisted field `ipset_health` (`{"healthy": bool}`) in `watchd-notifications.json` (`omitempty` when `nil`)

- [ ] **Step 1: Write failing tests in `server/internal/notifications/ipset_health_test.go`**

Test cases:
- `TestIPSetHealth_TransitionsAndAntiSpam`:
  - `nil -> healthy` (initialized): persists `ipset_health: {"healthy": true}`, emits 0 events.
  - `healthy -> unhealthy`: persists `{"healthy": false}`, emits 1 event `"Country IP lists need attention: ru: no accepted download for 8d (>7d)"`.
  - `unhealthy -> unhealthy` (with day count incremented `8d -> 9d`): emits 0 additional events (no spam).
  - `unhealthy -> healthy`: persists `{"healthy": true}`, emits 1 event `"Country IP lists are healthy again"`.
- `TestIPSetHealth_UninitializedFreshInstallIsSilentUntilInitializedOrEstablished`:
  - `nil + Initialized=false + Healthy=false` → stays `nil`, emits 0 events.
  - Later `Initialized=true + Healthy=true` → stores `{"healthy": true}`, emits 0 events.
  - Later directory wiped (`Initialized=false + Healthy=false` while stored state is `{"healthy": true}`) → transitions to `{"healthy": false}` and emits `"Country IP lists need attention: ru: cache dump missing"`.
- `TestIPSetHealth_InitializedUnhealthyOnFirstObservationAlertsOnce`:
  - `nil + Initialized=true + Healthy=false` → stores `{"healthy": false}`, emits 1 alert; persists across `NewStore` reopen without re-emitting on reopen.
- `TestIPSetHealth_EmptyCountriesResetsWithoutAlert`:
  - From `{"healthy": false}`, observing `Report{Countries: nil, Healthy: true}` clears `ipset_health` (`nil`, omitted from JSON) and emits 0 events.
- `TestIPSetHealth_LegacyFileCompatibilityAndSubscriptionIsolation`:
  - Writes a v1 `watchd-notifications.json` **without** `ipset_health`, opens it via `NewStore` → no error, no `.corrupt-*` backup file.
  - Records `ipset_health: {"healthy": false}`, then runs `ObserveSubscriptions(nil, snapshot)` (which prunes `savedState.Health`) → asserts `ipset_health` is still persisted and untouched across reopen.
- `TestIPSetHealth_UnopenedStoreReturnsUnavailable`: `OpenStore` with failing path → `ObserveIPSetHealth` returns `errUnavailable`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd server && go test ./internal/notifications/...`
Expected: FAIL (`s.ObserveIPSetHealth` undefined).

- [ ] **Step 3: Implement `ipset_health.go` and update `store.go` / `persist.go`**

- In `store.go`: add `ipsetHealth *ipsetHealthState` field to `Store`.
- In `persist.go`:
  - Add `IPSetHealth *ipsetHealthState \`json:"ipset_health,omitempty"\`` to `savedState`.
  - In `restore()`: copy `state.IPSetHealth` into `s.ipsetHealth` (when present; `ipset_health` is NOT added to the required-keys list so old files load cleanly).
  - In `snapshotLocked()`: deep-copy `s.ipsetHealth` into `state.IPSetHealth`.
- In `ipset_health.go`:
  - Define `type ipsetHealthState struct { Healthy bool \`json:"healthy"\` }`.
  - Implement `(s *Store) ObserveIPSetHealth(report ipsethealth.Report) error` mirroring `ObserveSubscriptions`'s locking and `flushForEvents(events)` event-ID lease loop:
    - Guard `s.unopened()` (`errUnavailable`) and `s.ensureEpoch()`.
    - If `len(report.Countries) == 0`: if `s.ipsetHealth != nil`, set `s.ipsetHealth = nil`, `s.revision++`, flush; else no-op.
    - If `s.ipsetHealth == nil && !report.Initialized`: no-op (`return nil`).
    - If `s.ipsetHealth != nil && s.ipsetHealth.Healthy == report.Healthy`: no-op (`return nil`).
    - Compute transition message:
      - `!report.Healthy`: `"Country IP lists need attention: " + strings.Join(report.Reasons, "; ")` (events = 1).
      - `report.Healthy && s.ipsetHealth != nil`: `"Country IP lists are healthy again"` (events = 1).
      - `report.Healthy && s.ipsetHealth == nil`: no message (events = 0).
    - Lease IDs via `flushForEvents(events)` if needed, then update `s.ipsetHealth`, `s.revision++`, append event if non-empty, unlock, and `return s.Flush()`.

- [ ] **Step 4: Run Go tests to verify they pass**

Run: `cd server && go test -v -race ./internal/notifications/...`
Expected: PASS (all existing and new notification tests pass).

- [ ] **Step 5: Commit Task 5**

```bash
git add server/internal/notifications
git commit -m "feat(notifications): persist ipset health transitions without colliding with subscriptions"
```

---

### Task 6: `watchd` IPSet Health Publisher (`publishIPSetHealth`) and Runtime Wiring

**Files:**
- Modify: `server/cmd/watchd/health.go`
- Modify: `server/cmd/watchd/runtime.go`
- Modify: `server/cmd/watchd/main.go`
- Modify: `server/cmd/watchd/health_test.go`

**Interfaces:**
- Consumes (from Tasks 4 & 5): `ipsethealth.NewEvaluator`, `ipsethealth.ConfiguredCountries`, `ipsethealth.Report`, `(*notifications.Store).ObserveIPSetHealth`
- Produces (in `server/cmd/watchd`):
  - `runtimeDeps.HealthIPSet func() (ipsethealth.Report, error)`
  - `runtimeDeps.IPSetStopped func() bool`
  - `publishIPSetHealth(ctx context.Context, load func() (ipsethealth.Report, error), stopped func() bool, queue *notifications.Store, interval time.Duration)`

- [ ] **Step 1: Write failing tests in `server/cmd/watchd/health_test.go`**

Test cases (using fast injectable `interval`, e.g. `20 * time.Millisecond`):
- `TestPublishIPSetHealth_RequiresTwoConsecutiveUnhealthyTicksAndRecoversImmediately`:
  - Tick 1 returns unhealthy → assert 0 pending notifications.
  - Tick 2 returns healthy (transient Web UI `updateAndApply` race) → assert 0 pending notifications and streak reset.
  - Tick 3 returns unhealthy → assert still 0 pending notifications.
  - Tick 4 returns unhealthy → assert 1 notification `"Country IP lists need attention: ru: cache dump missing"`.
  - Tick 5 returns healthy → assert immediate 2nd notification `"Country IP lists are healthy again"`.
- `TestPublishIPSetHealth_FreezesAndResetsDebounceWhileStopped`:
  - Tick 1 unhealthy (streak = 1), then `stopped()` returns `true` for 3 ticks (assert `load` is not even called while stopped, 0 alerts), then `stopped()` returns `false` and next tick is unhealthy → streak starts back at 1 (0 alerts on first tick after resume), 2nd consecutive unhealthy tick emits 1 alert.
- `TestPublishIPSetHealth_LoadFailureKeepsPreviousStateAndDoesNotLeakErrors`:
  - Capture `slog` logs; `load()` returns an error containing `"RAW_CONFIG_SECRET"` → logs sanitized warning without leaking raw error text, keeps previous persisted state and streak untouched, retries on next tick.
- `TestPublishIPSetHealth_CancellationPreventsLatePublication`:
  - Both already-cancelled context and cancelled mid-load produce 0 events and 0 persisted `ipset_health`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd server && go test ./cmd/watchd/...`
Expected: FAIL (`publishIPSetHealth` undefined).

- [ ] **Step 3: Implement `publishIPSetHealth` and wire it in `runtime.go` and `main.go`**

- In `server/cmd/watchd/health.go`:
  - Add `const (ipsetHealthInterval = time.Minute; ipsetUnhealthyConfirmTicks = 2)`.
  - Implement `publishIPSetHealth(ctx, load, stopped, queue, interval)`:
    - If `load == nil`, wait on `<-ctx.Done()` and return.
    - If `interval <= 0`, default to `ipsetHealthInterval`.
    - Loop (immediate first tick, then `time.NewTicker(interval)`):
      - If `ctx.Err() != nil`, return.
      - If `stopped != nil && stopped()`: set `unhealthyStreak = 0`, wait for next tick or `ctx.Done()`.
      - Call `report, err := load()`. Re-check `ctx.Err() != nil`.
      - If `err != nil`: `slog.Warn("IPSet health load failed; keeping the previous health")`, do not touch `unhealthyStreak` or `queue`, wait for next tick.
      - If `!report.Healthy && len(report.Countries) > 0`:
        - Increment `unhealthyStreak`. If `unhealthyStreak < ipsetUnhealthyConfirmTicks`, wait for next tick.
        - Once `unhealthyStreak >= ipsetUnhealthyConfirmTicks`, call `queue.ObserveIPSetHealth(report)` (`Store` itself treats `nil && !Initialized` as a no-op while alerting on an established `healthy: true` directory wipe).
      - Else:
        - Reset `unhealthyStreak = 0` and call `queue.ObserveIPSetHealth(report)` immediately (prompt recovery and empty-countries reset).
      - On `ObserveIPSetHealth` error, log `slog.Warn("IPSet health notification storage update failed; delivery will retry")`.
- In `server/cmd/watchd/runtime.go`:
  - Add `HealthIPSet func() (ipsethealth.Report, error)` and `IPSetStopped func() bool` to `runtimeDeps`.
  - In `runRuntime`, start `publishIPSetHealth(ctx, deps.HealthIPSet, deps.IPSetStopped, deps.Queue, ipsetHealthInterval)` alongside `publishSubscriptionHealth` (when `deps.HealthIPSet == nil`, it simply waits for `<-ctx.Done()`, matching `HealthSubscriptions == nil`).
- In `server/cmd/watchd/main.go`:
  - Instantiate `ipsetEval := ipsethealth.NewEvaluator()`.
  - Define `healthIPSet := func() (ipsethealth.Report, error)`: load `cfg, err := configSvc.LoadVPNConfig()`, resolve `dataDir, err := configSvc.DataDir()`, return `ipsetEval.Evaluate(filepath.Join(dataDir, "ipsets"), ipsethealth.ConfiguredCountries(cfg), time.Now()), nil`.
  - Pass `HealthIPSet: healthIPSet, IPSetStopped: readiness.Stopped` in `runtimeDeps`.

- [ ] **Step 4: Run all Go tests to verify they pass**

Run: `cd server && go test -race ./cmd/watchd/... ./internal/ipsethealth/... ./internal/notifications/...`
Expected: PASS (all existing `watchd` runtime tests + all new `publishIPSetHealth` tests pass).

- [ ] **Step 5: Commit Task 6**

```bash
git add server/cmd/watchd/health.go server/cmd/watchd/runtime.go server/cmd/watchd/main.go server/cmd/watchd/health_test.go
git commit -m "feat(watchd): add debounced ipset health observer for Telegram alerts"
```

---

### Task 7: Documentation, Attribution, and Full Verification

**Files:**
- Modify: `README.md`
- Modify: `README.ru.md`
- Modify: `CLAUDE.md`
- Modify: `.claude/rules/ipset-builder.md`
- Modify: `.claude/rules/watchd.md`

**Interfaces:**
- Consumes: completed implementation from Tasks 1–6
- Produces: accurate documentation and required licensing attribution (MaxMind GeoLite2 CC BY-SA 4.0, ipverse CC0)

- [ ] **Step 1: Update user-facing docs (`README.md` and `README.ru.md`)**

Update the "Country IPSets" / "IPSet по странам" sections (~lines 345–352):
- Replace the 4-item source list with:
  1. Loyalsoldier/geoip via GitHub (`raw.githubusercontent.com`) — MaxMind GeoLite2 data (weekly)
  2. Loyalsoldier/geoip via jsDelivr CDN — mirror of the same release
  3. ipverse/geo-ip-blocks via GitHub — RIR allocations fallback (daily)
  4. Manual fallback (`/tmp/<cc>.zone`) — interactive mode only
- Mention briefly: IPv6 filtering, 80% unique-IPv4 truncation protection, content-based freshness tracking (`<data_dir>/ipsets/state.json`), warnings in `vpn-director.sh status`, and Telegram alerts via `watchd` when lists stop updating (>7d) or stop changing (>14d).
- Add explicit licensing attribution: GeoLite2 data provided via Loyalsoldier/geoip (MaxMind GeoLite2, licensed under CC BY-SA 4.0); fallback data from ipverse/geo-ip-blocks (CC0).

- [ ] **Step 2: Update project architecture & rules docs (`CLAUDE.md`, `.claude/rules/ipset-builder.md`, `.claude/rules/watchd.md`)**

- `CLAUDE.md`: update `IPSet Sources` list and add `testdata/ipset_health/` and `server/internal/ipsethealth/` rows to the Architecture table.
- `.claude/rules/ipset-builder.md`: update Data Sources table (remove FireHOL/ipdeny), document `state.json`, 80% unique-IPv4 threshold, 7d/14d health rules, and new internal functions.
- `.claude/rules/watchd.md`: add a short paragraph under `Durable notifications` documenting `publishIPSetHealth` (1-minute cadence, 2-tick unhealthy debounce, immediate recovery, stopped freeze, fresh-install grace, `ipset_health` field in `watchd-notifications.json`).

- [ ] **Step 3: Run full test suites and verification checks**

Run:
1. `bats router/test/*.bats router/test/unit router/test/integration`
2. `make -C server test`
3. `git grep -iE 'firehol|ipdeny' router/ server/ web/ README.md README.ru.md CLAUDE.md .claude/rules/` (verify zero stale references remain outside historical comments if any)
4. `shellcheck router/opt/vpn-director/lib/ipset.sh router/opt/vpn-director/vpn-director.sh` (if `shellcheck` is installed)

Expected:
- All Bats tests PASS.
- All Go tests PASS.
- Zero stale FireHOL/ipdeny source references.
- Zero shellcheck errors.

- [ ] **Step 4: Commit Task 7**

```bash
git add README.md README.ru.md CLAUDE.md .claude/rules/ipset-builder.md .claude/rules/watchd.md
git commit -m "docs: update ipset sources, MaxMind/ipverse attribution and watchd ipset health"
```
