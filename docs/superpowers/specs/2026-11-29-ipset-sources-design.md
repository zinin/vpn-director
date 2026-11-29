# Country IPSet Sources, Integrity Checks, and Freshness Monitoring — Design

## Intent & Why

Country ipsets (`lib/ipset.sh`) control which destinations bypass VPN tunnels and Xray TPROXY (`exclude` / `exclude_sets`). Today, the primary source (GeoLite2 via the FireHOL GitHub mirror) stopped updating its data while still serving HTTP 200 responses with fresh git commits, and the fallback sources (`ipdeny` via FireHOL and `ipdeny.com`) are both stale and structurally blind to sub-allocated IPv4 blocks (e.g., `/24` sub-allocations reassigned to another country).

Because `_try_download_zone` only verifies that the downloaded file is non-empty and its first non-comment line looks like a CIDR, frozen or truncated lists are accepted silently. On home routers (Asuswrt-Merlin and KeeneticOS), cron job failures are not watched by external server monitoring, so silent source freezes go unnoticed until routing breaks.

This change replaces the country IP list sources, hardens parsing and truncation checks, isolates routing from download/staleness failures, surfaces health in `vpn-director.sh status`, and adds transition-based Telegram alerts via `vpn-director-watchd`.

## Goals, Non-Goals, and Anti-Goals

### Goals
- Switch country IP lists to actively maintained sources: **Loyalsoldier/geoip** (raw GitHub, then jsDelivr mirror) as primary, **ipverse/geo-ip-blocks** as fallback, keeping the existing interactive manual fallback (`/tmp/<cc>.zone`).
- Remove the stale FireHOL and `ipdeny` sources completely so they cannot silently serve outdated lists on fallback.
- Handle mixed IPv4/IPv6 source files safely (filter IPv6 cleanly without accepting non-CIDR garbage, validate every IPv4 CIDR strictly).
- Reject truncated lists using an **80% threshold on unique IPv4 addresses** (merging overlapping/nested CIDRs, not counting lines).
- Detect stale or broken country lists by **content change**, not HTTP headers or commit dates, across all configured countries:
  - missing or unreadable/corrupt `<cc>.dump` cache for any configured country;
  - no accepted download for >7 days for any configured country;
  - no content change across all configured countries for >14 days.
- Keep active routing working regardless of download failures or staleness alerts.
- Report health problems in three places: log/syslog (`WARN`/`ERROR`), `vpn-director.sh status` (visible in CLI, Web UI Status tab, and bot `/status`), and Telegram notifications via `watchd` on healthy ↔ unhealthy transitions.
- Document attribution for MaxMind GeoLite2 (CC BY-SA 4.0 via Loyalsoldier) and ipverse (CC0).

### Non-Goals
- No new configuration keys in `vpn-director.json` and no Web UI settings controls for sources or thresholds (thresholds remain built-in constants).
- No union/merging across multiple sources (first accepted source wins).
- No automatic failover from primary (`loyalsoldier`) to fallback (`ipverse`) solely because primary content has not changed.
- No changes to `telegram-bot`, `webui`, `watchdapi` IPC protocol, `install.sh`, or cron schedule (`0 3 * * *`).
- No IPv6 routing or IPv6 ipsets (sets remain `hash:net family inet`).

### Anti-Goals
- **Breaking standalone shell operation:** `vpn-director.sh` (`apply`, `update`, `status`) must continue to work with zero dependency on `watchd` or any Go binary.
- **Breaking routing on update failure:** a failed download, rejected truncated list, or staleness warning for one country must never skip updating other countries or abort `tproxy_apply`, `tunnel_apply`, or `fwsnap_save`.
- **Silent staleness or notification spam:** a dead cron job or frozen source must still raise an alert, while persistent staleness must not spam Telegram daily (one alert on transition to unhealthy, one on recovery).
- **False alarms on fresh install, upgrade, stop, or config edits:** starting `watchd` during `install.sh` before the first `apply`, upgrading an existing router before its first `update` run, stopping VPN Director via `S99vpn-director stop` / `vpn-director.sh stop`, or adding a new country in Web UI while `apply` is still downloading it, must not emit spurious Telegram alerts.

## Constraints

- **Two router platforms:** Asuswrt-Merlin (BusyBox 1.25 `awk`/`find`/`date`/`sort`, `umask 0`, no GNU coreutils assumed) and KeeneticOS (Entware `gawk`, `jq` without regex builtins, `ip-full`, `curl`, 32-bit `arm`/`mipsle` and `arm64` CPUs).
- **32-bit safety:** IPv4 address counts reach ~50M; multiplying by 100 (`~5e9`) overflows 32-bit signed integers. All address and threshold math in shell must use POSIX `awk` (IEEE-754 double: 53-bit exact integers, up to `9e15`).
- **jq portability:** Entware `jq` lacks regex functions (`test`, `match`, `sub`, `gsub`); `jq` calls must never use them.
- **Shell conventions:** `set -euo pipefail`, `[[ ]]`, `tr 'A-Z' 'a-z'` (never `[:upper:]`/`[:lower:]`), atomic writes on the same filesystem respecting `umask 022` (no group/other write).
- **Public repository:** no private server addresses, domains, or provider-specific lists in code, tests, fixtures, or docs; synthetic tests use RFC 5737 documentation networks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).
- **Existing `watchd` contracts:** `notifications.Store` is the sole writer of `watchd-notifications.json`; `ObserveSubscriptions` cleans up keys in `savedState.Health` that are no longer active subscriptions, so ipset health persistence must not collide with it. Existing `watchd-notifications.json` files must remain readable without migration errors.

## Approaches Considered

### Approach 1 (Selected): Shell owns download/validation/`state.json` and `status`; `watchd` independently evaluates `<data_dir>/ipsets/` for Telegram alerts
- `lib/ipset.sh` downloads from the new sources, filters IPv6, validates IPv4 CIDRs, merges intervals via POSIX `awk | LC_ALL=C sort | awk` for exact unique IPv4 address count and SHA-256 fingerprint, enforces the 80% threshold, atomically updates `<cc>.dump` and `<data_dir>/ipsets/state.json`, and prints health warnings in `ipset_status`.
- `vpn-director.sh` isolates per-country failures in `cmd_update` so remaining countries and firewall/routing apply always complete.
- `watchd` runs a lightweight read-only observer alongside `publishSubscriptionHealth` that reads `vpn-director.json`, `<data_dir>/ipsets/state.json`, and `<cc>.dump` files, evaluates the same freshness/integrity rules against the current clock, and records transitions in `notifications.Store`.
- Parity between the shell and Go health evaluators is locked by shared fixtures under `testdata/ipset_health/` (following the repository's existing `testdata/subscription/` and `testdata/substore/` twin pattern).
- **Trade-off:** The three health rules exist in both shell and Go (mitigated by shared `testdata/` fixtures), in exchange for keeping the shell core completely standalone and catching stopped/missing cron jobs and mid-day dump corruption even when `vpn-director.sh update` never runs.

### Approach 2 (Rejected): Shell computes a health verdict during `update`; `watchd` only forwards it
- `lib/ipset.sh` writes a pre-computed `healthy`/`reason` verdict to `state.json` when `update` runs; `watchd` only watches that field.
- **Why rejected:** Blind spot when cron stops running (e.g., lost `cru` job on Merlin or stopped `crond` on Keenetic) or when a dump corrupts between runs — nobody refreshes the verdict file, so `watchd` stays silently green forever.

### Approach 3 (Rejected): Move ipset download, parsing, history, and health into a Go CLI invoked by shell
- One Go implementation using `net/netip` called by `lib/ipset.sh`.
- **Why rejected:** Breaks the repository's architectural boundary where `vpn-director.sh` operates without Go binaries (`watchd` is optional in `install.sh`), complicates self-update recovery, and breaks pure-shell Bats unit testing.

## Architecture & Component Design

### 1. Sources & Fallback Order (`router/opt/vpn-director/lib/ipset.sh`)

Remove `GEOLITE2_GITHUB_URL`, `IPDENY_GITHUB_URL`, and `IPDENY_DIRECT_URL`. Define:

| Priority | Logical source ID | URL template | Notes |
|---|---|---|---|
| 1 | `loyalsoldier` | `https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/${cc}.txt` | MaxMind GeoLite2 (weekly), mixed IPv4 + IPv6 |
| 2 | `loyalsoldier` | `https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/${cc}.txt` | Mirror of the same release (same logical source ID) |
| 3 | `ipverse` | `https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/${cc}/${cc}-ipv4.txt` | RIR blocks with nested ranges (daily), IPv4 + `#` comments |
| 4 | `manual` | `/tmp/${cc}.zone` | Interactive TTY only (existing behavior) |

URL base constants (`LOYALSOLDIER_RAW_URL`, `LOYALSOLDIER_JSDELIVR_URL`, `IPVERSE_GITHUB_URL`) remain module-level variables so unit tests can inspect or override them cleanly.

Both Loyalsoldier URLs map to the single logical source ID `loyalsoldier`, so falling over from raw GitHub to jsDelivr preserves the `loyalsoldier` history slot without creating a false "source switch".

### 2. Parsing, Validation, Canonical Merge, and Fingerprint (`lib/ipset.sh`)

Replace the first-line-only check in `_try_download_zone` with a full-file POSIX `awk` parser (`_ipset_parse_zone <input_file> <out_ipv4_cidrs>`):
1. Strip trailing `\r` and leading/trailing horizontal whitespace.
2. Skip blank lines and full-line comments (`^#`).
3. Skip valid IPv6 addresses/CIDRs: lines containing `:` that match IPv6 hex/colon syntax with optional `/0`..`/128` prefix (e.g., `^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$`, and at least two colons or hex+colon so arbitrary error text like `Error: 404` or JSON `{"error": "..."}` is **not** treated as IPv6).
4. Every remaining line must be a valid IPv4 CIDR `a.b.c.d/p`:
   - Four decimal octets `0..255`, no leading zeros (`0` or `[1-9][0-9]*`).
   - Prefix `1..32`, no leading zeros (`0` / `/0` is rejected because `0.0.0.0/0` would exclude the entire internet and Linux `ipset hash:net` rejects `/0`).
   - Any line failing both (3) and (4) aborts parsing with rc 1 (rejecting HTML error pages, partial error messages, or corrupt bodies).
5. Output the validated IPv4 CIDRs to `<out_ipv4_cidrs>`. If zero IPv4 CIDRs remain (empty file, comments-only, or IPv6-only), return 1.

Canonical merge & metrics (`_ipset_analyze_cidrs <cidr_file>` — also used on `<cc>.dump` `add` lines, where bare IPv4 without `/prefix` is treated as `/32` because `ipset save` omits `/32`):
1. POSIX `awk` converts each IPv4 CIDR `o1.o2.o3.o4/p` into a masked `[start, end]` 32-bit interval using a precomputed `pow2[0..32]` table (`size = pow2[32 - p]`, `start = int(ip / size) * size`, `end = start + size - 1`) and prints `printf "%010.0f %010.0f\n", start, end`.
2. `LC_ALL=C sort` sorts the fixed-width 10-digit intervals numerically without relying on GNU `sort` flags.
3. A second POSIX `awk` pass merges overlapping and adjacent intervals (`s <= cur_end + 1`), writes canonical `"<start> <end>\n"` lines to a temp file (or pipe), and sums `total += cur_end - cur_start + 1`.
4. `compute_hash` computes the 64-char SHA-256 hex digest of the merged interval stream (`fingerprint`).
5. Result: exact unique IPv4 `address_count` and canonical `fingerprint` (invariant to line ordering, duplicate CIDRs, nested blocks in `ipverse`, and CIDR aggregation differences).

### 3. Truncation Protection (80% by Unique IPv4 Addresses)

- Constant: `IPSET_MIN_ADDRESS_RATIO=80` (percent).
- Determining baseline `prev_count` for country `cc` before accepting a downloaded zone:
  1. Read `.countries[$cc].address_count` from `<data_dir>/ipsets/state.json` if `state.json` is valid and the value is a positive integer.
  2. Otherwise (first update after upgrading from an older release that has no `state.json`, or a country not yet in `state.json`), if `<data_dir>/ipsets/<cc>.dump` exists and passes dump validation, compute its unique IPv4 address count by extracting `<net>` from `add <cc> <net>` lines and running `_ipset_analyze_cidrs`.
  3. Otherwise (fresh install / newly configured country with no dump), `prev_count = 0` (no truncation baseline; any valid non-empty IPv4 zone is accepted).
- Comparison (32-bit-safe via `awk`): accept when `prev_count == 0` or `new_count * 100 >= prev_count * 80`.
- When an automatic source is rejected for being below 80%, log `WARN` naming the source, country, new vs previous address count, and try the next automatic source.
- **Builder/design call — manual fallback:** `/tmp/<cc>.zone` still undergoes full IPv4 parsing and IPv6 filtering, and logs a `WARN` if below 80% of `prev_count`, but is accepted rather than blocked so an operator can manually recover when a country legitimately shrinks or a broken baseline must be overridden.

### 4. Persistent State (`<data_dir>/ipsets/state.json`) & Atomic Writes

Schema (`version: 1`):
```json
{
  "version": 1,
  "countries": {
    "ru": {
      "active_source": "loyalsoldier",
      "last_accepted_at": 1795900800,
      "address_count": 45821247,
      "sources": {
        "loyalsoldier": {
          "fingerprint": "<64-char lowercase sha256 hex>",
          "last_changed_at": 1795641600,
          "last_seen_at": 1795900800,
          "address_count": 45821247
        }
      }
    }
  }
}
```

Update semantics (only on fresh accepted build in `_build_country_ipset`, **never** on cache restore in `_restore_from_cache`):
- `now` comes from `date +%s` (overridable via `VPD_NOW` test seam in Bats tests).
- If existing `state.json` is missing, start from `{"version":1,"countries":{}}`. If existing `state.json` is unreadable or corrupt JSON/wrong version, log `WARN` and replace it from `{"version":1,"countries":{}}` on the next successful build (keeping other valid entries intact whenever readable).
- For country `cc` and logical source `S`:
  - If existing `.countries[cc].sources[S].fingerprint == new_fp` and `.countries[cc].sources[S].last_changed_at` is a valid positive integer, preserve `last_changed_at`.
  - Otherwise (first observation of source `S` for `cc`, or `fingerprint` changed), set `last_changed_at = now`.
  - Set `sources[S] = {fingerprint, last_changed_at, last_seen_at: now, address_count: new_count}`.
  - Set `countries[cc].active_source = S`, `last_accepted_at = now`, `address_count = new_count`.
  - Keep all other countries and other source records under `countries[cc].sources` intact (so a temporary switch `loyalsoldier → ipverse → loyalsoldier` does **not** reset `loyalsoldier`'s `last_changed_at` when returning to the same fingerprint).
- **Atomic writes on the same filesystem:**
  - `<cc>.dump`: write `ipset save "$set_name"` to a temp file in `$dump_dir` (`mktemp "${dump_dir}/.${set_name}.dump.XXXXXX"`), verify it passes dump validation (`create` + at least one `add`), `chmod 644`, then `mv -f` onto `$dump`. On failure, remove temp file and keep the previous `$dump`.
  - `state.json`: render with `jq` (no regex builtins) to `mktemp "${dump_dir}/.state.json.XXXXXX"`, `chmod 644`, then `mv -f` onto `${dump_dir}/state.json`.
  - Both files reside under `$dump_dir` (`<data_dir>/ipsets/`), preserving `umask 022` safety (no group/other write).

### 5. `cmd_update`, `cmd_apply`, and `ipset_status` Behavior

#### `vpn-director.sh update` (`cmd_update`)
- Collects `required_ipsets` (unique sorted union of tunnel and tproxy valid country codes).
- Iterates through **every** country independently (does not abort on the first failure):
  - Calls `ipset_update "$cc"` (downloads, validates, enforces 80%, atomically swaps kernel set, writes dump and `state.json`).
  - If `ipset_update "$cc"` fails (all sources unavailable or rejected):
    - Logs `ERROR`; leaves existing `<cc>.dump` and `state.json` untouched.
    - If the kernel ipset `<cc>` does not currently exist (e.g., `update` invoked before any `apply` after reboot), attempts `_restore_from_cache "$cc" "$dump" 0` so routing rules can still reference the cached set.
    - Marks `update_failed=1` and continues to the next country.
- Always proceeds to `tproxy_apply`, `tunnel_apply`, `_prune_keeping "$(tunnel_uncarried)"`, `_routes_cron_sync`, and `fwsnap_save`.
- After apply completes, evaluates ipset health against configured countries and logs each reason at `WARN`.
- Exit code: returns `1` if `update_failed=1` (actual download/build failure, so manual CLI and Web UI "Update IPsets" report it), and `0` if every country downloaded and applied cleanly (even if a staleness `WARN` was logged, so Web UI "Update IPsets" does not display a spurious error modal when the refresh itself succeeded).

#### `vpn-director.sh apply` (`cmd_apply`)
- Keeps existing cache-first behavior: `_restore_from_cache` verifies dump readability/restore; only on missing/corrupt dump (or `--force`) does it download via `_build_country_ipset`.
- On `apply --force` (`IPSET_FORCE_UPDATE=1`): if download fails for a country that already has a valid cache/loaded set, keep the existing set (restoring from cache if needed) and continue; if a required set cannot be loaded at all (neither download nor cache), `_ensure_ipsets` fails as before.

#### `ipset_status` (`vpn-director.sh status` and `vpn-director.sh status ipset`)
- Preserves the existing loaded-ipsets table (`Name`, `Entries`, `Type`) verbatim for backward compatibility.
- When configured country sets exist (union of valid codes from `TUN_DIR_TUNNELS_JSON` and `XRAY_EXCLUDE_SETS`), appends compact health info inside the `=== IPSet Status ===` block so it stays short (respecting the bot `/status` tail budget):
  - One compact summary line per configured set (or one combined line when healthy), using pure-integer relative ages (`0d ago`, `3d ago`) to avoid GNU vs BusyBox `date -d` differences, e.g.:
    ```text
    Configured sets: ru (loyalsoldier, updated 0d ago, changed 3d ago)
    ```
    or before first update after upgrade (no `state.json` entry yet, valid dump):
    ```text
    Configured sets: ru (cached dump, awaiting first update)
    ```
  - When unhealthy, prints one `WARNING: <reason>` line per reason returned by the shared health evaluator.

### 6. Shared Health Evaluation Rules (Shell & Go Twin)

Both `lib/ipset.sh` (`_ipset_health_check`) and Go (`server/internal/ipsethealth`) implement the exact same deterministic evaluation over `(ipsets_dir, configured_countries, now)`:

- **Configured countries:** sorted unique union of lowercased, trimmed entries from `tunnel_director.tunnels[*].exclude` and `xray.exclude_sets` filtered against the exact 249 ISO-3166-1 alpha-2 codes in `ALL_COUNTRY_CODES` (ignoring IPv4 addresses/CIDRs and unknown codes).
- **If `configured_countries` is empty:** healthy, no reasons.
- **Thresholds:**
  - `MaxDownloadAge = 7 days` (`604800` seconds)
  - `MaxUnchangedAge = 14 days` (`1209600` seconds)
- **Dump validation (`<ipsets_dir>/<cc>.dump`):**
  - Must exist, be a regular readable file, non-empty.
  - Line 1 must match `^create <cc> ` (exact set name followed by space).
  - Every subsequent non-empty line must match `^add <cc> <ipv4-or-ipv4-cidr>$` (valid IPv4 octets `0..255` without leading zeros, optional `/1`..`/32` without leading zeros), with at least one `add` line.
  - Failure reason:
    - File does not exist: `"<cc>: cache dump missing"`
    - Exists but unreadable/non-regular/invalid content: `"<cc>: cache dump unreadable or corrupt"`
- **State file validation (`<ipsets_dir>/state.json`):**
  - If absent: not an error on its own (upgrade grace path below).
  - If present: must be a regular readable file containing valid JSON with `version == 1` and `countries` as a JSON object. Otherwise add reason `"state.json is unreadable or corrupt"` and skip the state-dependent checks below (dump checks still run).
- **Download recency (per country `cc` in `configured_countries`, sorted — skipped if `state.json` is corrupt):**
  - If `state.countries[cc]` has a valid positive integer `last_accepted_at`:
    - If `now - last_accepted_at > 604800`: add `"<cc>: no accepted download for <N>d (>7d)"` where `<N> = floor((now - last_accepted_at) / 86400)`.
  - Else (no entry for `cc` in `state.json`, e.g., freshly upgraded router before first `update`):
    - If `<cc>.dump` passed dump validation, check dump `mtime`. If `mtime` is readable and `now - mtime > 604800`: add `"<cc>: no accepted download for <N>d (>7d)"`. (If within 7 days, no error — waiting for first `update`.)
    - Note for shell on minimal BusyBox without `stat -c %Y` / `date -r`: fall back to `find <dump> -mtime +6` (age >= 7 days) and report `"<cc>: no accepted download for >7d"` when exact seconds cannot be read. On Go (`watchd`) and any system with `stat`/`date -r`, exact `<N>d` is computed.
- **Content freshness (across all configured countries together — skipped if `state.json` is corrupt):**
  - Collect `sources[active_source].last_changed_at` (must be a valid positive integer) for every `cc` in `configured_countries` that has one in `state.json`.
  - If at least one configured country has a valid `last_changed_at`:
    - Let `newest = max(last_changed_at)`.
    - If `now - newest > 1209600`: add `"country IP lists unchanged for <N>d (>14d)"` where `<N> = floor((now - newest) / 86400)`.
- **Clock skew safety:** if `now < timestamp` (e.g., router booted before NTP sync), `now - timestamp < 0`, which never exceeds `604800` or `1209600`, avoiding false alerts.
- **Output:** `healthy = (len(reasons) == 0)`, plus the ordered `reasons` list.

### 7. `watchd` Observer & Notification Queue (`server/`)

#### Package `server/internal/ipsethealth/`
- Contains `ALL_COUNTRY_CODES` map (parity-tested directly against `router/opt/vpn-director/lib/ipset.sh`), `ConfiguredCountries(*vpnconfig.VPNDirectorConfig) []string`, `Evaluator` (with `(path, size, modTime)` cache for dump content validation so unchanged dumps cost one `os.Stat` per tick), and `Evaluate(ipsetsDir string, countries []string, now time.Time) Report`.
- `Report` also records `Initialized bool` — true when `<data_dir>/ipsets/` exists and contains `state.json` or at least one `*.dump` file (false on a brand-new `install.sh` tree before the first `apply`/`update`).

#### `notifications.Store` (`server/internal/notifications/`)
- Add an optional `IPSetHealth *ipsetHealthState` field (`json:"ipset_health,omitempty"`) to `savedState` in `persist.go` — separate from `savedState.Health` so `ObserveSubscriptions` never prunes it and existing `watchd-notifications.json` files load without error (`nil` = unknown).
- `ipsetHealthState` stores `{ "healthy": bool }`.
- `Store.ObserveIPSetHealth(report ipsethealth.Report) error`:
  - Uses the exact same atomic event-ID lease (`flushForEvents`) and single-save semantics as `ObserveSubscriptions`.
  - If `len(report.Countries) == 0`: clear `s.ipsetHealth = nil` (no notification; mirrors removing a subscription).
  - If `s.ipsetHealth == nil && !report.Initialized`: no-op (wait for the first `apply`/`update` on a fresh install rather than firing a false `"cache dump missing"` alert during `install.sh` or an unexplained `"healthy again"` on first `apply`). Once `s.ipsetHealth` has been established (`!= nil`), wiping `<data_dir>/ipsets/` *does* trigger the unhealthy transition.
  - `nil → healthy`: store `healthy: true`, no notification.
  - `nil → unhealthy` (when `report.Initialized` is true) or `healthy → unhealthy`: store `healthy: false`, publish 1 event:
    `"Country IP lists need attention: " + strings.Join(report.Reasons, "; ")`.
  - `unhealthy → unhealthy`: no change, no notification (prevents daily spam as day counters increment).
  - `unhealthy → healthy`: store `healthy: true`, publish 1 event:
    `"Country IP lists are healthy again"`.

#### `watchd` Publisher (`server/cmd/watchd/health.go`, `runtime.go`, `main.go`)
- Add `HealthIPSet func() (ipsethealth.Report, error)` and `IPSetStopped func() bool` (wired to `readiness.Stopped` in `main.go`) to `runtimeDeps` (when `HealthIPSet == nil`, the goroutine returns immediately — keeping all existing `runtime_test.go` fixtures untouched).
- `publishIPSetHealth(ctx, load, stopped, queue, interval)` runs alongside `publishSubscriptionHealth` with default `interval = 1 * time.Minute` (read-only; independent of `monitor.enabled` and `watchcompat.Gate`).
- **Stopped freeze (matches `watchd` & `S99vpn-director` contract):** when `stopped != nil && stopped()` (`/tmp/vpn-director/stopped` exists, e.g., after `vpn-director.sh stop` or `S99vpn-director stop`, which also removes the daily `update` cron job), skip evaluation, reset the unhealthy debounce streak to 0, and leave persisted `ipset_health` untouched without emitting notifications. Evaluation resumes cleanly once `apply` removes `/tmp/vpn-director/stopped`.
- **Debounce against transient apply/edit races:** requires **2 consecutive unhealthy ticks** (~1 minute) before forwarding an unhealthy report to `queue.ObserveIPSetHealth`. Healthy reports (and empty-countries or uninitialized-before-first-apply reports) reset the unhealthy streak immediately and forward to `queue.ObserveIPSetHealth` on the first tick so recovery notifies promptly and adding a country via Web UI `updateAndApply` never triggers a false alert while `apply` is downloading the new zone.
- If `load()` fails (e.g., transient config read failure), log `slog.Warn` and keep previous state without altering the debounce counter or queue.

### 8. Shared Parity Fixtures (`testdata/ipset_health/`)

Following `testdata/subscription/` and `testdata/substore/`:
- Synthetic test cases under `testdata/ipset_health/<case>/` containing:
  - `config.json` (minimal `tunnel_director` + `xray` + `now` epoch)
  - `ipsets/` (`state.json` and/or synthetic `<cc>.dump` files using RFC 5737 CIDRs, with fixed mtimes set by the test harness from `meta.json`)
  - `want.json` (`{"healthy": bool, "reasons": [...]}`)
- Both `router/test/unit/ipset.bats` and `server/internal/ipsethealth/fixtures_test.go` execute every case and assert identical `healthy` verdict and exact `reasons` list.
- Cases cover: healthy single & multi-country, missing dump, corrupt dump, corrupt `state.json`, >7d since download, >14d unchanged across all countries, small country unchanged >14d while another country changed recently (healthy), source switch preserving original source's `last_changed_at`, upgrade grace period (no `state.json`, recent dump vs >7d old dump), empty configured countries, unknown country codes & IPv4 entries in `exclude` ignored, clock skew (`now < ts`).

### 9. Documentation & Attribution Updates

- `router/opt/vpn-director/vpn-director.sh`: update help text line 144 (`# Update ipsets from IPdeny` → `# Download fresh country ipsets and reapply`).
- `README.md` & `README.ru.md`: update "Country IPSets" section with the new source priority (Loyalsoldier raw → Loyalsoldier jsDelivr → ipverse → manual fallback), brief note on integrity/freshness checks and Telegram alerts, and licensing attribution:
  - GeoLite2 data via Loyalsoldier/geoip (MaxMind GeoLite2, CC BY-SA 4.0)
  - ipverse/geo-ip-blocks (CC0)
- `CLAUDE.md`, `.claude/rules/ipset-builder.md`, `.claude/rules/watchd.md`: update source list, `state.json`, `testdata/ipset_health/`, and `watchd` ipset health observer docs.

## Testing & Acceptance Criteria

### Automated Tests
- **Bats unit tests (`router/test/unit/ipset.bats`):**
  - Zone parsing: strips comments/blanks/CR, skips valid IPv6 CIDRs, rejects HTML/JSON/text errors (including lines containing `:`), rejects invalid octets, leading zeros, `/0`, and IPv6-only/empty files.
  - Interval merge & address counting: nested blocks (ipverse-style), adjacent subnets (`/25` + `/25` == `/24` fingerprint & count), unsorted input invariance, `/32` bare IPv4 in dumps, large 32-bit-overflowing counts (`> 2^31 / 100`).
  - Truncation guard: rejects `< 80%`, accepts `>= 80%`, falls back to next source, uses existing `<cc>.dump` when `state.json` is absent, accepts on fresh install with no dump, manual fallback warns but accepts.
  - Multi-source priority: `loyalsoldier` raw → `loyalsoldier` jsDelivr (records logical source `loyalsoldier`) → `ipverse` → manual; verifies FireHOL/ipdeny URLs are gone.
  - `state.json` persistence: atomic write, preserves `last_changed_at` when fingerprint unchanged, updates on change, keeps per-source history across switches (`loyalsoldier → ipverse → loyalsoldier`), not updated by cache restore.
  - `ipset_status` output: existing table preserved, compact source/age line, `WARNING:` lines when unhealthy.
  - Shared `testdata/ipset_health/` parity suite.
- **Bats CLI integration tests (`router/test/integration/vpn_director.bats`):**
  - `cmd_update` continues updating remaining countries and runs `tproxy_apply` / `tunnel_apply` / `fwsnap_save` when one country fails download, restores missing kernel set from cache if present, exits 1 on download failure, exits 0 when downloads succeed with a staleness warning.
- **Bats live source integration tests (`router/test/integration/ipset_sources.bats`):**
  - Updated to test Loyalsoldier raw, Loyalsoldier jsDelivr, and ipverse URLs (HTTP 200 and full IPv4/IPv6 parse through `_ipset_parse_zone`); FireHOL and ipdeny tests removed.
- **Go tests (`make -C server test`):**
  - `server/internal/ipsethealth`: unit tests + `ALL_COUNTRY_CODES` parity against `lib/ipset.sh` + shared `testdata/ipset_health/` parity suite + dump stat-cache behavior.
  - `server/internal/notifications`: `ObserveIPSetHealth` transitions (`nil → healthy`, `nil → unhealthy` when initialized vs silent when uninitialized, `healthy → unhealthy` including after directory wipe, `unhealthy → unhealthy` no spam, `unhealthy → healthy`, empty countries reset), durability across reopen, backward compatibility with old `watchd-notifications.json` lacking `ipset_health`, non-interference with `ObserveSubscriptions`.
  - `server/cmd/watchd`: `publishIPSetHealth` 2-tick unhealthy debounce, immediate recovery, freeze and debounce reset while `/tmp/vpn-director/stopped` exists, transient load-failure retention, clean cancellation, and no secret/path leaks in logs.

### Router Acceptance (Post-Release)
After releasing and updating a router via Web UI, running `vpn-director.sh update`:
- `ru` ipset rebuilds cleanly (~13k entries from Loyalsoldier) with zero errors on IPv6 lines in `/tmp/vpn-director.log`.
- `<data_dir>/ipsets/state.json` is created (`0644`, owned by root) with `active_source: "loyalsoldier"` and valid fingerprint/timestamps.
- `vpn-director.sh status` shows the loaded sets and compact healthy source info without warnings.
- Known domestic addresses missing from the old May FireHOL list are now in `ru`; blocked foreign service addresses remain outside `ru`.

## Decisions Made vs Left to the Builder

### Decided by the Owner
- Sources and order: `loyalsoldier` (raw) → `loyalsoldier` (jsDelivr) → `ipverse` → interactive manual; FireHOL and ipdeny removed completely; first accepted wins (no union).
- Alerting & visibility: shell checks + `vpn-director.sh status` + Telegram notifications through `watchd` on transitions.
- Thresholds & rules: 80% truncation by unique IPv4 addresses; per-source merged fingerprint; 7d download age per country; 14d unchanged age across all configured countries; no automatic failover on stale content; routing stays intact on failure; no new `vpn-director.json` keys.
- Architecture: Approach 1 (standalone shell + independent `watchd` observer + shared `testdata/` parity).

### Design Calls Made by the Author (for Owner Review)
- **Freeze on `/tmp/vpn-director/stopped`:** `publishIPSetHealth` pauses and resets its debounce streak while `/tmp/vpn-director/stopped` exists (matching `publishSubscriptionHealth` and `S99vpn-director stop`, which removes the daily `update` cron job while leaving `watchd` running).
- **Fresh-install grace before first `apply`:** while `ipset_health` has never been established (`nil`) and `<data_dir>/ipsets/` has neither `state.json` nor any `*.dump` file, `watchd` does not alert (`install.sh` starts `watchd` with template `exclude_sets: ["ru"]` before initial setup); once any state is established (or on an existing router with dumps), deleting `ipsets/` alerts normally. `vpn-director.sh status` always reports the live state directly.
- **Upgrade grace period:** when `state.json` has no entry for a configured country yet, fall back to valid `<cc>.dump` `mtime` for the 7-day check and skip the 14-day content-change check until the first `update` writes `state.json` — prevents a false Telegram alert right after upgrading before 03:00 cron runs, while still alerting if cron never runs for 7 days.
- **2-tick (1-minute) unhealthy debounce in `watchd`:** prevents false alerts during the brief window when Web UI `updateAndApply` saves a newly added country to `vpn-director.json` before `apply` finishes downloading its zone; recovery notifies immediately.
- **`cmd_update` exit code:** exits 1 on actual download/build failure, exits 0 when downloads succeed even if a staleness `WARN` is logged — so Web UI's "Update IPsets" button does not show an error alert on a successful refresh.
- **Manual fallback & 80% threshold:** `/tmp/<cc>.zone` still filters IPv6 and validates IPv4 CIDR strictly, warns if `< 80%`, but is accepted so an operator can manually override.
- **Relative ages in `ipset_status` (`Nd ago`):** avoids GNU vs BusyBox `date -d` incompatibilities.
- **Separate `ipset_health` field in `watchd-notifications.json`:** avoids colliding with `ObserveSubscriptions`'s pruning of `savedState.Health` and keeps old notification files readable.

### Left to the Builder
- Internal helper function names and file splits inside `lib/ipset.sh` and `server/internal/ipsethealth`.
- Exact formatting of log lines and `ipset_status` summary text (within the compact-output constraint).
- Exact structure of `meta.json` in `testdata/ipset_health/` fixtures.
