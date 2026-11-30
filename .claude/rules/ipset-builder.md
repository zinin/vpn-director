---
paths: "router/opt/vpn-director/**"
---

# IPSet Builder

Builds the country ipsets for Tunnel Director and Xray TPROXY, and judges whether their lists are
fresh.

Module location: `lib/ipset.sh`

## Usage via CLI

```bash
vpn-director.sh update              # Download every country list, write the verdict, reapply all
vpn-director.sh update --force      # The same, accepting a list that shrank past the size check
vpn-director.sh update --accept CC=FP  # Take the refused file of CC the bot asked about (exit 3: not taken)
vpn-director.sh apply               # Restore ipsets from cache + apply (download a missing one)
vpn-director.sh apply --force       # Download every list (the size check stays) + apply
vpn-director.sh status ipset        # Sets, each country's source and dates, the verdict
```

## Data Sources

`IPSET_SOURCES`, one `<source id> <URL template>` per line, `{cc}` the country, tried in order;
the first file accepted wins:

| # | Source id | URL | Notes |
|---|-----------|-----|-------|
| 1 | `Loyalsoldier` | `raw.githubusercontent.com/Loyalsoldier/geoip/release/text/{cc}.txt` | MaxMind GeoLite2, weekly; CC BY-SA 4.0, includes GeoLite2 data created by MaxMind. IPv4, then IPv6 lines |
| 2 | `Loyalsoldier` | `cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{cc}.txt` | The same file through jsDelivr; one source, one clock |
| 3 | `ipverse` | `raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}-ipv4.txt` | Registry records with nested blocks, daily, CC0; where a block is registered, not where it is used: the fallback |
| 4 | `manual` | `/tmp/{cc}.zone` | Interactive mode only |

`IPSET_PRIMARY_SOURCE` is `Loyalsoldier`. FireHOL's mirrors and ipdeny.com were removed: GeoLite2
there froze in May 2026 behind fresh commits, ipdeny's `ru` in October, and a fallback that still
downloads hands stale data back silently. Each download is `download_file` with
`IPSET_DOWNLOAD_TIMEOUT` (30 s); a failed one that took that long marks its host down for the
rest of the run (`_IPSET_DOWN_HOSTS`, reset by `ipset_update_all`): the update holds the VPN
Director lock while it downloads, and every `--wait` apply waits 120 s at most.

## A downloaded file

`_zone_parse <in> <out>`: one awk pass, POSIX awk that BusyBox 1.25 awk and gawk both run under
`LC_ALL=C`, without the power operator or a math function (a BusyBox built without
`FEATURE_AWK_LIBM` refuses `2 ^ n`), and with no number in what it reads that starts with a zero
(BusyBox before 1.36 reads one as octal: `shell-conventions.md`). A BOM on line 1, a trailing CR and surrounding blanks go;
empty and `#` lines are skipped; a line holding `:` must be an IPv6 address or network - groups of
at most four hex digits, one `::` at most, an IPv4 address only as the last group, a prefix 0-128 -
and is skipped (`1.2.3.4:80` is garbage, not IPv6); every other
line is an IPv4 address or CIDR as ipset reads it - octets without leading zeros, prefix 1-32 (a
bare address is /32; `/0` refused), no bit set past the prefix. One bad line refuses the file
(`line <N>: not an IPv4 network`, `… not an IPv6 network`, `… bits set past the prefix`); so does a
file without an IPv4 network (`no IPv4 network`). The accepted list is `a.b.c.d/len` lines,
`LC_ALL=C sort -u`.

**Size check** (`_ipset_fetch`): a file covering less than `IPSET_MIN_SHARE` (80) % of the
addresses of its baseline is refused, `<pct>% of its previous list`. The baseline
(`_ipset_baseline`) is the last list accepted from the same source; for a source that gave none,
the list the set holds (facts `.addresses`, else `_dump_addresses` of a dump `_ipset_dump_entries`
takes); with neither, any file with a network passes. Addresses, not lines: ipverse's `by` has 60% of Loyalsoldier's lines
for the same addresses. An address several networks hold counts once (`_zone_count` merges the
ranges): a list or a dump may nest a block in another, and a source that drops the redundant entry
has not shrunk. `IPSET_ACCEPT_SMALLER=1` - `update --force` - skips it; `apply --force` downloads
every list with the check in place.

## Facts

`<data_dir>/ipsets/<cc>.facts.json`, version 1, epoch seconds, written through a temp file and
`mv` (mode 0644):

| Field | Meaning |
|-------|---------|
| `since`, `source`, `accepted`, `addresses` | First acceptance; source, time and address count of the list the set holds |
| `sources.<id>.hash`, `changed` | SHA-256 of the last list accepted from `<id>` and when it last changed: each source has its own clock, so a switch to the fallback and back resets nothing |
| `sources.<id>.accepted`, `addresses` | When `<id>` last gave a list, and its address count - the baseline of its size check |
| `sources.<id>.outcome`, `at`, `why` | `accepted`, `refused` (why) or `not downloaded`, and when; the last URL of the source tried decides, but for a size refusal a later URL without a file leaves standing |
| `sources.<id>.refused` | The last file the size check refused - `hash`, `addresses`, `baseline`, `share` - while that is the source's outcome: the file the bot asks the owner about (`telegram-bot.md`); any other outcome drops it |

Facts that cannot be read count as none (a WARN) and never stop a set from building. Nothing is
written while the clock reads before `IPSET_CLOCK_FLOOR` (2026-01-01): a router before NTP would
date a list decades back. `update` drops the facts of countries no longer required
(`ipset_facts_prune`). A list from before the facts counts as accepted when its dump was written.

Facts are input to code that runs as root, and bash arithmetic runs a command in an array
subscript (`BASH_VERSINFO[$(cmd)]`, even under `set -u`). So a time reaches the shell only as a
whole number of seconds in digits (`_IPSET_FACT_JQ`'s `epoch`, and `_ipset_digits` again before
arithmetic), a text only as a string without a control character (`text`: the fields come back
joined by `\x1f`, and one inside a text would shift a payload into a time), and an address count
only as a whole number IPv4 can hold (`_ipset_baseline`).

## Verdict

`ipset_verdict <cc>...` prints why the lists are stale, nothing when they are fresh:

| Rule | Reason |
|------|--------|
| A required country has no set and no dump `_restore_from_cache` would restore | `<cc>: no list` |
| No file accepted from Loyalsoldier for more than `IPSET_STALE_DAYS` (7), and none from any source either | `<cc>: no list accepted since <date>; Loyalsoldier <outcome>` |
| The same, while ipverse's lists keep coming | `<cc>: no list from Loyalsoldier since <date>, on ipverse; Loyalsoldier <outcome>` |
| Every required country unchanged at its current source for more than `IPSET_UNCHANGED_DAYS` (14) | `<cc>: unchanged at <source> since <date>`, one per country |

`<outcome>` is `refused: <why>`, `not downloaded` or `not tried yet`. The last rule takes all the
countries at once (a small list such as `by` can stay unchanged for weeks at a live source), and a
country without a change history keeps it quiet. Ages are never negative.

`ipset_verdict_write <cc>...` writes `<data_dir>/ipsets/freshness.json` for watchd (`watchd.md`,
"Durable notifications"), mode 0644, through a temp file:

```json
{"version": 1, "checked": "2026-11-30T03:00:41Z", "countries": ["by", "ru"], "stale": true,
 "reasons": ["by: no list"],
 "pending": [{"country": "by", "source": "Loyalsoldier", "fingerprint": "<64 hex>", "share": 79,
              "addresses": 1489000, "baseline": 1887613, "refused": "2026-11-30T03:00:12Z",
              "holding": "ipverse"}]}
```

At most 16 reasons (more become the first 15 and `and <N> more`) of at most 200 characters;
`IPSET_REASONS` holds them. A file that cannot be written, or a clock before the floor, is a WARN
and no write; watchd keeps its state, and its own rule fires once a verdict is 7 days old.

`pending` (`_ipset_pending_json`) is the bot's, and watchd ignores it: one entry per required
country whose primary source's last outcome is a size refusal with its file (the facts'
`refused`), at most 16, written whether the lists are stale or not. `holding` is the facts'
`source`, where the list the set holds came from. An entry goes in only whole - the fingerprint 64
lowercase hex digits, the share a whole number 0-79, the counts whole numbers IPv4 can hold, the
time an epoch, `holding` a text of 1-64 characters - so the bot never skips one the shell wrote.
`apply` writes no verdict: a refusal during an `apply` is asked about after the next `update`.

## The update run

`cmd_update`: `ipset_update_all` tries every country (`ipset_update`: 0 updated, 1 kept the list
the set holds - its dump restored when the set is not loaded - 2 no list), `ipset_facts_prune`,
`ipset_verdict_write`; a country with no list at all (`IPSET_MISSING`) ends the run with an ERROR
before the apply, as `apply` does; otherwise the apply as in `cmd_apply`, then `_update_report`: the
last line, an ERROR, names the countries not updated (`IPSET_NOT_UPDATED`) and the first reason the
lists are out of date, and the exit status is 1. The Web UI's "Update IPsets" shows that line.

`update --accept <cc>=<fingerprint>` (or `--accept=<cc>=<fingerprint>`, once or more, a country
once) is what the button of the bot's question runs (`telegram-bot.md`); the fingerprint is the
refused file's, `pending[].fingerprint` in the verdict above. The primary source's file of `<cc>`
with that fingerprint goes past the size check (`IPSET_ACCEPT`, `_ipset_fetch`); every other file
and country keep it. `--accept` with another command than `update` is refused, exit 1; a value that
is no `<cc>=<64 hex>` of a required country, or a country named twice, ends the run with an ERROR
before anything is downloaded, exit 2. While VPN Director is stopped, the run takes nothing and
leaves it stopped: exit 3.

A named file is taken once its set holds it (`ipset_update`: a set that could not be built took
nothing), and the run logs `Accepted: <cc>` right after the verdict, ahead of the apply, so a run
the apply ends still says it. That line is the bot's evidence, which no exit status gives: a
`--wait` that runs out exits 1 before the update starts. A named file the run did not take - another
file, none, the host did not answer, the set not built - ends it with exit 3 and
`Not accepted: <cc>: <reason>` as the last lines (`IPSET_ACCEPT_RESULT`, `_update_accept_report`),
after the apply as usual; with every named file taken the status is the usual one. A reason the
source's own file gave - refused, or another file - stands over a later URL of the source that
brings no file.

## IPSet Types

### Country Sets
- Named by 2-letter ISO code (e.g., `<country_code>`)
- Type: `hash:net family inet`
- Size: auto-calculated from the network count (load factor ~0.75)

## Dump/Restore

Cached dumps stored in `$IPS_BDR_DIR/ipsets/`:
```
<country>.dump
<country>.facts.json
freshness.json
```

**Restore flow** (`ipset_ensure`):
1. Restore from the dump
2. If missing or forced (`apply --force`): `ipset_update` - download and rebuild
3. Atomic swap: `create tmp → swap → destroy tmp`

A set that did not exist is created in place; a build or a restore of it that fails part-way
destroys it (`ipset restore` erases nothing it put in), and `ipset_update` keeps only a set that
was there before its build: a half-made one is never taken for the list a country held.

A dump is restored only when it is what `ipset save` writes of its set (`_ipset_dump_entries`): a
regular file, no symlink, a `create <set> hash:net` line, then `add <set> <IPv4 address or
network>` lines, one at least. `ipset restore` runs every line it is given, so a dump holding a
command on another set, cut short inside a line, or empty means a rebuild instead. A build writes
the dump through a temp file beside it (`_ipset_dump_save`), which replaces the dump only when it
holds every entry the set holds: `ipset save` cut short by a full disk leaves the dump before it in
place, and a symlink there is replaced, not written through.

## Long Set Names

Names > 31 chars get SHA-256 prefix alias:
```bash
derive_set_name "very_long_set_name..."
# Returns: 24-char hash prefix
```

## State Files

| Path | Purpose |
|------|---------|
| `/tmp/ipset_builder/` | Runtime state directory (`IPS_BUILDER_DIR` in lib/ipset.sh) |
| `$IPS_BDR_DIR/ipsets/` | Dumps, facts and the verdict (from `data_dir`) |

## Boot Delay

Config options in `vpn-director.json` (`advanced.boot`):
- `wait_delay`: seconds to wait if uptime < threshold
- `min_time`: minimum uptime before running

## Key Functions

**Public API**:

| Function | Purpose |
|----------|---------|
| `ipset_status([cc...])` | Loaded ipsets; with countries, their sources, dates and the verdict |
| `ipset_ensure(spec)` | Restore from the dump, or `ipset_update`; 0 while a list remains |
| `ipset_update(spec)` | Download a fresh list and build the set; 0 updated, 1 kept, 2 none |
| `ipset_update_all(cc...)` | `ipset_update` each; `IPSET_NOT_UPDATED`, `IPSET_MISSING` |
| `ipset_facts_prune(cc...)` | Drop the facts of countries not given |
| `ipset_verdict(cc...)` | The reasons the lists are stale |
| `ipset_verdict_write(cc...)` | Write `freshness.json`; `IPSET_REASONS` |

**Internal functions** (for testing):

| Function | Purpose |
|----------|---------|
| `_zone_parse(in, out)` | Validate a downloaded list; `<networks> <addresses>` or the reason |
| `_zone_count(file)` | Networks and addresses of a list |
| `_dump_addresses(dump)` | Address count of an ipset dump |
| `_ipset_fetch(cc, dest)` | First acceptable list from `IPSET_SOURCES`; `IPSET_FETCHED_*` |
| `_ipset_baseline(facts, source, dump)` | The size check's baseline |
| `_facts_read(cc)`, `_facts_accept(...)`, `_facts_turned_down(...)` | The facts of a country |
| `_build_country_ipset(cc, dump_dir, list, networks)` | Create, swap, dump |
| `_restore_from_cache(name, dump, force)` | Atomic restore from a dump `_ipset_dump_entries` takes |
| `_ipset_dump_entries(dump, set)` | Is the dump what `ipset save` writes of the set; its entry count |
| `_ipset_dump_save(set, dump)` | Write the dump whole through a temp file, or leave the old one |
| `_ipset_digits(name...)` | Empty each variable that is not a whole number in digits |
| `_try_manual_fallback(cc, dest)` | Interactive manual fallback |
| `_ipset_now()` | The clock; `VPD_NOW` in tests |
| `_ipset_exists(name)` | Check if ipset is loaded |
| `_ipset_count(name)` | Get number of entries in ipset |
| `parse_exclude_sets_from_json()` | Extract exclude codes from tunnels JSON |
| `_derive_set_name(name)` | Handle long names (>31 chars → SHA-256 prefix) |
| `_calc_ipset_size(count)` | Calculate hashsize from entry count |
| `_normalize_spec(spec)` | Validate and normalize ipset spec |
| `_is_valid_country_code(cc)` | Check 2-letter ISO code validity |
