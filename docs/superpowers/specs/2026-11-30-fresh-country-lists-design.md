# Fresh country lists and an alert when they go stale

2026-11-30. Branch `feat/fresh-country-lists`. A project: `lib/ipset.sh`, `vpn-director.sh`, watchd,
tests on both sides, documentation.

## Why

Tunnel Director sends a client's traffic to the countries in a tunnel's `exclude`, and Xray TPROXY
to the countries in `xray.exclude_sets`, directly; everything else goes into the tunnel or Xray.
The country lists come, in this order, from FireHOL's GitHub mirror of GeoLite2, FireHOL's mirror
of IPdeny and ipdeny.com itself. The first file that downloads and whose first line looks like a
CIDR wins. Nothing looks at its age or its size.

Both sources in use went stale, and the code noticed neither:

- FireHOL's mirror of GeoLite2 has carried data dated 2026-05-19 since May (its `Source File Date`
  header) while its files keep getting fresh commits. At the end of November the owner's router
  held exactly the 11,464 entries of the May `ru` file, and the daily update "succeeded" every
  night. A Moscow server whose /24 was leased in August through an IPv4 broker, inside a /16 the
  registries assign to the UAE, went through the VPN: current GeoLite2 has that /24 in `ru`, the
  May file does not.
- IPdeny, the fallback, is built from registry allocations and cannot see a leased /24 at all
  (registry statistics still say UAE). Its `ru` has not changed since 2026-10-21 or earlier.

Dates do not help: FireHOL's commits are fresh over May data, and ipdeny.com answers with
yesterday's `Last-Modified` for content unchanged since October. Only the content itself tells.

## Goals

1. Country lists by geolocation, from sources that are alive.
2. A list that is frozen, truncated or not downloading is never accepted silently: `status` shows
   it, and the owner gets a Telegram message.
3. A failed or refused download never breaks a set that works.

**Non-goals:** any change on a router, a temporary exclusion for the affected address included;
merging the lists of several sources; a banner in the Web UI; MaxMind or IPinfo directly (both need
an account and a key); moving to the fallback because the primary is frozen; downloading the lists
before the VPN Director lock is taken (see "A run of `update`").

**Anti-goals** (a failure even if everything "works"): addresses of services blocked in Russia going
direct; a failed download emptying or shrinking a live set; an alert that fires every couple of
weeks on a healthy router; a country that stays on the fallback for good without a word.

## Constraints

- One shell for two platforms. Asuswrt-Merlin runs BusyBox 1.25.1 `awk`, `sort` and `date` beside
  Entware's bash, jq, curl and wget; KeeneticOS has Entware's gawk and curl (its BusyBox wget has no
  TLS). Awk code is POSIX awk that BusyBox 1.25 awk and gawk both run, and it uses no power
  operator or math function: a BusyBox built without `FEATURE_AWK_LIBM` refuses `2 ^ n` ("Math
  support is not compiled in" — Ubuntu's BusyBox 1.37 does), while `%`, loops and
  `printf "%.0f"` work. A probe parsing Loyalsoldier's `ru` this way took 0.18 s under that BusyBox
  awk on a workstation and counted the same addresses as Python's `ipaddress`. `date +%s` and
  `date -u +%Y-%m-%dT%H:%M:%SZ` work on both.
- The repository is public: tests use documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24, 2001:db8::/32), never real hosts; the incident's address stays out of it.
- Shell conventions (`CLAUDE.md`, `shell-conventions.md`): `[[ ]]`, `log -l`, temp files through
  `tmp_file`, a write of state through a temp file in the same directory and `mv`, no `cmd | grep -q`
  under pipefail.
- watchd is the sole writer of its notification store; the bot only delivers (`watchd.md`,
  "Durable notifications"). Its messages are English.
- `update` runs from cron daily at 03:00 (`vpn_director_update`) and from the Web UI's "Update
  IPsets" button (`POST /api/ipsets/update`, 15-minute budget, the last output line shown on
  failure). It holds the VPN Director lock from before the downloads to the end of the apply, and
  every `--wait` apply — the firmware hooks', watchd's failover — waits for that lock 120 s at most.
  `apply` restores the sets from their dumps and downloads only a country without one.

## Approaches

The question was who decides that the lists are stale, and how watchd learns it.

1. **The shell decides, watchd relays — chosen by the owner.** `update` writes a small verdict
   file; watchd reads it every minute, adds one rule of its own (a verdict older than 7 days means
   the daily update is not running) and publishes the changes of state. The freshness rules live in
   one place; Go reads a file, checks its age and notices transitions. Detection lags by at most a
   day, until the next `update`.
2. **The same rules in shell and Go** over per-country facts, with shared cases in `testdata/` as
   the subscription decoders have. watchd would flip exactly on time, but the rules would live in
   two languages and have to be kept identical. Rejected.
3. **The shell pushes an event into watchd's queue over its socket.** The socket takes no events
   from outside, the shell has no client for it, and a cron that stopped running sends nothing.
   Rejected.

## Sources (decided)

Tried in this order for each country; the first file accepted wins:

1. `https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/{cc}.txt` — MaxMind GeoLite2,
   built weekly (Thursdays); CC BY-SA 4.0, includes GeoLite2 data created by MaxMind.
2. `https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{cc}.txt` — the same file through
   jsDelivr, for a network that cannot reach raw.githubusercontent.com.
3. `https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}-ipv4.txt` —
   registry records including nested blocks (it sees leased blocks), updated daily; CC0. It shows
   where a block is registered, not where its traffic goes, which is why it is only the fallback.

The two Loyalsoldier URLs serve one list, so for everything below they are one source, the
primary: `loyalsoldier`. ipverse is `ipverse`.

FireHOL (both mirrors) and ipdeny.com go: kept as fallbacks, they would hand stale data back
silently. The interactive manual fallback (`/tmp/{cc}.zone`) stays, under the same validation.

Checked on 2026-11-30: `ru` has 13,231 networks at Loyalsoldier (the build of 2026-11-26) and
12,312 at ipverse (updated that day); every line of the nine files (`ru`, `by`, `kz` from each URL)
is a strict CIDR; neither source lists overlapping networks; jsDelivr serves the raw file byte for
byte; both sources have a file for each of the 249 country codes the code accepts. ipverse's `by`
went 15 to 17 days without a change three times in September and October. Loyalsoldier's `release`
branch is one commit rewritten on every build, so its history says nothing about freshness. From
80 addresses of 32 foreign domains, services blocked in Russia among them, none is in Loyalsoldier's
`ru`, `by` or `kz` (checked 2026-11-29).

## A downloaded file (decided)

- Blank lines and lines whose first non-blank character is `#` are skipped; a trailing CR goes.
- A line holding `:` is IPv6 and is skipped: Loyalsoldier's files hold the IPv4 networks, then the
  IPv6 ones (`ru`: 13,231 and 12,190 lines). Today's code would feed those lines to a `family inet`
  set, and `ipset restore` would refuse it. A `:` line that is not hex digits and colons with an
  optional `/len` refuses the file.
- Every other line is an IPv4 address or CIDR as ipset reads it: four decimal octets 0-255 without
  leading zeros, a prefix of 1 to 32 (a bare address is a /32; `/0` is refused, as `hash:net`
  refuses it), no bits set past the prefix. One bad line refuses the whole file: an HTML error page,
  a cut line, a change of format.
- A file without an IPv4 network is refused.
- **The size check** counts addresses, not lines, against the last list accepted from the same
  source: a file covering less than 80% of that list's addresses is refused. A source with no
  accepted list yet — a new country, the first run after the upgrade, facts lost — is held to the
  list the set holds now: its recorded count, or the count of its dump for a list from before this
  version; with neither, any non-empty file passes. Neither lines nor sizes compare across sources
  (*agent's call*): ipverse's `by` has 60% of Loyalsoldier's lines for the same addresses, and a
  country that spent a week on a larger ipverse list must not have Loyalsoldier measured against it.
  Today's switches pass: the owner's router's `ru`, 46.6 M addresses, to Loyalsoldier's 45.8 M (98%);
  Loyalsoldier and ipverse are within 98.6% to 101.4% of each other either way.
- **`--force`** — `update --force` (*owner's choice*), and `apply --force`, which downloads every
  list too (*agent's call*) — skips the size check for that run: the way to accept a list that
  really shrank (see "The verdict"). Every line is still validated.
- A failed download or a refused file is a WARN that names the source and the reason, and the next
  source is tried.

## A run of `update` (decided)

- Every required country is tried, whatever happened to the ones before it. Today the first failure
  ends the run before the apply and leaves the rest untried.
- Within a run, a URL whose download fails for want of an answer — it ran out its timeout, or its
  host could not be reached — marks its host down for the rest of the run: the countries after it
  skip that host's URLs, and the log says so once (*agent's call*). The download phase holds the
  lock, and this bounds it by the two hosts rather than by the number of countries — no worse than
  today, where the first failing country tried three URLs. Downloading before the lock would end the
  wait of `--wait` applies altogether; that is a separate change.
- A country none of whose sources gave an accepted file keeps the list its set holds: the loaded
  set, or its dump restored when the set is not loaded.
- The verdict (below) is written once every country has been tried, before the apply.
- A country with no list at all — no set, no dump, nothing accepted — still ends the run there,
  before the apply, as today (*agent's call*).
- Otherwise the apply runs as today: make before break, then the snapshot.
- The exit status is 0 when every country got an accepted file and the verdict is fresh, and 1
  otherwise — a country not updated, or a stale verdict — always after the apply (*agent's call*,
  from "update ends with an error"). The last line of the output says why: the Web UI shows it as
  `failed to update ipsets: …`.
- `apply` is unchanged, but a country it has to download goes through the same sources, validation
  and facts.

## Freshness facts (decided)

Kept under `<data_dir>/ipsets/` beside the dumps, since they span reboots.

- For each country: its current source, when a file was last accepted from any source, and the
  address count of the list its set holds.
- For each source of each country: the fingerprint of its last accepted list and when that
  fingerprint last changed; when its last file was accepted and that list's address count (the
  baseline of its size check); its last outcome — accepted, refused (and why: the share of the
  baseline, or the first bad line) or not downloaded — and when.

The fingerprint is the SHA-256 of the list's IPv4 networks, normalized and sorted, so comments,
IPv6 lines and the order of lines do not move it. Each source has its own clock, so a switch to the
fallback and back resets nothing; a source seen for the first time starts its clock then.

`update` drops the facts of countries no longer required. Facts are written atomically; facts that
cannot be read count as none (a WARN) and never stop a set from building. A list that has no facts
— built before this version — counts as accepted when its dump was written (the dump's modification
time) and has no change history.

## The verdict (decided)

The lists are stale when at least one of these holds:

- a required country has no list: no set and no dump;
- a required country has had no file accepted from Loyalsoldier for more than 7 days (`STALE_DAYS`;
  *owner's choice*, option A). Counted from Loyalsoldier's last accepted file for that country, or,
  when it never gave one, from the country's first accepted list (its dump's time for a list from
  before this version). The reason says whether the country got nothing at all or sits on ipverse,
  and why Loyalsoldier's file was turned down last: refused at what share of its previous list,
  invalid, or not downloaded. When the share is the cause, the owner checks the source and, if the
  shrink is real, runs `vpn-director.sh update --force`. This rule covers "no file accepted from any
  source for 7 days";
- every required country's list from its current source has gone more than 14 days without a
  change (`UNCHANGED_DAYS`). All of them at once: a small list such as `by` can stay unchanged for
  weeks at a live source. A country without a change history keeps this rule from firing.

Both values are constants in `lib/ipset.sh`, not configuration. An age is never negative: a clock
that went back counts as no time passed. Reasons name the country, the date (UTC, `YYYY-MM-DD`) and
the source. The shell writes at most 16 reasons of at most 200 characters each, the last saying how
many more there were (*agent's call*, to stay inside watchd's bounds).

## Where it shows (decided)

- `status`, in the ipset section: for every required country its source, networks, when its list
  was last accepted and when it last changed, and Loyalsoldier's last outcome when it was not an
  acceptance; the verdict and its reasons, evaluated when `status` runs; and when the last `update`
  wrote its verdict.
- The log: each reason as an ERROR at the end of `update` (the log reaches syslog too).
- The exit status of `update`, above.

## The verdict file: the contract between the shell and watchd (decided)

`<data_dir>/ipsets/freshness.json`, written by every `update` once all countries have been tried,
atomically, mode 0644:

```json
{"version": 1, "checked": "2026-11-30T03:00:41Z", "countries": ["by", "ru"], "stale": true,
 "reasons": ["by: no list from Loyalsoldier since 2026-11-20 (refused: 71% of its previous list); on ipverse"]}
```

- `checked`: when the verdict was made, UTC, RFC 3339.
- `countries`: the required countries, sorted; empty when the configuration needs none.
- `stale` and `reasons`: the verdict; `reasons` is empty when it is fresh. English, one line each.

The file only feeds a message and moves no route; a writer who could forge it could rewrite the
dumps beside it, which do move routes.

## watchd (decided)

- A producer beside `publishSubscriptionHealth`: once a minute it reads the verdict file from the
  data directory of the selected configuration (`ConfigService.DataDir`, as the notification store
  does).
- What it reads: no evidence when the file is missing, is no regular file, cannot be read or is
  invalid (another `version`, bad JSON, over 64 KiB, a `checked` that does not parse, more than 16
  reasons, a reason over 200 characters or holding a control character); an invalid file is a WARN
  once per file, not once a minute. Fresh when `countries` is empty. Stale when `stale` is true.
  Stale, with the reason `country lists not checked since <checked date>: the daily update is not
  running`, when `checked` is more than 7 days old — but that age rule gives no evidence while VPN
  Director is stopped (`/tmp/vpn-director/stopped`) or before the router has been up for 24 hours
  (`/proc/uptime`) (*agent's call*): a router that was off or stopped for a week sends nothing on
  its first day back, and its 03:00 update makes a new verdict. Fresh otherwise.
- No evidence changes nothing: the last known state stays.
- Transitions are saved together with their event, as subscription health is, so a restart does
  not repeat one. Fresh to stale, and stale as the first state known, publish
  `Country lists are out of date: <reasons joined by "; ">`. Stale to fresh publishes
  `Country lists are up to date again`. Fresh as the first state known publishes nothing, and so
  does a change of reasons while stale.
- The state has a field of its own in the store's file, not a key in `health`:
  `ObserveSubscriptions` deletes every `health` key that is no subscription. A store file without
  the field loads with the state unknown.

## After the upgrade (decided)

The first `update` — 03:00, or the button — switches the sources. The old sets are the baseline of
Loyalsoldier's first files and pass the size check, the facts start that day, and the first verdict
is fresh. Until that run watchd finds no verdict file and says nothing. A router whose cron does not
run gets the "not checked" message 7 days after its first verdict.

## Documentation (decided)

README.md and README.ru.md: the sources; the attribution (Loyalsoldier's list with MaxMind's
GeoLite2 data, ipverse); what the message means and what to do — a refused shrink: check the source,
then `vpn-director.sh update --force`; not downloaded: the router's way to GitHub and jsDelivr;
unchanged: the upstream's builds; not checked: the cron job. `CLAUDE.md`: "IPSet Sources" and the
data storage line. `.claude/rules/ipset-builder.md`: sources, validation, the size check, `--force`,
facts, verdict, files. `.claude/rules/watchd.md`: the producer and its transitions. The CLI help:
`update` downloads fresh country lists, `--force` also accepts a list that shrank, and the example
no longer says IPdeny.

## Tests (decided)

- Unit, bats: each validation case (IPv6 skipped, CRLF, comments, a bare address, leading zeros,
  prefix bounds, bits past the prefix, `/0`, a garbage line, a file with nothing); the address
  count; the size check at its boundary, against the same source's list, for a source's first file
  and with no baseline; `--force`; the order of the sources, the fallback and a host skipped after a
  failure without an answer; the facts — an unchanged fingerprint keeps its clock, a switch keeps
  each source's clock; each verdict rule, both forms of the Loyalsoldier reason and a small
  unchanged country beside a changing one included; the cap on reasons; the verdict file; `status`;
  an `update` that goes past a failed country, applies, and exits 1. The parser also runs under
  `busybox awk` when the machine has BusyBox, and the test is skipped otherwise, the way
  `install.bats` runs the repair under a `find` that refuses what the router's refuses.
- Integration over the network (`ipset_sources.bats`, the weekly `ipset-sources.yml`): each of the
  three URLs answers for `ru` with a file that passes validation. Its `ping github.com` gate goes
  (*agent's call*): GitHub-hosted runners drop ICMP, so it skips every test there and the weekly job
  has checked nothing; an HTTPS request decides instead.
- Go: the verdict file (valid, missing, invalid, each bound), the age rule and its suspension while
  stopped and in the first 24 hours of uptime, the transitions and their persistence, the first
  state known, a restart without a repeat, a store file without the new field.

## Acceptance on the router (after the release, with the owner's consent)

After `vpn-director.sh update`: the incident's address is in `ru` (`ipset test ru <address>`, the
address kept out of this repository), `77.88.8.8` still is, `ru` holds about 13 thousand entries,
the log has no error about an IPv6 line, `status` shows Loyalsoldier and a fresh verdict, and the
addresses of services blocked in Russia are in no country set.

## Agent's calls

Marked *agent's call* above; the owner has not seen these in the conversation:

- the size check measures each source against its own previous list;
- `apply --force` skips the size check as `update --force` does;
- within a run, a host that does not answer is skipped for the countries after it;
- `update` exits 1 both for a country not updated and for a stale verdict, after the apply;
- a country with no list at all still ends `update` before the apply, as today;
- the shell writes at most 16 reasons of at most 200 characters;
- watchd's "not checked" rule is off while VPN Director is stopped and for the first 24 hours after
  a boot;
- the `ping` gate of `ipset_sources.bats` is replaced by an HTTPS request;
- the weekly `ipset-sources.yml` also fails when Loyalsoldier's latest release is more than 14 days
  old (GitHub API, `published_at`): the maintainer learns of a frozen upstream without a router.
  Cheap to drop.

## Left to the builder

The names and format of the facts, function names, the exact wording of messages within the gist
above, how the parser is split between awk and bash, how a failure without an answer is told from
another, the layout of `status`, the layout of tests, and whether `download_file`'s own ERROR line
for a failed URL stays when a later source succeeds.
