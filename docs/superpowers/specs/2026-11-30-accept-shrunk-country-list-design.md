# Accepting a country list that shrank, from Telegram - design

Date: 2026-11-30. Builds on PR #75 (`feat/fresh-country-lists`): the size check, the facts, the
verdict file `freshness.json`, watchd's country-lists alert, and option B (`update --force` accepts
a list that shrank, for every country of the run; `apply --force` downloads every list with the
check in place). This change goes into a pull request of its own, on top of #75.

## Intent

The size check refuses a downloaded country list that covers less than 80% of the addresses of the
last list from the same source. Most of the time that is a cut download or a broken release, and
the refusal is right. Sometimes a country really shrinks: MaxMind moves blocks between countries,
and a small country such as `by` can lose more than a fifth. Then the owner has to look, and accept
the list.

Today that takes SSH (`vpn-director.sh update --force`). And the owner hears of the refusal only
from watchd's 7-day alert ("by: no list from Loyalsoldier since ..., on ipverse; Loyalsoldier
refused: 79% of its previous list"). For that week the country runs on ipverse's registry data -
the kind of data that caused the incident #75 fixes - or on the list it had.

The owner wants the question in Telegram on the day of the refusal, with a button that accepts the
list, so that no SSH is needed.

## Goals

- The day a required country's list from the primary source (Loyalsoldier) is refused by the size
  check, every authorized chat gets one message: the country, the share, the old and new address
  counts, and what the country uses meanwhile, with one button that accepts the refused list.
- The button accepts exactly the file that was refused - the same fingerprint - and only for that
  country. If the source gives another file by the time of the press, nothing is accepted, and the
  reply says so.
- One question per refused file: none again when the daily update refuses the same file, none after
  a restart of the bot.
- The chat where the button was pressed gets the outcome.

## Non-goals

- A button in the Web UI. The shell side here would serve one later.
- A question about the fallback source (ipverse), or about any refusal other than the size check: a
  file that does not parse has no list to accept, and a download that failed has no file.
- Any change to watchd or to its event format. Its 7-day alert stays the safety net for a question
  nobody answers.
- Accepting a list without the owner.

## Anti-goals

- A press that accepts a file the owner was not told about.
- A press that lifts the check for another country, or for the same country's next, different file.
- A new way for anyone but the bot's allowed users to make VPN Director act.

## Constraints

- Shell: POSIX awk that BusyBox 1.25.1 and gawk run (`shell-conventions.md`); Entware's jq has no
  regex. Facts and the verdict are untrusted input, as in #75: a number reaches the shell only in
  digits, a text only without a control character.
- `freshness.json` is watchd's contract, version 1. watchd ignores a field it does not name, so a new
  optional field leaves watchd as it is. A bot older than this change never reads the file.
- Telegram's callback data holds at most 64 bytes.
- `vpn-director.sh --wait` queues at most 120 s for the lock; an `update` runs for minutes (the bot's
  `UpdateTimeout` is 15 min).
- What the bot already has: authorization of messages and callbacks (`allowed_users`); `chatstore`
  with a record per user (`chat_id`, `first_seen`, `last_seen`, `active`, `notified_versions`);
  `updatechecker`, which checks on an interval and sends a message with a button (`update:run`);
  `VPNDirectorService`, which runs `vpn-director.sh --wait ...`; `ConfigService.DataDir()`;
  `Sender.SendWithKeyboard`, `Sender.EditMessage`, `Sender.AckCallback`. Its texts are English.
- The repository is public: no owner data in code, tests or commits.

## Approaches

1. **The bot notices the refusal itself** - picked by the owner. The shell records the refused
   file's fingerprint and counts, and `update` lists the decisions waiting in `freshness.json`. The
   bot reads the file every minute and asks; the button runs `update --accept <cc>=<fingerprint>`.
   No change to watchd; it follows `updatechecker`. A bot that is down asks once it is up: the
   decision stays in the file until something settles it.
2. **A watchd event with an action.** watchd publishes the refusal through its durable queue and
   the bot draws a button on it. Delivery and acknowledgement come for free, but the event format
   between watchd and the bot changes, with the version-compatibility gates around it, and the
   queue's 12-hour TTL loses a question while the bot is down for longer. Several times the work.
3. **Only a `/lists` command.** Dropped: nothing arrives on the day of the refusal.

## Design

### Shell (`lib/ipset.sh`, `vpn-director.sh`)

**The facts of a refusal.** When the size check refuses a source's file, the source's record keeps,
beside `outcome: "refused"`, `at` and `why`, an object `refused`:

```json
"refused": {"hash": "<sha256 of the parsed list>", "addresses": 1489000, "baseline": 1887613,
            "share": 79}
```

`hash` is `compute_hash` of the parsed list, the same fingerprint `hash` is for an accepted list.
Every other outcome of that source - accepted, not downloaded, refused because a line does not
parse - removes `refused`, with one exception within a single fetch: a later URL of the same source
that brings no file of its own (not downloaded, or a line that does not parse) leaves the size
refusal standing, outcome and `why` included; a later size refusal replaces it. #75 lets the last
URL tried decide, and then a jsDelivr that cannot be reached - it is blocked on some networks -
would erase the refusal of raw.githubusercontent.com's file, and no question would come.

**The decisions waiting.** `ipset_verdict_write` adds `pending` to `freshness.json`, written
whether the lists are stale or not: one entry per required country whose primary source's last
outcome is a refusal with `refused` (at most 16, in the order of the countries):

```json
"pending": [{"country": "by", "source": "Loyalsoldier", "fingerprint": "<64 hex>",
             "share": 79, "addresses": 1489000, "baseline": 1887613,
             "refused": "2026-12-03T03:00:41Z", "holding": "ipverse"}]
```

`holding` is the facts' `source`: where the list the set holds came from - the fallback's name, or
the primary source's own when the set kept its previous list. Every value goes through #75's rules
(`epoch`, `text`, digits), and the fingerprint is 64 lowercase hex digits or the entry is left out.
`apply` writes no verdict, so a refusal during an `apply` is asked about after the next `update`.

**Accepting.** `vpn-director.sh update --accept <cc>=<fingerprint>`, given once or more: the
primary source's file of `<cc>` is taken past the size check when its fingerprint is the one given;
any other file of `<cc>`, every other source and every other country keep the check. The log says
the list was taken on the owner's acceptance. `update --force` stays as it is.

The exit status says whether the named files were taken, as the caller cannot tell it from the
verdict (a verdict that could not be written, a download that failed, another file):

- 2 - a value that is no `<cc>=<64 hex>`, or names a country that is not required: an ERROR before
  anything is downloaded;
- 3 - a named file was not taken: the source gave another file, gave none, or VPN Director is
  stopped. The last line says which, for each country: `Not accepted: by: <reason>`;
- otherwise the usual status - 0, or 1 when a list was not updated or the lists are stale - with
  every named file taken.

While VPN Director is stopped (`stop` has run since the last apply), `update --accept` takes
nothing and leaves it stopped: exit 3, `Not accepted: by: VPN Director is stopped`. A plain
`update` starts it again, as before; a press on a button about one country's list must not.

### Bot (`server/`)

**Reading.** A parser of `pending`, beside `internal/countrylists` and used by the bot alone:
watchd's `Parse` keeps ignoring the field, so a malformed `pending` never costs watchd its verdict.
The file is loaded as `countrylists.Load` does (regular file, no symlink, 64 KiB, UTF-8). An entry is
taken only whole: `country` two lowercase letters, `source` and `holding` printable and at most 64
characters, `fingerprint` 64 lowercase hex, `share` 0-79, `addresses` and `baseline` whole numbers up
to 2^32, `refused` RFC 3339. Others are skipped, with one WARN per file content.

**Asking.** A checker started with the bot, as `updatechecker` is, every minute: for each pending
entry and each active, authorized chat (`chatstore.GetActiveUsers`, the bot's `Auth`) whose record
does not hold the key `<cc>:<fingerprint>`, it sends a plain message with one button and records
the key (`asked_lists`, the last 20 keys, beside `notified_versions`):

> Country list by: Loyalsoldier's new list covers 79% of the addresses of the last one (1,489,000
> of 1,887,613), and the size check refused it. Until you decide, by uses ipverse's list. Accept it
> if the country really shrank; leave it, and the out-of-date alert follows in 7 days.
>
> [Accept by (79%)]

When `holding` is the primary source: "Until you decide, by keeps its previous list from
Loyalsoldier." The callback data is `lists:accept:<cc>:<first 16 hex digits of the fingerprint>`
(32 bytes). A send that fails is tried again on the next tick: the key is recorded only after a
send succeeded - but for a refusal Telegram will repeat (400, such as a text it cannot parse),
which counts as asked, with an ERROR, rather than a message tried every minute forever; a chat
that blocked the bot is marked inactive, as `updatechecker` does.

**Pressing.** On `lists:accept:<cc>:<prefix>` from an authorized user:

1. Acknowledge the callback at once.
2. Read `pending` again. No entry of `<cc>` whose fingerprint starts with `<prefix>`: reply "by:
   this list is no longer waiting for a decision" - accepted already, replaced by a newer file, or
   settled by an update.
3. One acceptance at a time: a press while one runs gets "An acceptance is already running".
4. In the background, run `vpn-director.sh --wait update --accept <cc>=<full fingerprint>` with
   `UpdateTimeout`, and tell the chat it started ("Accepting by's list; the update takes a few
   minutes").
5. When it ends, reply in that chat by its exit status, not by `pending`:
   - 0 or 1: "by: Loyalsoldier's list accepted (79% of the last one)" - with 1, the run's last line
     after it - and remove the button from the pressed message;
   - 3: "by: not accepted: <reason>" from the last line; the button stays, so a press after a
     failed download or a `stop` can try again, and a newer file brings a question of its own;
   - 2, any other status, or the time limit: "by: the update failed: <its last line>"; the button
     stays.

The callback data comes from the chat and is checked like any input: `<cc>` two lowercase letters,
the prefix 16 hex digits, and only a fingerprint found in `pending` goes to the shell, as an argv
element of its own.

**Dev mode.** No checker, as there is no `updatechecker`: the dev bot keeps no `chatstore`, and
giving it one would also send a dev watchd's events to real chats. The press handler is covered by
tests, with a fake runner.

### watchd

No change. Its 7-day rule still fires for a question nobody answers.

## Tests

- bats: a size refusal records `refused`, and every other outcome of the source removes it; a
  later URL of the same source without a file leaves the size refusal standing; `ipset_verdict_write`
  lists `pending` for the primary source's size refusals only, at most 16, sanitized;
  `update --accept` takes only the matching fingerprint of the named country and keeps the check for
  the others; exit 3 with `Not accepted: <cc>: <reason>` for another file, no file, and a stopped
  VPN Director (which stays stopped); exit 2 for a malformed or unrequired value, before any
  download; `update --force` is unchanged.
- Go: the `pending` parser (whole entries only, bounds, a bad entry skipped, watchd's `Parse`
  unaffected); the checker asks each chat once per key, after a restart too, and only active,
  authorized chats; a failed send is retried; the press - stale prefix, one at a time, exit 0, 1,
  3, 2, a timeout, and the button removed only on acceptance; callback data at most 64 bytes; the
  router's `lists:` prefix.
- Docs: `ipset-builder.md` (the `refused` facts, `pending`, `--accept`), `telegram-bot.md` (the
  question and the press), `watchd.md` (the field it ignores), README (en, ru): what to do with the
  question.

## Left to the builder

- Package, file and function names; the exact wording of the texts.
- The checker's interval (1 min proposed) and the size of `asked_lists` (20 proposed).
