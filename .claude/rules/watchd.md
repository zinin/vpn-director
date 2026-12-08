---
paths: "server/cmd/watchd/**/*, server/internal/monitor/**/*, server/internal/watchdapi/**/*, server/internal/endpoint/**/*, server/internal/subwatch/**/*, server/internal/watchcompat/**/*, server/internal/notifications/**/*, server/internal/vpnonlydrift/**/*, router/opt/etc/init.d/S98vpn-director-watchd, install.sh"
---

# Monitoring and automation (vpn-director-watchd)

`vpn-director-watchd` owns endpoint monitoring, the subscription watch (`subwatch`) and the
durable notification store. The watch probes the active Xray, refreshes subscriptions, walks
servers, fails over LAN clients and restores them. The bot manages the router and delivers
watchd events; neither its process, token nor Telegram connectivity is required for automation.

Monitor and watch are independent workers. `monitor.enabled=false` stops endpoint checks and
the prober, but watchd keeps the legacy SOCKS/TCP failover path. `Watch: active` means the worker
is available, not that it is armed or that monitoring is enabled. A missing watchd disables both
monitoring and automatic failover; starting the new bot alone never creates a replacement watch.

## Layout

```
server/cmd/watchd/main.go          # flags, logging, readers, DI; self-update runs first
server/cmd/watchd/runtime.go       # socket ownership, monitor/watch/queue start and drain
server/cmd/watchd/watch.go         # shared netpath readiness, generation, compatibility gate
server/cmd/watchd/health.go        # subscription-health and country-list event producers
server/cmd/watchd/countrylists.go  # the reader of the country lists' verdict (update's freshness.json)
server/cmd/watchd/vpnonly.go       # daily read-only VPN-only prefix drift runner (disabled in --dev)
server/internal/subwatch/         # fast/legacy failover, walk, preferred return, pending restore, periodic refresh, keeper
server/internal/watchcompat/      # read-only installed/running bot capability checks
server/internal/notifications/    # sole-writer durable events and per-chat progress
server/internal/countrylists/     # the country lists' verdict file: contract, the not-checked rule
server/internal/vpnonlydrift/     # read-only IPv4 drift checker (ARIN RDAP, RIPEstat, published lists) and WAN/SOCKS/tunnel fetcher
server/internal/endpoint/          # PerAddress, ServerForDial, DialKey, Key, Keys, WANControls
server/internal/monitor/
├── settings.go                    # the monitor section, resolved (SettingsFrom)
├── endpoints.go                   # Build: the endpoint set, the generator's refusals
├── probeconfig.go                 # the prober's Xray config, accounts
├── check.go                       # one check through SOCKS5 (probeGet), classify
├── process*.go                    # the prober process: Pdeathsig, the tail of its stderr
├── xray.go                        # Launcher, Session, XrayLauncher, EnsureProbeBinary, KillLeftovers
├── fake.go                        # FakeLauncher for --dev
├── entry.go                       # one endpoint's record: succeed, fail, reject
├── monitor.go                     # the engine: refresh, dispatch, apply, the WAN guard, crashes
├── store.go                       # the state file
├── wan.go, stamp.go               # WANUp; Stamp, which spares a rebuild when no file changed
server/internal/watchdapi/         # the socket contract: types, Health, Listen, ServeListener, Client
```

## Compatibility and lifecycle

Before any watch mutation, `watchcompat.Gate` checks the installed
`/opt/vpn-director/telegram-bot` **and every running bot executable** through `/proc/PID/exe`.
Only processes running as root count as running bot copies; same-named processes of other
users are neither executed nor considered. Any root process whose executable or argv0 is named
`telegram-bot` counts, wherever it runs - a path test is not reliable where `/opt` is a
symlink - and when its reply keeps the gate closed, the watchd log names its PID and executable
path once.
It recognizes an old executable that was replaced or deleted; checking only the new installed
path cannot attest the old running process. A verified executable is remembered by its identity
(device, inode, size, mtime): a process running it under a new PID - a restarted bot, or the
bot's own child between fork and exec - is not run again, and a changed identity is checked
anew. A process that executes another program or exits while the scan reads it runs no bot code
and is skipped. Unreadable or uncertain identities fail closed for automation; a refusal that
runs no executable - a scan that cannot vouch for a process, a bot that starts during the check -
is logged with its reason once while it keeps the gate closed. A refusal that comes while a tick
waits ends that tick, and the log says so once (`Watch stopped its tick`, with its kind).

A compatible bot answers `--watchd-capabilities` with
`{"protocol_version":1,"watch_owner":"watchd"}`. The bot handles this read-only flag before
platform/config/logging/Telegram initialization, even without a token; early `self-update`
remains the first startup contract. The gate runs the executable from `/` with a 2-second bound
and a 4096-byte output limit. Old, malformed or incompatible replies leave `Watch: incompatible`:
no apply, refresh publication, config mutation or automatic Xray restart, while monitoring and
IPC remain available. An absent bot with no running copy, or a compatible stopped/no-token bot,
allows watchd. Do not start the bot or add a token merely to open the gate.

Watchd acquires lifetime socket ownership before building its workers or touching the prober.
A second instance cannot replace the first socket or start another watch/prober. Shutdown
cancels and drains monitor/watch/API workers, stops only `vpn-director-probe`, flushes the queue
and releases the socket. It cancels read-only commands, downloads and validation, while an
automatic apply or Xray process restart already running finishes (bounded by its timeout), so
main Xray and current routes are not left half-changed. It preserves main Xray, ready/stopped
markers and current routes. `S98vpn-director-watchd stop` therefore waits up to 320 seconds
before SIGKILL: a watchd killed sooner leaves that command running on its own, holding the
VPN Director lock, while stop reports watchd stopped.
Stopping the bot stops delivery/management, not watchd automation. These daemon stops differ
from `vpn-director.sh stop` or bot `/stop`, which fence automation and tear down routing.

## Installation and mixed-version recovery

`install.sh` installs watchd as an optional download and starts it after the unified config
exists, independently of bot installation/token. Success names both monitoring and automatic
failover; it does not promise that the compatibility gate is open. Missing/non-executable binary
or init, failed download/move/chmod, or failed start names the failed path and a recovery action.
Optional failure still permits Web UI startup. Inspect `/tmp/vpn-director-watchd.log` for startup
errors; restore a missing binary/init by rerunning the installer, then start watchd through
`/opt/etc/init.d/S98vpn-director-watchd`. `check` checks the process, not readiness of automation.

The unified updater keeps its daemon table order: bot, watchd, Web UI (Web UI last). Successful
startup starts non-bot daemons first, writes the terminal update status, then starts bot last.
A first introduction starts new watchd after its copy succeeds; an existing daemon stopped by
the owner stays stopped. Old installed/running/deleted bot bytes may keep the new watch
`incompatible` until the compatible bot is installed and old processes have exited.

Recovery is a restart net, not a rollback of copied files. Partial copy/start/notify/late failure
restores originally running daemons without starting originally stopped ones. An attempted new
daemon is stopped and its owned first-copy binary cleaned up; a retry can introduce it again.
The installed tree may contain mixed versions after failure. Keep failed update logs and repair
that installation; do not disable the capability gate or weaken notification/ownership contracts.
See `telegram-bot.md` for the unchanged early self-update/handover protocol.

## Subscription watch and failover

The watch is armed by subscriptions plus effective Xray clients, by an existing failover, or by
pending recovery intent. A static subscription counts; an unreadable subscription list does not
silently disarm clients. With no subscriptions, existing failover/restore intent is followed,
but the watch starts no new subscription-driven failover. Paused clients are excluded.

Every 30 seconds the watch checks HTTPS 204 through the main Xray SOCKS port. After a miss, the
fast path checks every active endpoint and at most three (`FastCandidates`) other distinct
connections the monitor last saw alive, in `orderBest` order - the user's group and subscription
first, by latency - and none on an address the active server uses: a rotation or a
block takes the address, so the other names a provider lists on it die with the active one, and
their dead checks (22 s each) seldom end inside the deadline. The active endpoints are those of
the entry Xray runs (`exactFastServer`, `vpnconfig.RecordedIndex`): the entry of the record's
choice - its subscription, name and kind - at its address and port that carries its mark. A panel
can list twins of one name, address and port, and each is an endpoint of its own to the monitor. A
record without `group` knows no kind, and one without a mark takes the first such entry. With none
of the record's kind there, or none with its mark - new keys in place, which Xray does not run
until the actuality check follows them - the monitor has no evidence of what Xray runs, and the
fast path does not apply. Fresh checks share one 30-second deadline and the
monitor's worker pool. Switching requires fresh active-dead/candidate-alive evidence and a working
WAN; active-dead counts only when the monitor saw the active endpoints die after the main probe
last succeeded on that same server, so a monitor that cannot reach what main Xray dials (stale
stored IPs, plain HTTP blocked) never triggers the fast path; the legacy confirmation decides then.
Evidence from an old endpoint set, prober/session, activity epoch or completion is not proof.
The config-lock guard revalidates ownership, subscription identity, inbound ports and evidence.
Incomplete/invalid monitor evidence falls back to the legacy path, not an invented healthy route.
A switch names in the watchd log the server it picked and the one it left (`Fast failover
switched Xray to a live server`); each candidate that failed before it gets the line the walk and
the return write for such a failure.

The legacy path confirms death after 1 minute of proven TCP unreachability with a working WAN,
otherwise 3 minutes. It remains available with monitoring disabled/unavailable. UDP/QUIC-only
outbounds do not gain false TCP proof. The walk orders its candidates with `orderBest`, as the fast
path does (see "Keeping Xray on a working server"): with valid monitor evidence the endpoints the
monitor holds alive go first, the user's group and subscription first and each tier by latency,
and those Xray rejected in the current generation are skipped; the rest keep the walk's order,
`OwnFirst=3` and then one server of each subscription in turn, the user's group first;
`endpoint.PerAddress` and `DialKey` deduplicate connections rather than provider labels. A refresh
that fails keeps the previous list; deleted/relinked subscriptions cannot be republished by an
old download. Preferred return looks every 5 minutes: with valid monitor evidence it goes back once
the monitor has held the preferred server alive for 5 minutes (`ReturnAlive`); while the monitor is
on and OK but holds nothing valid for the servers yet, the look waits for the next tick; with
monitoring off or a monitor that is not OK, the TCP look decides. While that server is not back and
Xray runs another group than the user's, a server of the user's group alive as long is taken
instead. Returns of both kinds retry at 10–30 minutes, end their backoff once one has held for 30
minutes and stop after four failed returns. The count is the preferred server's: the death of a
server the watch switched to itself leaves it, and a selection or a watchd restart starts it over
(see "Keeping Xray on a working server"). Details of the
shared watch algorithms are in `telegram-bot.md` and the `subwatch` modules; the process owner is
watchd.

Only RFC1918 IPv4 clients/CIDRs that `vpnconfig.TDCarries` accepts can enter Tunnel Director
failover. Other Xray clients remain on Xray, not direct WAN. Staging retains Xray membership
until `failover_ready` proves the tunnel carries the clients. Restore waits for TPROXY readiness
and removes only tunnel memberships added by that failover, preserving manual assignments.
`xray.pending_restore` persists unfinished restore intent across watchd restart; startup
reconciles it against current selection, readiness and assignments before completing it.
A readiness/apply failure retains or restores the safe fallback instead of declaring recovery.

`/stop` and `/tmp/vpn-director/stopped` fence every mutation. Guards recheck after waits and under
the config lock; automatic apply/restart use `--unless-stopped`, with restart limited to
`restart xray-process`. Manual server selection increments `active_server.seq` even when the
same server is selected again, ending stale walks/returns. Subscription deletion/refresh and
client changes also invalidate stale writes. Recovery must preserve make-before-break ordering.

## Periodic subscription refresh

`(*Watch).StartRefresh` (`subwatch/refresh.go`) downloads every subscription with a link every
`monitor.subscription_refresh` (`5m` by default, `"0"` off, a value below `1m` the default with a
WARN), whatever `monitor.enabled` says: the failover walk and the keeper want current lists too. Its
first round starts a minute after watchd, each next one an interval after the previous one ended,
and a round that stands down looks again a minute later. A round stands down (`refreshStandsDown`)
while VPN Director is stopped, the compatibility gate is closed, or the watch handles an Xray
failure - an apply of its own pending, a `xray.failover` or a `xray.pending_restore`, and, while
the watch is armed, its probe failing (`failSince`): the wave refreshes then. In keeper mode no
wave runs, so a failing probe does not stand the refresh down: the keeper's next attempt works from
the lists as they are now.

It downloads outside the tick through the wave's fetcher (`SubscriptionFetcher.FetchList`: the WAN,
then the tunnel; every listed server, without addresses where the host did not resolve), each
subscription within `FetchTimeout`; a stop or a closed gate ends the downloads within `stopPoll`. It
publishes between ticks, holding `tickMu`, after checking the stand-down conditions again, one
config-lock update per subscription (`vpnconfig.PublishRefresh`). It applies and restarts nothing.

`vpnconfig.MergeRefresh` merges the download with the file as it is under the lock. A round whose
subscription another refresh - a manual one, an add of its link, the wave - wrote while it
downloaded, moving its `refreshed`, publishes nothing (`vpnconfig.ErrRefreshSuperseded`): that list
is newer, and the next round takes it up, the rule the error record already follows. A server's
identity (`vpnconfig.ServerIdentity`) is its stored outbound without the REALITY `serverName`,
`shortId` and `spiderX` that 3x-ui and Marzban pick at random for every download. The merge pairs
in two passes (`pairServers`). First each fresh server, in list order, pairs with the first stored
server of its identity not yet paired. Then a fresh server still without a pair pairs by its name
and its loose identity (`looseIdentity`: the identity without the WebSocket and HTTPUpgrade `host`
and `path`, and a `Host` in their `headers`, that some panels generate anew for every download to
mask the traffic) - but only when the name tells it apart: the stored list and the fresh one each
hold exactly one server of that name and loose identity, and the first pass left both. One front
often routes servers by the path alone - one UUID for every inbound, `/de` to one country and
`/nl` to another - and such twins must never trade outbounds: with `/de` and `/nl` under one name,
`/de` dropped and `/fr` added, `/nl` pairs by its identity and `/fr` comes in fresh rather than
dial `/de`. Any other fresh server stays unpaired and comes in as a fresh copy. A paired one
stays that stored record under the fresh name - so its endpoint key, and its monitor
status, survive; its addresses stay too when the fresh ones are the same set or did
not resolve this time. A merge equal to the file, with no error recorded, writes
nothing at all, `refreshed` included; anything else writes the list, `refreshed`,
a cleared error and `xray.servers` once. `active_server`, `preferred_server` and
`pending_restore.active` follow a renamed server in that write, `seq` unchanged: a rename is no
selection, and `sameRestoreActive` compares the records whole. Each follows the server it was
written from (`vpnconfig.RecordedIndex`: its name, address and port, its kind and its mark): a
panel can list twins of one name, address and port, and the rename of one is no rename of the
other. A download that fails, or a merge that comes out empty, records its error once
(`RecordSubscriptionError`) and keeps the list.
Nothing goes to Telegram. The log gives the counts at INFO when a round added, removed or
readdressed servers. A round that only renamed or reordered them, or only cleared an error, logs
them at DEBUG, and so does every record that followed a rename: a panel that puts the traffic left
into every name renames at every round, and watchd's log is cut at 200 KB. No line carries a link.

A successful probe remembers the active server's record (`probeOKActive`: its subscription,
name, address and port; `probeOKMark`: its kind and mark, so a twin of one name, address and port
that the user selects afterwards has not passed the probe because the other did). A periodic
publication that renames the active server moves it, and the walk's `lastPicked`, to the new name
with the record, so the fast path still knows the server. A manual refresh renames it from another
daemon: Xray dying within about 30 s of that, before the next successful probe, leaves that episode
to the legacy confirmation. A stored REALITY pick that the server's admin removes, or a ws or
httpupgrade `host` or `path` the operator really moves, leaves the stored copy dead until a manual
refresh or the wave, which take fresh copies.

## Keeping Xray on a working server

The watch keeps Xray on a working server whether or not anybody is on Xray. Armed, it works as
described above, with the check below once its probe fails twice in a row. Not armed, but with
`xray.active_server` naming a server of a subscription, its tick runs in keeper mode
(`subwatch/keeper.go`): it probes Xray through SOCKS every 30 s and confirms a death by the same
rules - the fast path's evidence, the unreachable streak, `DeadAfter` - but moves no client and runs
no wave. The fast path switches as it does with clients; a death it does not switch away from -
confirmed by the legacy rules, or with none of its candidates working - the keeper replaces
(`replaceDead`). The periodic refresh keeps the lists current, and keeps running while the probe
fails (`refreshStandsDown`); with `subscription_refresh` at `"0"` the keeper works from the lists as
they are. The keeper does nothing while VPN Director is stopped, the gate is closed, no server of a
subscription is selected, or the monitor reports `no_xray`.

In both modes, outside a failover, the failure episode a miss begins (`missed`) is the record's:
a record the watch did not write since the episode began - a selection in the Web UI, `/xray` or
the wizard - begins one of its own at its first miss, so the user's server gets the full
`DeadAfter` and the two misses in a row the check below waits for, not what is left of the server
it replaced. The watch's own writes in an episode - a follow, a replacement, the fast path's - leave
it counting (`ownSeq`, which every write of the record through `generate` sets).

In both modes, a tick whose probe failed for the second time in a row or later checks the selected
server against its list before the death rules (`followActive`, `classifyActive`), on every such
tick: a server the periodic refresh moves while Xray is already failing is followed too. While the
probe passes the check does nothing, whatever the list says: a working Xray is left alone. A panel
that picks a host's address or SNI at random for each download - Marzban draws them from a list, or
salts a `*` - would read as a move at every refresh, each one an Xray restart that cuts the clients'
connections, and a message; so would a refresh that does not follow renames
(`import_server_list.sh`), which reads a renamed server as gone. The deletion of the running
server's subscription leaves Xray on that server while it works. A server that really moved stops
answering at its old address, and its second failed probe in a row brings the check in. A single
miss - one probe timing out - is the common transient the legacy confirmation waits three minutes
out, and with such a panel, acting on it would restart a working Xray and send a false message; a
server that really moved pays about one probe interval for the wait. An apply of the watch's own
pending (`pendingApply`), a `xray.failover` or a `xray.pending_restore` owns the record while it
lasts, and the check stands down. `active_server` carries `identity` (`vpnconfig.IdentityMark`: the
first 16 hex digits of a SHA-256 of the loose identity, `looseIdentity` above) and `group`
(`Server.Group`: protocol and security, lowercased as Xray reads them, such as `vless+reality`).
Every Go writer fills them in through `vpnconfig.RecordActiveServer`; a rename moves only the name.
Only an entry of the record's choice counts - its subscription, name and kind
(`vpnconfig.SameChoice`): a panel can give one name to several inbounds, and an entry of another kind
is another server, even at the record's address and port. The record is current while an entry of its
choice at its address and port carries its mark - a panel can list twins of one name, address and
port, and the user may run any of them - or, for a record without a mark (`configure.sh`'s, an older
daemon's), while such an entry is listed. It changed in place when such entries are listed but none
carries the mark, and the first of them is followed; it moved when there is none and exactly one
entry of its choice is listed elsewhere; anything else - the subscription deleted, no entry of its
choice, several - means it left its list. A record without `group` knows no kind and goes by
subscription and name. A changed or moved
server is followed. In keeper mode one that left, or whose new entry does not answer either, is
replaced, and an INFO line says why (`Following the Xray server did not work; replacing it` for
the latter). With clients on Xray the check only follows and leaves such a server to the death rules:
they move the clients into a tunnel first, and the wave and the walk then pick the server (spec 4.4
leaves a death with clients to that failover), where a replacement would keep them on a dead Xray
for a restart per candidate. After a follow whose entry does not answer, the tick ends on the
follow's write; the next tick finds that record current, and its death rules act on it, the minutes
still counting from the first miss. A follow that records nothing - the generator refuses every copy
of the entry, as it refuses an outbound the router's Xray cannot run, the monitor rejected them all,
or the record is not saved - leaves `active_server` naming the server that moved, and the death
rules of the same tick act on it: every later tick would otherwise follow that server again, and
the clients would never fail over. The check reads the lists as a refresh left them: a server the
periodic refresh moved is followed at the next tick whose probe fails, the second failure in a row
or a later one.

A replacement tries the candidates in `orderBest` order (`subwatch/best.go`), the same order the
fast path and the walk use. Its reference is the user's choice (`refFor`): `preferred_server`, else
`active_server`, with the record's `group`, or its listed entry's for a record written without
one. With valid monitor evidence the endpoints the monitor holds alive go first, in tiers: the
group in the choice's subscription, the group in the other subscriptions, other groups in the
subscription, other groups elsewhere, each by latency; endpoints the monitor rejected are left
out. The rest follow, the group first, each part in the walk's order (`OwnFirst`, then one server
of each subscription in turn). The dead server goes last, after every other candidate, with every
copy that dials its connection (`endpoint.DialKey`): the server the tick's probe failed on, which
the message names, even when a fast-path fallback has left Xray on one of the fast path's own
candidates. That entry is the one the fast path reads (`exactFastServer`): the copies that go last
with it dial the connection Xray ran, not that of a twin on its address and port. Its stored entry
can differ from what Xray ran in ways the identity mark ignores - a REALITY pick or a ws/httpupgrade
Host or path a manual refresh took fresh, new IPs of its host - so with nothing else working it is
still worth one try, and when it works the message is
`Xray server <s> changed; Xray follows it`. An entry of another kind on its address and port - a
panel's fallback inbound - is another server and takes its turn among the candidates, as the
monitor ranks it: when it works, the message is the replacement's, with both kinds. The candidates
the fast path is done with stay out (`fastAttempt.Tried`): one it switched to whose restart or
probe failed, one its fresh checks found dead. So do the copies a failed follow has just tried.
Each candidate - each connection once - goes through the walk's guarded write (`switcher.to`),
`restart xray-process`, 3 s and the SOCKS probe.

A replacement first checks the WAN: `WANUp`, or without it a control address that accepts
(`reachControls`); a watch with neither goes on. While the WAN is down it waits
(`replacementWaits`): no switch, no backoff, no message, and one INFO line an episode, though the
death rules come back every tick past `DeadAfter`. Every candidate would fail its probe for the
WAN's sake, each after an Xray restart, and the run would end in a "No working Xray server found"
that blames the servers; the armed watch walks nothing when every download failed, for the same
reason. Once the WAN is back the replacement goes on. The fast path and the unreachable rule
confirm a death only with the WAN working. A follow does not wait: the server's new entry is right
whatever the WAN does. With clients on Xray the check replaces nothing and so waits for nothing: a
server that left its list goes to the death rules, which can move the clients into a tunnel.

Each keeper action - a follow and the replacement after it, a replacement of a server that left its
list or died - has one fence, the record it started from (`newSwitcher`): a Web UI, `/xray` or
wizard selection made at any point of it ends the action, with nothing more written and no
message, and so do a stop and a closed gate. A replacement after a fast-path attempt runs under the
fast path's ownership, as `failOutbound` does: it consumes the death proof first, as the wave's
publication does for the walk, and once that ownership is refused - a selection, a stop, the gate,
changed inbound ports or subscription links - the action ends just as quietly. A run in which no
candidate works leaves Xray on the last one it wrote, if any, sends
`No working Xray server found; Xray stays on <s>` once until Xray works again, and backs off
`KeeperRetry` (10 minutes, doubling to `KeeperRetryMax`, 30): until then there is no check, and in
keeper mode no switch after a death, the fast path's included. A working probe, in either mode,
ends that wait: the next failed run backs off 10 minutes again. The watch never switches between
alive servers for latency alone.

`RecordWalkedServer` keeps the user's choice in `preferred_server`, a vanished one included, so its
group stays the reference across a restart. The choice is its subscription, name and kind
(`vpnconfig.SameChoice`), wherever the watch matches it: a panel can give one name to several
inbounds, and a replacement that lands on a same-named entry of another kind has left the choice,
which `preferred_server` keeps. A record without `group` (`configure.sh`'s, an older daemon's)
knows no kind and goes by subscription and name. The return runs in both modes and looks every
`ReturnCheck`: with valid evidence it goes back once the monitor has held the preferred server
alive for `ReturnAlive` (5 minutes). A list publication that changes the monitor's endpoint set
leaves the monitor OK but without evidence for 20 to 30 seconds while a new prober checks the new
set; a look then waits for the next tick (`walkEvidence` reports `waiting`), since the TCP look
would skip `ReturnAlive`. Servers whose keys did not change come back into the evidence at their
next scheduled check, up to about a minute later: a look before that finds fresh evidence without
the preferred server and comes again `ReturnCheck` later. With monitoring off or a monitor that is
not OK the TCP look applies (`telegram-bot.md`). While the preferred server is not back and Xray
runs another group than the user's, a look with valid evidence takes the best server of the
user's group instead - the one `orderBest` puts first among those the monitor has held alive for
`ReturnAlive`, through its addresses alive that long: one server per attempt. It switches, rolls
back and backs off like any return, and `preferred_server` stays. A return of either kind that has
held for `ReturnHold` (30 minutes) ends the return backoff, and both kinds count toward
`ReturnFailsMax`.

The count of failed returns is the user's choice's. A death that starts within `ReturnHold` of a
return, on the record that return wrote, counts against it (`returnAfterDeath`); the death of any
other record - a replacement's, the fast path's, the walk's, a follow's - leaves the count, the
backoff and the wait as they are. The fast path, a replacement or the walk can put Xray back on
the user's choice itself, since they rank its group and subscription first: with failed returns
counted, such a switch counts as a return from the moment its probe passes (`landedOnChoice`), and
an INFO line says so; a death within `ReturnHold`, one before the next probe included, is one more
failed return, and a hold ends the count. A write of the watch's own without a probe - the walk's
way back to the preferred server when it finds nothing live - counts from the first look that
finds Xray working there. A selection starts the returns over at the first tick that reads it
(`noteSelection`: a record the watch did not write, told by `active_server.seq` against `ownSeq`
as `missed` tells it), and so does a watchd restart. Returns stopped at `ReturnFailsMax` stay
stopped until then, or until Xray has held on the choice for `ReturnHold`; the log says so once,
when they stop.

Each of these switches sends one message, past `notify`'s one-per-kind deduplication:
`Xray server <s> moved; Xray follows it`, `… changed; Xray follows it`,
`… left its subscription; Xray switched to <s>`, `… is not answering; Xray switched to <s>`,
`Xray back on a <group> server <s>`, `<s>` being `<subscription> / <server>`. When the two
servers of a replacement read alike - a same-named server of another kind - each carries its kind:
`Xray server Alpha / Oslo (vless+reality) left its subscription; Xray switched to Alpha / Oslo
(shadowsocks)`. The failover, the fast path and the return to the preferred server keep their
messages. No line names a link.

## Durable notifications

Watchd is the sole writer of `<data_dir>/watchd-notifications.json`, resolved from the selected
config (`0600`). Bot never opens/writes this file: it uses recipient, pending and ack IPC.
Events have a store epoch plus monotonic sequence ID, timestamp and text. Per-chat pending and
recent history each retain at most 20 events; TTL is 12 hours. Recipient synchronization uses
`chat_id` and `first_seen`: a new chat receives no event from before its first authorized use.
A known chat returning while recent history survives can recover still-eligible events; durable
closed progress prevents acked events from being re-added by recipient sync.

Writes stage a `0600` file, sync it, rename and sync the directory. Invalid storage is preserved
as `watchd-notifications.json.corrupt-*` before replacement. Write/sync/rename failure is visible
as `notifications.storage_error`; dirty RAM state retries saving every 10 seconds and at shutdown.
Monitoring and failover continue with the available queue. RAM events after failed persistence
can be lost on crash: a failed write or ack is not a durable-delivery guarantee. When the data
path cannot be read at startup, watchd keeps up to 20 new events in memory without IDs, answers
notification IPC with 503, retries the path every 10 seconds, and on success restores the file
there and queues the waiting events; a restart before that loses them. When the event-ID reserve
cannot be saved (writes failing after a restart), new watch messages wait in memory without IDs
(up to 20) and are queued in order, with their original times, once a save succeeds;
subscription-health transitions are derived again and published then; a restart before that
loses the waiting messages.

Ack is idempotent and succeeds only after durable progress is flushed; storage failures return
503. Delivery is at-least-once, not exactly-once Telegram: a send followed by an unconfirmed ack
can be delivered again after a bot crash. The live bot remembers receipt IDs to retry ack without
resending. Transport/no-path/429/5xx failures retain ordered messages for retry; permanent refusal
closes that delivery, and a blocked chat becomes inactive. See `telegram-bot.md` for the receiver.

Country lists: once a minute watchd reads `<data_dir>/ipsets/freshness.json`, the verdict
`vpn-director.sh update` writes once it has tried every required country (`internal/countrylists`;
the shell's rules are in `ipset-builder.md`). A missing file, one that is no regular file, and an
invalid one (another version, bad JSON, over 64 KiB, more than 16 reasons, a reason over 200
characters or holding a control character, `stale` disagreeing with `reasons`) are no evidence; an
invalid one is a WARN once per file. watchd ignores the file's `pending` - the refused files waiting
for the owner, which the bot asks about (`telegram-bot.md`) - so a malformed one never costs it the
verdict. A verdict whose `checked` is more than 7 days old is stale,
`country lists not checked since <date>: the daily update is not running` - but that rule is no
evidence either while `/tmp/vpn-director/stopped` exists or before the router has been up for 24
hours, or while the clock reads earlier than `checked` (a boot before NTP): a router that was off
or stopped for a week says nothing on its first day back, and its 03:00 update writes a new verdict. No evidence changes nothing. Fresh to stale, and stale as the
first state known, publish `Country lists are out of date: <reasons joined by "; ">`; stale to
fresh publishes `Country lists are up to date again`; the same state again publishes nothing, new
reasons included. The state is saved with its event in the store's `country_lists` field - not in
`health`, which `ObserveSubscriptions` prunes to the subscriptions - so a restart repeats no
message, and a store file without the field starts unknown.

Subscription health publishes transitions using the same endpoint folding as status. Unknown
or paused monitoring is not evidence that a subscription has no live servers. State and events
are saved together; persisted all-dead state does not publish the same event on every restart.
Queue health is independent of watch state: `active` with `storage_error` is a degraded queue,
not evidence that failover is stopped.

VPN-only prefix drift (`cmd/watchd/vpnonly.go`, `internal/vpnonlydrift/`,
`notifications/vpnonly_drift.go`): `runVPNOnlyDrift` runs in its own goroutine under `runRuntime`
after a 2-minute startup delay (`vpnOnlyDriftInitialDelay`) and then every 24 hours
(`vpnOnlyDriftInterval`), checking only enabled cataloged services (`vpnconfig.VPNOnlyEnabled`). It
is strictly read-only — it never acquires the `vpn-director` shell lock and never mutates
`vpn-director.json`, ipsets, firewall rules, or routes — and is disabled in `--dev`
(`vpnOnlyDriftForMode` returns `nil`) so development sessions make no external network calls.

For each enabled service, `vpnonlydrift.CheckService` reads every source the catalog's `drift`
object names, in this order, each one source of its own: each **ARIN RDAP** organization
(`drift.arin_orgs`; `https://rdap.arin.net/registry/entity/<org>`, e.g. `AP-2440`: IPv4 `networks[]`
via `cidr0_cidrs`, falling back to `startAddress`/`endAddress` CIDR conversion), each **RIPEstat** ASN
(`drift.ripestat_asns`; `https://stat.ripe.net/data/announced-prefixes/data.json?resource=<ASN>`,
e.g. `AS399358`: `data.prefixes[].prefix`; Telegram has five, Meta and Google two each), and each
**published list** (`drift.list_urls`, e.g. `https://www.cloudflare.com/ips-v4`: one CIDR per line,
`#` comments and blank lines skipped, IPv6 lines skipped; a line that is no CIDR, or a list without
one IPv4 CIDR, fails that source). Prefixes under `drift.ignore` (Google Public DNS, which the catalog
leaves out on purpose) count as covered. A service whose catalog names no source returns
`vpnonlydrift.ErrNoDriftSources`, which watchd logs at DEBUG and skips. `vpnonlydrift.Fetcher` tries **WAN first** (`ssrf.NewClient`), then local
**Xray SOCKS** (when listening), then the active **Tunnel Director** exit
(`vpnconfig.FailoverTDExit` via `netpath.DialPath`), refusing redirects and private/reserved hosts
or peers, with a 15-second per-attempt timeout (`SourceTimeout`), 45-second per-source budget, and
1 MiB body limit (`MaxBodyBytes`). Cloudflare's list (`https://www.cloudflare.com/ips-v4`) is served
from Cloudflare's own ranges, so with Cloudflare in `block` mode the router's direct attempt is
refused (Layer 1 `OUTPUT`, Layer 2), the fetch needs the Xray SOCKS port or a Tunnel Director exit,
and a router with neither fails Cloudflare's check every day (a WARN in the watchd log; its drift is
never checked). Returned IPv4 prefixes are normalized via `net/netip` (dropping
malformed entries, bogons/private ranges, and prefixes broader than `/12`), checked for supernet
containment against the service's static CIDRs (`s.Contains(p.Addr()) && s.Bits() <= p.Bits()`),
and uncovered prefixes are sorted, deduplicated, and capped at 16.

Partial-outage non-clear rule: if all sources fail (`CheckedSources == 0`), `CheckService` returns
an error and watchd logs `WARN`, keeping prior drift state unchanged. If only some sources succeed
(`CheckedSources < ConfiguredSources`) and report no uncovered prefixes (`len(Uncovered) == 0`),
watchd logs `WARN` and skips `ObserveVPNOnlyDrift` so a partial upstream outage cannot falsely clear
an existing drift alert (uncovered prefixes found by any surviving source still alert immediately).

`Store.ObserveVPNOnlyDrift` persists per-service uncovered CIDR fingerprints in `vpn_only_drift`
inside `<data_dir>/watchd-notifications.json` atomically with each event so restarts do not repeat
alerts. First drift or a changed uncovered set publishes
`VPN-only (<Name>): new IPv4 prefixes detected outside the built-in list: <cidrs>. Update VPN Director when a new release adds them.`;
returning to empty uncovered (after all configured sources succeed) clears the entry and publishes
`VPN-only (<Name>): prefix list is up to date again.`; an unchanged set or empty with no prior drift
publishes nothing.

## Endpoints

An endpoint is one address of one server as the walk dials it: `endpoint.PerAddress`, then
`endpoint.ServerForDial` (the IP in the outbound's address slot). Its key is the hex SHA-256 of
`endpoint.DialKey`; a record without an outbound hashes its flat VLESS fields. Names that share
an endpoint - one provider lists 62 names on 9 endpoints - share one key and one check. The Web
UI and the bot compute keys with `endpoint.Keys` and fold them with `watchdapi.Health`: alive
when any address is alive (the best latency), otherwise unknown when any is unchecked or unknown
to the daemon, otherwise dead, otherwise rejected. A key never carries a credential.

`monitor.Build` refuses what `Generate` refuses (`service.OutboundJSON`, which wraps
`serverOutbound`): such a server is `rejected` with the generator's reason and stays out of the
prober. The active server's endpoints come first at a rebuild.

## The prober

A second Xray process, run as `/opt/vpn-director/vpn-director-probe` - a hard link to the `xray`
on PATH (`EnsureProbeBinary`; a copy with xray's modification time where a hard link cannot
cross filesystems). Never under the name `xray` and never through a symbolic link: Entware's
`S24xray` goes through `rc.func`, whose `start` answers "already running" when `pidof xray` finds
any process, and BusyBox `pidof` also compares the resolved `/proc/PID/exe`. The prober's
command line contains no "xray" either, so the README's monit rule `matching "xray"` ignores it.

Its config (`/tmp/vpn-director/probe/config.json`, 0600): a `blackhole` first - Xray sends what
matches no rule to its first outbound, so nothing leaves the router directly - then one outbound
per endpoint, `m<i>`; one SOCKS inbound on 127.0.0.1 at a port free at start, with an account
`e<i>` per endpoint and a random password per start; a rule `user e<i> → m<i>`. Measured on Xray
26.3.27 on x86_64: 31 MB with one outbound, 34 MB with 600; router costs remain estimates.

It runs while the monitor is active, restarts when the endpoint set changes (checks cut short
count for nothing) and dies with the daemon (`Pdeathsig` from a locked OS thread; at startup
`KillLeftovers`). Xray stops at the first outbound it cannot build and names only its tag: that
endpoint is rejected and the prober starts again, at most 20 times in a row; an error without a
tag is bisected with `xray run -test`. The kept reason drops the last segment of Xray's error
chain, which quotes the offending value. A prober that exits during checks is a crash: each
endpoint then under check is checked alone, and one that crashes its own prober is rejected
("crashes Xray") until its outbound changes; 5 crashes in 10 minutes back off like a failed
start (1, 2, then 5 minutes).

## A check

`http://www.gstatic.com/generate_204` through the endpoint's account: 204 within 10 s is alive,
the latency the time to the response headers. Plain HTTP where the watch probes HTTPS: a TLS
handshake with gstatic is 6.8 KB of the watch's ~12 KB check. A failure is retried once after 2 s.
Reasons: `timeout`, `connection closed`, `HTTP <code>`.

## The schedule

Every endpoint has its own `NextAt`: alive `interval` later ±10 %; dead `2 × interval` later, the
pause doubling up to `dead_interval_max`; new at once; rejected never. `concurrency` workers take
due endpoints, urgent first (`Request`), then the longest due. `lag_seconds` reports how long the
next due check waits; over an interval it is logged once. The daemon rereads its settings, the
subscriptions and `xray.active_server` every minute; `Stamp` (name, inode, size, mtime of every
file) spares the rebuild when nothing was written.

Unchanged subscription files are reused by `vpnconfig.SubscriptionCache`, not parsed again.
`interval` is at least 10 s, `dead_interval_max` at least twice the interval, and `concurrency`
is 1 to 32; invalid values take their defaults with a WARN.

The WAN guard: at least 5 checks - or every checkable endpoint when there are fewer - completed
within 30 s, all failed, and no control answered within 30 s: the daemon dials
`endpoint.WANControls`. None accepting, the failures in the window are undone, the state is
`wan_down` and checks pause; controls are dialed every 15 s, and when one accepts every endpoint
is due.

States: `ok`, `stopped` (`/tmp/vpn-director/stopped`), `disabled` (`monitor.enabled`),
`no_xray`, `wan_down`, `prober_error`.
`stopped`, `disabled` and `no_xray` stop the prober; `ok` runs it. Statuses stay as they were
while checks are paused.

## The socket

`/tmp/vpn-director/watchd.sock`, `0600`, HTTP over unix IPC:

| Route | Contract |
|-------|----------|
| `GET /v1/monitor` | Independent monitor state and endpoints by key |
| `POST /v1/monitor/check` | `{"keys": [...]}` or `{}`; 202 with `queued`, 409 while stopped/disabled |
| `GET /v1/watch` | Watch state/action, `committed_failover`, `pending_restore`, notification pending/storage error |
| `POST /v1/notifications/recipients` | Replace authorized recipients with `chat_id`/`first_seen` |
| `GET /v1/notifications/pending?cursor=...` | Ordered per-chat events and `next_cursor` |
| `POST /v1/notifications/ack` | Idempotent durable progress for `chat_id`/`event_id` |

watchd refuses to start when the socket's directory (`/tmp/vpn-director`) is a symlink or is not
owned by root, and logs why. One of root's own that group or others can write to loses that write
permission instead, with a WARN in the log: the stop of an older release created it with its
caller's umask, 0777 under Asuswrt-Merlin's umask 0, and a refusal kept watchd - the first update
to this release among it - from starting until the router rebooted. Nothing planted there while it
was writable redirects a write: watchd opens its lock without following a symlink and writes only
through names it creates exclusively, then renames. The prober directory must be a root-owned
`0700` directory, and a looser one is refused, not tightened: the prober's config, with every
server's credentials, is staged there under a fixed name. `--dev` skips the socket directory
check (see Dev mode). `vpn-director.sh stop`, which creates that directory for its marker when it
is missing, makes it `0755` whatever the caller's umask. An apply holds it to watchd's policy as
well: `lib/guard.sh` and `lib/fwsnap.sh`, whose records and snapshot sit below it, make it `0755`
when it is missing, take group and other write off one of root's own, and write nothing there
while it is a symlink or another user's (`ensure_owned_dir`, `lib/common.sh`).

Each client request is bounded by 2 seconds. Notification POST bodies are capped at 1 MiB
(413 on oversize); responses are bounded by 16 MiB, pending pages by 100 messages, cursors by
256 characters. Invalid cursor/event ID is 400; storage failure is 503, not false success.
In-process fast failover uses `CheckEvidence`/`ValidateEvidence`, not a stale public snapshot.

Watch states: `starting`, `active`, `stopped`, `incompatible`, `error`, `not_running`. They do not
reuse monitor states. The Web UI exposes them through `GET /api/watch`, alongside
`GET /api/monitor`; bot `/status` prints separate Monitor/Watch, committed failover, pending
restore and queue-health fields. `/api/watch` is a read-only authenticated status route, not an
ack endpoint. An old daemon without watch IPC is `not_running` for automation even when its
monitor answers. Logs are `/tmp/vpn-director-watchd.log` (bot `/logs watchd`, Web UI log source
`watchd`); the init process check alone cannot tell whether automation is incompatible.

The state survives a restart: `/tmp/vpn-director/watchd-state.json`, saved at once when an
endpoint's status changes, other monitor state at most once a minute, and at shutdown; it is
read at startup, and the first refresh takes the entries of keys still in the set.

## Dev mode

`cd server && go run ./cmd/watchd --dev` uses `testdata/dev` paths (socket
`testdata/dev/watchd.sock`), `FakeLauncher` and a mock shell executor. The fake answer follows
from the first byte of each key: mostly alive, some dead, a few refused. Router bot attestation
is bypassed in dev, and so is the socket directory's owner/mode check (`watchdapi.ListenDev`): a
checkout follows its developer's umask, group writable under 0002. The watch and durable queue
still run and write dev config/data; the daily VPN-only prefix drift monitor is disabled in `--dev`
so no external drift-source calls (ARIN RDAP, RIPEstat, published lists) are made. The Web UI and bot in `--dev` read that socket.
Subscriptions go in `testdata/dev/data/subscriptions/`; `testdata/substore/` supplies synthetic
examples.

Use synthetic provider endpoints/credentials and RFC1918 examples for LAN failover clients.
Documentation-range addresses are suitable remote examples, not eligible Tunnel Director LAN
clients. Dev mode is not an OS/network sandbox and fake health is not evidence of working Xray,
Telegram, firmware hooks, routing or router resources. Native tests/dev observations do not
replace real-router acceptance or grant permission to change a router.
