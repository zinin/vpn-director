# VPN-only catalog expansion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Telegram, Meta, Google and Cloudflare to the VPN-only catalog. Raise the limits to 256.
Carve the router's dedicated plumbing (VPN client servers, interface tunnel peers, NTP servers) out
of every enabled service, warn about Xray servers inside one, and teach the drift check several
sources per service.

**Architecture:** The catalog stays a static JSON (`lib/vpnonly-services.json`) mirrored by a Go
literal. All shell layers already take their prefixes from `_vpnonly_resolve_config` and the status
and repair helpers. Those call sites switch to one function, `_vpnonly_service_cidrs`: the catalog
CIDRs minus the carved addresses listed in `/tmp/vpn-director/vpn_only.exempt`. A full apply writes
that file after the network wait, with DNS. The forced-routing mechanism itself does not change.

**Tech Stack:** bash (BusyBox/Entware: no jq regex, explicit `A-Z` ranges), Bats; Go 1.x (`net/netip`);
iproute2, iptables 1.4.15, ipset.

**Spec:** `docs/superpowers/specs/2026-12-08-vpn-only-catalog-expansion-design.md`

## Global Constraints

- Prefix lists exactly as spec Appendix A: Telegram 8, Meta 79, Google 66, Cloudflare 15, Anthropic 3
  unchanged. Total 171, no overlaps, no bogons.
- Catalog order: `anthropic`, `telegram`, `meta`, `google`, `cloudflare`. Catalog `"version": 2`.
- `VPN_ONLY_FORCED_MAX_PREFIXES=256`, `VPN_ONLY_DEFAULT_ROUTE_MAX=256`. `route_max` range stays 0..1024.
  Both count effective (carved) prefixes.
- `apply vpn-only`, `ensure-routes`, `status` stay zero-network: only a full apply resolves hostnames.
- Xray servers are never carved: a WARN, a state record and a status line instead.
- Shell conventions of CLAUDE.md: `[[ ]]`, `log -l`, platform facts behind `platform_*`, no jq regex
  builtins, BusyBox-safe `tr`.
- Commit messages follow the repo style (`feat(vpn-only): …`, `docs: …`), with a body that explains
  why.

## Review Focus

- An exempt file listing an address inside no enabled service changes nothing: prefixes, rule counts
  and state stay byte-identical (Task 4 test).
- The status and repair checks must use the same carved list the apply used, or `ensure-routes` sees
  drift every minute and reapplies forever (Task 4 test: `vpnonly_needs_repair` and
  `vpnonly_routes_needs_repair` return 1 right after an apply with an exempt file).
- A hostname that stops resolving at a full apply must keep its previous carve-out, not drop it
  (Task 5 test).
- A catalog `/32` entry equal to an exempt address disappears without leaving an empty service or an
  error loop (Task 4 test).
- The minute check must not churn when nothing changed after a full apply rewrites an unchanged exempt
  file (Task 5: unchanged content returns rc 1 and does not reapply).

---

### Task 1: Catalog v2 with the four services (JSON, Go literal, parity)

**Files:**
- Modify: `router/opt/vpn-director/lib/vpnonly-services.json`
- Modify: `server/internal/vpnconfig/vpnonly.go` (`VPNOnlyServiceSpec`, `knownVPNOnlyServices`,
  `cloneVPNOnlyServiceSpec`)
- Test: `server/internal/vpnconfig/vpnonly_test.go`, `server/internal/handler/vpnonly_test.go`,
  `router/test/unit/vpnonly.bats`

**Interfaces:**
- Produces: `type VPNOnlyDriftSources struct { RIPEStatASNs []string `json:"ripestat_asns,omitempty"`;
  ARINOrgs []string `json:"arin_orgs,omitempty"`; ListURLs []string `json:"list_urls,omitempty"`;
  Ignore []string `json:"ignore,omitempty"` }`, and `VPNOnlyServiceSpec.Drift VPNOnlyDriftSources
  `json:"drift"``. `ARINOrg` is removed. `ASN` stays (display).
- JSON omits empty lists, so the decoded nil slices DeepEqual the literal.

- [ ] **Step 1: Write the failing tests**
  - `TestKnownVPNOnlyServices_ParityWithRouterCatalog`: version 2.
  - `TestKnownVPNOnlyServices_Catalog` (new):
    - IDs in order `anthropic telegram meta google cloudflare`;
    - CIDR counts 3/8/79/66/15;
    - every `ASN` matches `^AS[0-9]+$`;
    - every `RIPEStatASNs` entry likewise;
    - every `ListURLs` entry starts with `https://`;
    - every `Ignore` entry parses and overlaps none of its service's CIDRs;
    - google `Ignore` == `8.8.4.0/24 8.8.8.0/24`;
    - anthropic `Drift` == `{RIPEStatASNs: [AS399358], ARINOrgs: [AP-2440]}`;
    - cloudflare `ListURLs` == `[https://www.cloudflare.com/ips-v4]`.
  - Clone test: mutating a returned spec's `Drift.Ignore[0]` does not change the catalog.
  - Fix `vpnonly_test.go:166` for the new field.
  - Bats `vpnonly catalog: every service id and CIDR is valid`: the real catalog's IDs in order; each
    CIDR passes `_vpnonly_valid_catalog_cidr`; total 171.
  - `server/internal/handler/vpnonly_test.go`
    `TestVPNOnlyHandler_OverviewFitsWithFiveServices`: the overview text of all five services, each in
    tunnel mode, stays under 4096 characters, and every button's `callback_data` stays ≤ 64 bytes,
    the per-service menus included.
- [ ] **Step 2: Run them and see them fail**
  - Go: `make -C server test` via the build-runner agent. Expect a version or count mismatch.
  - Bats: `bats router/test/unit/vpnonly.bats -f catalog`. Expect the count to be 3, not 171.
- [ ] **Step 3: Write the catalog and the Go literal.** The CIDRs come from Appendix A, the
  descriptions from spec §5.1.
- [ ] **Step 4: Run the tests and see them pass.** Run `make -C server test`, plus
  `bats router/test/unit/vpnonly.bats` in full, since the real catalog feeds many tests.
- [ ] **Step 5: Commit** `feat(vpn-only): add Telegram, Meta, Google and Cloudflare to the catalog`

### Task 2: Drift check, several sources per service

**Files:**
- Modify: `server/internal/vpnonlydrift/drift.go`, `server/cmd/watchd/vpnonly.go`
- Test: `server/internal/vpnonlydrift/drift_test.go`, `server/cmd/watchd/vpnonly_test.go`

**Interfaces:**
- Consumes: `VPNOnlyServiceSpec.Drift` (Task 1).
- Produces: `var ErrNoDriftSources = errors.New("vpnonlydrift: no drift sources configured")` and
  `func parseCIDRList(data []byte) ([]netip.Prefix, error)`.

- [ ] **Step 1: Write the failing tests**
  - `TestCheckService_EachRIPEStatASNQueried`: a spec with two ASNs gives two fetches,
    `ConfiguredSources == 2`, and the union of uncovered prefixes.
  - `TestCheckService_ListURLSource`: body `"# c\n\n198.51.100.0/24\n2001:db8::/32\n203.0.113.0/24\n"`
    with a catalog of `198.51.100.0/24` gives uncovered `[203.0.113.0/24]`.
  - `TestParseCIDRList_RejectsGarbage`: a line that is not a CIDR gives an error.
  - `TestCheckService_IgnoreCountsAsCovered`: announced `8.8.8.0/24` with `Ignore` `8.8.8.0/24` is
    not uncovered.
  - `TestCheckService_NoSourcesSentinel`: `errors.Is(err, ErrNoDriftSources)`.
  - watchd `TestCheckVPNOnlyDriftOnce_NoSourcesSkipsQuietly`: no notification observed, no WARN
    record.
- [ ] **Step 2: Run them and see them fail** (`make -C server test` via the build-runner agent).
- [ ] **Step 3: Implement.** `CheckService` iterates `Drift.ARINOrgs`, `Drift.RIPEStatASNs` and
  `Drift.ListURLs`, each under its own `sourceBudget`, with the existing error and partial
  accounting. A candidate is covered when `isCovered(norm, static)` or `isCovered(norm, ignore)`.
  watchd: `errors.Is(err, vpnonlydrift.ErrNoDriftSources)` gives `slog.Debug` and `continue`.
- [ ] **Step 4: Run the tests and see them pass.**
- [ ] **Step 5: Commit** `feat(watchd): check VPN-only drift across several sources per service`

### Task 3: Limits 256

**Files:**
- Modify: `router/opt/vpn-director/lib/vpnonly.sh:82-84`
- Modify: `router/opt/vpn-director/lib/tunnel.sh:1265` (fallback `:-128` becomes `:-256`)
- Test: the Bats tests that pin 128 or 64 (`grep -n "128\|129\|\b64\b\|65" router/test/unit/*.bats`)

- [ ] **Step 1: Update the pinned tests** to 256, with the overflow cases at 257. Add
  `vpnonly: the five catalog services forced fit the caps`: all five services forced, then
  `vpnonly_forced_cidrs | wc -l` is 171 and `_vpnonly_route_max` prints 256.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Change the constants** and the `_vpnonly_route_max` comment.
- [ ] **Step 4: Run `vpnonly.bats` and `tunnel.bats` and see them pass.**
- [ ] **Step 5: Commit** `feat(vpn-only): raise the forced-route cap and route_max default to 256`

### Task 4: Carve-out core: effective prefixes everywhere

**Files:**
- Modify: `router/opt/vpn-director/lib/vpnonly.sh`
- Test: `router/test/unit/vpnonly.bats`

**Interfaces:**
- Produces:
  - `VPN_ONLY_EXEMPT_FILE="${VPN_ONLY_EXEMPT_FILE:-/tmp/vpn-director/vpn_only.exempt}"`.
  - `_vpnonly_u32_to_ip <u32>`: prints a dotted quad.
  - `_vpnonly_cidr_carve <cidr> <ipv4>...`: prints the pieces sorted by address; the CIDR itself when
    no address is inside.
  - `_vpnonly_exempt_list`: prints `<ipv4> <reason>` lines of valid entries.
  - `_vpnonly_service_cidrs <svc>`: the effective CIDRs, rc 1 when none remain.
- The four `_vpnonly_catalog_cidrs` call sites in `vpnonly.sh` (resolve_config, route statuses, stale
  service, forced filter repair) switch to `_vpnonly_service_cidrs`.

- [ ] **Step 1: Write the failing tests**
  - `_vpnonly_cidr_carve: one address in a /15 gives 17 sorted pieces`, using `162.158.0.0/15` and
    `162.159.195.4`:
    - the output has 17 lines;
    - the first line is `162.158.0.0/16`;
    - no piece contains `162.159.195.4`;
    - the pieces' address counts sum to 2^17 − 1.
  - `…: four addresses in one /19` (`216.239.32.0/19`; `.35.0 .35.4 .35.8 .35.12`) gives 17 pieces.
  - `…: an address outside leaves the CIDR as is`.
  - `…: a /32 equal to the address leaves nothing`.
  - `_vpnonly_service_cidrs carves exempt addresses`, with an exempt file in `BATS_TEST_TMPDIR`.
  - `vpnonly_apply: tunnel mode with an exempt address keeps it out of every layer`:
    - the ipsets do not contain the /32;
    - `ip rule` has no `to` covering it;
    - no Layer 2 prohibit covers it;
    - `FORCED_CIDRS` in the state holds the pieces.
  - The same in block mode.
  - `vpnonly_needs_repair and vpnonly_routes_needs_repair stay quiet after an apply with an exempt
    file`: both return 1.
  - `an exempt address outside every enabled service changes nothing`: the state file is identical
    with and without it.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement.** Carving one address:

  ```bash
  # walk from <base>/<plen> to the /32, printing the sibling half at each step
  while (( plen < 32 )); do
      plen=$((plen + 1)); half=$(( 1 << (32 - plen) ))
      if (( x >= base + half )); then printf '%s/%d\n' "$(_vpnonly_u32_to_ip "$base")" "$plen"; base=$((base + half))
      else printf '%s/%d\n' "$(_vpnonly_u32_to_ip "$((base + half))")" "$plen"; fi
  done
  ```

  For several addresses, carve iteratively and sort the result by address (`sort -n` on
  `u32 cidr` pairs). Reuse `_vpnonly_cidr_parse` and `_vpnonly_cidr_covers`.
- [ ] **Step 4: Run the whole of `vpnonly.bats` and `tunnel.bats` and see them pass.**
- [ ] **Step 5: Commit** `feat(vpn-only): carve the router's plumbing out of every service`

### Task 5: Exempt sources and their refresh in a full apply

**Files:**
- Modify: `router/opt/vpn-director/lib/platform.sh` (contract: `platform_ntp_servers`)
- Modify: `router/opt/vpn-director/lib/platform/merlin.sh` (`platform_vpn_endpoints` gains
  `wgcN_ep_addr`, N = 1..5; `platform_ntp_servers` reads `ntp_server0`/`ntp_server1`)
- Modify: `router/opt/vpn-director/lib/platform/keenetic.sh` (`platform_ntp_servers` prints
  nothing: RCI's NTP schema is unverified)
- Modify: `router/opt/vpn-director/lib/iftunnel.sh` (`iftunnel_peer_endpoints`: per kept interface,
  `wg show <if> endpoints` or `awg show <if> endpoints`; prints `<ipv4> <if>`; silent without the
  tools)
- Modify: `router/opt/vpn-director/lib/vpnonly.sh` (`vpnonly_exempt_refresh`)
- Modify: `router/opt/vpn-director/vpn-director.sh` (`cmd_apply` full branch, after `_ipset_boot_wait`)
- Test: `router/test/unit/platform*.bats` (whichever holds `platform_vpn_endpoints`),
  `router/test/unit/iftunnel.bats`, `router/test/unit/vpnonly.bats`,
  `router/test/integration/vpn_director.bats`

**Interfaces:**
- Produces: `platform_ntp_servers` (hostnames or IPs, one per line); `iftunnel_peer_endpoints`;
  `vpnonly_exempt_refresh`, which returns 0 when the file changed, 1 when unchanged, 2 on write
  failure.
- Reasons: `vpn endpoint <addr>`, `ntp <host>`, `<if> peer`.

- [ ] **Step 1: Write the failing tests**
  - Merlin `platform_vpn_endpoints` lists `wgc1_ep_addr` next to `vpn_client2_addr`.
  - `platform_ntp_servers` on Merlin prints `time.google.com`; on Keenetic it prints nothing.
  - `iftunnel_peer_endpoints` with a stub `wg` prints `<ip> awg1`.
  - `vpnonly_exempt_refresh`, with `resolve_ip` stubbed:
    - it writes resolved lines with reasons and returns 0;
    - a second run returns 1;
    - a source that fails to resolve keeps its previous lines.
  - Integration `apply: a full apply carves the WARP endpoint and reapplies vpn-only when the exempt
    set changed`: the log shows the VPN-only apply twice, and the effective prefixes skip the endpoint.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement.** The atomic write mirrors `_vpnonly_state_write` (`ensure_owned_dir`,
  mktemp, chmod 644, mv, refusing symlinks). In `cmd_apply` (`""|all` only), after `_ipset_boot_wait`:
  when `vpnonly_exempt_refresh` returns 0 and `vpnonly_applied == 1`, run `_apply_vpnonly_soft` once
  more. `vpnonly_stop` removes the exempt file along with the state.
- [ ] **Step 4: Run the touched Bats files and see them pass.**
- [ ] **Step 5: Commit** `feat(vpn-only): find the router's VPN endpoints and time servers to carve out`

### Task 6: Xray servers inside a service, and status

**Files:**
- Modify: `router/opt/vpn-director/lib/vpnonly.sh` (`_vpnonly_state_write` gains a 13th parameter
  `xray_inside` and the key `XRAY_INSIDE`; `vpnonly_apply` computes it; `vpnonly_status`,
  `vpnonly_status_json`)
- Test: `router/test/unit/vpnonly.bats`

**Interfaces:**
- `XRAY_INSIDE` holds space-separated `<ip>=<svc>:<path>` entries, where `<path>` is a tunnel id or
  `refused`.
- JSON gains `"exempt":[{"address","reason","service"}]` and
  `"xray_inside":[{"address","service","path"}]`. Both are always present, possibly `[]`.

- [ ] **Step 1: Write the failing tests**
  - Apply with `XRAY_SERVERS="104.16.0.10 192.0.2.9"` and cloudflare forced through `ovpnc4`:
    - one WARN `Xray server 104.16.0.10 is inside cloudflare: the router reaches it through ovpnc4`;
    - the state has `XRAY_INSIDE=104.16.0.10=cloudflare:ovpnc4`.
  - Block mode gives `…: refused (block)`.
  - `status vpn-only` prints `Exempt: 162.159.195.4 (vpn endpoint 162.159.195.4) from cloudflare` and
    the Xray line.
  - The JSON parses with `jq` and has both arrays.
  - No WARN when no server is inside.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement.** A server is inside when `_vpnonly_cidr_covers` holds for an effective
  CIDR of an enabled service. Status reads only the state and the exempt file, staying
  config-independent.
- [ ] **Step 4: Run `vpnonly.bats` and see it pass.**
- [ ] **Step 5: Commit** `feat(vpn-only): warn about Xray servers inside a service`

### Task 7: Benchmark tool and documentation

**Files:**
- Create: `router/tools/bench-ip-rules.sh` (the spec's Appendix B script, parameterized by
  `BENCH_SRC`, `BENCH_IIF`, `BENCH_N`, `BENCH_M`, `BENCH_PREF`; not in `files.manifest`)
- Modify: `CLAUDE.md`, `.claude/rules/packet-flow.md`, `.claude/rules/watchd.md`,
  `.claude/rules/webui.md`, `.claude/rules/telegram-bot.md`, `.claude/rules/keenetic.md`,
  `.claude/rules/tunnel-director.md`
- Test: `sh -n router/tools/bench-ip-rules.sh`; `shellcheck -s sh` if installed.

- [ ] **Step 1: Add the tool. Check that `sh -n` passes.**
- [ ] **Step 2: Update the docs** for the five services, the caps, the carve-out and
  `vpn_only.exempt`, `XRAY_INSIDE`, the drift sources and the Keenetic measurement still to run.
- [ ] **Step 3: Commit** `docs: describe the expanded VPN-only catalog and the carve-out`

### Task 8: Whole-branch verification and review

- [ ] **Step 1: Full Bats suite:** `bats -r router/test` (direct). Expect 0 failures.
- [ ] **Step 2: Go:** `make -C server test`, `go vet ./...`, gofmt, via the build-runner agent.
- [ ] **Step 3: Web:** `npm test` in `web/` via the build-runner agent (no UI change expected).
- [ ] **Step 4: Run one fresh whole-branch review on the most capable model (opus).** Fix real
  findings, each with a failing test first, then run the full suite again.
- [ ] **Step 5: Commit the fixes.** Leave the branch local; push and PR wait for the owner.
