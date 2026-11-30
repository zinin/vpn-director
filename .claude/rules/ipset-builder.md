---
paths: "router/opt/vpn-director/**"
---

# IPSet Builder

Builds country and combo ipsets for Tunnel Director and Xray TPROXY.

Module location: `lib/ipset.sh`

## Usage via CLI

```bash
vpn-director.sh update              # Update ipsets + reapply all
vpn-director.sh apply               # Restore ipsets from cache + apply
```

## Data Sources

Sources are tried in priority order with automatic fallback (first accepted source wins):

| Priority | Logical ID | URL Pattern | Notes |
|----------|------------|-------------|-------|
| 1 | `loyalsoldier` | `raw.githubusercontent.com/Loyalsoldier/geoip/release/text/{cc}.txt` | MaxMind GeoLite2 (weekly, CC BY-SA 4.0), mixed IPv4 + IPv6 |
| 2 | `loyalsoldier` | `cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/{cc}.txt` | jsDelivr mirror of the same release (same logical source) |
| 3 | `ipverse` | `raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}-ipv4.txt` | RIR blocks with nested ranges (daily, CC0), `#` comments |
| 4 | `manual` | `/tmp/{cc}.zone` | Interactive TTY mode only |

`_ipset_parse_zone` strips comments, blank lines, and valid IPv6 CIDRs, validates every remaining line as a strict IPv4 CIDR (`/1`–`/32`, no leading zeros), and rejects non-CIDR text (including colon-containing HTML/JSON/error lines).

`_ipset_analyze_cidrs` merges overlapping/adjacent IPv4 CIDRs via POSIX `awk | LC_ALL=C sort | awk` to compute the exact unique IPv4 address count and canonical SHA-256 fingerprint. Automatic sources below 80% (`IPSET_MIN_ADDRESS_RATIO`) of the previous unique IPv4 address count (from `state.json`, or from the existing valid `<cc>.dump` on first update after upgrade) are rejected with a `WARN` and fall through to the next source; manual fallback warns but accepts.

**Download timeout**: 30 seconds per source (uses `download_file()` from common.sh).

## IPSet Types

### Country Sets
- Named by 2-letter ISO code (e.g., `<country_code>`)
- Type: `hash:net`
- Size: auto-calculated (load factor ~0.75)

## Dump/Restore & Freshness State

Cached dumps and history are stored atomically (`mktemp` + `chmod 644` + `mv -f`) in `$IPS_BDR_DIR/ipsets/`:
```
<country>.dump
state.json
```

- `state.json` (`version: 1`) records per country: `active_source`, `last_accepted_at`, `address_count`, and per-source `{fingerprint, last_changed_at, last_seen_at, address_count}` so switching `loyalsoldier → ipverse → loyalsoldier` preserves each source's `last_changed_at`. Only fresh downloads update `state.json`; cache restores leave it untouched.
- Health rules (shared with Go `server/internal/ipsethealth` and pinned by `testdata/ipset_health/`):
  - configured `<cc>.dump` missing or failing `_ipset_validate_dump`;
  - `state.json` present but unreadable/corrupt;
  - >7 days (`IPSET_MAX_DOWNLOAD_AGE=604800`) without an accepted download for any configured country (falling back to valid dump `mtime` during post-upgrade grace before the first `update`);
  - >14 days (`IPSET_MAX_UNCHANGED_AGE=1209600`) without a content change across all configured countries.
- `vpn-director.sh update` updates each country independently, restores a missing kernel set from cache on download failure, always runs `tproxy_apply`/`tunnel_apply`/`fwsnap_save`, logs health warnings, and exits `1` only on download failure (`0` on staleness warnings alone). `ipset_status` prints a compact `Configured sets:` line and `WARNING:` lines while always exiting `0`.

**Restore flow**:
1. Try restore from dump
2. If missing or forced (via `vpn-director.sh update`): download and rebuild
3. Atomic swap: `create tmp → swap → destroy tmp`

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
| `$IPS_BDR_DIR/ipsets/` | Persistent dump storage (from `data_dir`) |

## Boot Delay

Config options in `vpn-director.json` (`advanced.boot`):
- `wait_delay`: seconds to wait if uptime < threshold
- `min_time`: minimum uptime before running

## Key Functions

**Public API**:

| Function | Purpose |
|----------|---------|
| `ipset_status()` | Show loaded ipsets, sizes, cache info |
| `ipset_ensure(spec)` | Ensure ipsets exist (load from cache or download) |
| `ipset_update(spec)` | Force fresh download of ipsets |

**Internal functions** (for testing):

| Function | Purpose |
|----------|---------|
| `_ipset_exists(name)` | Check if ipset is loaded |
| `_ipset_count(name)` | Get number of entries in ipset |
| `_build_country_ipset(cc, dump_dir)` | Download, create, swap, dump |
| `_restore_from_cache(name, dump, force)` | Atomic restore from dump |
| `_download_zone_multi_source(cc, dest)` | Try all sources with fallback |
| `_try_download_zone(url, tmp, dest)` | Download and parse single source |
| `_try_manual_fallback(cc, dest)` | Interactive manual fallback |
| `_ipset_parse_zone(in, out)` | Filter comments/blanks/IPv6 and strictly validate IPv4 CIDRs |
| `_ipset_analyze_cidrs(file, [--allow-bare-ipv4])` | Merge IPv4 intervals; print `<unique_count> <sha256>` |
| `_ipset_validate_dump(file, set_name)` | Verify dump readability, `create` header and `add` lines |
| `_ipset_check_truncation(new, prev)` | 32-bit-safe 80% address ratio check via POSIX `awk` |
| `_ipset_prev_address_count(cc, dump_dir)` | Baseline unique IPv4 count from `state.json` or valid dump |
| `_ipset_state_update(dump_dir, cc, src, fp, count, [now])` | Atomic per-source update of `state.json` |
| `_ipset_configured_countries()` | Sorted unique valid country codes from tunnels + Xray config |
| `_ipset_health_check(dump_dir, now, cc...)` | Evaluate dump integrity and 7d/14d freshness rules |
| `parse_exclude_sets_from_json()` | Extract exclude codes from tunnels JSON |
| `_derive_set_name(name)` | Handle long names (>31 chars → SHA-256 prefix) |
| `_calc_ipset_size(count)` | Calculate hashsize from entry count |
| `_normalize_spec(spec)` | Validate and normalize ipset spec |
| `_is_valid_country_code(cc)` | Check 2-letter ISO code validity |

## Build Steps

1. **Country ipsets**: Parse exclude arrays from JSON → download → create
