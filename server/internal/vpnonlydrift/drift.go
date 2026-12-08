// Package vpnonlydrift performs read-only prefix drift detection for cataloged
// VPN-only services against ARIN RDAP and RIPEstat. It never mutates router
// config, ipsets, firewall rules, or routes.
package vpnonlydrift

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zinin/vpn-director/server/internal/netpath"
	"github.com/zinin/vpn-director/server/internal/ssrf"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

const (
	// MaxBodyBytes caps each upstream drift response body at 1 MiB.
	MaxBodyBytes = 1 << 20
	// SourceTimeout bounds each upstream HTTP request attempt (WAN, SOCKS, or Tunnel).
	SourceTimeout = 15 * time.Second

	minPrefixBits           = 12
	maxUncovered            = 16
	defaultTunnelTablesPath = "/tmp/tunnel_director/tun_dir_tables"
)

// sourceBudget bounds one source (up to 3 transport paths x 15s each) inside
// CheckService so a stalled source cannot hang the check or starve the next source.
var sourceBudget = 3 * SourceTimeout

var bogonPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// FetchFunc retrieves the raw JSON body of an HTTPS drift source URL.
type FetchFunc func(ctx context.Context, url string) ([]byte, error)

// Result summarizes one service's drift check. ConfiguredSources is the number
// of upstream sources configured for the service; CheckedSources == 0 means all
// configured sources failed (and CheckService returns a non-nil error).
type Result struct {
	ConfiguredSources int
	CheckedSources    int
	Uncovered         []string
}

// Fetcher is the production read-only HTTPS fetcher for drift sources: it tries
// an SSRF-safe direct WAN client first, then falls back to local Xray SOCKS and
// the active Tunnel Director exit when direct WAN is blocked.
type Fetcher struct {
	LoadVPN        func() (*vpnconfig.VPNDirectorConfig, error)
	LoadPlatform   func(ctx context.Context) (vpnconfig.PlatformInfo, error)
	TablesPath     string
	AttemptTimeout time.Duration
}

// Fetch downloads rawURL over WAN first, falling back to Xray SOCKS and then
// Tunnel Director if needed. Each transport attempt gets its own attempt timeout
// derived from ctx so a stalled WAN attempt cannot starve the fallbacks.
func (f Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	attemptTimeout := f.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = SourceTimeout
	}
	loadCfg := sync.OnceValues(func() (*vpnconfig.VPNDirectorConfig, error) {
		if f.LoadVPN == nil {
			return nil, nil
		}
		return f.LoadVPN()
	})
	wan := func(context.Context) *http.Client {
		return ssrf.NewClient(attemptTimeout)
	}
	socks := func(attemptCtx context.Context) *http.Client {
		cfg, err := loadCfg()
		if err != nil || cfg == nil {
			return nil
		}
		port := netpath.SOCKSPort(cfg)
		if port <= 0 || !socksListening(attemptCtx, port) {
			return nil
		}
		p := netpath.Path{Kind: netpath.KindSOCKS, SOCKSPort: port}
		return newFallbackHTTPClient(attemptTimeout, func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			if err := refusePrivateHost(addr); err != nil {
				return nil, err
			}
			return netpath.DialPath(dialCtx, p, "tcp", addr)
		})
	}
	tunnel := func(attemptCtx context.Context) *http.Client {
		cfg, err := loadCfg()
		if err != nil || cfg == nil || f.LoadPlatform == nil || !hasTunnelExit(cfg) {
			return nil
		}
		plat, platErr := f.LoadPlatform(attemptCtx)
		if platErr != nil {
			plat = vpnconfig.PlatformInfo{}
		}
		id := vpnconfig.FailoverTDExit(cfg, plat)
		if id == "" {
			return nil
		}
		tablesPath := f.TablesPath
		if tablesPath == "" {
			tablesPath = defaultTunnelTablesPath
		}
		p := netpath.TunnelPath(cfg, plat, id, tablesPath)
		return newFallbackHTTPClient(attemptTimeout, func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			if err := refusePrivateHost(addr); err != nil {
				return nil, err
			}
			return refusePrivatePeer(netpath.DialPath(dialCtx, p, "tcp4", addr))
		})
	}
	return fetchWithClients(ctx, rawURL, attemptTimeout, wan, socks, tunnel)
}

func fetchWithClients(ctx context.Context, rawURL string, attemptTimeout time.Duration, builders ...func(context.Context) *http.Client) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("invalid drift source URL: %q", rawURL)
	}
	if attemptTimeout <= 0 {
		attemptTimeout = SourceTimeout
	}
	var errs []error
	for i, build := range builders {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if build == nil {
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		client := build(attemptCtx)
		if client == nil {
			cancel()
			continue
		}
		body, err := getBody(attemptCtx, client, rawURL)
		cancel()
		if err == nil {
			return body, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if i+1 < len(builders) {
			slog.Debug("VPN-only drift fetch attempt failed, trying fallback path", "url", rawURL, "error", err)
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("no http client available")
	}
	return nil, errors.Join(errs...)
}

func getBody(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if client == nil {
		return nil, errors.New("no http client")
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "vpn-director-watchd")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBodyBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", MaxBodyBytes)
	}
	return body, nil
}

func hasTunnelExit(cfg *vpnconfig.VPNDirectorConfig) bool {
	for id, tun := range cfg.TunnelDirector.Tunnels {
		if id != "main" && len(tun.Clients) > 0 {
			return true
		}
	}
	return false
}

func socksListening(ctx context.Context, port int) bool {
	d := &net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func newFallbackHTTPClient(timeout time.Duration, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	if timeout <= 0 {
		timeout = SourceTimeout
	}
	tlsTimeout := timeout
	if tlsTimeout > 10*time.Second {
		tlsTimeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		// Refuse all redirects (matching ssrf.NewClient and subfetch) so neither
		// SOCKS nor tunnel clients can be bounced to private IPs, localhost, or
		// non-HTTPS schemes.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:         dial,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: tlsTimeout,
			ForceAttemptHTTP2:   false,
		},
	}
}

func refusePrivateHost(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("ssrf: parse dial address %q: %w", addr, err)
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return fmt.Errorf("%w: %s", ssrf.ErrBlockedAddress, host)
	}
	if ip := net.ParseIP(h); ip != nil {
		if ssrf.IsPrivateOrReserved(ip) {
			return fmt.Errorf("%w: %s", ssrf.ErrBlockedAddress, ip)
		}
		return nil
	}
	if parsed, err := netip.ParseAddr(h); err == nil {
		if parsed.Zone() != "" || ssrf.IsPrivateOrReserved(net.IP(parsed.AsSlice())) {
			return fmt.Errorf("%w: %s", ssrf.ErrBlockedAddress, host)
		}
	}
	return nil
}

func refusePrivatePeer(conn net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	remote := conn.RemoteAddr()
	tcp, ok := remote.(*net.TCPAddr)
	if !ok || tcp == nil || tcp.IP == nil || ssrf.IsPrivateOrReserved(tcp.IP) {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %s", ssrf.ErrBlockedAddress, remote)
	}
	return conn, nil
}

// CheckService queries ARIN RDAP (arinOrg) and RIPEstat (spec.ASN) via
// fetch and returns any valid public IPv4 prefixes not covered by spec.CIDRs.
// Returns an error when CheckedSources == 0 so callers preserve prior drift state.
func CheckService(ctx context.Context, spec vpnconfig.VPNOnlyServiceSpec, fetch FetchFunc) (Result, error) {
	if fetch == nil {
		return Result{}, errors.New("vpnonlydrift: fetch function is nil")
	}
	staticPrefixes := make([]netip.Prefix, 0, len(spec.CIDRs))
	for _, raw := range spec.CIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Addr().Is4() {
			staticPrefixes = append(staticPrefixes, p.Masked())
		}
	}

	var arinOrg, asn string
	if len(spec.Drift.ARINOrgs) > 0 {
		arinOrg = spec.Drift.ARINOrgs[0]
	}
	if len(spec.Drift.RIPEStatASNs) > 0 {
		asn = spec.Drift.RIPEStatASNs[0]
	}

	configuredSources := 0
	checkedSources := 0
	uncoveredSet := make(map[netip.Prefix]struct{})
	var errs []error

	collect := func(prefixes []netip.Prefix) {
		for _, p := range prefixes {
			norm, ok := normalizeCandidate(p)
			if !ok {
				continue
			}
			if !isCovered(norm, staticPrefixes) {
				uncoveredSet[norm] = struct{}{}
			}
		}
	}

	if arinOrg != "" {
		configuredSources++
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		srcCtx, cancel := context.WithTimeout(ctx, sourceBudget)
		body, err := fetch(srcCtx, arinEntityURL(arinOrg))
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			errs = append(errs, fmt.Errorf("arin (%s): %w", arinOrg, err))
		} else {
			prefixes, parseErr := parseARINEntity(body)
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("arin (%s): %w", arinOrg, parseErr))
			} else {
				checkedSources++
				collect(prefixes)
			}
		}
	}

	if asn != "" {
		configuredSources++
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		srcCtx, cancel := context.WithTimeout(ctx, sourceBudget)
		body, err := fetch(srcCtx, ripeStatPrefixesURL(asn))
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			errs = append(errs, fmt.Errorf("ripestat (%s): %w", asn, err))
		} else {
			prefixes, parseErr := parseRIPEStatPrefixes(body)
			if parseErr != nil {
				errs = append(errs, fmt.Errorf("ripestat (%s): %w", asn, parseErr))
			} else {
				checkedSources++
				collect(prefixes)
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if checkedSources == 0 {
		if len(errs) == 0 {
			return Result{}, errors.New("vpnonlydrift: no drift sources configured")
		}
		return Result{ConfiguredSources: configuredSources, CheckedSources: 0}, errors.Join(errs...)
	}
	if len(errs) > 0 {
		slog.Debug("VPN-only drift source failed; continuing with remaining source", "service", spec.ID, "checked_sources", checkedSources, "error", errors.Join(errs...))
	}

	var uncovered []string
	if len(uncoveredSet) > 0 {
		uncovered = make([]string, 0, len(uncoveredSet))
		for p := range uncoveredSet {
			uncovered = append(uncovered, p.String())
		}
		sort.Strings(uncovered)
		if len(uncovered) > maxUncovered {
			uncovered = uncovered[:maxUncovered]
		}
	}
	return Result{ConfiguredSources: configuredSources, CheckedSources: checkedSources, Uncovered: uncovered}, nil
}

func arinEntityURL(org string) string {
	return "https://rdap.arin.net/registry/entity/" + url.PathEscape(org)
}

func ripeStatPrefixesURL(asn string) string {
	return "https://stat.ripe.net/data/announced-prefixes/data.json?resource=" + url.QueryEscape(asn)
}

type arinEntityResponse struct {
	ErrorCode int           `json:"errorCode"`
	Networks  []arinNetwork `json:"networks"`
}

type arinNetwork struct {
	IPVersion    string      `json:"ipVersion"`
	StartAddress string      `json:"startAddress"`
	EndAddress   string      `json:"endAddress"`
	CIDR0        []arinCIDR0 `json:"cidr0_cidrs"`
}

type arinCIDR0 struct {
	V4Prefix string `json:"v4prefix"`
	Length   *int   `json:"length"`
}

func parseARINEntity(data []byte) ([]netip.Prefix, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected JSON object")
	}
	var doc arinEntityResponse
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, err
	}
	if doc.ErrorCode != 0 {
		return nil, fmt.Errorf("RDAP error %d", doc.ErrorCode)
	}
	if doc.Networks == nil {
		return nil, errors.New("missing networks field")
	}
	var out []netip.Prefix
	for _, n := range doc.Networks {
		if !strings.EqualFold(strings.TrimSpace(n.IPVersion), "v4") {
			continue
		}
		var parsed []netip.Prefix
		for _, c := range n.CIDR0 {
			if c.V4Prefix == "" || c.Length == nil {
				continue
			}
			if *c.Length < 0 || *c.Length > 32 {
				continue
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(c.V4Prefix))
			if err != nil || !addr.Is4() {
				continue
			}
			p := netip.PrefixFrom(addr, *c.Length)
			if p.IsValid() {
				parsed = append(parsed, p)
			}
		}
		if len(parsed) > 0 {
			out = append(out, parsed...)
			continue
		}
		out = append(out, ipv4RangeToCIDRs(n.StartAddress, n.EndAddress)...)
	}
	return out, nil
}

func ipv4RangeToCIDRs(startStr, endStr string) []netip.Prefix {
	startAddr, err1 := netip.ParseAddr(strings.TrimSpace(startStr))
	endAddr, err2 := netip.ParseAddr(strings.TrimSpace(endStr))
	if err1 != nil || err2 != nil || !startAddr.Is4() || !endAddr.Is4() {
		return nil
	}
	sb := startAddr.As4()
	eb := endAddr.As4()
	cur := uint64(binary.BigEndian.Uint32(sb[:]))
	end := uint64(binary.BigEndian.Uint32(eb[:]))
	if cur > end {
		return nil
	}
	var out []netip.Prefix
	for cur <= end {
		maxBits := 32
		if cur != 0 {
			maxBits = bits.TrailingZeros32(uint32(cur))
		}
		remaining := end - cur + 1
		remBits := bits.Len64(remaining) - 1
		if remBits < maxBits {
			maxBits = remBits
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(cur))
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32-maxBits))
		cur += uint64(1) << uint(maxBits)
	}
	return out
}

type ripeStatResponse struct {
	Status string `json:"status"`
	Data   *struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	} `json:"data"`
}

func parseRIPEStatPrefixes(data []byte) ([]netip.Prefix, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected JSON object")
	}
	var doc ripeStatResponse
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, err
	}
	if doc.Status != "" && !strings.EqualFold(doc.Status, "ok") {
		return nil, fmt.Errorf("status %q", doc.Status)
	}
	if doc.Data == nil {
		return nil, errors.New("missing data field")
	}
	if doc.Data.Prefixes == nil {
		return nil, errors.New("missing prefixes field")
	}
	out := make([]netip.Prefix, 0, len(doc.Data.Prefixes))
	for _, entry := range doc.Data.Prefixes {
		p, err := netip.ParsePrefix(strings.TrimSpace(entry.Prefix))
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func normalizeCandidate(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	p = p.Masked()
	if p.Bits() < minPrefixBits {
		return netip.Prefix{}, false
	}
	for _, bogon := range bogonPrefixes {
		if bogon.Overlaps(p) {
			return netip.Prefix{}, false
		}
	}
	return p, true
}

func isCovered(p netip.Prefix, static []netip.Prefix) bool {
	for _, s := range static {
		if s.Contains(p.Addr()) && s.Bits() <= p.Bits() {
			return true
		}
	}
	return false
}
