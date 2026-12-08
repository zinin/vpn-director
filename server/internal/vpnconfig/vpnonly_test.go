package vpnconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// catalogBogons are the private, shared, loopback, link-local, multicast and reserved ranges no
// catalog prefix may touch (the drift checker drops the same ranges from what upstream announces).
var catalogBogons = []netip.Prefix{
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

func validateCatalogPrefixes(services []VPNOnlyServiceSpec) error {
	type seenPrefix struct {
		serviceID string
		raw       string
		prefix    netip.Prefix
	}
	var seen []seenPrefix
	for _, svc := range services {
		if len(svc.CIDRs) == 0 {
			return fmt.Errorf("service %q has empty CIDRs", svc.ID)
		}
		for _, rawCIDR := range svc.CIDRs {
			pfx, err := netip.ParsePrefix(rawCIDR)
			if err != nil {
				return fmt.Errorf("service %q invalid CIDR %q: %w", svc.ID, rawCIDR, err)
			}
			if !pfx.Addr().Is4() {
				return fmt.Errorf("service %q CIDR %q is not IPv4", svc.ID, rawCIDR)
			}
			if pfx.Bits() < 1 {
				return fmt.Errorf("service %q CIDR %q has prefix bits %d, want >= 1", svc.ID, rawCIDR, pfx.Bits())
			}
			if pfx != pfx.Masked() || pfx.String() != rawCIDR {
				return fmt.Errorf("service %q CIDR %q is not canonical (masked=%s)", svc.ID, rawCIDR, pfx.Masked())
			}
			for _, b := range catalogBogons {
				if b.Overlaps(pfx) {
					return fmt.Errorf("service %q CIDR %q overlaps bogon %s", svc.ID, rawCIDR, b)
				}
			}
			for _, prev := range seen {
				if prev.prefix.Overlaps(pfx) {
					return fmt.Errorf("overlapping catalog prefixes: %s (%s) overlaps %s (%s)",
						prev.raw, prev.serviceID, rawCIDR, svc.ID)
				}
			}
			seen = append(seen, seenPrefix{serviceID: svc.ID, raw: rawCIDR, prefix: pfx})
		}
	}
	return nil
}

func TestKnownVPNOnlyServices_ParityWithRouterCatalog(t *testing.T) {
	catalogPath := filepath.Join("..", "..", "..", "router", "opt", "vpn-director", "lib", "vpnonly-services.json")
	raw, err := os.ReadFile(catalogPath)
	if err != nil {
		t.Fatalf("read router catalog %s: %v", catalogPath, err)
	}

	var catalog struct {
		Version  int                  `json:"version"`
		Services []VPNOnlyServiceSpec `json:"services"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&catalog); err != nil {
		t.Fatalf("unmarshal router catalog: %v", err)
	}
	if catalog.Version != 2 {
		t.Fatalf("catalog version = %d, want 2", catalog.Version)
	}

	got := KnownVPNOnlyServices()
	if !reflect.DeepEqual(got, catalog.Services) {
		t.Fatalf("KnownVPNOnlyServices() = %#v, want router catalog %#v", got, catalog.Services)
	}
	if len(got) == 0 {
		t.Fatal("KnownVPNOnlyServices() returned empty catalog")
	}
	if err := validateCatalogPrefixes(got); err != nil {
		t.Fatal(err)
	}
}

func TestKnownVPNOnlyServices_Catalog(t *testing.T) {
	services := KnownVPNOnlyServices()
	wantIDs := []string{"anthropic", "telegram", "meta", "google", "cloudflare"}
	wantCounts := map[string]int{"anthropic": 3, "telegram": 8, "meta": 79, "google": 66, "cloudflare": 15}
	var gotIDs []string
	asnRe := regexp.MustCompile(`^AS[0-9]+$`)
	total := 0
	for _, svc := range services {
		gotIDs = append(gotIDs, svc.ID)
		if got := len(svc.CIDRs); got != wantCounts[svc.ID] {
			t.Errorf("%s: %d CIDRs, want %d", svc.ID, got, wantCounts[svc.ID])
		}
		total += len(svc.CIDRs)
		if !asnRe.MatchString(svc.ASN) {
			t.Errorf("%s: ASN %q does not match AS<digits>", svc.ID, svc.ASN)
		}
		for _, asn := range svc.Drift.RIPEStatASNs {
			if !asnRe.MatchString(asn) {
				t.Errorf("%s: drift ASN %q does not match AS<digits>", svc.ID, asn)
			}
		}
		for _, u := range svc.Drift.ListURLs {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: drift list URL %q is not https", svc.ID, u)
			}
		}
		for _, raw := range svc.Drift.Ignore {
			ign, err := netip.ParsePrefix(raw)
			if err != nil {
				t.Errorf("%s: drift ignore %q: %v", svc.ID, raw, err)
				continue
			}
			for _, c := range svc.CIDRs {
				if p := netip.MustParsePrefix(c); p.Overlaps(ign) {
					t.Errorf("%s: drift ignore %s overlaps catalog CIDR %s", svc.ID, raw, c)
				}
			}
		}
	}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("catalog IDs = %v, want %v", gotIDs, wantIDs)
	}
	if total != 171 {
		t.Errorf("catalog holds %d CIDRs, want 171", total)
	}

	byID := func(id string) VPNOnlyServiceSpec {
		spec, ok := FindVPNOnlyService(id)
		if !ok {
			t.Fatalf("FindVPNOnlyService(%q) = false", id)
		}
		return spec
	}
	if got := byID("google").Drift.Ignore; !reflect.DeepEqual(got, []string{"8.8.4.0/24", "8.8.8.0/24"}) {
		t.Errorf("google drift ignore = %v", got)
	}
	if got := byID("anthropic").Drift; !reflect.DeepEqual(got, VPNOnlyDriftSources{RIPEStatASNs: []string{"AS399358"}, ARINOrgs: []string{"AP-2440"}}) {
		t.Errorf("anthropic drift = %+v", got)
	}
	if got := byID("cloudflare").Drift.ListURLs; !reflect.DeepEqual(got, []string{"https://www.cloudflare.com/ips-v4"}) {
		t.Errorf("cloudflare drift list URLs = %v", got)
	}
	for _, c := range byID("google").CIDRs {
		p := netip.MustParsePrefix(c)
		for _, dns := range []string{"8.8.8.8", "8.8.4.4"} {
			if p.Contains(netip.MustParseAddr(dns)) {
				t.Errorf("google CIDR %s covers Google Public DNS %s", c, dns)
			}
		}
	}
}

func TestValidateCatalogPrefixes(t *testing.T) {
	t.Run("accepts disjoint canonical IPv4 prefixes", func(t *testing.T) {
		svcs := []VPNOnlyServiceSpec{
			{ID: "svc_a", CIDRs: []string{"198.51.100.0/24", "203.0.113.0/25"}},
			{ID: "svc_b", CIDRs: []string{"203.0.113.128/25", "192.0.2.0/24"}},
		}
		if err := validateCatalogPrefixes(svcs); err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})

	t.Run("rejects overlapping cross-service prefixes", func(t *testing.T) {
		svcs := []VPNOnlyServiceSpec{
			{ID: "svc_a", CIDRs: []string{"203.0.0.0/8"}},
			{ID: "svc_b", CIDRs: []string{"203.0.113.0/24"}},
		}
		err := validateCatalogPrefixes(svcs)
		if err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("expected overlap error, got %v", err)
		}
	})

	t.Run("rejects overlapping same-service prefixes", func(t *testing.T) {
		svcs := []VPNOnlyServiceSpec{
			{ID: "svc_a", CIDRs: []string{"198.51.100.0/24", "198.51.100.128/25"}},
		}
		err := validateCatalogPrefixes(svcs)
		if err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("expected overlap error, got %v", err)
		}
	})

	t.Run("rejects bogon prefixes", func(t *testing.T) {
		for _, bad := range []string{"10.0.0.0/24", "192.168.1.0/24", "100.64.0.0/16", "127.0.0.0/8", "224.0.0.0/8"} {
			svcs := []VPNOnlyServiceSpec{{ID: "svc_bogon", CIDRs: []string{bad}}}
			err := validateCatalogPrefixes(svcs)
			if err == nil || !strings.Contains(err.Error(), "bogon") {
				t.Errorf("validateCatalogPrefixes(%q) = %v, want a bogon error", bad, err)
			}
		}
	})

	t.Run("rejects /0 and non-canonical prefixes", func(t *testing.T) {
		for _, bad := range []string{"0.0.0.0/0", "10.1.2.3/24", "2001:db8::/32"} {
			svcs := []VPNOnlyServiceSpec{{ID: "svc_bad", CIDRs: []string{bad}}}
			if err := validateCatalogPrefixes(svcs); err == nil {
				t.Errorf("validateCatalogPrefixes(%q) = nil, want error", bad)
			}
		}
	})
}

func TestKnownVPNOnlyServices_DefensiveCopy(t *testing.T) {
	first := KnownVPNOnlyServices()
	if len(first) == 0 || len(first[0].CIDRs) == 0 {
		t.Fatal("expected at least one service with CIDRs")
	}
	origID := first[0].ID
	origCIDR := first[0].CIDRs[0]

	first[0].ID = "mutated"
	first[0].CIDRs[0] = "0.0.0.0/0"

	second := KnownVPNOnlyServices()
	if second[0].ID != origID {
		t.Errorf("catalog ID mutated: got %q, want %q", second[0].ID, origID)
	}
	if second[0].CIDRs[0] != origCIDR {
		t.Errorf("catalog CIDRs mutated: got %q, want %q", second[0].CIDRs[0], origCIDR)
	}

	google, ok := FindVPNOnlyService("google")
	if !ok || len(google.Drift.Ignore) == 0 || len(google.Drift.RIPEStatASNs) == 0 {
		t.Fatalf("FindVPNOnlyService(google) = %+v, %v; want drift sources", google, ok)
	}
	origIgnore, origASN := google.Drift.Ignore[0], google.Drift.RIPEStatASNs[0]
	google.Drift.Ignore[0] = "0.0.0.0/0"
	google.Drift.RIPEStatASNs[0] = "AS0"
	googleAgain, _ := FindVPNOnlyService("google")
	if googleAgain.Drift.Ignore[0] != origIgnore || googleAgain.Drift.RIPEStatASNs[0] != origASN {
		t.Errorf("FindVPNOnlyService leaked mutable drift sources: got %+v", googleAgain.Drift)
	}

	found, ok := FindVPNOnlyService(origID)
	if !ok {
		t.Fatalf("FindVPNOnlyService(%q) = false", origID)
	}
	found.CIDRs[0] = "127.0.0.0/8"

	foundAgain, ok := FindVPNOnlyService(origID)
	if !ok || foundAgain.CIDRs[0] != origCIDR {
		t.Errorf("FindVPNOnlyService leaked mutable CIDRs: got %+v", foundAgain)
	}
}

func TestFindAndIsKnownVPNOnlyService(t *testing.T) {
	if !IsKnownVPNOnlyService("anthropic") {
		t.Error("expected anthropic to be known")
	}
	if !IsKnownVPNOnlyService("Anthropic") {
		t.Error("expected Anthropic (case-insensitive) to be known")
	}
	spec, ok := FindVPNOnlyService("Anthropic")
	if !ok || spec.ID != "anthropic" || spec.ASN != "AS399358" ||
		!reflect.DeepEqual(spec.Drift, VPNOnlyDriftSources{RIPEStatASNs: []string{"AS399358"}, ARINOrgs: []string{"AP-2440"}}) {
		t.Errorf("FindVPNOnlyService(Anthropic) = %+v, %v", spec, ok)
	}

	for _, bad := range []string{"", "unknown", " anthropic ", "anthropic\n"} {
		if IsKnownVPNOnlyService(bad) {
			t.Errorf("IsKnownVPNOnlyService(%q) = true, want false", bad)
		}
		if _, ok := FindVPNOnlyService(bad); ok {
			t.Errorf("FindVPNOnlyService(%q) = true, want false", bad)
		}
	}
}

func TestVPNDirectorConfig_OmitEmptyWhenNeverConfigured(t *testing.T) {
	cfg := VPNDirectorConfig{
		DataDir:        "/opt/vpn-director/data",
		TunnelDirector: TunnelDirectorConfig{Tunnels: map[string]TunnelConfig{}},
		Xray:           XrayConfig{Clients: []string{}, Servers: []string{}, ExcludeIPs: []string{}, ExcludeSets: []string{}},
	}
	if cfg.VPNOnly != nil {
		t.Fatalf("fresh VPNOnly = %+v, want nil", cfg.VPNOnly)
	}

	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(out), `"vpn_only"`) {
		t.Errorf("fresh config must omit vpn_only key, got %s", out)
	}
}

func TestSetVPNOnlyService(t *testing.T) {
	cfg := &VPNDirectorConfig{
		DataDir:        "/opt/vpn-director/data",
		TunnelDirector: TunnelDirectorConfig{Tunnels: map[string]TunnelConfig{}},
		Xray:           XrayConfig{Clients: []string{}, Servers: []string{}, ExcludeIPs: []string{}, ExcludeSets: []string{}},
	}

	if VPNOnlyEnabled(nil, "anthropic") {
		t.Error("VPNOnlyEnabled(nil, ...) = true, want false")
	}
	if VPNOnlyEnabled(cfg, "anthropic") {
		t.Error("expected anthropic disabled initially")
	}

	// Enable anthropic.
	if err := SetVPNOnlyService(cfg, "anthropic", true); err != nil {
		t.Fatalf("enable anthropic: %v", err)
	}
	if !VPNOnlyEnabled(cfg, "anthropic") {
		t.Error("expected anthropic enabled after SetVPNOnlyService(true)")
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal after enable: %v", err)
	}
	if !strings.Contains(string(out), `"vpn_only":{"services":["anthropic"]}`) || strings.Contains(string(out), `"routes"`) {
		t.Errorf("marshalled JSON = %s, want \"vpn_only\":{\"services\":[\"anthropic\"]} (omitting routes for legacy enable on nil VPNOnly)", out)
	}

	// Enable twice -> idempotent, no duplicate.
	if err := SetVPNOnlyService(cfg, "Anthropic", true); err != nil {
		t.Fatalf("enable anthropic twice: %v", err)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, []string{"anthropic"}) {
		t.Errorf("Services after second enable = %#v, want [\"anthropic\"]", cfg.VPNOnly.Services)
	}

	// Disable anthropic -> cfg.VPNOnly must remain non-nil with non-nil empty slice so JSON writes {"services":[]}.
	if err := SetVPNOnlyService(cfg, "anthropic", false); err != nil {
		t.Fatalf("disable anthropic: %v", err)
	}
	if VPNOnlyEnabled(cfg, "anthropic") {
		t.Error("expected anthropic disabled after SetVPNOnlyService(false)")
	}
	if cfg.VPNOnly == nil {
		t.Fatal("cfg.VPNOnly became nil on disable; must stay non-nil for explicit-disable-only contract")
	}
	if cfg.VPNOnly.Services == nil || len(cfg.VPNOnly.Services) != 0 {
		t.Fatalf("cfg.VPNOnly.Services = %#v, want non-nil empty slice", cfg.VPNOnly.Services)
	}
	out, err = json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal after disable: %v", err)
	}
	if !strings.Contains(string(out), `"vpn_only":{"services":[],"routes":{}}`) {
		t.Errorf("marshalled JSON after disable = %s, want explicit \"vpn_only\":{\"services\":[],\"routes\":{}}", out)
	}

	// Round-trip save/load keeps explicit {"services":[]}.
	path := filepath.Join(t.TempDir(), "vpn-director.json")
	if err := SaveVPNDirectorConfig(path, cfg); err != nil {
		t.Fatalf("SaveVPNDirectorConfig: %v", err)
	}
	loaded, err := LoadVPNDirectorConfig(path)
	if err != nil {
		t.Fatalf("LoadVPNDirectorConfig: %v", err)
	}
	if loaded.VPNOnly == nil || loaded.VPNOnly.Services == nil || len(loaded.VPNOnly.Services) != 0 {
		t.Fatalf("loaded.VPNOnly = %#v, want non-nil with empty Services slice", loaded.VPNOnly)
	}

	// Unknown service returns error and does not mutate cfg.
	if err := SetVPNOnlyService(cfg, "unknown-svc", true); err == nil {
		t.Error("expected error for unknown service")
	} else if !errors.Is(err, ErrUnknownVPNOnlyService) {
		t.Errorf("err = %v, want ErrUnknownVPNOnlyService", err)
	}
	if len(cfg.VPNOnly.Services) != 0 {
		t.Errorf("unknown service mutated cfg.VPNOnly.Services = %v", cfg.VPNOnly.Services)
	}

	// Nil config returns error.
	if err := SetVPNOnlyService(nil, "anthropic", true); err == nil {
		t.Error("expected error for nil config")
	}
}

func TestSetVPNOnlyService_DisableOnFreshConfigWritesExplicitEmptyArray(t *testing.T) {
	cfg := &VPNDirectorConfig{}
	if err := SetVPNOnlyService(cfg, "anthropic", false); err != nil {
		t.Fatalf("disable on fresh config: %v", err)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), `"vpn_only":{"services":[],"routes":{}}`) {
		t.Errorf("marshalled JSON = %s, want explicit \"vpn_only\":{\"services\":[],\"routes\":{}}", out)
	}
}

func TestVPNOnlyConfig_MarshalJSON_RoutesOmitVsEmptyVsPopulated(t *testing.T) {
	// Unmigrated v0.27.0 config (Routes == nil) must omit "routes" across saves.
	legacyCfg := &VPNDirectorConfig{
		DataDir:        "/opt/vpn-director/data",
		TunnelDirector: TunnelDirectorConfig{Tunnels: map[string]TunnelConfig{}},
		Xray:           XrayConfig{Clients: []string{}, Servers: []string{}, ExcludeIPs: []string{}, ExcludeSets: []string{}},
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"anthropic"},
		},
	}
	out, err := json.Marshal(legacyCfg)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if strings.Contains(string(out), `"routes"`) {
		t.Errorf("legacy config with nil Routes must omit routes key, got %s", out)
	}
	if !strings.Contains(string(out), `"vpn_only":{"services":["anthropic"]}`) {
		t.Errorf("legacy config JSON = %s, want \"vpn_only\":{\"services\":[\"anthropic\"]}", out)
	}

	// Explicit empty map (Routes: map[string]string{}) must write "routes":{}.
	emptyRoutesCfg := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"anthropic"},
			Routes:   map[string]string{},
		},
	}
	out, err = json.Marshal(emptyRoutesCfg)
	if err != nil {
		t.Fatalf("marshal empty routes: %v", err)
	}
	if !strings.Contains(string(out), `"vpn_only":{"services":["anthropic"],"routes":{}}`) {
		t.Errorf("empty Routes JSON = %s, want \"routes\":{}", out)
	}

	// Populated Routes writes exact keys and values.
	populatedCfg := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"anthropic"},
			Routes:   map[string]string{"anthropic": "ovpnc1"},
		},
	}
	out, err = json.Marshal(populatedCfg)
	if err != nil {
		t.Fatalf("marshal populated routes: %v", err)
	}
	if !strings.Contains(string(out), `"vpn_only":{"services":["anthropic"],"routes":{"anthropic":"ovpnc1"}}`) {
		t.Errorf("populated Routes JSON = %s", out)
	}

	// SaveVPNDirectorConfig + LoadVPNDirectorConfig preserves nil vs empty map distinction.
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "legacy.json")
	if err := SaveVPNDirectorConfig(legacyPath, legacyCfg); err != nil {
		t.Fatalf("SaveVPNDirectorConfig(legacy): %v", err)
	}
	raw, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatalf("ReadFile(legacy): %v", err)
	}
	if strings.Contains(string(raw), `"routes"`) {
		t.Errorf("saved legacy config must not introduce routes key, got:\n%s", raw)
	}
	legacyLoaded, err := LoadVPNDirectorConfig(legacyPath)
	if err != nil {
		t.Fatalf("LoadVPNDirectorConfig(legacy): %v", err)
	}
	if legacyLoaded.VPNOnly == nil || legacyLoaded.VPNOnly.Routes != nil {
		t.Fatalf("legacyLoaded.VPNOnly = %#v, want nil Routes", legacyLoaded.VPNOnly)
	}

	emptyPath := filepath.Join(dir, "empty-routes.json")
	if err := SaveVPNDirectorConfig(emptyPath, emptyRoutesCfg); err != nil {
		t.Fatalf("SaveVPNDirectorConfig(emptyRoutes): %v", err)
	}
	emptyLoaded, err := LoadVPNDirectorConfig(emptyPath)
	if err != nil {
		t.Fatalf("LoadVPNDirectorConfig(emptyRoutes): %v", err)
	}
	if emptyLoaded.VPNOnly == nil || emptyLoaded.VPNOnly.Routes == nil || len(emptyLoaded.VPNOnly.Routes) != 0 {
		t.Fatalf("emptyLoaded.VPNOnly = %#v, want non-nil empty Routes map", emptyLoaded.VPNOnly)
	}
}

func TestVPNOnlyEnabled_RoutesOnlyConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *VPNDirectorConfig
	}{
		{
			name: "nil services with route",
			cfg: &VPNDirectorConfig{
				VPNOnly: &VPNOnlyConfig{Routes: map[string]string{"anthropic": "ovpnc1"}},
			},
		},
		{
			name: "empty services with route",
			cfg: &VPNDirectorConfig{
				VPNOnly: &VPNOnlyConfig{Services: []string{}, Routes: map[string]string{"Anthropic": "ovpnc1"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !VPNOnlyEnabled(tc.cfg, "anthropic") {
				t.Errorf("VPNOnlyEnabled() = false, want true for routes-only config")
			}
		})
	}
}

func TestValidateVPNOnlyTunnel(t *testing.T) {
	for _, valid := range []string{"ovpnc1", "wgc1", "wg0.5", "my-awg_1", "OpenVPN0"} {
		if err := ValidateVPNOnlyTunnel(valid); err != nil {
			t.Errorf("ValidateVPNOnlyTunnel(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{
		"", "xray", "XRAY", "Xray", "main", "MAIN", "Main",
		".", "..", "wg:0", "ovpn/1", "a=b",
		" ", "ovpnc 1", "ovpnc1\t", "ovpnc1\n", "ovpnc1\r", "ovpnc1\x00", "ovpnc1\x1f", "ovpnc1\x7f",
	} {
		err := ValidateVPNOnlyTunnel(invalid)
		if err == nil {
			t.Errorf("ValidateVPNOnlyTunnel(%q) = nil, want error", invalid)
		} else if !errors.Is(err, ErrInvalidVPNOnlyTunnel) {
			t.Errorf("ValidateVPNOnlyTunnel(%q) err = %v, want ErrInvalidVPNOnlyTunnel", invalid, err)
		}
	}
}

func TestVPNOnlyPolicy(t *testing.T) {
	if mode, tun := VPNOnlyPolicy(nil, "anthropic"); mode != VPNOnlyModeOff || tun != "" {
		t.Errorf("nil cfg: got (%q, %q), want (off, \"\")", mode, tun)
	}
	if mode, tun := VPNOnlyPolicy(&VPNDirectorConfig{}, "anthropic"); mode != VPNOnlyModeOff || tun != "" {
		t.Errorf("nil VPNOnly: got (%q, %q), want (off, \"\")", mode, tun)
	}
	if mode, tun := VPNOnlyPolicy(&VPNDirectorConfig{VPNOnly: &VPNOnlyConfig{Services: []string{"anthropic"}}}, "unknown"); mode != VPNOnlyModeOff || tun != "" {
		t.Errorf("unknown service: got (%q, %q), want (off, \"\")", mode, tun)
	}

	// Block mode.
	cfgBlock := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{Services: []string{"Anthropic"}, Routes: map[string]string{}},
	}
	if mode, tun := VPNOnlyPolicy(cfgBlock, "anthropic"); mode != VPNOnlyModeBlock || tun != "" {
		t.Errorf("block: got (%q, %q), want (block, \"\")", mode, tun)
	}

	// Tunnel mode, including empty-value route (fail-closed) and routes-only without Services.
	cfgTunnel := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{Services: []string{"anthropic"}, Routes: map[string]string{"anthropic": "ovpnc1"}},
	}
	if mode, tun := VPNOnlyPolicy(cfgTunnel, "Anthropic"); mode != VPNOnlyModeTunnel || tun != "ovpnc1" {
		t.Errorf("tunnel: got (%q, %q), want (tunnel, ovpnc1)", mode, tun)
	}
	cfgEmptyRoute := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{Services: []string{}, Routes: map[string]string{"anthropic": ""}},
	}
	if mode, tun := VPNOnlyPolicy(cfgEmptyRoute, "anthropic"); mode != VPNOnlyModeTunnel || tun != "" {
		t.Errorf("empty route: got (%q, %q), want (tunnel, \"\")", mode, tun)
	}

	// Deterministic tie-breaking on case-variant duplicates across repeated calls.
	cfgExactWins := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Routes: map[string]string{"Anthropic": "wgc1", "anthropic": "ovpnc1", "ANTHROPIC": "awg1"},
		},
	}
	for i := 0; i < 20; i++ {
		if mode, tun := VPNOnlyPolicy(cfgExactWins, "anthropic"); mode != VPNOnlyModeTunnel || tun != "ovpnc1" {
			t.Fatalf("iter %d: exact lowercase tie-break got (%q, %q), want (tunnel, ovpnc1)", i, mode, tun)
		}
	}

	cfgLexWins := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Routes: map[string]string{"Anthropic": "ovpnc1", "ANTHROPIC": "wgc1"},
		},
	}
	for i := 0; i < 20; i++ {
		if mode, tun := VPNOnlyPolicy(cfgLexWins, "anthropic"); mode != VPNOnlyModeTunnel || tun != "wgc1" {
			t.Fatalf("iter %d: lexicographic tie-break got (%q, %q), want (tunnel, wgc1)", i, mode, tun)
		}
	}
}

func TestSetVPNOnlyPolicy_TransitionsAndValidation(t *testing.T) {
	cfg := &VPNDirectorConfig{}

	// off -> block
	if err := SetVPNOnlyPolicy(cfg, "Anthropic", VPNOnlyModeBlock, ""); err != nil {
		t.Fatalf("off -> block: %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeBlock || tun != "" {
		t.Fatalf("after block: got (%q, %q)", mode, tun)
	}
	if cfg.VPNOnly == nil || cfg.VPNOnly.Routes == nil || len(cfg.VPNOnly.Routes) != 0 {
		t.Fatalf("after block: Routes = %#v, want non-nil empty map", cfg.VPNOnly)
	}
	if out, _ := json.Marshal(cfg); !strings.Contains(string(out), `"vpn_only":{"services":["anthropic"],"routes":{}}`) {
		t.Fatalf("after block JSON = %s", out)
	}

	// block -> tunnel (ovpnc1)
	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeTunnel, "ovpnc1"); err != nil {
		t.Fatalf("block -> tunnel: %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeTunnel || tun != "ovpnc1" {
		t.Fatalf("after tunnel: got (%q, %q)", mode, tun)
	}

	// tunnel -> tunnel2 (wgc1)
	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeTunnel, "wgc1"); err != nil {
		t.Fatalf("tunnel -> tunnel2: %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeTunnel || tun != "wgc1" {
		t.Fatalf("after tunnel2: got (%q, %q)", mode, tun)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, []string{"anthropic"}) {
		t.Fatalf("Services = %#v, want [\"anthropic\"]", cfg.VPNOnly.Services)
	}

	// Dotted/hyphenated/mixed-case tunnel names accepted.
	for _, validTun := range []string{"wg0.5", "my-awg_1", "OpenVPN0"} {
		if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeTunnel, validTun); err != nil {
			t.Fatalf("valid tunnel %q rejected: %v", validTun, err)
		}
		if _, tun := VPNOnlyPolicy(cfg, "anthropic"); tun != validTun {
			t.Fatalf("stored tunnel = %q, want %q", tun, validTun)
		}
	}

	// Invalid transitions must fail without mutating cfg.
	if err := SetVPNOnlyPolicy(nil, "anthropic", VPNOnlyModeBlock, ""); err == nil {
		t.Error("expected error for nil cfg")
	}
	if err := SetVPNOnlyPolicy(cfg, "unknown", VPNOnlyModeBlock, ""); !errors.Is(err, ErrUnknownVPNOnlyService) {
		t.Errorf("unknown service err = %v, want ErrUnknownVPNOnlyService", err)
	}
	for _, badMode := range []string{"", "on", "BLOCK", "auto"} {
		if err := SetVPNOnlyPolicy(cfg, "anthropic", badMode, ""); !errors.Is(err, ErrInvalidVPNOnlyMode) {
			t.Errorf("bad mode %q err = %v, want ErrInvalidVPNOnlyMode", badMode, err)
		}
	}
	for _, badTun := range []string{"", "xray", "XRAY", "main", "MAIN", ".", "..", "wg:0", "ovpn/1", "a=b", "wg 1", "wg1\n", "wg1\x7f"} {
		if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeTunnel, badTun); !errors.Is(err, ErrInvalidVPNOnlyTunnel) {
			t.Errorf("bad tunnel %q err = %v, want ErrInvalidVPNOnlyTunnel", badTun, err)
		}
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeTunnel || tun != "OpenVPN0" {
		t.Fatalf("invalid calls mutated cfg: got (%q, %q), want (tunnel, OpenVPN0)", mode, tun)
	}

	// tunnel -> block clears route while keeping explicit "routes":{}.
	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeBlock, ""); err != nil {
		t.Fatalf("tunnel -> block: %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeBlock || tun != "" {
		t.Fatalf("after tunnel -> block: got (%q, %q)", mode, tun)
	}
	if cfg.VPNOnly.Routes == nil || len(cfg.VPNOnly.Routes) != 0 {
		t.Fatalf("after tunnel -> block: Routes = %#v, want non-nil empty map", cfg.VPNOnly.Routes)
	}

	// block -> off clears both Services and Routes while keeping both non-nil.
	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeOff, ""); err != nil {
		t.Fatalf("block -> off: %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeOff || tun != "" {
		t.Fatalf("after off: got (%q, %q)", mode, tun)
	}
	if cfg.VPNOnly == nil || cfg.VPNOnly.Services == nil || len(cfg.VPNOnly.Services) != 0 || cfg.VPNOnly.Routes == nil || len(cfg.VPNOnly.Routes) != 0 {
		t.Fatalf("after off: VPNOnly = %#v, want non-nil with empty Services & Routes", cfg.VPNOnly)
	}
	if out, _ := json.Marshal(cfg); !strings.Contains(string(out), `"vpn_only":{"services":[],"routes":{}}`) {
		t.Fatalf("after off JSON = %s", out)
	}
}

func TestSetVPNOnlyPolicy_CleansCaseVariantsAndPreservesOthers(t *testing.T) {
	cfg := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"ANTHROPIC", "other", "anthropic"},
			Routes:   map[string]string{"Anthropic": "wgc1", "ANTHROPIC": "ovpnc1", "other": "ovpnc2"},
		},
	}
	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeBlock, ""); err != nil {
		t.Fatalf("block: %v", err)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, []string{"anthropic", "other"}) {
		t.Errorf("Services = %#v", cfg.VPNOnly.Services)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Routes, map[string]string{"other": "ovpnc2"}) {
		t.Errorf("Routes = %#v", cfg.VPNOnly.Routes)
	}

	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeOff, ""); err != nil {
		t.Fatalf("off: %v", err)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, []string{"other"}) {
		t.Errorf("Services after off = %#v", cfg.VPNOnly.Services)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Routes, map[string]string{"other": "ovpnc2"}) {
		t.Errorf("Routes after off = %#v", cfg.VPNOnly.Routes)
	}
}

func TestSetVPNOnlyService_PreservesExistingTunnel(t *testing.T) {
	cfg := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{},
			Routes:   map[string]string{"Anthropic": "ovpnc1"},
		},
	}
	if err := SetVPNOnlyService(cfg, "anthropic", true); err != nil {
		t.Fatalf("SetVPNOnlyService(true) on tunnel-mode service: %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeTunnel || tun != "ovpnc1" {
		t.Fatalf("SetVPNOnlyService(true) downgraded route: got (%q, %q), want (tunnel, ovpnc1)", mode, tun)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, []string{"anthropic"}) {
		t.Fatalf("Services = %#v, want [\"anthropic\"]", cfg.VPNOnly.Services)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Routes, map[string]string{"anthropic": "ovpnc1"}) {
		t.Fatalf("Routes = %#v, want canonical key anthropic:ovpnc1", cfg.VPNOnly.Routes)
	}

	// Disabling clears both Services and Routes.
	if err := SetVPNOnlyService(cfg, "anthropic", false); err != nil {
		t.Fatalf("SetVPNOnlyService(false): %v", err)
	}
	if mode, tun := VPNOnlyPolicy(cfg, "anthropic"); mode != VPNOnlyModeOff || tun != "" {
		t.Fatalf("after disable: got (%q, %q), want (off, \"\")", mode, tun)
	}
	if out, _ := json.Marshal(cfg); !strings.Contains(string(out), `"vpn_only":{"services":[],"routes":{}}`) {
		t.Fatalf("after disable JSON = %s", out)
	}
}

func TestSetVPNOnlyService_MixedCaseDuplicatesAndOtherEntries(t *testing.T) {
	cfg := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"ANTHROPIC", "other", "anthropic"},
		},
	}

	if !VPNOnlyEnabled(cfg, "anthropic") {
		t.Fatal("expected VPNOnlyEnabled to match mixed-case entry")
	}

	// Enabling deduplicates and canonicalizes case variants while preserving other entries.
	if err := SetVPNOnlyService(cfg, "anthropic", true); err != nil {
		t.Fatalf("enable anthropic: %v", err)
	}
	wantEnabled := []string{"anthropic", "other"}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, wantEnabled) {
		t.Fatalf("Services after enable = %#v, want %#v", cfg.VPNOnly.Services, wantEnabled)
	}

	// Disabling removes all case variants while preserving other entries.
	cfg.VPNOnly.Services = []string{"ANTHROPIC", "other", "anthropic"}
	if err := SetVPNOnlyService(cfg, "anthropic", false); err != nil {
		t.Fatalf("disable anthropic: %v", err)
	}
	wantDisabled := []string{"other"}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, wantDisabled) {
		t.Fatalf("Services after disable = %#v, want %#v", cfg.VPNOnly.Services, wantDisabled)
	}
	if VPNOnlyEnabled(cfg, "anthropic") {
		t.Error("expected anthropic disabled after filtering all case variants")
	}
}

func TestSetVPNOnlyService_Case3NilRoutesPreservesOmission(t *testing.T) {
	// Case 3 mixed-version state: Routes == nil with non-empty Services.
	// Legacy SetVPNOnlyService(true) must keep Routes == nil so JSON omits "routes"
	// and shell Case 3 recovery continues preserving active forced routes.
	cfg := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"ANTHROPIC", "other", "anthropic"},
		},
	}
	if err := SetVPNOnlyService(cfg, "anthropic", true); err != nil {
		t.Fatalf("SetVPNOnlyService(true): %v", err)
	}
	if !reflect.DeepEqual(cfg.VPNOnly.Services, []string{"anthropic", "other"}) {
		t.Fatalf("Services = %#v, want [\"anthropic\", \"other\"]", cfg.VPNOnly.Services)
	}
	if cfg.VPNOnly.Routes != nil {
		t.Fatalf("Routes = %#v, want nil to preserve Case 3 recovery", cfg.VPNOnly.Routes)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(out), `"routes"`) {
		t.Errorf("Case 3 legacy enable must omit routes key, got %s", out)
	}

	// Enabling a service not yet in Services on a Case 3 config also preserves Routes == nil.
	cfgOther := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{"other"},
		},
	}
	if err := SetVPNOnlyService(cfgOther, "anthropic", true); err != nil {
		t.Fatalf("SetVPNOnlyService(true) on other-only Case 3: %v", err)
	}
	if !reflect.DeepEqual(cfgOther.VPNOnly.Services, []string{"other", "anthropic"}) {
		t.Fatalf("Services = %#v, want [\"other\", \"anthropic\"]", cfgOther.VPNOnly.Services)
	}
	if cfgOther.VPNOnly.Routes != nil {
		t.Fatalf("Routes = %#v, want nil", cfgOther.VPNOnly.Routes)
	}

	// Case 1 recovery: when an older daemon stripped the entire vpn_only section (cfg.VPNOnly == nil),
	// legacy SetVPNOnlyService(true) must also keep Routes == nil so JSON omits "routes" and shell
	// preserves any active forced tunnel from vpn_only.state instead of downgrading to block.
	cfgNil := &VPNDirectorConfig{}
	if err := SetVPNOnlyService(cfgNil, "anthropic", true); err != nil {
		t.Fatalf("SetVPNOnlyService(true) on nil VPNOnly: %v", err)
	}
	if !reflect.DeepEqual(cfgNil.VPNOnly.Services, []string{"anthropic"}) {
		t.Fatalf("Services = %#v, want [\"anthropic\"]", cfgNil.VPNOnly.Services)
	}
	if cfgNil.VPNOnly.Routes != nil {
		t.Fatalf("Routes on nil VPNOnly = %#v, want nil to preserve state recovery", cfgNil.VPNOnly.Routes)
	}
	outNil, err := json.Marshal(cfgNil)
	if err != nil {
		t.Fatalf("marshal nil VPNOnly: %v", err)
	}
	if strings.Contains(string(outNil), `"routes"`) {
		t.Errorf("legacy enable on nil VPNOnly must omit routes key, got %s", outNil)
	}

	// Explicit modern config with non-nil empty Routes keeps "routes":{}.
	cfgModern := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{
			Services: []string{},
			Routes:   map[string]string{},
		},
	}
	if err := SetVPNOnlyService(cfgModern, "anthropic", true); err != nil {
		t.Fatalf("SetVPNOnlyService(true) on modern empty Routes: %v", err)
	}
	if cfgModern.VPNOnly.Routes == nil {
		t.Fatal("Routes became nil on already-explicit modern config")
	}

	// Explicit SetVPNOnlyPolicy(..., VPNOnlyModeBlock, "") MUST still write explicit "routes":{}.
	if err := SetVPNOnlyPolicy(cfg, "anthropic", VPNOnlyModeBlock, ""); err != nil {
		t.Fatalf("SetVPNOnlyPolicy(block): %v", err)
	}
	if cfg.VPNOnly.Routes == nil || len(cfg.VPNOnly.Routes) != 0 {
		t.Fatalf("explicit block Routes = %#v, want non-nil empty map", cfg.VPNOnly.Routes)
	}
	out, err = json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal explicit block: %v", err)
	}
	if !strings.Contains(string(out), `"routes":{}`) {
		t.Errorf("explicit block must write \"routes\":{}, got %s", out)
	}
}

func TestVPNOnlyRuntimeStatus_UnmarshalJSON(t *testing.T) {
	doc := `{"active":true,"stopped":true,"services":["anthropic"],"routes":{"anthropic":{"tunnel":"ovpnc1","iface":"tun11","state":"stopped","rules_ok":false,"route_ok":true,"bypass_ok":true,"error":""}},"prefixes":["153.61.0.0/16","160.79.104.0/21","216.73.216.0/22"],"layer1_ok":true,"layer2_active":true,"layer2_routes":3,"ipv6_enabled":true,"last_error":""}`
	var st VPNOnlyRuntimeStatus
	if err := json.Unmarshal([]byte(doc), &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := VPNOnlyRuntimeStatus{
		Active:  true,
		Stopped: true,
		Services: []string{
			"anthropic",
		},
		Routes: map[string]VPNOnlyRouteRuntimeStatus{
			"anthropic": {
				Tunnel:   "ovpnc1",
				Iface:    "tun11",
				State:    "stopped",
				RulesOK:  false,
				RouteOK:  true,
				BypassOK: true,
				Error:    "",
			},
		},
		Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
		Layer1OK:     true,
		Layer2Active: true,
		Layer2Routes: 3,
		IPv6Enabled:  true,
		LastError:    "",
	}
	if !reflect.DeepEqual(st, want) {
		t.Errorf("decoded = %+v, want %+v", st, want)
	}
}

func TestReconcileVPNOnlyService(t *testing.T) {
	spec, ok := FindVPNOnlyService("anthropic")
	if !ok {
		t.Fatal("anthropic missing from catalog")
	}

	cfgOff := &VPNDirectorConfig{}
	cfgBlock := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{Services: []string{"anthropic"}, Routes: map[string]string{}},
	}
	cfgTunnel1 := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{Services: []string{"anthropic"}, Routes: map[string]string{"anthropic": "ovpnc1"}},
	}
	cfgTunnel2 := &VPNDirectorConfig{
		VPNOnly: &VPNOnlyConfig{Services: []string{"anthropic"}, Routes: map[string]string{"anthropic": "ovpnc2"}},
	}

	cases := []struct {
		name         string
		cfg          *VPNDirectorConfig
		status       VPNOnlyRuntimeStatus
		runtimeKnown bool
		want         VPNOnlyServiceView
	}{
		{
			name:         "runtime unknown clears runtime fields",
			cfg:          cfgTunnel1,
			status:       VPNOnlyRuntimeStatus{Active: true, Layer1OK: true, Services: []string{"anthropic"}},
			runtimeKnown: false,
			want: VPNOnlyServiceView{
				Mode:       VPNOnlyModeTunnel,
				Tunnel:     "ovpnc1",
				Configured: true,
			},
		},
		{
			name: "block active match",
			cfg:  cfgBlock,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{" Anthropic "},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeBlock,
				Configured:  true,
				Active:      true,
				RuntimeMode: VPNOnlyModeBlock,
			},
		},
		{
			name: "block when layer1 inactive",
			cfg:  cfgBlock,
			status: VPNOnlyRuntimeStatus{
				Active:       true,
				Layer1OK:     false,
				Layer2Active: true,
				Services:     []string{"anthropic"},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeBlock,
				Configured:  true,
				Active:      false,
				RuntimeMode: VPNOnlyModeBlock,
			},
		},
		{
			name: "block when status inactive",
			cfg:  cfgBlock,
			status: VPNOnlyRuntimeStatus{
				Active:   false,
				Layer1OK: false,
				Services: []string{"anthropic"},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeBlock,
				Configured:  true,
				Active:      false,
				RuntimeMode: VPNOnlyModeOff,
			},
		},
		{
			name: "off when layer1 inactive but layer2 still blocking",
			cfg:  cfgOff,
			status: VPNOnlyRuntimeStatus{
				Active:       true,
				Layer1OK:     false,
				Layer2Active: true,
				Services:     []string{"anthropic"},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeOff,
				Configured:  false,
				Active:      false,
				RuntimeMode: VPNOnlyModeBlock,
			},
		},
		{
			name: "tunnel when layer1 inactive and kernel enforces block-only",
			cfg:  cfgTunnel1,
			status: VPNOnlyRuntimeStatus{
				Active:       true,
				Layer1OK:     false,
				Layer2Active: true,
				Services:     []string{"anthropic"},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeTunnel,
				Tunnel:      "ovpnc1",
				Configured:  true,
				Active:      false,
				RuntimeMode: VPNOnlyModeBlock,
				RouteState:  "degraded",
				RouteError:  `config specifies tunnel "ovpnc1", but kernel enforces block-only`,
			},
		},
		{
			name: "tunnel active match",
			cfg:  cfgTunnel1,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:            VPNOnlyModeTunnel,
				Tunnel:          "ovpnc1",
				Configured:      true,
				Active:          true,
				RuntimeMode:     VPNOnlyModeTunnel,
				RuntimeTunnel:   "ovpnc1",
				ConfirmedTunnel: "ovpnc1",
				RouteState:      "active",
				RouteIface:      "tun11",
			},
		},
		{
			name: "tunnel_down keeps Active true when Layer1 is up",
			cfg:  cfgTunnel1,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "tunnel_down", RulesOK: true, RouteOK: false, BypassOK: true, Error: "tunnel ovpnc1 has no default route"},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:            VPNOnlyModeTunnel,
				Tunnel:          "ovpnc1",
				Configured:      true,
				Active:          true,
				RuntimeMode:     VPNOnlyModeTunnel,
				RuntimeTunnel:   "ovpnc1",
				ConfirmedTunnel: "ovpnc1",
				RouteState:      "tunnel_down",
				RouteIface:      "tun11",
				RouteError:      "tunnel ovpnc1 has no default route",
			},
		},
		{
			name: "stopped keeps Active true when Layer1 is up",
			cfg:  cfgTunnel1,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Stopped:  true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "stopped", RulesOK: false, RouteOK: true, BypassOK: true},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:          VPNOnlyModeTunnel,
				Tunnel:        "ovpnc1",
				Configured:    true,
				Active:        true,
				RuntimeMode:   VPNOnlyModeTunnel,
				RuntimeTunnel: "ovpnc1",
				RouteState:    "stopped",
				RouteIface:    "tun11",
			},
		},
		{
			name: "mismatch: config tunnel, kernel enforces block-only",
			cfg:  cfgTunnel2,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeTunnel,
				Tunnel:      "ovpnc2",
				Configured:  true,
				Active:      true,
				RuntimeMode: VPNOnlyModeBlock,
				RouteState:  "degraded",
				RouteError:  `config specifies tunnel "ovpnc2", but kernel enforces block-only`,
			},
		},
		{
			name:         "mismatch: config tunnel, kernel enforces off",
			cfg:          cfgTunnel2,
			status:       VPNOnlyRuntimeStatus{Active: false},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeTunnel,
				Tunnel:      "ovpnc2",
				Configured:  true,
				Active:      false,
				RuntimeMode: VPNOnlyModeOff,
				RouteState:  "degraded",
				RouteError:  `config specifies tunnel "ovpnc2", but kernel enforces off`,
			},
		},
		{
			name: "mismatch: config tunnel ovpnc2, kernel enforces ovpnc1",
			cfg:  cfgTunnel2,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active"},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:          VPNOnlyModeTunnel,
				Tunnel:        "ovpnc2",
				Configured:    true,
				Active:        true,
				RuntimeMode:   VPNOnlyModeTunnel,
				RuntimeTunnel: "ovpnc1",
				RouteState:    "degraded",
				RouteIface:    "tun11",
				RouteError:    `config specifies tunnel "ovpnc2", but kernel enforces "ovpnc1"`,
			},
		},
		{
			name: "mismatch: config block, kernel still enforces tunnel",
			cfg:  cfgBlock,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", ConfirmedTunnel: ConfirmedTunnelPtr("ovpnc1"), Iface: "tun11", State: "active", RulesOK: true},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:            VPNOnlyModeBlock,
				Configured:      true,
				Active:          true,
				RuntimeMode:     VPNOnlyModeTunnel,
				RuntimeTunnel:   "ovpnc1",
				ConfirmedTunnel: "ovpnc1",
				RouteState:      "degraded",
				RouteIface:      "tun11",
				RouteError:      `config specifies block-only, but kernel still enforces tunnel "ovpnc1"`,
			},
		},
		{
			name: "mismatch: config block, failed switch A to B exposes only kernel-confirmed A",
			cfg:  cfgBlock,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: ConfirmedTunnelPtr("ovpnc1"), Iface: "tun12", State: "degraded", RulesOK: false},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:            VPNOnlyModeBlock,
				Configured:      true,
				Active:          true,
				RuntimeMode:     VPNOnlyModeTunnel,
				RuntimeTunnel:   "ovpnc2",
				ConfirmedTunnel: "ovpnc1",
				RouteState:      "degraded",
				RouteIface:      "tun12",
				RouteError:      `config specifies block-only, but kernel still enforces tunnel "ovpnc1" (pending switch to "ovpnc2")`,
			},
		},
		{
			name: "mismatch: config block, unconfirmed runtime tunnel leaves ConfirmedTunnel empty",
			cfg:  cfgBlock,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: ConfirmedTunnelPtr(""), Iface: "tun12", State: "degraded", RulesOK: false},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:            VPNOnlyModeBlock,
				Configured:      true,
				Active:          true,
				RuntimeMode:     VPNOnlyModeTunnel,
				RuntimeTunnel:   "ovpnc2",
				ConfirmedTunnel: "",
				RouteState:      "degraded",
				RouteIface:      "tun12",
				RouteError:      `config specifies block-only, but kernel still enforces tunnel "ovpnc2" (unconfirmed)`,
			},
		},
		{
			name: "config off while kernel enforces block preserves runtime view",
			cfg:  cfgOff,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:        VPNOnlyModeOff,
				Configured:  false,
				Active:      true,
				RuntimeMode: VPNOnlyModeBlock,
			},
		},
		{
			name: "config off while kernel enforces tunnel preserves runtime view",
			cfg:  cfgOff,
			status: VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]VPNOnlyRouteRuntimeStatus{
					"Anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active"},
				},
			},
			runtimeKnown: true,
			want: VPNOnlyServiceView{
				Mode:          VPNOnlyModeOff,
				Configured:    false,
				Active:        true,
				RuntimeMode:   VPNOnlyModeTunnel,
				RuntimeTunnel: "ovpnc1",
				RouteState:    "active",
				RouteIface:    "tun11",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ReconcileVPNOnlyService(tc.cfg, spec, tc.status, tc.runtimeKnown)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ReconcileVPNOnlyService() =\n  %+v\nwant:\n  %+v", got, tc.want)
			}
		})
	}
}

func TestVPNOnlyConfig_UnmarshalJSON_NonStringAndShapeParity(t *testing.T) {
	t.Run("non-string route values map to ? and fail closed without breaking LoadVPNDirectorConfig", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"number", `42`},
			{"bool true", `true`},
			{"bool false", `false`},
			{"null", `null`},
			{"array", `["ovpnc1"]`},
			{"object", `{"id":"ovpnc1"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "vpn-director.json")
				raw := `{"vpn_only":{"services":["anthropic"],"routes":{"anthropic":` + tc.val + `}}}`
				if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
					t.Fatalf("write config: %v", err)
				}
				cfg, err := LoadVPNDirectorConfig(path)
				if err != nil {
					t.Fatalf("LoadVPNDirectorConfig(%s) failed: %v", tc.name, err)
				}
				mode, tun := VPNOnlyPolicy(cfg, "anthropic")
				if mode != VPNOnlyModeTunnel || tun != "?" {
					t.Fatalf("VPNOnlyPolicy = (%q, %q), want (tunnel, \"?\")", mode, tun)
				}
				if err := ValidateVPNOnlyTunnel(tun); !errors.Is(err, ErrInvalidVPNOnlyTunnel) {
					t.Errorf("ValidateVPNOnlyTunnel(%q) = %v, want ErrInvalidVPNOnlyTunnel", tun, err)
				}
			})
		}
	})

	t.Run("valid string and empty string routes alongside non-string values", func(t *testing.T) {
		raw := `{"services":["anthropic"],"routes":{"anthropic":"ovpnc1","bad_num":42,"bad_null":null,"bad_arr":[],"empty_str":""}}`
		var vc VPNOnlyConfig
		if err := json.Unmarshal([]byte(raw), &vc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		want := map[string]string{
			"anthropic": "ovpnc1",
			"bad_num":   "?",
			"bad_null":  "?",
			"bad_arr":   "?",
			"empty_str": "",
		}
		if !reflect.DeepEqual(vc.Routes, want) {
			t.Fatalf("Routes = %#v, want %#v", vc.Routes, want)
		}
	})

	t.Run("omitted, null, and non-object routes decode as nil and omit on marshal", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			raw  string
		}{
			{"omitted", `{"services":["anthropic"]}`},
			{"null", `{"services":["anthropic"],"routes":null}`},
			{"array", `{"services":["anthropic"],"routes":[]}`},
			{"number", `{"services":["anthropic"],"routes":123}`},
			{"string", `{"services":["anthropic"],"routes":"ovpnc1"}`},
			{"bool", `{"services":["anthropic"],"routes":true}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var vc VPNOnlyConfig
				if err := json.Unmarshal([]byte(tc.raw), &vc); err != nil {
					t.Fatalf("unmarshal(%s): %v", tc.name, err)
				}
				if vc.Routes != nil {
					t.Fatalf("Routes = %#v, want nil", vc.Routes)
				}
				out, err := json.Marshal(vc)
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				if strings.Contains(string(out), `"routes"`) {
					t.Errorf("marshalled JSON must omit routes, got %s", out)
				}
			})
		}
	})

	t.Run("explicit empty routes object decodes as non-nil empty map and marshals routes:{}", func(t *testing.T) {
		var vc VPNOnlyConfig
		if err := json.Unmarshal([]byte(`{"services":["anthropic"],"routes":{}}`), &vc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if vc.Routes == nil || len(vc.Routes) != 0 {
			t.Fatalf("Routes = %#v, want non-nil empty map", vc.Routes)
		}
		out, err := json.Marshal(vc)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if string(out) != `{"services":["anthropic"],"routes":{}}` {
			t.Errorf("marshalled JSON = %s, want {\"services\":[\"anthropic\"],\"routes\":{}}", out)
		}
	})
}

func TestVPNOnlyRouteRuntimeStatus_RestorableTunnel_ExplicitEmptyVsOmitted(t *testing.T) {
	t.Run("explicit empty confirmed_tunnel is NOT overridden by rules_ok=true", func(t *testing.T) {
		var rt VPNOnlyRouteRuntimeStatus
		raw := `{"tunnel":"ovpnc1","confirmed_tunnel":"","state":"degraded","rules_ok":true}`
		if err := json.Unmarshal([]byte(raw), &rt); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got := rt.RestorableTunnel(); got != "" {
			t.Fatalf("RestorableTunnel() = %q, want empty string for explicit confirmed_tunnel:\"\"", got)
		}
	})

	t.Run("omitted confirmed_tunnel (legacy format) falls back to tunnel when rules_ok=true", func(t *testing.T) {
		var rt VPNOnlyRouteRuntimeStatus
		raw := `{"tunnel":"ovpnc1","state":"active","rules_ok":true}`
		if err := json.Unmarshal([]byte(raw), &rt); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got := rt.RestorableTunnel(); got != "ovpnc1" {
			t.Fatalf("RestorableTunnel() = %q, want ovpnc1", got)
		}
	})

	t.Run("explicit confirmed_tunnel wins over requested tunnel", func(t *testing.T) {
		var rt VPNOnlyRouteRuntimeStatus
		raw := `{"tunnel":"ovpnc2","confirmed_tunnel":"ovpnc1","state":"degraded","rules_ok":false}`
		if err := json.Unmarshal([]byte(raw), &rt); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got := rt.RestorableTunnel(); got != "ovpnc1" {
			t.Fatalf("RestorableTunnel() = %q, want ovpnc1", got)
		}
	})
}

// FindVPNOnlyRuntimeRoute folds the service id as lib/config.sh does, ASCII only, and answers with
// the same key whatever order the map ranges in: the exact lowercase key first, else the smallest
// ASCII-case variant in byte order. A key that equals the id only under Unicode folding - the
// Kelvin sign K (U+212A) for k - is another key.
func TestFindVPNOnlyRuntimeRoute(t *testing.T) {
	cases := []struct {
		name       string
		routes     map[string]VPNOnlyRouteRuntimeStatus
		id         string
		wantTunnel string
		wantOK     bool
	}{
		{
			name: "exact lowercase key wins over its case variants",
			routes: map[string]VPNOnlyRouteRuntimeStatus{
				"ANTHROPIC": {Tunnel: "wgc1"},
				"anthropic": {Tunnel: "ovpnc1"},
				"Anthropic": {Tunnel: "ovpnc2"},
			},
			id:         "Anthropic",
			wantTunnel: "ovpnc1",
			wantOK:     true,
		},
		{
			name: "smallest ASCII-case variant in byte order without the lowercase key",
			routes: map[string]VPNOnlyRouteRuntimeStatus{
				"anthropiC": {Tunnel: "ovpnc2"},
				"Anthropic": {Tunnel: "ovpnc1"},
				"ANTHROPIC": {Tunnel: "wgc1"},
			},
			id:         "anthropic",
			wantTunnel: "wgc1",
			wantOK:     true,
		},
		{
			name:   "Kelvin sign equal only under Unicode folding",
			routes: map[string]VPNOnlyRouteRuntimeStatus{"oK": {Tunnel: "ovpnc1"}},
			id:     "ok",
			wantOK: false,
		},
		{
			name:   "no routes",
			routes: nil,
			id:     "anthropic",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Map ranging order differs from call to call: ask more than once.
			for i := 0; i < 32; i++ {
				rt, ok := FindVPNOnlyRuntimeRoute(tc.routes, tc.id)
				if ok != tc.wantOK || rt.Tunnel != tc.wantTunnel {
					t.Fatalf("FindVPNOnlyRuntimeRoute(%q) = (%q, %v), want (%q, %v)", tc.id, rt.Tunnel, ok, tc.wantTunnel, tc.wantOK)
				}
			}
		})
	}
}
