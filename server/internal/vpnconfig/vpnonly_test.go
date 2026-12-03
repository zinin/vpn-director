package vpnconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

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
	if catalog.Version != 1 {
		t.Fatalf("catalog version = %d, want 1", catalog.Version)
	}

	got := KnownVPNOnlyServices()
	if !reflect.DeepEqual(got, catalog.Services) {
		t.Fatalf("KnownVPNOnlyServices() = %#v, want router catalog %#v", got, catalog.Services)
	}
	if len(got) == 0 {
		t.Fatal("KnownVPNOnlyServices() returned empty catalog")
	}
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
	if !ok || spec.ID != "anthropic" || spec.ASN != "AS399358" || spec.ARINOrg != "AP-2440" {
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
	if !strings.Contains(string(out), `"vpn_only":{"services":["anthropic"]}`) {
		t.Errorf("marshalled JSON = %s, want \"vpn_only\":{\"services\":[\"anthropic\"]}", out)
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
	if !strings.Contains(string(out), `"vpn_only":{"services":[]}`) {
		t.Errorf("marshalled JSON after disable = %s, want explicit \"vpn_only\":{\"services\":[]}", out)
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
	if !strings.Contains(string(out), `"vpn_only":{"services":[]}`) {
		t.Errorf("marshalled JSON = %s, want explicit \"vpn_only\":{\"services\":[]}", out)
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

func TestVPNOnlyRuntimeStatus_UnmarshalJSON(t *testing.T) {
	doc := `{"active":true,"services":["anthropic"],"prefixes":["153.61.0.0/16","160.79.104.0/21","216.73.216.0/22"],"layer1_ok":true,"layer2_active":true,"layer2_routes":3,"ipv6_enabled":true,"last_error":""}`
	var st VPNOnlyRuntimeStatus
	if err := json.Unmarshal([]byte(doc), &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := VPNOnlyRuntimeStatus{
		Active:       true,
		Services:     []string{"anthropic"},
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
