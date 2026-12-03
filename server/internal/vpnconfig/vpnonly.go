package vpnconfig

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUnknownVPNOnlyService is returned when a caller names a VPN-only service
// ID that is not in the static catalog.
var ErrUnknownVPNOnlyService = errors.New("unknown vpn-only service")

// VPNOnlyConfig holds the configured VPN-only service IDs in vpn-director.json.
// The field on VPNDirectorConfig is a pointer with omitempty so configs that
// never configured vpn_only omit the key, whereas an explicit disable writes
// `"vpn_only":{"services":[]}` (non-nil pointer and non-nil empty slice) so
// lib/vpnonly.sh can distinguish an explicit disable from an older daemon save
// that dropped the key.
type VPNOnlyConfig struct {
	Services []string `json:"services"`
}

// VPNOnlyServiceSpec describes one static service entry in the VPN-only
// catalog. Kept in parity with router/opt/vpn-director/lib/vpnonly-services.json.
type VPNOnlyServiceSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	ASN         string   `json:"asn"`
	ARINOrg     string   `json:"arin_org"`
	CIDRs       []string `json:"cidrs"`
}

// VPNOnlyRuntimeStatus is the live kernel enforcement document printed by
// `vpn-director.sh status vpn-only --json`.
type VPNOnlyRuntimeStatus struct {
	Active       bool     `json:"active"`
	Services     []string `json:"services"`
	Prefixes     []string `json:"prefixes"`
	Layer1OK     bool     `json:"layer1_ok"`
	Layer2Active bool     `json:"layer2_active"`
	Layer2Routes int      `json:"layer2_routes"`
	IPv6Enabled  bool     `json:"ipv6_enabled"`
	LastError    string   `json:"last_error"`
}

var knownVPNOnlyServices = []VPNOnlyServiceSpec{
	{
		ID:          "anthropic",
		Name:        "Anthropic",
		Description: "Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)",
		ASN:         "AS399358",
		ARINOrg:     "AP-2440",
		CIDRs: []string{
			"153.61.0.0/16",
			"160.79.104.0/21",
			"216.73.216.0/22",
		},
	},
}

func asciiLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func cloneVPNOnlyServiceSpec(s VPNOnlyServiceSpec) VPNOnlyServiceSpec {
	cidrs := make([]string, len(s.CIDRs))
	copy(cidrs, s.CIDRs)
	s.CIDRs = cidrs
	return s
}

// KnownVPNOnlyServices returns defensive copies of all cataloged VPN-only
// services in catalog order.
func KnownVPNOnlyServices() []VPNOnlyServiceSpec {
	out := make([]VPNOnlyServiceSpec, len(knownVPNOnlyServices))
	for i, s := range knownVPNOnlyServices {
		out[i] = cloneVPNOnlyServiceSpec(s)
	}
	return out
}

// FindVPNOnlyService looks up a service in the static catalog by ID (ASCII
// case-insensitive, matching lib/config.sh) and returns a defensive copy.
func FindVPNOnlyService(id string) (VPNOnlyServiceSpec, bool) {
	key := asciiLower(id)
	for _, s := range knownVPNOnlyServices {
		if s.ID == key {
			return cloneVPNOnlyServiceSpec(s), true
		}
	}
	return VPNOnlyServiceSpec{}, false
}

// IsKnownVPNOnlyService reports whether id exists in the static catalog.
func IsKnownVPNOnlyService(id string) bool {
	_, ok := FindVPNOnlyService(id)
	return ok
}

// VPNOnlyEnabled reports whether the cataloged service id is currently enabled
// in cfg.VPNOnly.Services.
func VPNOnlyEnabled(cfg *VPNDirectorConfig, id string) bool {
	if cfg == nil || cfg.VPNOnly == nil {
		return false
	}
	spec, ok := FindVPNOnlyService(id)
	if !ok {
		return false
	}
	for _, s := range cfg.VPNOnly.Services {
		if asciiLower(s) == spec.ID {
			return true
		}
	}
	return false
}

// SetVPNOnlyService enables or disables the cataloged service id in cfg.
// It returns ErrUnknownVPNOnlyService if id is not in the static catalog.
// Disabling the last service keeps cfg.VPNOnly as &VPNOnlyConfig{Services: []string{}}
// (never nil) so JSON writes `"vpn_only":{"services":[]}` explicitly.
func SetVPNOnlyService(cfg *VPNDirectorConfig, id string, enabled bool) error {
	if cfg == nil {
		return errors.New("vpn config is nil")
	}
	spec, ok := FindVPNOnlyService(id)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownVPNOnlyService, id)
	}

	if enabled {
		if cfg.VPNOnly == nil {
			cfg.VPNOnly = &VPNOnlyConfig{Services: []string{spec.ID}}
			return nil
		}
		services := make([]string, 0, len(cfg.VPNOnly.Services)+1)
		found := false
		for _, s := range cfg.VPNOnly.Services {
			if asciiLower(s) == spec.ID {
				if !found {
					services = append(services, spec.ID)
					found = true
				}
				continue
			}
			services = append(services, s)
		}
		if !found {
			services = append(services, spec.ID)
		}
		cfg.VPNOnly.Services = services
		return nil
	}

	services := make([]string, 0)
	if cfg.VPNOnly != nil {
		for _, s := range cfg.VPNOnly.Services {
			if asciiLower(s) != spec.ID {
				services = append(services, s)
			}
		}
	}
	cfg.VPNOnly = &VPNOnlyConfig{Services: services}
	return nil
}
