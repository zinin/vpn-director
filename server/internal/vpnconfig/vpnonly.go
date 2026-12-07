package vpnconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// VPN-only service policy modes.
const (
	VPNOnlyModeOff    = "off"
	VPNOnlyModeBlock  = "block"
	VPNOnlyModeTunnel = "tunnel"
)

// ErrUnknownVPNOnlyService is returned when a caller names a VPN-only service
// ID that is not in the static catalog.
var ErrUnknownVPNOnlyService = errors.New("unknown vpn-only service")

// ErrInvalidVPNOnlyMode is returned when a caller specifies an unsupported
// VPN-only policy mode.
var ErrInvalidVPNOnlyMode = errors.New("invalid vpn-only mode")

// ErrInvalidVPNOnlyTunnel is returned when a forced-tunnel target is empty,
// reserved (case-insensitive "xray" or "main"), "." or "..", or contains
// characters outside ASCII [A-Za-z0-9_.-].
var ErrInvalidVPNOnlyTunnel = errors.New("invalid vpn-only tunnel")

// VPNOnlyConfig holds the configured VPN-only service IDs and optional forced
// tunnel routes in vpn-director.json. The field on VPNDirectorConfig is a
// pointer with omitempty so configs that never configured vpn_only omit the key,
// whereas an explicit disable writes `"vpn_only":{"services":[],"routes":{}}`.
// MarshalJSON omits "routes" only when Routes == nil (preserving unmigrated
// v0.27.0 configs across unrelated saves) while writing `"routes":{}` whenever
// Routes is non-nil empty.
type VPNOnlyConfig struct {
	Services []string          `json:"services"`
	Routes   map[string]string `json:"routes,omitempty"`
}

// MarshalJSON omits "routes" only when Routes is nil, preserving explicit empty
// maps ("routes": {}) so shell config recovery distinguishes an explicit
// tunnel -> block transition from an older daemon save.
func (c VPNOnlyConfig) MarshalJSON() ([]byte, error) {
	type plain VPNOnlyConfig
	var routes *map[string]string
	if c.Routes != nil {
		r := c.Routes
		routes = &r
	}
	return json.Marshal(struct {
		plain
		Routes *map[string]string `json:"routes,omitempty"`
	}{plain: plain(c), Routes: routes})
}

// UnmarshalJSON decodes VPNOnlyConfig matching router/opt/vpn-director/lib/config.sh:
// absent, null, or non-object "routes" leaves Routes == nil (preserving Case 3
// recovery); an object "routes" allocates a non-nil map (preserving explicit
// "routes": {}) and maps any non-string value (number, bool, null, array,
// object) to "?" so hand-edited configs fail closed instead of blocking startup.
func (c *VPNOnlyConfig) UnmarshalJSON(data []byte) error {
	var aux struct {
		Services []string        `json:"services"`
		Routes   json.RawMessage `json:"routes"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	c.Services = aux.Services
	c.Routes = nil

	trimmed := bytes.TrimSpace(aux.Routes)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] != '{' {
		return nil
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	routes := make(map[string]string, len(rawMap))
	for k, rawVal := range rawMap {
		tv := bytes.TrimSpace(rawVal)
		if len(tv) > 0 && tv[0] == '"' {
			var s string
			if err := json.Unmarshal(tv, &s); err == nil {
				routes[k] = s
				continue
			}
		}
		routes[k] = "?"
	}
	c.Routes = routes
	return nil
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

// VPNOnlyRouteRuntimeStatus describes live kernel forced-routing enforcement for
// a single service reported by `vpn-director.sh status vpn-only --json`.
type VPNOnlyRouteRuntimeStatus struct {
	Tunnel          string  `json:"tunnel"`
	ConfirmedTunnel *string `json:"confirmed_tunnel,omitempty"`
	Iface           string  `json:"iface"`
	State           string  `json:"state"` // active, stopped, tunnel_down, degraded
	RulesOK         bool    `json:"rules_ok"`
	RouteOK         bool    `json:"route_ok"`
	BypassOK        bool    `json:"bypass_ok"`
	Error           string  `json:"error"`
}

// ConfirmedTunnelPtr returns a pointer to s for populating
// VPNOnlyRouteRuntimeStatus.ConfirmedTunnel (distinguishing an explicitly empty
// confirmed_tunnel:"" from an omitted field in legacy status output).
func ConfirmedTunnelPtr(s string) *string { return &s }

// RestorableTunnel returns the forced tunnel confirmed by live kernel svcroute
// rules (and syntactically valid), or "" when no tunnel is confirmed in kernel
// rules. Separates requested state (Tunnel) from kernel-enforced state
// (ConfirmedTunnel) so failed tunnel switches never restore an unconfirmed
// target. An explicitly empty ConfirmedTunnel ("") is never overridden by
// RulesOK; fallback to Tunnel occurs only when ConfirmedTunnel is nil (omitted
// in legacy status JSON) and RulesOK is true.
func (r VPNOnlyRouteRuntimeStatus) RestorableTunnel() string {
	if r.ConfirmedTunnel != nil {
		if ValidateVPNOnlyTunnel(*r.ConfirmedTunnel) == nil {
			return *r.ConfirmedTunnel
		}
		return ""
	}
	if r.RulesOK && ValidateVPNOnlyTunnel(r.Tunnel) == nil {
		return r.Tunnel
	}
	return ""
}

// VPNOnlyRuntimeStatus is the live kernel enforcement document printed by
// `vpn-director.sh status vpn-only --json`.
type VPNOnlyRuntimeStatus struct {
	Active       bool                                 `json:"active"`
	Stopped      bool                                 `json:"stopped"`
	Services     []string                             `json:"services"`
	Routes       map[string]VPNOnlyRouteRuntimeStatus `json:"routes,omitempty"`
	Prefixes     []string                             `json:"prefixes"`
	Layer1OK     bool                                 `json:"layer1_ok"`
	Layer2Active bool                                 `json:"layer2_active"`
	Layer2Routes int                                  `json:"layer2_routes"`
	IPv6Enabled  bool                                 `json:"ipv6_enabled"`
	LastError    string                               `json:"last_error"`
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

func vpnOnlyInServices(cfg *VPNDirectorConfig, canonicalID string) bool {
	if cfg == nil || cfg.VPNOnly == nil {
		return false
	}
	for _, s := range cfg.VPNOnly.Services {
		if asciiLower(s) == canonicalID {
			return true
		}
	}
	return false
}

// VPNOnlyEnabled reports whether the cataloged service id is enabled in
// cfg.VPNOnly (either in Services or in Routes).
func VPNOnlyEnabled(cfg *VPNDirectorConfig, id string) bool {
	mode, _ := VPNOnlyPolicy(cfg, id)
	return mode != VPNOnlyModeOff
}

// lookupCaseInsensitive finds canonicalKey (ASCII lowercase) in m with
// deterministic tie-breaking: exact canonical lowercase key wins if present,
// else the lexicographically smallest matching key in byte order.
func lookupCaseInsensitive[V any](m map[string]V, canonicalKey string) (V, bool) {
	var zero V
	if len(m) == 0 {
		return zero, false
	}
	key := asciiLower(canonicalKey)
	if v, ok := m[key]; ok {
		return v, true
	}
	bestKey := ""
	var bestVal V
	found := false
	for k, v := range m {
		if asciiLower(k) != key {
			continue
		}
		if !found || k < bestKey {
			bestKey = k
			bestVal = v
			found = true
		}
	}
	return bestVal, found
}

// FindVPNOnlyRuntimeRoute finds the live route of service id in routes (the
// "routes" of `vpn-director.sh status vpn-only --json`), folding the key ASCII
// only as lib/config.sh does: the exact lowercase key wins, else the
// lexicographically smallest ASCII-case variant in byte order, so every caller
// picks the same entry whatever order the map ranges in. ReconcileVPNOnlyService
// looks routes up the same way.
func FindVPNOnlyRuntimeRoute(routes map[string]VPNOnlyRouteRuntimeStatus, id string) (VPNOnlyRouteRuntimeStatus, bool) {
	return lookupCaseInsensitive(routes, id)
}

// ValidateVPNOnlyTunnel checks that tunnel is a valid forced-tunnel target ID:
// non-empty, not case-insensitive "xray" or "main", not "." or "..", and
// containing only ASCII [A-Za-z0-9_.-] characters.
func ValidateVPNOnlyTunnel(tunnel string) error {
	if tunnel == "" || tunnel == "." || tunnel == ".." {
		return fmt.Errorf("%w: %q", ErrInvalidVPNOnlyTunnel, tunnel)
	}
	lower := asciiLower(tunnel)
	if lower == "xray" || lower == "main" {
		return fmt.Errorf("%w: %q", ErrInvalidVPNOnlyTunnel, tunnel)
	}
	for i := 0; i < len(tunnel); i++ {
		c := tunnel[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return fmt.Errorf("%w: %q", ErrInvalidVPNOnlyTunnel, tunnel)
		}
	}
	return nil
}

// ConfiguredVPNOnlyTunnels returns a sorted, deduplicated list of syntactically
// valid forced-tunnel targets configured in tunnel_director.tunnels,
// tunnel_director.interfaces, or vpn_only.routes.
func ConfiguredVPNOnlyTunnels(cfg *VPNDirectorConfig) []string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for name := range cfg.TunnelDirector.Tunnels {
		if ValidateVPNOnlyTunnel(name) == nil {
			seen[name] = struct{}{}
		}
	}
	for _, name := range cfg.TunnelDirector.Interfaces {
		if ValidateVPNOnlyTunnel(name) == nil {
			seen[name] = struct{}{}
		}
	}
	if cfg.VPNOnly != nil {
		for _, name := range cfg.VPNOnly.Routes {
			if ValidateVPNOnlyTunnel(name) == nil {
				seen[name] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// IsVPNOnlyTunnelConfigured reports whether tunnel is configured as a valid
// target in tunnel_director.tunnels, tunnel_director.interfaces, or
// vpn_only.routes.
func IsVPNOnlyTunnelConfigured(cfg *VPNDirectorConfig, tunnel string) bool {
	if cfg == nil || ValidateVPNOnlyTunnel(tunnel) != nil {
		return false
	}
	if _, ok := cfg.TunnelDirector.Tunnels[tunnel]; ok {
		return true
	}
	for _, iface := range cfg.TunnelDirector.Interfaces {
		if iface == tunnel {
			return true
		}
	}
	if cfg.VPNOnly != nil {
		for _, configured := range cfg.VPNOnly.Routes {
			if configured == tunnel {
				return true
			}
		}
	}
	return false
}

// VPNOnlyPolicy returns the configured policy mode and tunnel ID for the
// cataloged service id. A service present in Routes returns ("tunnel", val)
// even when val is empty, matching the shell fail-closed rule.
func VPNOnlyPolicy(cfg *VPNDirectorConfig, id string) (mode string, tunnel string) {
	if cfg == nil || cfg.VPNOnly == nil {
		return VPNOnlyModeOff, ""
	}
	spec, ok := FindVPNOnlyService(id)
	if !ok {
		return VPNOnlyModeOff, ""
	}
	if tun, exists := lookupCaseInsensitive(cfg.VPNOnly.Routes, spec.ID); exists {
		return VPNOnlyModeTunnel, tun
	}
	if vpnOnlyInServices(cfg, spec.ID) {
		return VPNOnlyModeBlock, ""
	}
	return VPNOnlyModeOff, ""
}

func setVPNOnlyState(cfg *VPNDirectorConfig, spec VPNOnlyServiceSpec, mode, tunnel string) {
	var existingServices []string
	var existingRoutes map[string]string
	if cfg.VPNOnly != nil {
		existingServices = cfg.VPNOnly.Services
		existingRoutes = cfg.VPNOnly.Routes
	}

	services := make([]string, 0, len(existingServices)+1)
	if mode == VPNOnlyModeOff {
		for _, s := range existingServices {
			if asciiLower(s) != spec.ID {
				services = append(services, s)
			}
		}
	} else {
		found := false
		for _, s := range existingServices {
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
	}

	routes := make(map[string]string, len(existingRoutes)+1)
	for k, v := range existingRoutes {
		if asciiLower(k) != spec.ID {
			routes[k] = v
		}
	}
	if mode == VPNOnlyModeTunnel {
		routes[spec.ID] = tunnel
	}

	cfg.VPNOnly = &VPNOnlyConfig{
		Services: services,
		Routes:   routes,
	}
}

// SetVPNOnlyPolicy sets the VPN-only policy for the cataloged service id to
// "off", "block", or "tunnel". It always leaves cfg.VPNOnly non-nil with
// non-nil Services and non-nil Routes so JSON marshals "routes": {} explicitly.
func SetVPNOnlyPolicy(cfg *VPNDirectorConfig, id, mode, tunnel string) error {
	if cfg == nil {
		return errors.New("vpn config is nil")
	}
	spec, ok := FindVPNOnlyService(id)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownVPNOnlyService, id)
	}
	switch mode {
	case VPNOnlyModeOff, VPNOnlyModeBlock:
	case VPNOnlyModeTunnel:
		if err := ValidateVPNOnlyTunnel(tunnel); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: %q", ErrInvalidVPNOnlyMode, mode)
	}
	setVPNOnlyState(cfg, spec, mode, tunnel)
	return nil
}

// SetVPNOnlyService enables or disables the cataloged service id in cfg.
// Disabling clears both Services and Routes for id and writes explicit
// "routes": {}. Enabling preserves an existing forced tunnel route if id is
// already in tunnel mode (ensuring id is in Services), preserves Routes == nil
// whenever cfg.VPNOnly == nil or cfg.VPNOnly.Routes == nil so JSON omits
// "routes" (letting shell Case 1/Case 3 recovery keep any live forced route
// from vpn_only.state while still applying block mode on a fresh router), and
// keeps "routes": {} when cfg.VPNOnly.Routes is already non-nil.
func SetVPNOnlyService(cfg *VPNDirectorConfig, id string, enabled bool) error {
	if cfg == nil {
		return errors.New("vpn config is nil")
	}
	spec, ok := FindVPNOnlyService(id)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownVPNOnlyService, id)
	}
	if !enabled {
		setVPNOnlyState(cfg, spec, VPNOnlyModeOff, "")
		return nil
	}
	if mode, existing := VPNOnlyPolicy(cfg, spec.ID); mode == VPNOnlyModeTunnel {
		setVPNOnlyState(cfg, spec, VPNOnlyModeTunnel, existing)
		return nil
	}
	if cfg.VPNOnly == nil || cfg.VPNOnly.Routes == nil {
		setVPNOnlyState(cfg, spec, VPNOnlyModeBlock, "")
		cfg.VPNOnly.Routes = nil
		return nil
	}
	setVPNOnlyState(cfg, spec, VPNOnlyModeBlock, "")
	return nil
}

// VPNOnlyServiceView is the reconciled config-vs-runtime view for one
// cataloged VPN-only service, shared by the Web UI API and Telegram bot.
type VPNOnlyServiceView struct {
	Mode            string
	Tunnel          string
	Configured      bool
	Active          bool
	RuntimeMode     string
	RuntimeTunnel   string
	ConfirmedTunnel string
	RouteState      string
	RouteIface      string
	RouteError      string
}

// ReconcileVPNOnlyService reconciles configured VPN-only policy against live
// kernel status for spec, flagging any config-vs-runtime mismatch as degraded.
func ReconcileVPNOnlyService(cfg *VPNDirectorConfig, spec VPNOnlyServiceSpec, status VPNOnlyRuntimeStatus, runtimeKnown bool) VPNOnlyServiceView {
	mode, tunnel := VPNOnlyPolicy(cfg, spec.ID)
	view := VPNOnlyServiceView{
		Mode:       mode,
		Tunnel:     tunnel,
		Configured: mode != VPNOnlyModeOff,
	}
	if !runtimeKnown {
		return view
	}

	targetID := asciiLower(strings.TrimSpace(spec.ID))
	inRuntimeServices := false
	for _, s := range status.Services {
		if asciiLower(strings.TrimSpace(s)) == targetID {
			inRuntimeServices = true
			break
		}
	}
	view.Active = status.Active && status.Layer1OK && inRuntimeServices

	rtRoute, hasRtRoute := lookupCaseInsensitive(status.Routes, spec.ID)
	switch {
	case hasRtRoute:
		view.RuntimeMode = VPNOnlyModeTunnel
		view.RuntimeTunnel = rtRoute.Tunnel
		view.ConfirmedTunnel = rtRoute.RestorableTunnel()
		view.RouteState = rtRoute.State
		view.RouteIface = rtRoute.Iface
		view.RouteError = rtRoute.Error
	case status.Active && inRuntimeServices:
		view.RuntimeMode = VPNOnlyModeBlock
	default:
		view.RuntimeMode = VPNOnlyModeOff
	}

	switch mode {
	case VPNOnlyModeTunnel:
		if view.RuntimeMode != VPNOnlyModeTunnel {
			runtimeLabel := view.RuntimeMode
			if view.RuntimeMode == VPNOnlyModeBlock {
				runtimeLabel = "block-only"
			}
			view.RouteState = "degraded"
			view.RouteError = fmt.Sprintf("config specifies tunnel %q, but kernel enforces %s", tunnel, runtimeLabel)
		} else if view.RuntimeTunnel != tunnel {
			view.RouteState = "degraded"
			view.RouteError = fmt.Sprintf("config specifies tunnel %q, but kernel enforces %q", tunnel, view.RuntimeTunnel)
		}
	case VPNOnlyModeBlock:
		if view.RuntimeMode == VPNOnlyModeTunnel {
			view.RouteState = "degraded"
			switch {
			case view.ConfirmedTunnel != "" && view.ConfirmedTunnel != view.RuntimeTunnel:
				view.RouteError = fmt.Sprintf("config specifies block-only, but kernel still enforces tunnel %q (pending switch to %q)", view.ConfirmedTunnel, view.RuntimeTunnel)
			case view.ConfirmedTunnel != "":
				view.RouteError = fmt.Sprintf("config specifies block-only, but kernel still enforces tunnel %q", view.ConfirmedTunnel)
			default:
				view.RouteError = fmt.Sprintf("config specifies block-only, but kernel still enforces tunnel %q (unconfirmed)", view.RuntimeTunnel)
			}
		}
	}

	return view
}
