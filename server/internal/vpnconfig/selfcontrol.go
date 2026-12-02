package vpnconfig

import "strings"

// IsSingleHostIPv4 reports whether addr is a single RFC1918 LAN IPv4 host
// (bare IPv4 or /32) eligible for per-client self-control, returning the
// normalized bare IPv4 address.
func IsSingleHostIPv4(addr string) (string, bool) {
	norm, err := NormalizeClientAddr(addr)
	if err != nil || strings.Contains(norm, "/") || !TDCarries(norm) {
		return "", false
	}
	return norm, true
}

// ClientHasNonMainRoute reports whether addr has at least one configured route
// other than "main" ("xray" or any Tunnel Director VPN tunnel).
func ClientHasNonMainRoute(cfg *VPNDirectorConfig, addr string) bool {
	if cfg == nil {
		return false
	}
	for _, r := range ClientRoutes(cfg, addr) {
		if r != "main" {
			return true
		}
	}
	return false
}

// HasSelfControl reports whether addr (in any equivalent spelling) is in
// cfg.SelfControlClients.
func HasSelfControl(cfg *VPNDirectorConfig, addr string) bool {
	if cfg == nil {
		return false
	}
	key := addrKey(addr)
	for _, entry := range cfg.SelfControlClients {
		if addrKey(entry) == key {
			return true
		}
	}
	return false
}

// SetSelfControl adds or removes addr from cfg.SelfControlClients, storing the
// normalized spelling and deduplicating any equivalent spellings.
func SetSelfControl(cfg *VPNDirectorConfig, addr string, enabled bool) {
	if cfg == nil {
		return
	}
	kept := withoutAddr(cfg.SelfControlClients, addr)
	if enabled {
		kept = append(kept, addrKey(addr))
	}
	if len(kept) == 0 {
		cfg.SelfControlClients = nil
		return
	}
	cfg.SelfControlClients = kept
}

// RemoveSelfControl revokes self-control permission for addr in any spelling.
func RemoveSelfControl(cfg *VPNDirectorConfig, addr string) {
	SetSelfControl(cfg, addr, false)
}
