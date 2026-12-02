package vpnconfig

import (
	"net/netip"
	"sort"
	"strings"
)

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

// PruneSelfControl drops entries from cfg.SelfControlClients whose address is
// not a single-host RFC1918 IPv4 client with at least one non-"main" route,
// preserving the original order and spelling of surviving entries. Covering
// network entries are not considered here: CoveringEntry only hides a
// permission while the stored entry stays.
func PruneSelfControl(cfg *VPNDirectorConfig) {
	if cfg == nil {
		return
	}
	var kept []string
	for _, entry := range cfg.SelfControlClients {
		norm, ok := IsSingleHostIPv4(entry)
		if !ok || !ClientHasNonMainRoute(cfg, norm) {
			continue
		}
		kept = append(kept, entry)
	}
	cfg.SelfControlClients = kept
}

// CoveringEntry returns the first network entry (a CIDR with prefix below 32)
// in xray.clients or tunnel_director.tunnels (including "main" and paused
// entries, walked in sorted tunnel-name order) that covers addr. Such an entry
// keeps matching the address when the address's own entries are paused or
// moved, so self-control could not change its routing alone.
func CoveringEntry(cfg *VPNDirectorConfig, addr string) (route, entry string, ok bool) {
	if cfg == nil {
		return "", "", false
	}
	normAddr, err := NormalizeClientAddr(addr)
	if err != nil || strings.Contains(normAddr, "/") {
		return "", "", false
	}
	ip, err := netip.ParseAddr(normAddr)
	if err != nil || !ip.Is4() {
		return "", "", false
	}

	match := func(clients []string) (string, bool) {
		for _, raw := range clients {
			norm, err := NormalizeClientAddr(raw)
			if err != nil || !strings.Contains(norm, "/") {
				continue
			}
			prefix, err := netip.ParsePrefix(norm)
			if err != nil {
				continue
			}
			if prefix.Contains(ip) {
				return raw, true
			}
		}
		return "", false
	}

	if e, found := match(cfg.Xray.Clients); found {
		return "xray", e, true
	}

	tunnelNames := make([]string, 0, len(cfg.TunnelDirector.Tunnels))
	for name := range cfg.TunnelDirector.Tunnels {
		tunnelNames = append(tunnelNames, name)
	}
	sort.Strings(tunnelNames)

	for _, name := range tunnelNames {
		if e, found := match(cfg.TunnelDirector.Tunnels[name].Clients); found {
			return name, e, true
		}
	}

	return "", "", false
}
