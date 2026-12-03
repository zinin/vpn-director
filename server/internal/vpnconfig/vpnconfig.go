package vpnconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Server is one entry of a subscription file's servers. An import writes Name,
// Address, Port, IPs and Outbound, the Xray outbound the server runs on. The
// flat VLESS fields below are what imports wrote before Outbound existed: a
// record that has no Outbound is still read, and generated from them.
type Server struct {
	Address     string          `json:"address"`
	Port        int             `json:"port"`
	UUID        string          `json:"uuid,omitempty"`
	Name        string          `json:"name"`
	IPs         []string        `json:"ips"`
	Outbound    json.RawMessage `json:"outbound,omitempty"`
	Security    string          `json:"security,omitempty"`
	Network     string          `json:"network,omitempty"`
	Flow        string          `json:"flow,omitempty"`
	SNI         string          `json:"sni,omitempty"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	PublicKey   string          `json:"public_key,omitempty"`
	ShortID     string          `json:"short_id,omitempty"`
	ALPN        []string        `json:"alpn,omitempty"`
	// Subscription is the id of the subscription file the server came from.
	// LoadSubscriptions fills it in; the file does not repeat it.
	Subscription string `json:"-"`
}

// ServerFingerprint names a server in a list a client holds - a button of
// /xray, a row of the Web UI: the first 8 hex digits of
// sha256("subscription|name|address|port"). The list can change between the
// moment it is shown and a tap on it - the subscription watch rotates
// endpoints, a refresh replaces a list - and the index alone then names
// another server.
func ServerFingerprint(s Server) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", s.Subscription, s.Name, s.Address, s.Port)))
	return hex.EncodeToString(sum[:4])
}

// ServerIPs returns every non-empty IP across servers, de-duplicated and
// sorted. xray.servers feeds TPROXY_BYPASS, so every configured server endpoint
// must be present (otherwise the proxy's own egress could be routed back through
// itself). The result is never nil, so an empty list marshals to [] not null.
func ServerIPs(servers []Server) []string {
	seen := make(map[string]bool)
	ips := make([]string, 0)
	for _, s := range servers {
		for _, ip := range s.IPs {
			if ip != "" && !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	sort.Strings(ips)
	return ips
}

type WebUIConfig struct {
	Port      int    `json:"port,omitempty"`
	CertFile  string `json:"cert_file,omitempty"`
	KeyFile   string `json:"key_file,omitempty"`
	JWTSecret string `json:"jwt_secret,omitempty"`
	LogLevel  string `json:"log_level,omitempty"` // debug, info, warn, error; empty means info
}

// MonitorConfig is the monitor section: how vpn-director-watchd checks the
// servers of every subscription. Every key is optional, and the daemon fills
// in its defaults (monitor.SettingsFrom). Enabled is a pointer so that a
// missing key reads as the default, true.
type MonitorConfig struct {
	Enabled         *bool  `json:"enabled,omitempty"`
	Interval        string `json:"interval,omitempty"`
	DeadIntervalMax string `json:"dead_interval_max,omitempty"`
	Concurrency     int    `json:"concurrency,omitempty"`
	LogLevel        string `json:"log_level,omitempty"`
	// SubscriptionRefresh is how often watchd downloads every subscription
	// with a link; "0" turns it off (monitor.SubscriptionRefreshFrom).
	SubscriptionRefresh string `json:"subscription_refresh,omitempty"`

	// concurrencySet distinguishes an explicit JSON zero from an absent key.
	concurrencySet bool
}

// UnmarshalJSON preserves whether concurrency was supplied.
func (c *MonitorConfig) UnmarshalJSON(data []byte) error {
	type plain MonitorConfig
	var decoded struct {
		plain
		Concurrency *int `json:"concurrency"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*c = MonitorConfig(decoded.plain)
	if decoded.Concurrency != nil {
		c.Concurrency = *decoded.Concurrency
		c.concurrencySet = true
	}
	return nil
}

// HasConcurrency reports an explicit JSON value or a nonzero value set by a caller.
func (c MonitorConfig) HasConcurrency() bool {
	return c.concurrencySet || c.Concurrency != 0
}

// MarshalJSON keeps an explicit zero across a daemon's config write.
func (c MonitorConfig) MarshalJSON() ([]byte, error) {
	type plain MonitorConfig
	var concurrency *int
	if c.HasConcurrency() {
		concurrency = &c.Concurrency
	}
	return json.Marshal(struct {
		plain
		Concurrency *int `json:"concurrency,omitempty"`
	}{plain: plain(c), Concurrency: concurrency})
}

type VPNDirectorConfig struct {
	DataDir            string                 `json:"data_dir"`
	WebUI              WebUIConfig            `json:"webui,omitempty"`
	Monitor            *MonitorConfig         `json:"monitor,omitempty"`
	PausedClients      []string               `json:"paused_clients,omitempty"`
	SelfControlClients []string               `json:"self_control_clients,omitempty"`
	TunnelDirector     TunnelDirectorConfig   `json:"tunnel_director"`
	Xray               XrayConfig             `json:"xray"`
	VPNOnly            *VPNOnlyConfig         `json:"vpn_only,omitempty"`
	Advanced           map[string]interface{} `json:"advanced,omitempty"`
}

type TunnelConfig struct {
	Clients []string `json:"clients"`
	Exclude []string `json:"exclude"`
	// Gateway is the next hop of the tunnel's default route on Keenetic
	// (spec 12): read by lib/platform/keenetic.sh for OpenVPN tunnels,
	// ignored elsewhere. Kept here so a save by a daemon does not drop it.
	Gateway string `json:"gateway,omitempty"`
}

type TunnelDirectorConfig struct {
	// Interfaces are the Linux interfaces Tunnel Director may route through
	// beside the firmware's tunnels (tunnel_director.interfaces,
	// lib/iftunnel.sh): a tunnel key equal to one of them is an interface
	// tunnel. Kept here so a save by a daemon does not drop the list.
	Interfaces []string `json:"interfaces,omitempty"`
	// Note: Go's json.Marshal sorts map keys alphabetically, so tunnel order
	// in saved JSON is deterministic. This matches jq 'keys[]' behavior.
	// If insertion-order priority is needed, this should be changed to a slice.
	Tunnels map[string]TunnelConfig `json:"tunnels"`
}

type XrayConfig struct {
	Clients        []string            `json:"clients"`
	Servers        []string            `json:"servers"`
	ExcludeIPs     []string            `json:"exclude_ips"`
	ExcludeSets    []string            `json:"exclude_sets"`
	ActiveServer   *ActiveServer       `json:"active_server,omitempty"`
	Failover       *XrayFailover       `json:"failover,omitempty"`
	PendingRestore *XrayPendingRestore `json:"pending_restore,omitempty"`
	// PreferredServer is the server the user chose while the subscription walk
	// has active_server on another one, and absent otherwise (RecordWalkedServer).
	PreferredServer *ActiveServer `json:"preferred_server,omitempty"`
}

// ActiveServer records which server the generated Xray config was built from.
// Nothing else can answer that: config.json holds only the outbound, and on a
// real subscription many entries share one endpoint - the router this was
// written for has 62 servers behind 9 address:port pairs and a single UUID, so
// eight names fit the running outbound equally well. Absent until something
// selects a server, and omitted from the file rather than written as null: a
// config that predates this field must not start claiming a server is active.
type ActiveServer struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	// Subscription is the id of the server's subscription. Two subscriptions
	// can name a server alike, and a record without it - one written before
	// subscriptions - matches no server.
	Subscription string `json:"subscription,omitempty"`
	// Seq counts the writes of this record. Two selections of the very same
	// server differ in nothing else, so it is what lets the subscription walk
	// tell a choice made while it was busy from the one it started out with.
	Seq int `json:"seq,omitempty"`
	// Identity is IdentityMark of the server the record was written from, and
	// Group its Group. watchd tells by them a server that changed in place or
	// moved from one that is current, and picks a replacement of the user's
	// group. configure.sh and older daemons write records without them; such a
	// record is checked by name, address and port.
	Identity string `json:"identity,omitempty"`
	Group    string `json:"group,omitempty"`
}

// NewActiveServer records the fields of s that identify it to a reader. The
// rest - UUID, REALITY keys - would put credentials in a file the Web UI hands
// out over /api/config; the mark is a hash that names none of them.
func NewActiveServer(s Server) *ActiveServer {
	return &ActiveServer{Name: s.Name, Address: s.Address, Port: s.Port, Subscription: s.Subscription,
		Identity: IdentityMark(s), Group: s.Group()}
}

// ActiveSeq is the write counter a carries, and zero for no record at all or
// one written before the counter existed.
func ActiveSeq(a *ActiveServer) int {
	if a == nil {
		return 0
	}
	return a.Seq
}

// RecordActiveServer names s as the running server, one write on from prev.
// Every writer of active_server goes through here - configure.sh, the one
// writer outside Go, moves the counter on the same way - so a reader that
// remembers the counter can tell that something was written even when the
// name, address and port it reads are the ones it saw before.
func RecordActiveServer(prev *ActiveServer, s Server) *ActiveServer {
	a := NewActiveServer(s)
	a.Seq = ActiveSeq(prev) + 1
	return a
}

// RecordWalkedServer names s as the running server for the subscription walk.
// The walk tries servers nobody chose, and one cut short - the bot restarted, a
// stop - leaves active_server on one of them. So the server the user chose is
// kept in preferred_server from the first record that leaves its choice until
// one comes back to it. A new address under the same name and kind is no move
// away: a subscription that rotates endpoints gives a name one every day. The
// same name in another subscription, or of another kind, is another server
// (SameChoice).
func RecordWalkedServer(cfg *VPNDirectorConfig, s Server) {
	x := &cfg.Xray
	switch {
	case x.PreferredServer != nil && SameChoice(x.PreferredServer, s):
		x.PreferredServer = nil
	case x.PreferredServer == nil && x.ActiveServer != nil && !SameChoice(x.ActiveServer, s):
		chosen := *x.ActiveServer
		chosen.Seq = 0
		x.PreferredServer = &chosen
	}
	x.ActiveServer = RecordActiveServer(x.ActiveServer, s)
}

// SameChoice reports whether s is the server the record a names as a choice:
// its subscription, its name and its kind (Group). A panel can give one name
// to several inbounds - Oslo over VLESS-REALITY and over Shadowsocks - and a
// server of another kind fares otherwise on a censored path, so it is another
// server. A record without a group - configure.sh's, an older daemon's, or one
// whose outbound does not parse - knows no kind, and its subscription and name
// decide.
func SameChoice(a *ActiveServer, s Server) bool {
	return a != nil && a.Subscription == s.Subscription && a.Name == s.Name &&
		(a.Group == "" || s.Group() == a.Group)
}

// SameChoiceRecord is SameChoice for the server another record b names: b's
// group stands for its kind. a is the choice, so a b without a group is not of
// a's kind when a has one.
func SameChoiceRecord(a, b *ActiveServer) bool {
	return a != nil && b != nil && a.Subscription == b.Subscription && a.Name == b.Name &&
		(a.Group == "" || b.Group == a.Group)
}

// RecordedIndex is the index in servers - the list of a's subscription - of
// the server the record a was written from: one with its name, address and
// port, of its kind (Group), that carries its identity mark, or else the
// first such. A panel can list twins of one name, address and port -
// inbounds of other kinds behind one port, or one kind with other keys - and
// only the kind and the mark tell which one the record names. A record
// without a group knows no kind, and one without a mark takes the first such.
// -1 when servers has none.
func RecordedIndex(a *ActiveServer, servers []Server) int {
	if a == nil {
		return -1
	}
	first := -1
	for i, s := range servers {
		if s.Name != a.Name || s.Address != a.Address || s.Port != a.Port || (a.Group != "" && s.Group() != a.Group) {
			continue
		}
		if a.Identity == "" || IdentityMark(s) == a.Identity {
			return i
		}
		if first < 0 {
			first = i
		}
	}
	return first
}

// ClientInfo represents a VPN client with its route and pause status.
type ClientInfo struct {
	IP          string `json:"ip"`
	Route       string `json:"route"`
	Paused      bool   `json:"paused"`
	SelfControl bool   `json:"self_control"`
}

// PlatformInfo is the document `vpn-director.sh platform` prints (spec 5.3):
// what the daemons know about the router without reading its firmware.
type PlatformInfo struct {
	Platform     string           `json:"platform"`
	Arch         string           `json:"arch"`
	PasswordFile string           `json:"password_file"`
	LANIfaces    []string         `json:"lan_ifaces"`
	WANIf        string           `json:"wan_if"`
	Tunnels      []PlatformTunnel `json:"tunnels"`
}

// PlatformTunnel is one tunnel Tunnel Director may route through, as
// `vpn-director.sh platform` lists it: a firmware VPN client, or an interface
// of tunnel_director.interfaces. ID is what tunnel_director.tunnels is keyed by.
type PlatformTunnel struct {
	ID          string `json:"id"`
	Iface       string `json:"iface"`
	Type        string `json:"type"` // openvpn, wireguard or interface
	Connected   bool   `json:"connected"`
	Description string `json:"description"`
}

// HasTunnel reports whether id is a tunnel the platform lists.
func (p PlatformInfo) HasTunnel(id string) bool {
	for _, t := range p.Tunnels {
		if t.ID == id {
			return true
		}
	}
	return false
}

// HasFirmwareTunnels reports whether the platform lists a tunnel of the
// firmware's: any entry but an interface of tunnel_director.interfaces. Only
// such an entry tells an answer from silence: KeeneticOS prints no firmware
// tunnel while RCI does not answer (spec 14), and the interfaces are listed
// whatever the firmware says.
func (p PlatformInfo) HasFirmwareTunnels() bool {
	for _, t := range p.Tunnels {
		if t.Type != "interface" {
			return true
		}
	}
	return false
}

// CollectClients builds a unified list of all clients from xray and tunnel_director sections.
// XrayInboundPorts reads advanced.xray.tproxy_port and advanced.xray.socks_port.
// A missing, non-numeric or non-positive value comes back as 0, which the Xray
// generator reads as "keep the port the template carries".
func XrayInboundPorts(cfg *VPNDirectorConfig) (tproxy, socks int) {
	if cfg == nil {
		return 0, 0
	}
	xray, ok := cfg.Advanced["xray"].(map[string]interface{})
	if !ok {
		return 0, 0
	}
	read := func(key string) int {
		// Numbers decoded from JSON into interface{} arrive as float64.
		v, ok := xray[key].(float64)
		if !ok || v <= 0 {
			return 0
		}
		return int(v)
	}
	return read("tproxy_port"), read("socks_port")
}

// RepointPausedClients rewrites paused entries onto the spelling the clients
// are stored under. lib/config.sh subtracts paused_clients by exact string, so
// a client rewritten from 1.2.3.4/32 to 1.2.3.4 silently resumes unless its
// paused entry follows. Entries matching no client are kept untouched.
func RepointPausedClients(paused []string, clients []ClientInfo) []string {
	stored := make(map[string]string, len(clients))
	for _, c := range clients {
		key := c.IP
		if norm, err := NormalizeClientAddr(c.IP); err == nil {
			key = norm
		}
		if _, seen := stored[key]; !seen {
			stored[key] = c.IP
		}
	}

	out := make([]string, 0, len(paused))
	seen := make(map[string]bool, len(paused))
	for _, entry := range paused {
		key := entry
		if norm, err := NormalizeClientAddr(entry); err == nil {
			key = norm
		}
		if s, ok := stored[key]; ok {
			entry = s
		}
		if seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

func CollectClients(cfg *VPNDirectorConfig) []ClientInfo {
	paused := make(map[string]bool, len(cfg.PausedClients))
	for _, ip := range cfg.PausedClients {
		paused[ip] = true
	}

	selfControlActive := func(ip string) bool {
		if _, singleHost := IsSingleHostIPv4(ip); !singleHost {
			return false
		}
		if !HasSelfControl(cfg, ip) {
			return false
		}
		_, _, covered := CoveringEntry(cfg, ip)
		return !covered
	}

	var clients []ClientInfo

	for _, ip := range cfg.Xray.Clients {
		clients = append(clients, ClientInfo{
			IP:          ip,
			Route:       "xray",
			Paused:      paused[ip],
			SelfControl: selfControlActive(ip),
		})
	}

	// Sort tunnel names for deterministic order
	tunnelNames := make([]string, 0, len(cfg.TunnelDirector.Tunnels))
	for name := range cfg.TunnelDirector.Tunnels {
		tunnelNames = append(tunnelNames, name)
	}
	sort.Strings(tunnelNames)

	for _, name := range tunnelNames {
		tunnel := cfg.TunnelDirector.Tunnels[name]
		for _, ip := range tunnel.Clients {
			clients = append(clients, ClientInfo{
				IP:          ip,
				Route:       name,
				Paused:      paused[ip],
				SelfControl: name != "main" && selfControlActive(ip),
			})
		}
	}

	return clients
}

func LoadVPNDirectorConfig(path string) (*VPNDirectorConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg VPNDirectorConfig
	return &cfg, json.Unmarshal(data, &cfg)
}

func SaveVPNDirectorConfig(path string, cfg *VPNDirectorConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'))
}

// writeFileAtomic writes data to path through a temp file in the same
// directory, fsyncs it, sets 0600 and renames it over path. A reader (the
// shell scripts, the other daemon) therefore never sees a partial file, a
// crash leaves either the old or the new content, and jwt_secret and server
// UUIDs stop being world-readable.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
