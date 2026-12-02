package vpnconfig

import (
	"reflect"
	"testing"
)

func TestIsSingleHostIPv4(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"192.168.50.10", "192.168.50.10", true},
		{"192.168.50.10/32", "192.168.50.10", true},
		{" 10.0.0.5 ", "10.0.0.5", true},
		{"172.16.1.2", "172.16.1.2", true},
		{"172.31.255.254/32", "172.31.255.254", true},
		{"192.168.50.0/24", "", false},
		{"10.0.0.0/8", "", false},
		{"8.8.8.8", "", false},
		{"127.0.0.1", "", false},
		{"172.15.0.1", "", false},
		{"172.32.0.1", "", false},
		{"::1", "", false},
		{"invalid", "", false},
		{"", "", false},
	}

	for _, tc := range cases {
		got, ok := IsSingleHostIPv4(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("IsSingleHostIPv4(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestSelfControl_SetHasRemove(t *testing.T) {
	cfg := &VPNDirectorConfig{}

	SetSelfControl(cfg, "192.168.50.10/32", true)
	SetSelfControl(cfg, "192.168.50.10", true)
	if !reflect.DeepEqual(cfg.SelfControlClients, []string{"192.168.50.10"}) {
		t.Fatalf("SelfControlClients = %v, want [192.168.50.10]", cfg.SelfControlClients)
	}
	if !HasSelfControl(cfg, "192.168.50.10") {
		t.Error("HasSelfControl(bare) = false, want true")
	}
	if !HasSelfControl(cfg, "192.168.50.10/32") {
		t.Error("HasSelfControl(/32) = false, want true")
	}
	if HasSelfControl(cfg, "192.168.50.11") {
		t.Error("HasSelfControl(other) = true, want false")
	}

	// Legacy /32 spelling already in config must also match and be removed cleanly.
	cfg.SelfControlClients = []string{"192.168.50.10/32", "192.168.50.20"}
	if !HasSelfControl(cfg, "192.168.50.10") {
		t.Error("HasSelfControl against legacy /32 entry = false, want true")
	}
	RemoveSelfControl(cfg, "192.168.50.10")
	if !reflect.DeepEqual(cfg.SelfControlClients, []string{"192.168.50.20"}) {
		t.Errorf("after RemoveSelfControl: %v, want [192.168.50.20]", cfg.SelfControlClients)
	}
}

func TestCollectClients_SelfControl(t *testing.T) {
	cfg := &VPNDirectorConfig{
		SelfControlClients: []string{
			"192.168.50.10",
			"192.168.50.20",
			"192.168.60.0/24",
			"192.168.60.10",
			"192.168.50.30",
		},
		Xray: XrayConfig{
			Clients: []string{"192.168.50.10/32", "192.168.60.0/24", "192.168.60.10"},
		},
		TunnelDirector: TunnelDirectorConfig{
			Tunnels: map[string]TunnelConfig{
				"wgc1": {Clients: []string{"192.168.50.20"}},
				"main": {Clients: []string{"192.168.50.30"}},
			},
		},
	}

	got := CollectClients(cfg)
	byKey := make(map[string]ClientInfo, len(got))
	for _, c := range got {
		byKey[c.Route+"|"+c.IP] = c
	}

	if !byKey["xray|192.168.50.10/32"].SelfControl {
		t.Error("expected 192.168.50.10/32 on xray to have SelfControl=true")
	}
	if !byKey["wgc1|192.168.50.20"].SelfControl {
		t.Error("expected 192.168.50.20 on wgc1 to have SelfControl=true")
	}
	if byKey["xray|192.168.60.0/24"].SelfControl {
		t.Error("expected subnet 192.168.60.0/24 to have SelfControl=false")
	}
	if byKey["xray|192.168.60.10"].SelfControl {
		t.Error("expected covered client 192.168.60.10 to have SelfControl=false")
	}
	if !HasSelfControl(cfg, "192.168.60.10") {
		t.Error("expected stored self_control_clients entry for covered client to stay intact")
	}
	if byKey["main|192.168.50.30"].SelfControl {
		t.Error("expected client on main to have SelfControl=false")
	}
	if !ClientHasNonMainRoute(cfg, "192.168.50.10") {
		t.Error("expected ClientHasNonMainRoute(192.168.50.10) = true")
	}
	if ClientHasNonMainRoute(cfg, "192.168.50.30") {
		t.Error("expected ClientHasNonMainRoute(main-only) = false")
	}
}

func TestCoveringEntry(t *testing.T) {
	t.Run("xray_slash24_and_paused_entry", func(t *testing.T) {
		cfg := &VPNDirectorConfig{
			PausedClients: []string{"192.168.50.0/24"},
			Xray:          XrayConfig{Clients: []string{"192.168.50.10/32", "192.168.50.0/24"}},
		}
		route, entry, ok := CoveringEntry(cfg, "192.168.50.10")
		if !ok || route != "xray" || entry != "192.168.50.0/24" {
			t.Fatalf("got (%q, %q, %v), want (xray, 192.168.50.0/24, true)", route, entry, ok)
		}
	})

	t.Run("main_slash24_covers", func(t *testing.T) {
		cfg := &VPNDirectorConfig{
			TunnelDirector: TunnelDirectorConfig{
				Tunnels: map[string]TunnelConfig{
					"wgc1": {Clients: []string{"192.168.50.10"}},
					"main": {Clients: []string{"192.168.50.0/24"}},
				},
			},
		}
		route, entry, ok := CoveringEntry(cfg, "192.168.50.10")
		if !ok || route != "main" || entry != "192.168.50.0/24" {
			t.Fatalf("got (%q, %q, %v), want (main, 192.168.50.0/24, true)", route, entry, ok)
		}
	})

	t.Run("tunnel_slash16_covers_in_sorted_order", func(t *testing.T) {
		cfg := &VPNDirectorConfig{
			TunnelDirector: TunnelDirectorConfig{
				Tunnels: map[string]TunnelConfig{
					"wgc2": {Clients: []string{"10.20.0.0/16"}},
					"awg1": {Clients: []string{"10.20.0.0/16"}},
				},
			},
		}
		route, entry, ok := CoveringEntry(cfg, "10.20.30.40")
		if !ok || route != "awg1" || entry != "10.20.0.0/16" {
			t.Fatalf("got (%q, %q, %v), want (awg1, 10.20.0.0/16, true)", route, entry, ok)
		}
	})

	t.Run("own_slash32_and_other_slash32_do_not_cover", func(t *testing.T) {
		cfg := &VPNDirectorConfig{
			Xray: XrayConfig{Clients: []string{"192.168.50.10/32", "192.168.50.11/32"}},
			TunnelDirector: TunnelDirectorConfig{
				Tunnels: map[string]TunnelConfig{
					"wgc1": {Clients: []string{"192.168.50.10", "192.168.50.12/32"}},
				},
			},
		}
		if route, entry, ok := CoveringEntry(cfg, "192.168.50.10"); ok {
			t.Fatalf("expected no covering entry for /32 hosts, got (%q, %q)", route, entry)
		}
	})

	t.Run("unparsable_entries_skipped", func(t *testing.T) {
		cfg := &VPNDirectorConfig{
			Xray: XrayConfig{Clients: []string{"not-an-ip", "::1", "192.168.50.0/99"}},
			TunnelDirector: TunnelDirectorConfig{
				Tunnels: map[string]TunnelConfig{
					"wgc1": {Clients: []string{"bad-entry", "192.168.50.0/24"}},
				},
			},
		}
		route, entry, ok := CoveringEntry(cfg, "192.168.50.10")
		if !ok || route != "wgc1" || entry != "192.168.50.0/24" {
			t.Fatalf("got (%q, %q, %v), want (wgc1, 192.168.50.0/24, true)", route, entry, ok)
		}
	})

	t.Run("invalid_or_non_host_addr_and_nil_cfg", func(t *testing.T) {
		cfg := &VPNDirectorConfig{
			Xray: XrayConfig{Clients: []string{"192.168.50.0/24"}},
		}
		for _, bad := range []string{"", "invalid", "::1", "192.168.50.0/24"} {
			if route, entry, ok := CoveringEntry(cfg, bad); ok {
				t.Errorf("CoveringEntry(%q) = (%q, %q, true), want false", bad, route, entry)
			}
		}
		if _, _, ok := CoveringEntry(nil, "192.168.50.10"); ok {
			t.Error("CoveringEntry(nil, ...) = true, want false")
		}
	})
}

func TestPruneSelfControl(t *testing.T) {
	// nil config is a no-op.
	PruneSelfControl(nil)

	cfg := &VPNDirectorConfig{
		SelfControlClients: []string{
			"192.168.50.10",    // kept: single-host on xray (bare)
			"192.168.50.11/32", // kept: single-host on tunnel, original spelling preserved
			"192.168.50.12",    // kept: bare permission matching legacy /32 client on xray
			"192.168.50.99",    // dropped: no client entry
			"192.168.50.30",    // dropped: only on main
			"192.168.60.20",    // dropped: covered only by subnet entry
			"not-an-ip",        // dropped: unparsable
			"192.168.60.10",    // kept: single-host on xray even though also covered by /24
		},
		Xray: XrayConfig{
			Clients: []string{
				"192.168.50.10",
				"192.168.50.12/32",
				"192.168.60.0/24",
				"192.168.60.10",
			},
		},
		TunnelDirector: TunnelDirectorConfig{
			Tunnels: map[string]TunnelConfig{
				"wgc1": {Clients: []string{"192.168.50.11"}},
				"main": {Clients: []string{"192.168.50.30"}},
			},
		},
	}

	PruneSelfControl(cfg)

	want := []string{
		"192.168.50.10",
		"192.168.50.11/32",
		"192.168.50.12",
		"192.168.60.10",
	}
	if !reflect.DeepEqual(cfg.SelfControlClients, want) {
		t.Fatalf("SelfControlClients = %v, want %v", cfg.SelfControlClients, want)
	}

	// Leaves SelfControlClients nil when nothing remains.
	allStale := &VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.99", "not-an-ip"},
	}
	PruneSelfControl(allStale)
	if allStale.SelfControlClients != nil {
		t.Fatalf("expected nil SelfControlClients when nothing remains, got %#v", allStale.SelfControlClients)
	}
}

func TestMoveClient_SelfControlPreservedOnTunnelRevokedOnMain(t *testing.T) {
	cfg := movable()
	cfg.SelfControlClients = []string{"192.168.50.10"}

	if got := MoveClient(cfg, "192.168.50.10", "wgc1"); got != ClientMoved {
		t.Fatalf("MoveClient to wgc1 = %v, want ClientMoved", got)
	}
	if !HasSelfControl(cfg, "192.168.50.10") {
		t.Error("expected self-control to survive move to wgc1")
	}

	if got := MoveClient(cfg, "192.168.50.10", "main"); got != ClientMoved {
		t.Fatalf("MoveClient to main = %v, want ClientMoved", got)
	}
	if HasSelfControl(cfg, "192.168.50.10") {
		t.Errorf("expected self-control to be revoked on move to main, got %v", cfg.SelfControlClients)
	}
}
