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
			"192.168.50.0/24",
			"192.168.50.30",
		},
		Xray: XrayConfig{
			Clients: []string{"192.168.50.10/32", "192.168.50.0/24"},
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
	if byKey["xray|192.168.50.0/24"].SelfControl {
		t.Error("expected subnet 192.168.50.0/24 to have SelfControl=false")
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
