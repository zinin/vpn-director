package webapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

func selfReq(method, target, remoteAddr, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.RemoteAddr = remoteAddr
	if method == http.MethodPost {
		req.Header.Set("X-VPN-Director-Self", "1")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	return req
}

func newSelfTestDeps(t *testing.T, cfg *vpnconfig.VPNDirectorConfig) (*Deps, *mockConfig, *mockVPN) {
	t.Helper()
	deps := newTestDeps(t)
	mc := &mockConfig{cfg: cfg}
	mv := &mockVPN{
		platform: vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels: []vpnconfig.PlatformTunnel{
				{ID: "wgc1", Iface: "wgc1", Type: "wireguard", Connected: true, Description: "Germany"},
				{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: false, Description: "Netherlands"},
			},
		},
	}
	deps.Config = mc
	deps.VPN = mv
	deps.StoppedMarker = filepath.Join(t.TempDir(), "stopped")
	return deps, mc, mv
}

func TestSelf_CallerIPExtraction(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10", "127.0.0.1"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10", "127.0.0.1"}},
	}
	deps, _, _ := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	// IPv4-mapped IPv6 unmaps cleanly to 192.168.50.10 (Review Focus #2).
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "[::ffff:192.168.50.10]:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("mapped IPv4: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var okResp selfStatusResponse
	if err := json.NewDecoder(rec.Body).Decode(&okResp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if okResp.IP != "192.168.50.10" || okResp.Service != "vpn-director" {
		t.Errorf("unexpected response: %+v", okResp)
	}

	// Spoofed X-Forwarded-For / X-Real-IP from another LAN host is ignored (Review Focus #2).
	req := selfReq("GET", "/api/self", "192.168.50.99:54321", "")
	req.Header.Set("X-Forwarded-For", "192.168.50.10")
	req.Header.Set("X-Real-IP", "192.168.50.10")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed headers: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	var errResp map[string]string
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp["error"] != "not_allowed" || errResp["ip"] != "192.168.50.99" || errResp["service"] != "vpn-director" {
		t.Errorf("spoofed headers body = %v", errResp)
	}

	// True IPv6 is rejected with ipv4_required.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "[fe80::1]:54321", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ipv6: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	errResp = map[string]string{}
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp["error"] != "ipv4_required" || errResp["service"] != "vpn-director" {
		t.Errorf("ipv6 body = %v", errResp)
	}

	// Non-RFC1918 WAN IP is rejected with forbidden (no ip echoed).
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "203.0.113.5:54321", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wan: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	errResp = map[string]string{}
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp["error"] != "forbidden" || errResp["ip"] != "" {
		t.Errorf("wan body = %v", errResp)
	}

	// 127.0.0.1 rejected in prod, allowed in DevMode.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "127.0.0.1:54321", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("loopback prod: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	deps.DevMode = true
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "127.0.0.1:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback dev: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSelf_EligibilityAndLegacySlash32(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10", "192.168.50.20", "192.168.50.30"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10/32", "192.168.50.0/24"}},
		TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{
				"main": {Clients: []string{"192.168.50.30"}},
			},
		},
	}
	deps, mc, _ := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	// Subnet-only match (192.168.50.20 is in 192.168.50.0/24, not listed individually) -> 403 not_allowed.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.20:54321", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("subnet-only: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	var errResp map[string]string
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp["service"] != "vpn-director" || errResp["error"] != "not_allowed" || errResp["ip"] != "192.168.50.20" {
		t.Errorf("subnet-only body = %v", errResp)
	}

	// main-only client -> 403 not_allowed.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.30:54321", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("main-only: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// Legacy /32 client gets 200 and pause writes exact stored spelling into PausedClients (Review Focus #1).
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy /32 GET: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy /32 pause: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(mc.savedCfg.PausedClients) != 1 || mc.savedCfg.PausedClients[0] != "192.168.50.10/32" {
		t.Errorf("PausedClients = %v, want [192.168.50.10/32]", mc.savedCfg.PausedClients)
	}
}

func TestSelf_StatusFailoverDegradedAndStopped(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10"}},
		TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{
				"wgc1": {Clients: []string{}},
			},
		},
	}
	deps, _, mv := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	// Normal active state + cache check.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var st selfStatusResponse
	if err := json.NewDecoder(rec.Body).Decode(&st); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if st.Service != "vpn-director" || !st.Active || st.Paused || st.Stopped || st.Route != "xray" || st.EffectiveRoute != "xray" || st.Failover {
		t.Errorf("unexpected status: %+v", st)
	}
	if len(st.Routes) != 3 || st.Routes[0].ID != "xray" || st.Routes[1].ID != "wgc1" || !st.Routes[1].Connected || st.Routes[2].ID != "ovpnc1" || st.Routes[2].Connected {
		t.Errorf("unexpected routes: %+v", st.Routes)
	}

	// Second call hits cache; ?refresh=1 bypasses cache.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.10:54321", ""))
	if mv.platformCallCount() != 1 {
		t.Fatalf("expected 1 platform call (cached), got %d", mv.platformCallCount())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self?refresh=1", "192.168.50.10:54321", ""))
	if mv.platformCallCount() != 2 {
		t.Fatalf("expected 2 platform calls after refresh=1, got %d", mv.platformCallCount())
	}

	// Committed failover reports route="xray", effective_route="wgc1", failover=true.
	cfg.Xray.Clients = nil
	cfg.Xray.Failover = &vpnconfig.XrayFailover{
		Tunnel:    "wgc1",
		Clients:   []string{"192.168.50.10"},
		Added:     []string{"192.168.50.10"},
		Committed: true,
	}
	cfg.TunnelDirector.Tunnels["wgc1"] = vpnconfig.TunnelConfig{Clients: []string{"192.168.50.10"}}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("failover GET: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	st = selfStatusResponse{}
	_ = json.NewDecoder(rec.Body).Decode(&st)
	if st.Route != "xray" || st.EffectiveRoute != "wgc1" || !st.Failover {
		t.Errorf("failover status = %+v", st)
	}

	// Degraded platform still returns 200 with tunnels_degraded=true and configured tunnels.
	mv.platformErr = errors.New("rci down")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self?refresh=1", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("degraded GET: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	st = selfStatusResponse{}
	_ = json.NewDecoder(rec.Body).Decode(&st)
	if !st.TunnelsDegraded || len(st.Routes) < 2 {
		t.Errorf("degraded status = %+v", st)
	}

	// StoppedMarker marks stopped=true, active=false.
	if err := os.WriteFile(deps.StoppedMarker, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.10:54321", ""))
	st = selfStatusResponse{}
	_ = json.NewDecoder(rec.Body).Decode(&st)
	if !st.Stopped || st.Active {
		t.Errorf("stopped status = %+v", st)
	}
}

func TestSelf_CSRFDefense(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10"}},
	}
	deps, _, _ := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	// Missing X-VPN-Director-Self header on all three mutating routes -> 403 csrf_required.
	for _, tc := range []struct{ path, body string }{
		{"/api/self/pause", ""},
		{"/api/self/resume", ""},
		{"/api/self/route", `{"route":"wgc1"}`},
	} {
		req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		req.RemoteAddr = "192.168.50.10:54321"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"csrf_required"`) {
			t.Errorf("%s missing header: got %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}

	// Origin header rejected.
	req := selfReq("POST", "/api/self/pause", "192.168.50.10:54321", "")
	req.Header.Set("Origin", "https://evil.test")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Origin header: expected 403, got %d", rec.Code)
	}

	// Sec-Fetch-Site: cross-site rejected; none allowed.
	req = selfReq("POST", "/api/self/pause", "192.168.50.10:54321", "")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site cross-site: expected 403, got %d", rec.Code)
	}

	// Non-JSON Content-Type on /api/self/route -> 415.
	req = selfReq("POST", "/api/self/route", "192.168.50.10:54321", `{"route":"wgc1"}`)
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain route: expected 415, got %d: %s", rec.Code, rec.Body.String())
	}

	// Sec-Fetch-Site: none with valid header succeeds.
	req = selfReq("POST", "/api/self/pause", "192.168.50.10:54321", "")
	req.Header.Set("Sec-Fetch-Site", "none")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Sec-Fetch-Site none: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSelf_PauseResumeIdempotentAndStopFence(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10"}},
	}
	deps, _, mv := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	// First pause applies once; second pause is idempotent no-op.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK || mv.applyCalls != 1 {
		t.Fatalf("pause 1: code=%d applyCalls=%d", rec.Code, mv.applyCalls)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK || mv.applyCalls != 1 {
		t.Fatalf("pause 2 (idempotent): code=%d applyCalls=%d", rec.Code, mv.applyCalls)
	}

	// First resume applies; second resume is idempotent no-op.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/resume", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK || mv.applyCalls != 2 {
		t.Fatalf("resume 1: code=%d applyCalls=%d", rec.Code, mv.applyCalls)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/resume", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK || mv.applyCalls != 2 {
		t.Fatalf("resume 2 (idempotent): code=%d applyCalls=%d", rec.Code, mv.applyCalls)
	}

	// Queued mutation must re-check StoppedMarker after acquiring OpMutex (Review Focus #4).
	deps.OpMutex.Lock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRecorder()
		router.ServeHTTP(r, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
		done <- r
	}()
	// Wait until the goroutine is blocked on OpMutex (small yield) then create StoppedMarker.
	if err := os.WriteFile(deps.StoppedMarker, []byte("1"), 0600); err != nil {
		deps.OpMutex.Unlock()
		t.Fatal(err)
	}
	deps.OpMutex.Unlock()
	rec = <-done
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"vpn_stopped"`) || mv.applyCalls != 2 {
		t.Fatalf("queued stop race: code=%d applyCalls=%d body=%s", rec.Code, mv.applyCalls, rec.Body.String())
	}
	_ = os.Remove(deps.StoppedMarker)

	// Queued mutation must re-check SelfControlClients after acquiring OpMutex (Review Focus #4).
	deps.OpMutex.Lock()
	done2 := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRecorder()
		router.ServeHTTP(r, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
		done2 <- r
	}()
	cfg.SelfControlClients = nil
	deps.OpMutex.Unlock()
	rec = <-done2
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"not_allowed"`) || mv.applyCalls != 2 {
		t.Fatalf("queued revoke race: code=%d applyCalls=%d body=%s", rec.Code, mv.applyCalls, rec.Body.String())
	}
}

func TestSelf_RouteMoveAndCommittedFailover(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		PausedClients:      []string{"192.168.50.10"},
		SelfControlClients: []string{"192.168.50.10"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10"}, ExcludeSets: []string{"ru"}},
		TunnelDirector:     vpnconfig.TunnelDirectorConfig{Tunnels: map[string]vpnconfig.TunnelConfig{}},
	}
	deps, mc, mv := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	// Rejects "main".
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/route", "192.168.50.10:54321", `{"route":"main"}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("route=main: expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Moving xray -> wgc1 applies once and preserves paused state.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/route", "192.168.50.10:54321", `{"route":"wgc1"}`))
	if rec.Code != http.StatusOK || mv.applyCalls != 1 {
		t.Fatalf("move to wgc1: code=%d applyCalls=%d body=%s", rec.Code, mv.applyCalls, rec.Body.String())
	}
	if len(mc.savedCfg.PausedClients) != 1 || mc.savedCfg.PausedClients[0] != "192.168.50.10" {
		t.Errorf("paused state lost on move: %v", mc.savedCfg.PausedClients)
	}

	// Committed failover: route="xray" is no-op; route=fo.Tunnel detaches failover with NO Apply.
	cfg.PausedClients = nil
	cfg.Xray.Clients = nil
	cfg.Xray.Failover = &vpnconfig.XrayFailover{
		Tunnel:    "wgc1",
		Clients:   []string{"192.168.50.10"},
		Added:     []string{"192.168.50.10"},
		Committed: true,
	}
	cfg.TunnelDirector.Tunnels["wgc1"] = vpnconfig.TunnelConfig{Clients: []string{"192.168.50.10"}}
	mc.savedCfg = nil

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/route", "192.168.50.10:54321", `{"route":"xray"}`))
	if rec.Code != http.StatusOK || mc.savedCfg != nil || mv.applyCalls != 1 {
		t.Fatalf("failover route=xray: code=%d saved=%v applyCalls=%d", rec.Code, mc.savedCfg != nil, mv.applyCalls)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/route", "192.168.50.10:54321", `{"route":"wgc1"}`))
	if rec.Code != http.StatusOK || mc.savedCfg == nil || mv.applyCalls != 1 {
		t.Fatalf("failover route=wgc1: code=%d saved=%v applyCalls=%d body=%s", rec.Code, mc.savedCfg != nil, mv.applyCalls, rec.Body.String())
	}
	if len(mc.savedCfg.Xray.Failover.Clients) != 0 {
		t.Errorf("expected failover detached, got %+v", mc.savedCfg.Xray.Failover)
	}
}

func TestSelf_MutationRateLimit(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		PausedClients:      []string{"192.168.50.10"},
		SelfControlClients: []string{"192.168.50.10"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"192.168.50.10"}},
	}
	deps, _, _ := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: expected 200, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/pause", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"rate_limited"`) {
		t.Fatalf("11th attempt: expected 429 rate_limited, got %d: %s", rec.Code, rec.Body.String())
	}
}
