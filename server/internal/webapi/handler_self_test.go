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
	"time"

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
	if !st.TunnelsDegraded || len(st.Routes) != 2 || st.Routes[1].ID != "wgc1" || st.Routes[1].Type != "configured" || !st.Routes[1].Connected {
		t.Errorf("degraded status must ignore stale PlatformInfo on platErr: %+v", st)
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

	// Queued mutations must re-check StoppedMarker and SelfControlClients AFTER
	// acquiring OpMutex (Review Focus #4). Use a synchronized wrapper that
	// confirms precheckSelfMutation passed before mutating state and releasing
	// OpMutex, covering pause, resume, and route with zero data races.
	for _, tc := range []struct {
		name           string
		path           string
		body           string
		initialPaused  []string
		initialXray    []string
		initialWgc1    []string
		revokeInstead  bool
		expectedStatus int
		expectedCode   string
	}{
		{
			name:           "pause_stopped_after_precheck",
			path:           "/api/self/pause",
			initialXray:    []string{"192.168.50.10"},
			expectedStatus: http.StatusConflict,
			expectedCode:   `"vpn_stopped"`,
		},
		{
			name:           "resume_stopped_after_precheck",
			path:           "/api/self/resume",
			initialPaused:  []string{"192.168.50.10"},
			initialXray:    []string{"192.168.50.10"},
			expectedStatus: http.StatusConflict,
			expectedCode:   `"vpn_stopped"`,
		},
		{
			name:           "route_stopped_after_precheck",
			path:           "/api/self/route",
			body:           `{"route":"wgc1"}`,
			initialXray:    []string{"192.168.50.10"},
			expectedStatus: http.StatusConflict,
			expectedCode:   `"vpn_stopped"`,
		},
		{
			name:           "pause_revoked_after_precheck",
			path:           "/api/self/pause",
			initialXray:    []string{"192.168.50.10"},
			revokeInstead:  true,
			expectedStatus: http.StatusForbidden,
			expectedCode:   `"not_allowed"`,
		},
		{
			name:           "resume_revoked_after_precheck",
			path:           "/api/self/resume",
			initialPaused:  []string{"192.168.50.10"},
			initialXray:    []string{"192.168.50.10"},
			revokeInstead:  true,
			expectedStatus: http.StatusForbidden,
			expectedCode:   `"not_allowed"`,
		},
		{
			name:           "route_revoked_after_precheck",
			path:           "/api/self/route",
			body:           `{"route":"wgc1"}`,
			initialXray:    []string{"192.168.50.10"},
			revokeInstead:  true,
			expectedStatus: http.StatusForbidden,
			expectedCode:   `"not_allowed"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rcfg := &vpnconfig.VPNDirectorConfig{
				PausedClients:      tc.initialPaused,
				SelfControlClients: []string{"192.168.50.10"},
				Xray:               vpnconfig.XrayConfig{Clients: tc.initialXray},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: map[string]vpnconfig.TunnelConfig{
						"wgc1": {Clients: tc.initialWgc1},
					},
				},
			}
			rdeps, rmc, rmv := newSelfTestDeps(t, rcfg)
			precheckDone := make(chan struct{}, 2)
			hc := &syncHookConfig{
				inner: rmc,
				onLoad: func() {
					select {
					case precheckDone <- struct{}{}:
					default:
					}
				},
			}
			rdeps.Config = hc
			rrouter := NewRouter(rdeps, nil)

			rdeps.OpMutex.Lock()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				r := httptest.NewRecorder()
				rrouter.ServeHTTP(r, selfReq("POST", tc.path, "192.168.50.10:54321", tc.body))
				done <- r
			}()

			// Wait until precheckSelfMutation has loaded config (and for /route, checkClientRoute too).
			<-precheckDone
			if tc.path == "/api/self/route" {
				<-precheckDone
			}
			// Give the goroutine a brief moment to enter OpMutex.Lock().
			time.Sleep(15 * time.Millisecond)

			if tc.revokeInstead {
				if err := hc.UpdateVPNConfig(func(c *vpnconfig.VPNDirectorConfig) error {
					c.SelfControlClients = nil
					return nil
				}); err != nil {
					rdeps.OpMutex.Unlock()
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(rdeps.StoppedMarker, []byte("1"), 0600); err != nil {
					rdeps.OpMutex.Unlock()
					t.Fatal(err)
				}
			}
			rdeps.OpMutex.Unlock()

			got := <-done
			if got.Code != tc.expectedStatus || !strings.Contains(got.Body.String(), tc.expectedCode) || rmv.applyCalls != 0 {
				t.Fatalf("%s: code=%d applyCalls=%d body=%s", tc.name, got.Code, rmv.applyCalls, got.Body.String())
			}
		})
	}
}

type syncHookConfig struct {
	inner  *mockConfig
	onLoad func()
}

func (s *syncHookConfig) LoadVPNConfig() (*vpnconfig.VPNDirectorConfig, error) {
	s.inner.upd.Lock()
	cfg, err := s.inner.LoadVPNConfig()
	var cp *vpnconfig.VPNDirectorConfig
	if cfg != nil {
		raw, _ := json.Marshal(cfg)
		var cloned vpnconfig.VPNDirectorConfig
		_ = json.Unmarshal(raw, &cloned)
		cp = &cloned
	}
	s.inner.upd.Unlock()
	if s.onLoad != nil {
		s.onLoad()
	}
	return cp, err
}

func (s *syncHookConfig) LoadServers() ([]vpnconfig.Server, error) { return s.inner.LoadServers() }
func (s *syncHookConfig) LoadSubscriptions() ([]vpnconfig.Subscription, error) {
	return s.inner.LoadSubscriptions()
}
func (s *syncHookConfig) SaveSubscription(sub vpnconfig.Subscription) error {
	return s.inner.SaveSubscription(sub)
}
func (s *syncHookConfig) DeleteSubscription(id string) error { return s.inner.DeleteSubscription(id) }
func (s *syncHookConfig) UpdateVPNConfig(fn func(*vpnconfig.VPNDirectorConfig) error) error {
	return s.inner.UpdateVPNConfig(fn)
}
func (s *syncHookConfig) DataDir() (string, error) { return s.inner.DataDir() }
func (s *syncHookConfig) ScriptsDir() string       { return s.inner.ScriptsDir() }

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

func TestSelf_StagedFailoverRestoreRouteSelect(t *testing.T) {
	// During EnsureFailoverStaged, fo.Committed is true while the client is
	// temporarily on BOTH xray.clients and fo.Tunnel. Selecting fo.Tunnel must
	// detach failover, remove the client from xray.clients, and run Apply().
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10"},
		Xray: vpnconfig.XrayConfig{
			Clients: []string{"192.168.50.10"},
			Failover: &vpnconfig.XrayFailover{
				Tunnel:    "wgc1",
				Clients:   []string{"192.168.50.10"},
				Added:     []string{"192.168.50.10"},
				Committed: true,
			},
		},
		TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{
				"wgc1": {Clients: []string{"192.168.50.10"}},
			},
		},
	}
	deps, mc, mv := newSelfTestDeps(t, cfg)
	router := NewRouter(deps, nil)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/route", "192.168.50.10:54321", `{"route":"wgc1"}`))
	if rec.Code != http.StatusOK || mv.applyCalls != 1 {
		t.Fatalf("staged failover -> wgc1: code=%d applyCalls=%d body=%s", rec.Code, mv.applyCalls, rec.Body.String())
	}
	if len(mc.savedCfg.Xray.Clients) != 0 {
		t.Errorf("expected client removed from xray.clients, got %v", mc.savedCfg.Xray.Clients)
	}
	if mc.savedCfg.Xray.Failover != nil && len(mc.savedCfg.Xray.Failover.Clients) != 0 {
		t.Errorf("expected client detached from failover, got %+v", mc.savedCfg.Xray.Failover)
	}
	if got := mc.savedCfg.TunnelDirector.Tunnels["wgc1"].Clients; len(got) != 1 || got[0] != "192.168.50.10" {
		t.Errorf("expected client on wgc1, got %v", got)
	}
}

func TestSelf_StatusDegradesWhenFirmwareTunnelsSilent(t *testing.T) {
	// KeeneticOS silent RCI: platform exits 0 with only interface tunnels (awg1)
	// and no firmware tunnels (HasFirmwareTunnels() == false).
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"192.168.50.10"},
		TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{
				"Wireguard0": {Clients: []string{"192.168.50.10"}},
				"Wireguard1": {Clients: []string{"192.168.50.20"}},
			},
		},
	}
	deps, _, mv := newSelfTestDeps(t, cfg)
	mv.platform = vpnconfig.PlatformInfo{
		Platform: "keenetic",
		Tunnels: []vpnconfig.PlatformTunnel{
			{ID: "awg1", Type: "interface", Connected: false},
		},
	}
	router := NewRouter(deps, nil)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "192.168.50.10:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp selfStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.TunnelsDegraded {
		t.Fatalf("expected tunnels_degraded=true when firmware tunnels absent")
	}
	byID := make(map[string]selfRouteInfo)
	for _, r := range resp.Routes {
		byID[r.ID] = r
	}
	awg, ok := byID["awg1"]
	if !ok || awg.Type != "interface" || awg.Connected {
		t.Errorf("expected interface tunnel awg1 with real connected=false, got %+v (ok=%v)", awg, ok)
	}
	for _, want := range []string{"Wireguard0", "Wireguard1"} {
		rt, ok := byID[want]
		if !ok || rt.Type != "configured" || !rt.Connected {
			t.Errorf("expected configured tunnel %s connected=true in degraded mode, got %+v (ok=%v)", want, rt, ok)
		}
	}
}

func TestSelf_RouteDevModeLocalhostAndRefreshesPlatformCache(t *testing.T) {
	cfg := &vpnconfig.VPNDirectorConfig{
		SelfControlClients: []string{"127.0.0.1"},
		Xray:               vpnconfig.XrayConfig{Clients: []string{"127.0.0.1"}},
		TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{
				"wgc1": {},
			},
		},
	}
	deps, _, mv := newSelfTestDeps(t, cfg)
	deps.DevMode = true
	mv.platform = vpnconfig.PlatformInfo{
		Platform: "merlin",
		Tunnels:  []vpnconfig.PlatformTunnel{{ID: "wgc1", Type: "wireguard", Connected: false}},
	}
	router := NewRouter(deps, nil)

	// Warm platformCache with wgc1 Connected=false.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "127.0.0.1:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("initial GET /api/self: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Flip platform tunnel to Connected=true, then move 127.0.0.1 -> wgc1.
	mv.mu.Lock()
	mv.platform.Tunnels[0].Connected = true
	mv.mu.Unlock()

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("POST", "/api/self/route", "127.0.0.1:54321", `{"route":"wgc1"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("dev mode POST /api/self/route: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Subsequent GET /api/self (without ?refresh=1) must observe the refreshed platformCache.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, selfReq("GET", "/api/self", "127.0.0.1:54321", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("post-move GET /api/self: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp selfStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	found := false
	for _, r := range resp.Routes {
		if r.ID == "wgc1" {
			found = true
			if !r.Connected {
				t.Errorf("expected refreshed platformCache with wgc1 connected=true, got false")
			}
		}
	}
	if !found {
		t.Fatalf("wgc1 missing from routes: %+v", resp.Routes)
	}
}
