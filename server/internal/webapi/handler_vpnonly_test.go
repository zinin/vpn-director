package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

func TestHandleGetVPNOnly_HealthyEnabled(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	deps.VPN = &mockVPN{
		vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     []string{"anthropic"},
			Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
			Layer1OK:     true,
			Layer2Active: true,
			Layer2Routes: 3,
			IPv6Enabled:  false,
			LastError:    "",
		},
	}

	req := httptest.NewRequest("GET", "/api/vpn-only", nil)
	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp vpnOnlyResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.RuntimeKnown {
		t.Errorf("runtime_known = false, want true")
	}
	if resp.RuntimeError != "" {
		t.Errorf("runtime_error = %q, want empty", resp.RuntimeError)
	}
	if resp.IPv6Enabled {
		t.Errorf("ipv6_enabled = true, want false")
	}
	if !resp.Layer1OK || !resp.Layer2Active || resp.Layer2Routes != 3 {
		t.Errorf("layers = (l1=%v, l2=%v, routes=%d), want (true, true, 3)", resp.Layer1OK, resp.Layer2Active, resp.Layer2Routes)
	}
	if resp.LastError != "" {
		t.Errorf("last_error = %q, want empty", resp.LastError)
	}
	if want := len(vpnconfig.KnownVPNOnlyServices()); len(resp.Services) != want {
		t.Fatalf("len(services) = %d, want %d (one per catalog service)", len(resp.Services), want)
	}
	svc := resp.Services[0]
	if svc.ID != "anthropic" || svc.Name != "Anthropic" || svc.ASN != "AS399358" {
		t.Errorf("unexpected service metadata: %+v", svc)
	}
	wantCIDRs := []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"}
	if !reflect.DeepEqual(svc.CIDRs, wantCIDRs) {
		t.Errorf("cidrs = %v, want %v", svc.CIDRs, wantCIDRs)
	}
	if !svc.Configured {
		t.Errorf("configured = false, want true")
	}
	if !svc.Active {
		t.Errorf("active = false, want true")
	}
}

func TestHandleGetVPNOnly_DegradedWithIPv6(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	// Even when status.Active is true (e.g. Layer 2 routes remain), Layer1OK=false
	// means kernel enforcement is degraded and service active MUST be false.
	deps.VPN = &mockVPN{
		vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     []string{"anthropic"},
			Layer1OK:     false,
			Layer2Active: true,
			Layer2Routes: 3,
			IPv6Enabled:  true,
			LastError:    "iptables filter chain VPD_VPN_ONLY missing",
		},
	}

	req := httptest.NewRequest("GET", "/api/vpn-only", nil)
	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp vpnOnlyResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.RuntimeKnown {
		t.Errorf("runtime_known = false, want true")
	}
	if !resp.IPv6Enabled {
		t.Errorf("ipv6_enabled = false, want true")
	}
	if resp.Layer1OK {
		t.Errorf("layer1_ok = true, want false")
	}
	if !resp.Layer2Active || resp.Layer2Routes != 3 {
		t.Errorf("layer2 = (%v, %d), want (true, 3)", resp.Layer2Active, resp.Layer2Routes)
	}
	if resp.LastError != "iptables filter chain VPD_VPN_ONLY missing" {
		t.Errorf("last_error = %q, want preserved error", resp.LastError)
	}
	if want := len(vpnconfig.KnownVPNOnlyServices()); len(resp.Services) != want {
		t.Fatalf("len(services) = %d, want %d (one per catalog service)", len(resp.Services), want)
	}
	if !resp.Services[0].Configured {
		t.Errorf("configured = false, want true")
	}
	if resp.Services[0].Active {
		t.Errorf("active = true when layer1_ok is false; must be false")
	}
}

func TestHandleGetVPNOnly_ServiceNotInRuntimeServicesIsNotActive(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	deps.VPN = &mockVPN{
		vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
			Active:   true,
			Services: []string{}, // anthropic absent from live kernel services list
			Layer1OK: true,
		},
	}

	req := httptest.NewRequest("GET", "/api/vpn-only", nil)
	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp vpnOnlyResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.RuntimeKnown {
		t.Errorf("runtime_known = false, want true")
	}
	if want := len(vpnconfig.KnownVPNOnlyServices()); len(resp.Services) != want {
		t.Fatalf("len(services) = %d, want %d (one per catalog service)", len(resp.Services), want)
	}
	if !resp.Services[0].Configured {
		t.Errorf("configured = false, want true")
	}
	if resp.Services[0].Active {
		t.Errorf("active = true when service is not listed in status.Services; must be false")
	}
}

func TestHandleGetVPNOnly_RuntimeStatusErrorNeverFakesActive(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	deps.VPN = &mockVPN{
		vpnOnlyStatusErr: errors.New("status vpn-only failed (exit 1): [WARN] check\n[ERROR] iptables failed\n"),
	}

	req := httptest.NewRequest("GET", "/api/vpn-only", nil)
	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on runtime status error, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp vpnOnlyResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.RuntimeKnown {
		t.Errorf("runtime_known = true, want false")
	}
	if resp.RuntimeError == "" {
		t.Errorf("runtime_error must be non-empty when VPNOnlyStatus fails")
	}
	if resp.RuntimeError != "[ERROR] iptables failed" {
		t.Errorf("runtime_error = %q, want last error line", resp.RuntimeError)
	}
	if resp.Layer1OK || resp.Layer2Active || resp.Layer2Routes != 0 || resp.IPv6Enabled {
		t.Errorf("runtime fields must be zeroed when runtime_known is false: %+v", resp)
	}
	if want := len(vpnconfig.KnownVPNOnlyServices()); len(resp.Services) != want {
		t.Fatalf("len(services) = %d, want %d (one per catalog service)", len(resp.Services), want)
	}
	if !resp.Services[0].Configured {
		t.Errorf("configured = false, want true")
	}
	if resp.Services[0].Active {
		t.Errorf("active = true when runtime_known is false; must never fake active from config")
	}
}

func TestHandleGetVPNOnly_ConfigLoadError(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{err: errors.New("read failed")}

	req := httptest.NewRequest("GET", "/api/vpn-only", nil)
	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHandleSetVPNOnly_Enable(t *testing.T) {
	mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
	vpn := &mockVPN{}
	deps := newTestDeps(t)
	deps.Config = mc
	deps.VPN = vpn

	req := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`))
	rec := httptest.NewRecorder()
	handleSetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]bool
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp["ok"] {
		t.Errorf("expected ok: true, got %v", resp)
	}
	if vpn.applyVPNOnlyCalls != 1 {
		t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
	}
	if vpn.applyCalls != 0 {
		t.Errorf("applyCalls = %d, want 0 (must NOT call full Apply)", vpn.applyCalls)
	}
	if mc.savedCfg == nil {
		t.Fatal("expected config to be saved")
	}
	raw, err := json.Marshal(mc.savedCfg)
	if err != nil {
		t.Fatalf("marshal saved config: %v", err)
	}
	if !strings.Contains(string(raw), `"vpn_only":{"services":["anthropic"]}`) || strings.Contains(string(raw), `"routes"`) {
		t.Errorf("saved config JSON = %s, want \"vpn_only\":{\"services\":[\"anthropic\"]} (omitting routes for legacy enabled=true on nil VPNOnly)", string(raw))
	}
}

func TestHandleSetVPNOnly_DisableWritesExplicitEmptySlice(t *testing.T) {
	mc := &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	vpn := &mockVPN{}
	deps := newTestDeps(t)
	deps.Config = mc
	deps.VPN = vpn

	req := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":false}`))
	rec := httptest.NewRecorder()
	handleSetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if vpn.applyVPNOnlyCalls != 1 {
		t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
	}
	if vpn.applyCalls != 0 {
		t.Errorf("applyCalls = %d, want 0 (must NOT call full Apply)", vpn.applyCalls)
	}
	if mc.savedCfg == nil || mc.savedCfg.VPNOnly == nil {
		t.Fatal("expected saved config with non-nil VPNOnly")
	}
	raw, err := json.Marshal(mc.savedCfg)
	if err != nil {
		t.Fatalf("marshal saved config: %v", err)
	}
	if !strings.Contains(string(raw), `"vpn_only":{"services":[],"routes":{}}`) {
		t.Errorf("saved config JSON = %s, want explicit \"vpn_only\":{\"services\":[],\"routes\":{}}", string(raw))
	}
}

func TestHandleSetVPNOnly_ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `not json`},
		{"empty service", `{"service":"","enabled":true}`},
		{"whitespace service", `{"service":"   ","enabled":true}`},
		{"unknown service", `{"service":"openai","enabled":true}`},
		{"missing enabled", `{"service":"anthropic"}`},
		{"null enabled", `{"service":"anthropic","enabled":null}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
			vpn := &mockVPN{}
			deps := newTestDeps(t)
			deps.Config = mc
			deps.VPN = vpn

			req := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			handleSetVPNOnly(deps).ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			if mc.savedCfg != nil {
				t.Error("config must not be saved on validation error")
			}
			if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
				t.Errorf("apply must not run on validation error (applyVPNOnly=%d, apply=%d)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
			}
		})
	}
}

func TestHandleSetVPNOnly_ApplyFailureReturns500WithSavedTrue(t *testing.T) {
	mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
	vpn := &mockVPN{
		applyVPNOnlyErr: errors.New("apply vpn-only failed (exit 1): [INFO] applying\n[ERROR] ipset create failed\n"),
	}
	deps := newTestDeps(t)
	deps.Config = mc
	deps.VPN = vpn

	req := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`))
	rec := httptest.NewRecorder()
	handleSetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", rec.Code, rec.Body.String())
	}
	if mc.savedCfg == nil {
		t.Fatal("expected config to be saved before apply failure")
	}
	if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
		t.Errorf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["saved"] != true {
		t.Errorf("saved = %v, want true", resp["saved"])
	}
	wantErr := "configuration saved, but apply failed: [ERROR] ipset create failed"
	if resp["error"] != wantErr {
		t.Errorf("error = %v, want %q", resp["error"], wantErr)
	}
}

func TestHandleSetVPNOnly_LockContentionReturns503(t *testing.T) {
	mc := &mockConfig{
		cfg:       &vpnconfig.VPNDirectorConfig{},
		updateErr: service.ErrConfigLockTimeout,
	}
	vpn := &mockVPN{}
	deps := newTestDeps(t)
	deps.Config = mc
	deps.VPN = vpn

	req := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`))
	rec := httptest.NewRecorder()
	handleSetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["error"] != "configuration is busy, try again" {
		t.Errorf("error = %v, want %q", resp["error"], "configuration is busy, try again")
	}
	if _, has := resp["saved"]; has {
		t.Error("saved must be absent on lock timeout")
	}
	if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
		t.Errorf("apply must not run on lock timeout (applyVPNOnly=%d, apply=%d)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
}

func TestHandleSetVPNOnly_DropsAbandonedClient(t *testing.T) {
	mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
	vpn := &mockVPN{}
	deps := newTestDeps(t)
	deps.Config = mc
	deps.VPN = vpn

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`)).WithContext(ctx)
	rec := httptest.NewRecorder()
	handleSetVPNOnly(deps).ServeHTTP(rec, req)

	if mc.savedCfg != nil {
		t.Error("abandoned request must not save config")
	}
	if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
		t.Error("abandoned request must not run apply")
	}
	// OpMutex must be released.
	locked := make(chan struct{})
	go func() { deps.OpMutex.Lock(); deps.OpMutex.Unlock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("OpMutex still held after abandoned request")
	}
}

func TestVPNOnlyHandlers_ExtendWriteDeadline(t *testing.T) {
	t.Run("GET /api/vpn-only", func(t *testing.T) {
		deps := newTestDeps(t)
		deps.Config = &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		rec := newDeadlineRecorder()
		handleGetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("GET", "/api/vpn-only", nil))
		assertDeadlineAbout(t, rec, statusDeadline)
	})
	t.Run("POST /api/vpn-only", func(t *testing.T) {
		deps := newTestDeps(t)
		deps.Config = &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		rec := newDeadlineRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`)))
		assertDeadlineAbout(t, rec, applyDeadline)
	})
	t.Run("POST /api/vpn-only tunnel platform check", func(t *testing.T) {
		deps := newTestDeps(t)
		deps.Config = &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		deps.VPN = &mockVPN{platformErr: errors.New("platform down")}
		rec := newDeadlineRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc1"}`)))
		assertDeadlineAbout(t, rec, statusDeadline)
	})
}

func TestUpdateAndApplyWith_UsesCustomApplyFn(t *testing.T) {
	deps := newTestDeps(t)
	mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
	vpn := &mockVPN{}
	deps.Config = mc
	deps.VPN = vpn

	customCalls := 0
	err := updateAndApplyWith(deps, func() error {
		customCalls++
		return nil
	}, func(*vpnconfig.VPNDirectorConfig) error { return nil })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if customCalls != 1 {
		t.Errorf("customCalls = %d, want 1", customCalls)
	}
	if vpn.applyCalls != 0 {
		t.Errorf("default Apply() must not be called, got %d", vpn.applyCalls)
	}

	// Custom apply failure wraps in *errSavedNotApplied.
	applyErr := errors.New("custom apply failed")
	err = updateAndApplyWith(deps, func() error { return applyErr }, func(*vpnconfig.VPNDirectorConfig) error { return nil })
	var notApplied *errSavedNotApplied
	if !errors.As(err, &notApplied) || !errors.Is(err, applyErr) {
		t.Fatalf("expected *errSavedNotApplied wrapping %v, got %v", applyErr, err)
	}

	// UpdateVPNConfig failure skips custom applyFn.
	deps.Config = &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}, saveVPNCfgErr: errors.New("disk full")}
	called := false
	err = updateAndApplyWith(deps, func() error { called = true; return nil }, func(*vpnconfig.VPNDirectorConfig) error { return nil })
	if err == nil {
		t.Fatal("expected save error")
	}
	if called {
		t.Error("applyFn must not run when UpdateVPNConfig fails")
	}
}

func TestHandleGetVPNOnly_RuntimeStatusEmptyErrorHasFallback(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	deps.VPN = &mockVPN{vpnOnlyStatusErr: errors.New("")}

	req := httptest.NewRequest("GET", "/api/vpn-only", nil)
	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var raw map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&raw); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, key := range []string{"runtime_known", "runtime_error", "stopped", "ipv6_enabled", "layer1_ok", "layer2_active", "layer2_routes", "last_error", "services"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("missing expected JSON key %q in response %v", key, raw)
		}
	}
	if raw["runtime_known"] != false {
		t.Errorf("runtime_known = %v, want false", raw["runtime_known"])
	}
	if errStr, _ := raw["runtime_error"].(string); errStr == "" {
		t.Errorf("runtime_error must be non-empty even when error string is blank")
	}
}

func TestRouter_VPNOnlyRoutesProtectedAndWired(t *testing.T) {
	deps := newTestDeps(t)
	mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
	vpn := &mockVPN{
		vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
			Active:   false,
			Services: []string{},
		},
	}
	deps.Config = mc
	deps.VPN = vpn
	router := NewRouter(deps, testStaticFS())

	// Unauthenticated requests are rejected with 401.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/api/vpn-only", ""},
		{"POST", "/api/vpn-only", `{"service":"anthropic","enabled":true}`},
		{"POST", "/api/vpn-only/reapply", ""},
		{"POST", "/api/vpn-only/restore", `{"service":"anthropic","tunnel":"ovpnc1"}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth: got %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	token := newTestToken(t, deps)

	// Authenticated GET reaches handler.
	getReq := httptest.NewRequest("GET", "/api/vpn-only", nil)
	getReq.AddCookie(&http.Cookie{Name: "token", Value: token})
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/vpn-only: got %d: %s", getRec.Code, getRec.Body.String())
	}

	// Authenticated POST /api/vpn-only/reapply runs ApplyVPNOnly without writing config.
	reapplyReq := httptest.NewRequest("POST", "/api/vpn-only/reapply", nil)
	reapplyReq.AddCookie(&http.Cookie{Name: "token", Value: token})
	reapplyRec := httptest.NewRecorder()
	router.ServeHTTP(reapplyRec, reapplyReq)
	if reapplyRec.Code != http.StatusOK {
		t.Fatalf("POST /api/vpn-only/reapply: got %d: %s", reapplyRec.Code, reapplyRec.Body.String())
	}
	if mc.savedCfg != nil {
		t.Errorf("POST /api/vpn-only/reapply must not write config, got %+v", mc.savedCfg)
	}
	if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
		t.Errorf("after reapply calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}

	// Authenticated POST reaches handler and invokes ApplyVPNOnly.
	postReq := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`))
	postReq.AddCookie(&http.Cookie{Name: "token", Value: token})
	postRec := httptest.NewRecorder()
	router.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /api/vpn-only: got %d: %s", postRec.Code, postRec.Body.String())
	}
	if vpn.applyVPNOnlyCalls != 2 || vpn.applyCalls != 0 {
		t.Errorf("router POST /api/vpn-only calls = (applyVPNOnly=%d, apply=%d), want (2, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
}

func assertVPNOnlyServiceWireKeys(t *testing.T, body []byte) {
	t.Helper()
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode raw response: %v", err)
	}
	rawServices, ok := raw["services"].([]interface{})
	if !ok || len(rawServices) != len(vpnconfig.KnownVPNOnlyServices()) {
		t.Fatalf("raw services = %T (%d entries), want one entry per catalog service", raw["services"], len(rawServices))
	}
	var rawSvc map[string]interface{}
	for _, entry := range rawServices {
		if obj, isObj := entry.(map[string]interface{}); isObj && obj["id"] == "anthropic" {
			rawSvc = obj
			break
		}
	}
	if rawSvc == nil {
		t.Fatalf("raw services hold no anthropic object")
	}
	for _, key := range []string{
		"mode", "tunnel", "runtime_mode", "runtime_tunnel",
		"route_state", "route_iface", "route_error",
		"configured", "active",
	} {
		if _, exists := rawSvc[key]; !exists {
			t.Errorf("missing expected wire key %q in services[0]: %v", key, rawSvc)
		}
	}
}

func TestHandleGetVPNOnly_ModesAndStates(t *testing.T) {
	cases := []struct {
		name              string
		cfg               *vpnconfig.VPNDirectorConfig
		status            vpnconfig.VPNOnlyRuntimeStatus
		wantStopped       bool
		wantMode          string
		wantTunnel        string
		wantConfigured    bool
		wantActive        bool
		wantRuntimeMode   string
		wantRuntimeTunnel string
		wantRouteState    string
		wantRouteIface    string
		wantRouteError    string
	}{
		{
			name: "off",
			cfg:  &vpnconfig.VPNDirectorConfig{},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   false,
				Services: []string{},
			},
			wantMode:        "off",
			wantRuntimeMode: "off",
		},
		{
			name: "block",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
			},
			wantMode:        "block",
			wantConfigured:  true,
			wantActive:      true,
			wantRuntimeMode: "block",
		},
		{
			name: "tunnel active",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {
						Tunnel:   "ovpnc1",
						Iface:    "tun11",
						State:    "active",
						RulesOK:  true,
						RouteOK:  true,
						BypassOK: true,
					},
				},
			},
			wantMode:          "tunnel",
			wantTunnel:        "ovpnc1",
			wantConfigured:    true,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "active",
			wantRouteIface:    "tun11",
		},
		{
			name: "tunnel stopped keeps active true when Layer 1 is up",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Stopped:  true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {
						Tunnel:   "ovpnc1",
						Iface:    "tun11",
						State:    "stopped",
						BypassOK: true,
					},
				},
			},
			wantStopped:       true,
			wantMode:          "tunnel",
			wantTunnel:        "ovpnc1",
			wantConfigured:    true,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "stopped",
			wantRouteIface:    "tun11",
		},
		{
			name: "tunnel_down keeps active true when Layer 1 is up",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {
						Tunnel:   "ovpnc1",
						Iface:    "tun11",
						State:    "tunnel_down",
						RulesOK:  true,
						RouteOK:  false,
						BypassOK: true,
						Error:    "no default route in table 2000",
					},
				},
			},
			wantMode:          "tunnel",
			wantTunnel:        "ovpnc1",
			wantConfigured:    true,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "tunnel_down",
			wantRouteIface:    "tun11",
			wantRouteError:    "no default route in table 2000",
		},
		{
			name: "tunnel degraded",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {
						Tunnel:   "ovpnc1",
						Iface:    "tun11",
						State:    "degraded",
						RulesOK:  false,
						RouteOK:  true,
						BypassOK: true,
						Error:    "svcroute ip rule missing",
					},
				},
			},
			wantMode:          "tunnel",
			wantTunnel:        "ovpnc1",
			wantConfigured:    true,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "degraded",
			wantRouteIface:    "tun11",
			wantRouteError:    "svcroute ip rule missing",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := newTestDeps(t)
			deps.Config = &mockConfig{cfg: tc.cfg}
			deps.VPN = &mockVPN{vpnOnlyStatus: tc.status}

			req := httptest.NewRequest("GET", "/api/vpn-only", nil)
			rec := httptest.NewRecorder()
			handleGetVPNOnly(deps).ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}

			body := rec.Body.Bytes()
			assertVPNOnlyServiceWireKeys(t, body)

			var resp vpnOnlyResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !resp.RuntimeKnown {
				t.Fatalf("runtime_known = false, want true")
			}
			if resp.Stopped != tc.wantStopped {
				t.Errorf("stopped = %v, want %v", resp.Stopped, tc.wantStopped)
			}
			if want := len(vpnconfig.KnownVPNOnlyServices()); len(resp.Services) != want {
				t.Fatalf("len(services) = %d, want %d (one per catalog service)", len(resp.Services), want)
			}
			svc := resp.Services[0]
			if svc.Mode != tc.wantMode || svc.Tunnel != tc.wantTunnel ||
				svc.Configured != tc.wantConfigured || svc.Active != tc.wantActive ||
				svc.RuntimeMode != tc.wantRuntimeMode || svc.RuntimeTunnel != tc.wantRuntimeTunnel ||
				svc.RouteState != tc.wantRouteState || svc.RouteIface != tc.wantRouteIface ||
				svc.RouteError != tc.wantRouteError {
				t.Errorf("got service %+v, want mode=%q tunnel=%q configured=%v active=%v runtime_mode=%q runtime_tunnel=%q route_state=%q route_iface=%q route_error=%q",
					svc, tc.wantMode, tc.wantTunnel, tc.wantConfigured, tc.wantActive,
					tc.wantRuntimeMode, tc.wantRuntimeTunnel, tc.wantRouteState, tc.wantRouteIface, tc.wantRouteError)
			}
		})
	}
}

func TestHandleGetVPNOnly_ConfigRuntimeMismatches(t *testing.T) {
	cases := []struct {
		name              string
		cfg               *vpnconfig.VPNDirectorConfig
		status            vpnconfig.VPNOnlyRuntimeStatus
		wantMode          string
		wantTunnel        string
		wantConfigured    bool
		wantActive        bool
		wantRuntimeMode   string
		wantRuntimeTunnel string
		wantRouteState    string
		wantErrContains   []string
	}{
		{
			name: "config tunnel ovpnc2 vs kernel tunnel ovpnc1",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc2"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantMode:          "tunnel",
			wantTunnel:        "ovpnc2",
			wantConfigured:    true,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "degraded",
			wantErrContains:   []string{"ovpnc2", "ovpnc1"},
		},
		{
			name: "config tunnel ovpnc1 vs kernel block",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
			},
			wantMode:        "tunnel",
			wantTunnel:      "ovpnc1",
			wantConfigured:  true,
			wantActive:      true,
			wantRuntimeMode: "block",
			wantRouteState:  "degraded",
			wantErrContains: []string{"ovpnc1", "block"},
		},
		{
			name: "config block vs kernel tunnel ovpnc1",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantMode:          "block",
			wantConfigured:    true,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "degraded",
			wantErrContains:   []string{"block", "ovpnc1"},
		},
		{
			name: "config off vs kernel tunnel ovpnc1",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{},
					Routes:   map[string]string{},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantMode:          "off",
			wantConfigured:    false,
			wantActive:        true,
			wantRuntimeMode:   "tunnel",
			wantRuntimeTunnel: "ovpnc1",
			wantRouteState:    "active",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := newTestDeps(t)
			deps.Config = &mockConfig{cfg: tc.cfg}
			deps.VPN = &mockVPN{vpnOnlyStatus: tc.status}

			req := httptest.NewRequest("GET", "/api/vpn-only", nil)
			rec := httptest.NewRecorder()
			handleGetVPNOnly(deps).ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}

			body := rec.Body.Bytes()
			assertVPNOnlyServiceWireKeys(t, body)

			var resp vpnOnlyResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			svc := resp.Services[0]
			if svc.Mode != tc.wantMode || svc.Tunnel != tc.wantTunnel ||
				svc.Configured != tc.wantConfigured || svc.Active != tc.wantActive ||
				svc.RuntimeMode != tc.wantRuntimeMode || svc.RuntimeTunnel != tc.wantRuntimeTunnel ||
				svc.RouteState != tc.wantRouteState {
				t.Errorf("got service %+v", svc)
			}
			for _, sub := range tc.wantErrContains {
				if !strings.Contains(svc.RouteError, sub) {
					t.Errorf("route_error = %q, want substring %q", svc.RouteError, sub)
				}
			}
		})
	}
}

func TestHandleSetVPNOnly_TunnelModePlatformAndConfigValidation(t *testing.T) {
	t.Run("platform-listed ovpnc1 succeeds", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{platform: vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels: []vpnconfig.PlatformTunnel{
				{ID: "ovpnc1", Iface: "tun11", Type: "openvpn"},
			},
		}}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc1"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
			t.Errorf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		mode, tun := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc1" {
			t.Errorf("saved policy = (%q, %q), want (tunnel, ovpnc1)", mode, tun)
		}
	})

	t.Run("platform-listed wg0.5 interface tunnel succeeds even without firmware tunnels", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{platform: vpnconfig.PlatformInfo{
			Platform: "keenetic",
			Tunnels: []vpnconfig.PlatformTunnel{
				{ID: "wg0.5", Iface: "wg0.5", Type: "interface"},
			},
		}}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"wg0.5"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		mode, tun := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "wg0.5" {
			t.Errorf("saved policy = (%q, %q), want (tunnel, wg0.5)", mode, tun)
		}
	})

	t.Run("configured-only tunnel in TunnelDirector.Tunnels succeeds when platform errors", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{
					"OpenVPN0": {Clients: []string{}},
				},
			},
		}}
		vpn := &mockVPN{platformErr: errors.New("rci down")}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"OpenVPN0"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.platformCallCount() != 0 {
			t.Errorf("platformCallCount = %d, want 0 for configured tunnel", vpn.platformCallCount())
		}
		mode, tun := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "OpenVPN0" {
			t.Errorf("saved policy = (%q, %q), want (tunnel, OpenVPN0)", mode, tun)
		}
	})

	t.Run("configured-only tunnel in VPNOnly.Routes succeeds when platform errors", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc2"},
			},
		}}
		vpn := &mockVPN{platformErr: errors.New("rci down")}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc2"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.platformCallCount() != 0 {
			t.Errorf("platformCallCount = %d, want 0 for already-routed tunnel", vpn.platformCallCount())
		}
	})

	t.Run("rejected syntax targets return 400", func(t *testing.T) {
		badBodies := []struct {
			name string
			body string
		}{
			{"xray", `{"service":"anthropic","mode":"tunnel","tunnel":"xray"}`},
			{"XRAY", `{"service":"anthropic","mode":"tunnel","tunnel":"XRAY"}`},
			{"main", `{"service":"anthropic","mode":"tunnel","tunnel":"main"}`},
			{"MAIN", `{"service":"anthropic","mode":"tunnel","tunnel":"MAIN"}`},
			{"dot", `{"service":"anthropic","mode":"tunnel","tunnel":"."}`},
			{"dotdot", `{"service":"anthropic","mode":"tunnel","tunnel":".."}`},
			{"colon", `{"service":"anthropic","mode":"tunnel","tunnel":"wg:0"}`},
			{"slash", `{"service":"anthropic","mode":"tunnel","tunnel":"ovpn/1"}`},
			{"equals", `{"service":"anthropic","mode":"tunnel","tunnel":"a=b"}`},
			{"empty", `{"service":"anthropic","mode":"tunnel","tunnel":""}`},
			{"omitted", `{"service":"anthropic","mode":"tunnel"}`},
			{"spaces", `{"service":"anthropic","mode":"tunnel","tunnel":"   "}`},
			{"leading space", `{"service":"anthropic","mode":"tunnel","tunnel":" ovpnc1"}`},
			{"embedded space", `{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc1 extra"}`},
			{"newline", `{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc1\n"}`},
		}
		for _, tc := range badBodies {
			t.Run(tc.name, func(t *testing.T) {
				mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
					TunnelDirector: vpnconfig.TunnelDirectorConfig{
						// Even if "main" exists in config, it MUST be rejected!
						Tunnels: map[string]vpnconfig.TunnelConfig{"main": {Clients: []string{"192.168.1.5"}}},
					},
				}}
				vpn := &mockVPN{}
				deps := newTestDeps(t)
				deps.Config = mc
				deps.VPN = vpn

				rec := httptest.NewRecorder()
				handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(tc.body)))
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
				}
				if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
					t.Errorf("must not save or apply on 400")
				}
			})
		}
	})

	t.Run("unknown tunnel when platform answered returns 400", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{platform: vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels: []vpnconfig.PlatformTunnel{
				{ID: "ovpnc1", Iface: "tun11", Type: "openvpn"},
			},
		}}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc9"}`)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Errorf("must not save or apply on 400")
		}
	})

	t.Run("platform error returns 503", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{platformErr: errors.New("platform failed")}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc1"}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Errorf("must not save or apply on 503")
		}
	})

	t.Run("platform without firmware tunnels returns 503 for unlisted tunnel", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{platform: vpnconfig.PlatformInfo{
			Platform: "keenetic",
			Tunnels: []vpnconfig.PlatformTunnel{
				{ID: "awg1", Iface: "awg1", Type: "interface"},
			},
		}}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"OpenVPN0"}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Errorf("must not save or apply on 503")
		}
	})

	t.Run("merlin with zero firmware tunnels returns 400 for unknown tunnel", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{platform: vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels:  nil,
		}}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc9"}`)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on merlin with zero firmware tunnels, got %d: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Errorf("must not save or apply on 400")
		}
	})

	t.Run("tunnel listed only in tunnel_director.interfaces is accepted when platform fails and exposed in GET configured_tunnels", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Interfaces: []string{"awg1"},
			},
		}}
		vpn := &mockVPN{platformErr: errors.New("platform unavailable")}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		getRec := httptest.NewRecorder()
		handleGetVPNOnly(deps).ServeHTTP(getRec, httptest.NewRequest("GET", "/api/vpn-only", nil))
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET /api/vpn-only got %d: %s", getRec.Code, getRec.Body.String())
		}
		var resp vpnOnlyResponse
		if err := json.Unmarshal(getRec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode GET response: %v", err)
		}
		foundAwg1 := false
		for _, ct := range resp.ConfiguredTunnels {
			if ct == "awg1" {
				foundAwg1 = true
			}
		}
		if !foundAwg1 {
			t.Fatalf("GET configured_tunnels = %v, expected awg1 from tunnel_director.interfaces", resp.ConfiguredTunnels)
		}

		postRec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(postRec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"awg1"}`)))
		if postRec.Code != http.StatusOK {
			t.Fatalf("POST /api/vpn-only for interfaces-only awg1 got %d, want 200: %s", postRec.Code, postRec.Body.String())
		}
		if mc.savedCfg == nil || mc.savedCfg.VPNOnly == nil || mc.savedCfg.VPNOnly.Routes["anthropic"] != "awg1" {
			t.Errorf("expected saved route anthropic=awg1, got %#v", mc.savedCfg)
		}
	})
}

func TestHandleSetVPNOnly_BlockAndOffAndLegacyAndConflicts(t *testing.T) {
	t.Run("mode block clears existing route", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &mockVPN{}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"block"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		mode, tun := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
		if mode != vpnconfig.VPNOnlyModeBlock || tun != "" {
			t.Errorf("policy = (%q, %q), want (block, \"\")", mode, tun)
		}
		raw, _ := json.Marshal(mc.savedCfg)
		if !strings.Contains(string(raw), `"vpn_only":{"services":["anthropic"],"routes":{}}`) {
			t.Errorf("saved JSON = %s", string(raw))
		}
	})

	t.Run("mode off disables service", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &mockVPN{}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"off"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		mode, _ := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
		if mode != vpnconfig.VPNOnlyModeOff {
			t.Errorf("policy mode = %q, want off", mode)
		}
		raw, _ := json.Marshal(mc.savedCfg)
		if !strings.Contains(string(raw), `"vpn_only":{"services":[],"routes":{}}`) {
			t.Errorf("saved JSON = %s", string(raw))
		}
	})

	t.Run("legacy enabled true preserves existing forced tunnel", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &mockVPN{}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","enabled":true}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
			t.Errorf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		mode, tun := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc1" {
			t.Errorf("legacy enabled:true downgraded policy to (%q, %q); must preserve (tunnel, ovpnc1)", mode, tun)
		}
	})

	t.Run("legacy enabled true on Case 3 nil-routes config keeps Routes nil", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   nil,
			},
		}}
		vpn := &mockVPN{}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","enabled":true}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg == nil || mc.savedCfg.VPNOnly == nil {
			t.Fatal("expected saved VPNOnly config")
		}
		if mc.savedCfg.VPNOnly.Routes != nil {
			t.Fatalf("legacy enabled:true on Case 3 config must preserve Routes == nil, got %#v", mc.savedCfg.VPNOnly.Routes)
		}
		raw, _ := json.Marshal(mc.savedCfg)
		if strings.Contains(string(raw), `"routes"`) {
			t.Errorf("saved JSON must omit routes key, got %s", string(raw))
		}
	})

	t.Run("compatible and conflicting enabled+mode combinations", func(t *testing.T) {
		cases := []struct {
			name     string
			body     string
			wantCode int
			wantMode string
			wantTun  string
		}{
			{
				name:     "enabled true with mode tunnel",
				body:     `{"service":"anthropic","enabled":true,"mode":"tunnel","tunnel":"ovpnc1"}`,
				wantCode: http.StatusOK,
				wantMode: vpnconfig.VPNOnlyModeTunnel,
				wantTun:  "ovpnc1",
			},
			{
				name:     "enabled true with mode block",
				body:     `{"service":"anthropic","enabled":true,"mode":"block"}`,
				wantCode: http.StatusOK,
				wantMode: vpnconfig.VPNOnlyModeBlock,
			},
			{
				name:     "enabled false with mode off",
				body:     `{"service":"anthropic","enabled":false,"mode":"off"}`,
				wantCode: http.StatusOK,
				wantMode: vpnconfig.VPNOnlyModeOff,
			},
			{
				name:     "enabled true conflicts with mode off",
				body:     `{"service":"anthropic","enabled":true,"mode":"off"}`,
				wantCode: http.StatusBadRequest,
			},
			{
				name:     "enabled false conflicts with mode block",
				body:     `{"service":"anthropic","enabled":false,"mode":"block"}`,
				wantCode: http.StatusBadRequest,
			},
			{
				name:     "enabled false conflicts with mode tunnel",
				body:     `{"service":"anthropic","enabled":false,"mode":"tunnel","tunnel":"ovpnc1"}`,
				wantCode: http.StatusBadRequest,
			},
			{
				name:     "invalid mode rejected",
				body:     `{"service":"anthropic","mode":"xray"}`,
				wantCode: http.StatusBadRequest,
			},
			{
				name:     "whitespace mode rejected",
				body:     `{"service":"anthropic","mode":"   ","enabled":true}`,
				wantCode: http.StatusBadRequest,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
				vpn := &mockVPN{platform: vpnconfig.PlatformInfo{
					Platform: "merlin",
					Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn"}},
				}}
				deps := newTestDeps(t)
				deps.Config = mc
				deps.VPN = vpn

				rec := httptest.NewRecorder()
				handleSetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(tc.body)))
				if rec.Code != tc.wantCode {
					t.Fatalf("expected %d, got %d: %s", tc.wantCode, rec.Code, rec.Body.String())
				}
				if tc.wantCode == http.StatusOK {
					if vpn.applyVPNOnlyCalls != 1 {
						t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
					}
					mode, tun := vpnconfig.VPNOnlyPolicy(mc.savedCfg, "anthropic")
					if mode != tc.wantMode || tun != tc.wantTun {
						t.Errorf("saved policy = (%q, %q), want (%q, %q)", mode, tun, tc.wantMode, tc.wantTun)
					}
				} else if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
					t.Errorf("must not save or apply on %d", tc.wantCode)
				}
			})
		}
	})
}

func TestHandleGetVPNOnly_RuntimeUnknownInTunnelMode(t *testing.T) {
	deps := newTestDeps(t)
	deps.Config = &mockConfig{
		cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		},
	}
	deps.VPN = &mockVPN{vpnOnlyStatusErr: errors.New("status unavailable")}

	rec := httptest.NewRecorder()
	handleGetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("GET", "/api/vpn-only", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp vpnOnlyResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.RuntimeKnown || resp.Stopped {
		t.Errorf("got runtime_known=%v stopped=%v, want false/false", resp.RuntimeKnown, resp.Stopped)
	}
	svc := resp.Services[0]
	if svc.Mode != "tunnel" || svc.Tunnel != "ovpnc1" || !svc.Configured || svc.Active ||
		svc.RuntimeMode != "" || svc.RuntimeTunnel != "" || svc.RouteState != "" || svc.RouteIface != "" || svc.RouteError != "" {
		t.Errorf("unexpected service view when runtime_known=false: %+v", svc)
	}
}

func TestHandleReapplyVPNOnly(t *testing.T) {
	t.Run("success applies vpn-only without writing config", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		}}
		vpn := &mockVPN{}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := newDeadlineRecorder()
		handleReapplyVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only/reapply", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		assertDeadlineAbout(t, rec, applyDeadline)
		if mc.savedCfg != nil {
			t.Errorf("reapply must not write config, got %+v", mc.savedCfg)
		}
		if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
			t.Errorf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		var resp map[string]bool
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !resp["ok"] {
			t.Errorf("resp = %v, want ok=true", resp)
		}
	})

	t.Run("apply error returns 500 with lastErrorLine and no config write", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{applyVPNOnlyErr: errors.New("line 1\n[ERROR] ipset swap failed")}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := httptest.NewRecorder()
		handleReapplyVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("POST", "/api/vpn-only/reapply", nil))

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg != nil {
			t.Errorf("reapply error must not write config")
		}
		var resp map[string]interface{}
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		wantErr := "failed to apply vpn-only configuration: [ERROR] ipset swap failed"
		if resp["error"] != wantErr {
			t.Errorf("error = %q, want %q", resp["error"], wantErr)
		}
	})

	t.Run("lock contention waits on OpMutex and drops canceled client cleanly without apply", func(t *testing.T) {
		mc := &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		vpn := &mockVPN{}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		deps.OpMutex.Lock()
		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest("POST", "/api/vpn-only/reapply", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleReapplyVPNOnly(deps).ServeHTTP(rec, req)
		}()

		// Handler must block while OpMutex is held.
		select {
		case <-done:
			deps.OpMutex.Unlock()
			t.Fatal("handler returned while OpMutex was still held")
		case <-time.After(20 * time.Millisecond):
		}

		// Cancel client while queued, then release OpMutex -> must drop without applying or writing config.
		cancel()
		deps.OpMutex.Unlock()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("handler did not return after OpMutex was released")
		}

		if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
			t.Errorf("contended canceled reapply must not save or apply (saved=%v applyVPNOnly=%d apply=%d)",
				mc.savedCfg != nil, vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		// OpMutex must be released.
		locked := make(chan struct{})
		go func() { deps.OpMutex.Lock(); deps.OpMutex.Unlock(); close(locked) }()
		select {
		case <-locked:
		case <-time.After(time.Second):
			t.Fatal("OpMutex still held after abandoned reapply")
		}
	})
}

func TestHandleGetVPNOnly_ConfiguredTunnels(t *testing.T) {
	t.Run("collects sorted unique valid tunnels from TunnelDirector and VPNOnly.Routes", func(t *testing.T) {
		deps := newTestDeps(t)
		deps.Config = &mockConfig{
			cfg: &vpnconfig.VPNDirectorConfig{
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: map[string]vpnconfig.TunnelConfig{
						"wgc2":   {},
						"ovpnc1": {},
						"main":   {},
						"XRAY":   {},
						"wg:0":   {},
					},
				},
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes: map[string]string{
						"anthropic": "awg1",
						"dup":       "ovpnc1",
						"bad_xray":  "xray",
						"bad_dot":   "..",
						"bad_empty": "",
					},
				},
			},
		}
		deps.VPN = &mockVPN{vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{Active: false, Services: []string{}}}

		rec := httptest.NewRecorder()
		handleGetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("GET", "/api/vpn-only", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp vpnOnlyResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		want := []string{"awg1", "ovpnc1", "wgc2"}
		if len(resp.ConfiguredTunnels) != len(want) {
			t.Fatalf("configured_tunnels = %v, want %v", resp.ConfiguredTunnels, want)
		}
		for i := range want {
			if resp.ConfiguredTunnels[i] != want[i] {
				t.Errorf("configured_tunnels[%d] = %q, want %q", i, resp.ConfiguredTunnels[i], want[i])
			}
		}
	})

	t.Run("omits configured_tunnels when none are valid", func(t *testing.T) {
		deps := newTestDeps(t)
		deps.Config = &mockConfig{
			cfg: &vpnconfig.VPNDirectorConfig{
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: map[string]vpnconfig.TunnelConfig{"main": {}, "xray": {}},
				},
			},
		}
		deps.VPN = &mockVPN{}

		rec := httptest.NewRecorder()
		handleGetVPNOnly(deps).ServeHTTP(rec, httptest.NewRequest("GET", "/api/vpn-only", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var raw map[string]interface{}
		if err := json.NewDecoder(rec.Body).Decode(&raw); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if _, has := raw["configured_tunnels"]; has {
			t.Errorf("expected configured_tunnels to be omitted when empty, got %v", raw["configured_tunnels"])
		}
	})
}

func TestHandleRestoreVPNOnly(t *testing.T) {
	doRestore := func(t *testing.T, deps *Deps, body string) *httptest.ResponseRecorder {
		t.Helper()
		router := NewRouter(deps, nil)
		token := newTestToken(t, deps)
		req := httptest.NewRequest("POST", "/api/vpn-only/restore", strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "token", Value: token})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	t.Run("restores runtime tunnel from live status even when absent from config and platform inventory", func(t *testing.T) {
		// Case 3: legacy daemon stripped vpn_only.routes, tunnel had no regular clients,
		// and platform inventory does not list ovpnc1 (or is even unavailable).
		mc := &mockConfig{
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			},
		}
		vpn := &mockVPN{
			platformErr: errors.New("platform unavailable"),
			vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		// Plain POST /api/vpn-only MUST still reject arbitrary unlisted target when platform is unavailable.
		plainRec := httptest.NewRecorder()
		handleSetVPNOnly(deps).ServeHTTP(plainRec, httptest.NewRequest("POST", "/api/vpn-only",
			strings.NewReader(`{"service":"anthropic","mode":"tunnel","tunnel":"ovpnc1"}`)))
		if plainRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("plain POST /api/vpn-only got %d, want 503", plainRec.Code)
		}

		// POST /api/vpn-only/restore verifies target via fresh VPNOnlyStatus() and succeeds without Platform().
		rec := doRestore(t, deps, `{"service":"anthropic","tunnel":"ovpnc1"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/vpn-only/restore got %d: %s", rec.Code, rec.Body.String())
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		if mc.savedCfg == nil || mc.savedCfg.VPNOnly == nil {
			t.Fatal("expected config to be saved")
		}
		if got := mc.savedCfg.VPNOnly.Routes["anthropic"]; got != "ovpnc1" {
			t.Errorf("saved routes[anthropic] = %q, want %q", got, "ovpnc1")
		}
	})

	t.Run("restores kernel-confirmed tunnel A rather than requested B after failed switch A to B", func(t *testing.T) {
		mc := &mockConfig{
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			},
		}
		vpn := &mockVPN{
			vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr("ovpnc1"), State: "degraded", RulesOK: false},
				},
			},
		}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := doRestore(t, deps, `{"service":"anthropic","tunnel":"ovpnc1"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/vpn-only/restore for confirmed ovpnc1 got %d: %s", rec.Code, rec.Body.String())
		}
		if got := mc.savedCfg.VPNOnly.Routes["anthropic"]; got != "ovpnc1" {
			t.Errorf("saved routes[anthropic] = %q, want %q", got, "ovpnc1")
		}
	})

	t.Run("returns 503 when live runtime status is unavailable", func(t *testing.T) {
		mc := &mockConfig{
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			},
		}
		vpn := &mockVPN{vpnOnlyStatusErr: errors.New("status failed")}
		deps := newTestDeps(t)
		deps.Config = mc
		deps.VPN = vpn

		rec := doRestore(t, deps, `{"service":"anthropic","tunnel":"ovpnc1"}`)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got %d, want 503: %s", rec.Code, rec.Body.String())
		}
		if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Errorf("must not save or apply when runtime status fails")
		}
	})

	t.Run("returns 409 when live status has no matching active forced tunnel", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			routes map[string]vpnconfig.VPNOnlyRouteRuntimeStatus
			body   string
		}{
			{
				name:   "no active route",
				routes: nil,
				body:   `{"service":"anthropic","tunnel":"ovpnc1"}`,
			},
			{
				name: "runtime tunnel changed",
				routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "wgc1", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr("wgc1"), State: "active", RulesOK: true},
				},
				body: `{"service":"anthropic","tunnel":"ovpnc1"}`,
			},
			{
				name: "invalid runtime tunnel in status",
				routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "xray", State: "degraded"},
				},
				body: `{"service":"anthropic"}`,
			},
			{
				name: "unconfirmed requested tunnel after failed switch A to B rejects B",
				routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr("ovpnc1"), State: "degraded", RulesOK: false},
				},
				body: `{"service":"anthropic","tunnel":"ovpnc2"}`,
			},
			{
				name: "unconfirmed runtime tunnel with empty confirmed_tunnel and rules_ok=false rejected",
				routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr(""), State: "degraded", RulesOK: false},
				},
				body: `{"service":"anthropic","tunnel":"ovpnc2"}`,
			},
			{
				name: "explicitly empty confirmed_tunnel rejected even when rules_ok=true (stopped with lingering rules)",
				routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr(""), State: "degraded", RulesOK: true},
				},
				body: `{"service":"anthropic","tunnel":"ovpnc1"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mc := &mockConfig{
					cfg: &vpnconfig.VPNDirectorConfig{
						VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
					},
				}
				vpn := &mockVPN{
					vpnOnlyStatus: vpnconfig.VPNOnlyRuntimeStatus{
						Active:   true,
						Layer1OK: true,
						Services: []string{"anthropic"},
						Routes:   tc.routes,
					},
				}
				deps := newTestDeps(t)
				deps.Config = mc
				deps.VPN = vpn

				rec := doRestore(t, deps, tc.body)
				if rec.Code != http.StatusConflict {
					t.Fatalf("got %d, want 409: %s", rec.Code, rec.Body.String())
				}
				if mc.savedCfg != nil || vpn.applyVPNOnlyCalls != 0 {
					t.Errorf("must not save or apply on 409 conflict")
				}
			})
		}
	})

	t.Run("returns 400 for invalid service or invalid tunnel syntax", func(t *testing.T) {
		deps := newTestDeps(t)
		deps.Config = &mockConfig{cfg: &vpnconfig.VPNDirectorConfig{}}
		deps.VPN = &mockVPN{}

		for _, body := range []string{
			`{"service":""}`,
			`{"service":"unknown"}`,
			`{"service":"anthropic","tunnel":"xray"}`,
		} {
			rec := doRestore(t, deps, body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("body %s: got %d, want 400: %s", body, rec.Code, rec.Body.String())
			}
		}
	})
}
