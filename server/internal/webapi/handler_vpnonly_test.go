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
	if len(resp.Services) != 1 {
		t.Fatalf("len(services) = %d, want 1", len(resp.Services))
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
	if len(resp.Services) != 1 {
		t.Fatalf("len(services) = %d, want 1", len(resp.Services))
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
	if len(resp.Services) != 1 {
		t.Fatalf("len(services) = %d, want 1", len(resp.Services))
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
	if len(resp.Services) != 1 {
		t.Fatalf("len(services) = %d, want 1", len(resp.Services))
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
	if !strings.Contains(string(raw), `"vpn_only":{"services":["anthropic"]}`) {
		t.Errorf("saved config JSON = %s, want \"vpn_only\":{\"services\":[\"anthropic\"]}", string(raw))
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
	if !strings.Contains(string(raw), `"vpn_only":{"services":[]}`) {
		t.Errorf("saved config JSON = %s, want explicit \"vpn_only\":{\"services\":[]}", string(raw))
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
	for _, key := range []string{"runtime_known", "runtime_error", "ipv6_enabled", "layer1_ok", "layer2_active", "layer2_routes", "last_error", "services"} {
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
		body   string
	}{
		{"GET", ""},
		{"POST", `{"service":"anthropic","enabled":true}`},
	} {
		req := httptest.NewRequest(tc.method, "/api/vpn-only", strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s /api/vpn-only without auth: got %d, want 401", tc.method, rec.Code)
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

	// Authenticated POST reaches handler and invokes ApplyVPNOnly.
	postReq := httptest.NewRequest("POST", "/api/vpn-only", strings.NewReader(`{"service":"anthropic","enabled":true}`))
	postReq.AddCookie(&http.Cookie{Name: "token", Value: token})
	postRec := httptest.NewRecorder()
	router.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /api/vpn-only: got %d: %s", postRec.Code, postRec.Body.String())
	}
	if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
		t.Errorf("router POST /api/vpn-only calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
}
