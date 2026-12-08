package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
	"github.com/zinin/vpn-director/server/internal/watchdapi"
)

func TestVPNOnlyDrift_DisabledServiceNeverCallsFetcher(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *vpnconfig.VPNDirectorConfig
	}{
		{name: "nil vpn_only", cfg: &vpnconfig.VPNDirectorConfig{}},
		{name: "empty services", cfg: &vpnconfig.VPNDirectorConfig{VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
			if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int64
			m := &vpnOnlyDriftMonitor{
				loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) { return tc.cfg, nil },
				fetch: func(context.Context, string) ([]byte, error) {
					calls.Add(1)
					return nil, errors.New("should not be called")
				},
				initialDelay: 0,
				interval:     5 * time.Millisecond,
			}

			checkVPNOnlyDriftOnce(context.Background(), m, q)

			if calls.Load() != 0 {
				t.Fatalf("fetcher called %d times for disabled service, want 0", calls.Load())
			}
			page, err := q.Pending("")
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Messages) != 0 {
				t.Fatalf("pending messages = %+v, want none", page.Messages)
			}
		})
	}
}

func TestVPNOnlyDrift_EnabledServiceWithDriftQueuesTelegramEvent(t *testing.T) {
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	var completedChecks atomic.Int64
	m := &vpnOnlyDriftMonitor{
		loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) {
			return &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			}, nil
		},
		fetch: func(_ context.Context, url string) ([]byte, error) {
			if strings.Contains(url, "rdap.arin.net") {
				return []byte(`{"networks":[{"ipVersion":"v4","cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}]}]}`), nil
			}
			return []byte(`{"status":"ok","data":{"prefixes":[{"prefix":"160.79.104.0/23"}]}}`), nil
		},
		onCheck: func() {
			completedChecks.Add(1)
		},
		initialDelay: time.Millisecond,
		interval:     5 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runVPNOnlyDrift(ctx, m, q)
	}()
	t.Cleanup(func() {
		cancel()
		await(t, done)
	})

	want := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24. Update VPN Director when a new release adds them."
	messages := awaitHealthMessages(t, q, 1, 2*time.Second)
	if messages[0].Text != want {
		t.Fatalf("message = %q, want %q", messages[0].Text, want)
	}

	// Wait until at least two full check iterations (including ObserveVPNOnlyDrift)
	// have completed before asserting deduplication.
	for deadline := time.Now().Add(2 * time.Second); completedChecks.Load() < 2; {
		if time.Now().After(deadline) {
			t.Fatalf("completedChecks = %d, want >= 2", completedChecks.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
	page, err := q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("pending after repeat checks = %+v, want 1 deduplicated message", page.Messages)
	}
}

func TestVPNOnlyDrift_AllSourcesFailPreservesPriorAlert(t *testing.T) {
	logs := captureLogs(t)
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	// Seed prior drift state.
	if err := q.ObserveVPNOnlyDrift("anthropic", "Anthropic", []string{"198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}

	var fetchCalls atomic.Int64
	var failAll atomic.Bool
	failAll.Store(true)

	m := &vpnOnlyDriftMonitor{
		loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) {
			return &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			}, nil
		},
		fetch: func(_ context.Context, url string) ([]byte, error) {
			fetchCalls.Add(1)
			if failAll.Load() {
				return nil, errors.New("upstream unavailable")
			}
			if strings.Contains(url, "rdap.arin.net") {
				return []byte(`{"networks":[{"ipVersion":"v4","cidr0_cidrs":[{"v4prefix":"153.61.0.0","length":16}]}]}`), nil
			}
			return []byte(`{"status":"ok","data":{"prefixes":[{"prefix":"160.79.104.0/23"}]}}`), nil
		},
	}

	// All sources fail -> must NOT call ObserveVPNOnlyDrift (no false clear).
	checkVPNOnlyDriftOnce(context.Background(), m, q)

	if fetchCalls.Load() != 2 {
		t.Fatalf("fetchCalls = %d, want 2", fetchCalls.Load())
	}
	page, err := q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("pending messages after all-source failure = %+v, want 1 (prior alert preserved, not cleared)", page.Messages)
	}
	if !strings.Contains(logs.String(), "VPN-only drift check failed") {
		t.Fatalf("expected WARN log on all-source failure, got: %s", logs.String())
	}

	// Once sources succeed with all prefixes covered, the preserved drift alert clears.
	failAll.Store(false)
	checkVPNOnlyDriftOnce(context.Background(), m, q)

	page, err = q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 2 {
		t.Fatalf("pending messages after recovery = %+v, want 2", page.Messages)
	}
	wantClear := "VPN-only (Anthropic): prefix list is up to date again."
	if page.Messages[1].Text != wantClear {
		t.Fatalf("recovery message = %q, want %q", page.Messages[1].Text, wantClear)
	}
}

func TestVPNOnlyDrift_PartialSourceOutageDoesNotClearPriorAlert(t *testing.T) {
	logs := captureLogs(t)
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	// Seed an active drift alert (e.g. from ARIN).
	if err := q.ObserveVPNOnlyDrift("anthropic", "Anthropic", []string{"198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}

	arinDown := true
	ripePayload := `{"status":"ok","data":{"prefixes":[{"prefix":"160.79.104.0/23"}]}}`

	m := &vpnOnlyDriftMonitor{
		loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) {
			return &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			}, nil
		},
		fetch: func(_ context.Context, url string) ([]byte, error) {
			if strings.Contains(url, "rdap.arin.net") {
				if arinDown {
					return nil, errors.New("arin outage")
				}
				return []byte(`{"networks":[{"ipVersion":"v4","cidr0_cidrs":[{"v4prefix":"153.61.0.0","length":16}]}]}`), nil
			}
			return []byte(ripePayload), nil
		},
	}

	// ARIN fails while RIPEstat reports 0 uncovered -> incomplete check must NOT clear prior drift.
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err := q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("pending after partial outage with 0 uncovered = %+v, want 1 (must not clear)", page.Messages)
	}
	if !strings.Contains(logs.String(), "incomplete") {
		t.Fatalf("expected WARN log for incomplete check, got: %s", logs.String())
	}

	// Even with ARIN down, if RIPEstat finds a new uncovered prefix it MUST merge with prior drift and alert immediately.
	ripePayload = `{"status":"ok","data":{"prefixes":[{"prefix":"203.0.113.0/24"}]}}`
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err = q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	wantNew := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24, 203.0.113.0/24. Update VPN Director when a new release adds them."
	if len(page.Messages) != 2 || page.Messages[1].Text != wantNew {
		t.Fatalf("pending after partial-source drift = %+v, want 2nd message %q", page.Messages, wantNew)
	}

	// Only once ALL configured sources succeed with 0 uncovered does the drift clear.
	arinDown = false
	ripePayload = `{"status":"ok","data":{"prefixes":[{"prefix":"160.79.104.0/23"}]}}`
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err = q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	wantClear := "VPN-only (Anthropic): prefix list is up to date again."
	if len(page.Messages) != 3 || page.Messages[2].Text != wantClear {
		t.Fatalf("pending after full recovery = %+v, want 3rd message %q", page.Messages, wantClear)
	}
}

func TestVPNOnlyDrift_PartialSourceOutageMergesWithoutFlapping(t *testing.T) {
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	arinDown := false
	arinPayload := `{"networks":[{"ipVersion":"v4","cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}]}]}`
	ripePayload := `{"status":"ok","data":{"prefixes":[{"prefix":"203.0.113.0/24"}]}}`

	m := &vpnOnlyDriftMonitor{
		loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) {
			return &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			}, nil
		},
		fetch: func(_ context.Context, url string) ([]byte, error) {
			if strings.Contains(url, "rdap.arin.net") {
				if arinDown {
					return nil, errors.New("arin outage")
				}
				return []byte(arinPayload), nil
			}
			return []byte(ripePayload), nil
		},
	}

	// Run 1 (full): ARIN reports A, RIPEstat reports B -> alerts "A, B".
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err := q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	wantAB := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24, 203.0.113.0/24. Update VPN Director when a new release adds them."
	if len(page.Messages) != 1 || page.Messages[0].Text != wantAB {
		t.Fatalf("run 1 messages = %+v, want [%q]", page.Messages, wantAB)
	}

	// Run 2 (partial outage: ARIN down, RIPEstat reports B) -> merges into "A, B", no shrink, no alert.
	arinDown = true
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err = q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("run 2 (partial outage) messages = %+v, want 1 (no shrinking/duplicate alert)", page.Messages)
	}

	// Run 3 (full recovery: ARIN returns A, RIPEstat returns B) -> no flapping alert.
	arinDown = false
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err = q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("run 3 (full recovery) messages = %+v, want 1 (no flapping alert)", page.Messages)
	}

	// Run 4 (partial outage: ARIN down, RIPEstat reports B and genuinely new C) -> merges to "C, A, B" and alerts immediately.
	arinDown = true
	ripePayload = `{"status":"ok","data":{"prefixes":[{"prefix":"203.0.113.0/24"},{"prefix":"192.0.2.0/24"}]}}`
	checkVPNOnlyDriftOnce(context.Background(), m, q)
	page, err = q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	wantABC := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24. Update VPN Director when a new release adds them."
	if len(page.Messages) != 2 || page.Messages[1].Text != wantABC {
		t.Fatalf("run 4 (partial with new CIDR) messages = %+v, want 2nd message %q", page.Messages, wantABC)
	}
}

func TestVPNOnlyDrift_DevModeDisablesMonitor(t *testing.T) {
	dir := t.TempDir()
	cfgSvc := service.NewConfigService(dir, filepath.Join(dir, "data"), filepath.Join(dir, "vpn-director.json"))
	vpnSvc := service.NewVPNDirectorService(dir, service.DefaultExecutor())

	if m := vpnOnlyDriftForMode(true, cfgSvc, vpnSvc, ""); m != nil {
		t.Fatalf("vpnOnlyDriftForMode(dev=true) = %+v, want nil", m)
	}
	m := vpnOnlyDriftForMode(false, cfgSvc, vpnSvc, "/tmp/tables")
	if m == nil {
		t.Fatal("vpnOnlyDriftForMode(dev=false) = nil, want non-nil")
	}
	if m.initialDelay != 2*time.Minute {
		t.Fatalf("initialDelay = %s, want 2m", m.initialDelay)
	}
	if m.interval != 24*time.Hour {
		t.Fatalf("interval = %s, want 24h", m.interval)
	}
}

func TestVPNOnlyDrift_ContextCancelDuringInitialDelayExitsPromptly(t *testing.T) {
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	var calls atomic.Int64
	m := &vpnOnlyDriftMonitor{
		loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) {
			calls.Add(1)
			return &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			}, nil
		},
		fetch: func(context.Context, string) ([]byte, error) {
			calls.Add(1)
			return nil, nil
		},
		initialDelay: time.Hour,
		interval:     24 * time.Hour,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runVPNOnlyDrift(ctx, m, q)
	}()
	cancel()
	await(t, done)

	if calls.Load() != 0 {
		t.Fatalf("calls = %d, want 0", calls.Load())
	}
}

func TestCheckVPNOnlyDriftOnce_NoSourcesSkipsQuietly(t *testing.T) {
	logs := captureLogs(t)
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	var fetchCalls atomic.Int64
	m := &vpnOnlyDriftMonitor{
		loadVPN: func() (*vpnconfig.VPNDirectorConfig, error) {
			return &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			}, nil
		},
		services: func() []vpnconfig.VPNOnlyServiceSpec {
			// A cataloged id (only those count as enabled) whose spec has no drift source.
			return []vpnconfig.VPNOnlyServiceSpec{{ID: "anthropic", Name: "Anthropic", CIDRs: []string{"198.51.100.0/24"}}}
		},
		fetch: func(context.Context, string) ([]byte, error) {
			fetchCalls.Add(1)
			return nil, errors.New("unexpected fetch")
		},
	}

	checkVPNOnlyDriftOnce(context.Background(), m, q)

	if fetchCalls.Load() != 0 {
		t.Fatalf("fetchCalls = %d, want 0", fetchCalls.Load())
	}
	page, err := q.Pending("")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 0 {
		t.Fatalf("pending messages = %+v, want none", page.Messages)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("a service without drift sources logged a WARN: %s", logs.String())
	}
}
