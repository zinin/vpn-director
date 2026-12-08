package vpnonlydrift

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

func anthropicSpec(t *testing.T) vpnconfig.VPNOnlyServiceSpec {
	t.Helper()
	spec, ok := vpnconfig.FindVPNOnlyService("anthropic")
	if !ok {
		t.Fatal("anthropic service not found in catalog")
	}
	return spec
}

func TestCheckService_AnthropicCurrentPayloadsCovered(t *testing.T) {
	spec := anthropicSpec(t)
	arinURL := "https://rdap.arin.net/registry/entity/AP-2440"
	ripeURL := "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS399358"

	arinPayload := `{
		"handle": "AP-2440",
		"networks": [
			{
				"ipVersion": "v4",
				"startAddress": "153.61.0.0",
				"endAddress": "153.61.255.255",
				"cidr0_cidrs": [{"v4prefix": "153.61.0.0", "length": 16}]
			},
			{
				"ipVersion": "v4",
				"startAddress": "160.79.104.0",
				"endAddress": "160.79.111.255",
				"cidr0_cidrs": [{"v4prefix": "160.79.104.0", "length": 21}]
			},
			{
				"ipVersion": "v4",
				"startAddress": "216.73.216.0",
				"endAddress": "216.73.219.255",
				"cidr0_cidrs": [{"v4prefix": "216.73.216.0", "length": 22}]
			},
			{
				"ipVersion": "v6",
				"startAddress": "2607:6bc0::",
				"endAddress": "2607:6bc0:ffff:ffff:ffff:ffff:ffff:ffff",
				"cidr0_cidrs": [{"v6prefix": "2607:6bc0::", "length": 32}]
			}
		]
	}`
	ripePayload := `{
		"status": "ok",
		"data": {
			"prefixes": [
				{"prefix": "160.79.104.0/23"},
				{"prefix": "2607:6bc0::/48"}
			]
		}
	}`

	var seen []string
	fetch := func(_ context.Context, url string) ([]byte, error) {
		seen = append(seen, url)
		switch url {
		case arinURL:
			return []byte(arinPayload), nil
		case ripeURL:
			return []byte(ripePayload), nil
		default:
			return nil, fmt.Errorf("unexpected url: %s", url)
		}
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if res.CheckedSources != 2 {
		t.Fatalf("CheckedSources = %d, want 2", res.CheckedSources)
	}
	if res.ConfiguredSources != 2 {
		t.Fatalf("ConfiguredSources = %d, want 2", res.ConfiguredSources)
	}
	if res.Uncovered != nil {
		t.Fatalf("Uncovered = %v, want nil", res.Uncovered)
	}
	if !reflect.DeepEqual(seen, []string{arinURL, ripeURL}) {
		t.Fatalf("fetched URLs = %v, want [%s %s]", seen, arinURL, ripeURL)
	}
}

func TestCheckService_UncoveredFromARINAndRIPEstatSortedAndDeduplicated(t *testing.T) {
	spec := anthropicSpec(t)
	arinPayload := `{
		"networks": [
			{"ipVersion": "v4", "cidr0_cidrs": [{"v4prefix": "153.61.0.0", "length": 16}]},
			{"ipVersion": "v4", "cidr0_cidrs": [{"v4prefix": "203.0.113.0", "length": 24}]},
			{"ipVersion": "v4", "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 24}]}
		]
	}`
	ripePayload := `{
		"status": "ok",
		"data": {
			"prefixes": [
				{"prefix": "203.0.113.0/24"},
				{"prefix": "198.51.100.5/24"},
				{"prefix": "160.79.104.0/20"},
				{"prefix": "160.79.104.0/23"}
			]
		}
	}`

	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			return []byte(arinPayload), nil
		}
		return []byte(ripePayload), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if res.CheckedSources != 2 {
		t.Fatalf("CheckedSources = %d, want 2", res.CheckedSources)
	}
	want := []string{"160.79.96.0/20", "198.51.100.0/24", "203.0.113.0/24"}
	if !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestCheckService_ARINStartEndFallback(t *testing.T) {
	spec := anthropicSpec(t)
	arinPayload := `{
		"networks": [
			{
				"ipVersion": "v4",
				"startAddress": "160.79.104.0",
				"endAddress": "160.79.111.255"
			},
			{
				"ipVersion": "v4",
				"startAddress": "198.51.100.0",
				"endAddress": "198.51.102.255",
				"cidr0_cidrs": []
			},
			{
				"ipVersion": "v4",
				"startAddress": "203.0.113.255",
				"endAddress": "203.0.113.0"
			},
			{
				"ipVersion": "v4",
				"startAddress": "10.0.0.0",
				"endAddress": "10.0.0.255"
			},
			{
				"ipVersion": "v6",
				"startAddress": "2607:6bc0::",
				"endAddress": "2607:6bc0::ffff"
			}
		]
	}`
	ripePayload := `{"status": "ok", "data": {"prefixes": []}}`

	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			return []byte(arinPayload), nil
		}
		return []byte(ripePayload), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if res.CheckedSources != 2 {
		t.Fatalf("CheckedSources = %d, want 2", res.CheckedSources)
	}
	want := []string{"198.51.100.0/23", "198.51.102.0/24"}
	if !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestCheckService_ARINMalformedOrNonV4CIDR0FallsBackToStartEnd(t *testing.T) {
	spec := anthropicSpec(t)
	arinPayload := `{
		"networks": [
			{
				"ipVersion": "v4",
				"startAddress": "198.51.100.0",
				"endAddress": "198.51.100.255",
				"cidr0_cidrs": [
					{"v6prefix": "2607:6bc0::", "length": 32},
					{"v4prefix": "not-an-ip", "length": 24},
					{"v4prefix": "198.51.100.0"}
				]
			}
		]
	}`
	ripePayload := `{"status": "ok", "data": {"prefixes": []}}`

	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			return []byte(arinPayload), nil
		}
		return []byte(ripePayload), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	want := []string{"198.51.100.0/24"}
	if !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestCheckService_IgnoresBogonsIPv6MalformedAndOverBroad(t *testing.T) {
	spec := anthropicSpec(t)
	arinPayload := `{
		"networks": [
			{"ipVersion": "v4", "cidr0_cidrs": [
				{"v4prefix": "0.0.0.0", "length": 8},
				{"v4prefix": "0.1.0.0", "length": 16},
				{"v4prefix": "10.0.0.0", "length": 8},
				{"v4prefix": "10.10.0.0", "length": 16},
				{"v4prefix": "100.64.0.0", "length": 10},
				{"v4prefix": "100.100.0.0", "length": 16},
				{"v4prefix": "127.0.0.0", "length": 8},
				{"v4prefix": "127.0.0.1", "length": 32},
				{"v4prefix": "169.254.0.0", "length": 16},
				{"v4prefix": "172.16.0.0", "length": 12},
				{"v4prefix": "172.20.0.0", "length": 16},
				{"v4prefix": "192.168.0.0", "length": 16},
				{"v4prefix": "192.168.1.0", "length": 24},
				{"v4prefix": "192.160.0.0", "length": 12},
				{"v4prefix": "224.0.0.0", "length": 4},
				{"v4prefix": "224.0.1.0", "length": 24},
				{"v4prefix": "240.0.0.0", "length": 4},
				{"v4prefix": "240.1.2.0", "length": 24},
				{"v4prefix": "1.0.0.0", "length": 8},
				{"v4prefix": "1.0.0.0", "length": 11},
				{"v4prefix": "2607:6bc0::", "length": 48},
				{"v4prefix": "not-an-ip", "length": 24},
				{"v4prefix": "198.51.100.0"},
				{"v4prefix": "198.51.100.0", "length": 33},
				{"v4prefix": "198.51.100.0", "length": -1}
			]}
		]
	}`
	ripePayload := `{
		"status": "ok",
		"data": {
			"prefixes": [
				{"prefix": "10.0.0.0/8"},
				{"prefix": "192.168.0.0/16"},
				{"prefix": "127.0.0.0/8"},
				{"prefix": "2607:6bc0::/48"},
				{"prefix": "::ffff:198.51.100.0/120"},
				{"prefix": "1.0.0.0/8"},
				{"prefix": "1.0.0.0/11"},
				{"prefix": ""},
				{"prefix": "garbage"},
				{"prefix": "198.51.100.0/33"},
				{"prefix": "1.0.0.0/12"}
			]
		}
	}`

	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			return []byte(arinPayload), nil
		}
		return []byte(ripePayload), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if res.CheckedSources != 2 {
		t.Fatalf("CheckedSources = %d, want 2", res.CheckedSources)
	}
	// Only the valid /12 prefix should survive filtering; every bogon, IPv6,
	// malformed, and < /12 prefix must be ignored.
	want := []string{"1.0.0.0/12"}
	if !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestCheckService_UncoveredCappedAt16(t *testing.T) {
	spec := anthropicSpec(t)
	var entries []string
	for i := 0; i < 20; i++ {
		entries = append(entries, fmt.Sprintf(`{"prefix": "198.51.%d.0/24"}`, i))
	}
	ripePayload := `{"status": "ok", "data": {"prefixes": [` + strings.Join(entries, ",") + `]}}`

	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			return []byte(`{"networks": []}`), nil
		}
		return []byte(ripePayload), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if len(res.Uncovered) != 16 {
		t.Fatalf("len(Uncovered) = %d, want 16 (%v)", len(res.Uncovered), res.Uncovered)
	}
}

func TestCheckService_OneSourceFailsOtherSucceeds(t *testing.T) {
	spec := anthropicSpec(t)

	t.Run("ARIN fails RIPEstat succeeds", func(t *testing.T) {
		fetch := func(_ context.Context, url string) ([]byte, error) {
			if strings.Contains(url, "rdap.arin.net") {
				return nil, errors.New("arin timeout")
			}
			return []byte(`{"status":"ok","data":{"prefixes":[{"prefix":"203.0.113.0/24"}]}}`), nil
		}
		res, err := CheckService(context.Background(), spec, fetch)
		if err != nil {
			t.Fatalf("CheckService() error = %v", err)
		}
		if res.CheckedSources != 1 {
			t.Fatalf("CheckedSources = %d, want 1", res.CheckedSources)
		}
		if res.ConfiguredSources != 2 {
			t.Fatalf("ConfiguredSources = %d, want 2", res.ConfiguredSources)
		}
		want := []string{"203.0.113.0/24"}
		if !reflect.DeepEqual(res.Uncovered, want) {
			t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
		}
	})

	t.Run("ARIN succeeds RIPEstat returns error status", func(t *testing.T) {
		fetch := func(_ context.Context, url string) ([]byte, error) {
			if strings.Contains(url, "rdap.arin.net") {
				return []byte(`{"networks":[{"ipVersion":"v4","cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}]}]}`), nil
			}
			return []byte(`{"status":"error","data":{"prefixes":[]}}`), nil
		}
		res, err := CheckService(context.Background(), spec, fetch)
		if err != nil {
			t.Fatalf("CheckService() error = %v", err)
		}
		if res.CheckedSources != 1 {
			t.Fatalf("CheckedSources = %d, want 1", res.CheckedSources)
		}
		want := []string{"198.51.100.0/24"}
		if !reflect.DeepEqual(res.Uncovered, want) {
			t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
		}
	})
}

func TestCheckService_AllSourcesFailReturnsError(t *testing.T) {
	spec := anthropicSpec(t)

	t.Run("network errors", func(t *testing.T) {
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			return nil, errors.New("network unreachable")
		}
		res, err := CheckService(context.Background(), spec, fetch)
		if err == nil {
			t.Fatal("CheckService() error = nil, want non-nil")
		}
		if res.CheckedSources != 0 {
			t.Fatalf("CheckedSources = %d, want 0", res.CheckedSources)
		}
	})

	t.Run("invalid JSON on both sources", func(t *testing.T) {
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			return []byte("<html>503</html>"), nil
		}
		res, err := CheckService(context.Background(), spec, fetch)
		if err == nil {
			t.Fatal("CheckService() error = nil, want non-nil")
		}
		if res.CheckedSources != 0 {
			t.Fatalf("CheckedSources = %d, want 0", res.CheckedSources)
		}
	})

	t.Run("null JSON on both sources rejected", func(t *testing.T) {
		fetch := func(_ context.Context, _ string) ([]byte, error) {
			return []byte("null"), nil
		}
		res, err := CheckService(context.Background(), spec, fetch)
		if err == nil {
			t.Fatal("CheckService() error = nil for null payloads, want non-nil")
		}
		if res.CheckedSources != 0 {
			t.Fatalf("CheckedSources = %d, want 0", res.CheckedSources)
		}
	})

	t.Run("missing networks and missing prefixes rejected as source failures", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			arin string
			ripe string
		}{
			{name: "empty objects", arin: `{}`, ripe: `{"status":"ok","data":{}}`},
			{name: "explicit nulls", arin: `{"networks":null}`, ripe: `{"status":"ok","data":{"prefixes":null}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fetch := func(_ context.Context, url string) ([]byte, error) {
					if strings.Contains(url, "rdap.arin.net") {
						return []byte(tc.arin), nil
					}
					return []byte(tc.ripe), nil
				}
				res, err := CheckService(context.Background(), spec, fetch)
				if err == nil {
					t.Fatal("CheckService() error = nil, want non-nil when both sources omit required fields")
				}
				if res.CheckedSources != 0 {
					t.Fatalf("CheckedSources = %d, want 0", res.CheckedSources)
				}
				if res.ConfiguredSources != 2 {
					t.Fatalf("ConfiguredSources = %d, want 2", res.ConfiguredSources)
				}
			})
		}
	})
}

func TestCheckService_ContextCancelledReturnsError(t *testing.T) {
	spec := anthropicSpec(t)
	ctx, cancel := context.WithCancel(context.Background())
	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			cancel()
			return []byte(`{"networks":[]}`), nil
		}
		return nil, errors.New("should not fetch after cancel")
	}
	res, err := CheckService(ctx, spec, fetch)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CheckService() error = %v, want context.Canceled", err)
	}
	if res.CheckedSources != 0 {
		t.Fatalf("CheckedSources = %d, want 0 on cancellation", res.CheckedSources)
	}
}

func TestFetchWithClients_BodyCapAndFallback(t *testing.T) {
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/exact":
			_, _ = w.Write(make([]byte, MaxBodyBytes))
		case "/too-big":
			_, _ = w.Write(make([]byte, MaxBodyBytes+1))
		case "/500":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer okSrv.Close()

	failClient := func(context.Context) *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("wan blocked")
			}),
		}
	}
	okClient := func(context.Context) *http.Client {
		c := okSrv.Client()
		c.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
		return c
	}

	t.Run("WAN succeeds without invoking fallback", func(t *testing.T) {
		fallbackCalled := false
		body, err := fetchWithClients(context.Background(), okSrv.URL+"/ok", SourceTimeout,
			okClient,
			func(context.Context) *http.Client {
				fallbackCalled = true
				return okClient(context.Background())
			},
		)
		if err != nil {
			t.Fatalf("fetchWithClients() error = %v", err)
		}
		if string(body) != `{"ok":true}` {
			t.Fatalf("body = %q", body)
		}
		if fallbackCalled {
			t.Fatal("fallback client builder was called despite WAN success")
		}
	})

	t.Run("WAN fails falls back to second client", func(t *testing.T) {
		thirdCalled := false
		body, err := fetchWithClients(context.Background(), okSrv.URL+"/ok", SourceTimeout,
			failClient,
			okClient,
			func(context.Context) *http.Client {
				thirdCalled = true
				return okClient(context.Background())
			},
		)
		if err != nil {
			t.Fatalf("fetchWithClients() error = %v", err)
		}
		if string(body) != `{"ok":true}` {
			t.Fatalf("body = %q", body)
		}
		if thirdCalled {
			t.Fatal("third client was called despite second client success")
		}
	})

	t.Run("exact 1 MiB accepted and over 1 MiB rejected", func(t *testing.T) {
		body, err := fetchWithClients(context.Background(), okSrv.URL+"/exact", SourceTimeout, okClient)
		if err != nil {
			t.Fatalf("exact 1 MiB error = %v", err)
		}
		if len(body) != MaxBodyBytes {
			t.Fatalf("len(body) = %d, want %d", len(body), MaxBodyBytes)
		}
		if _, err := fetchWithClients(context.Background(), okSrv.URL+"/too-big", SourceTimeout, okClient); err == nil {
			t.Fatal("over 1 MiB response succeeded, want error")
		}
	})

	t.Run("non-200 rejected and non-https rejected", func(t *testing.T) {
		if _, err := fetchWithClients(context.Background(), okSrv.URL+"/500", SourceTimeout, okClient); err == nil {
			t.Fatal("HTTP 500 succeeded, want error")
		}
		if _, err := fetchWithClients(context.Background(), "http://rdap.arin.net/registry/entity/AP-2440", SourceTimeout, okClient); err == nil {
			t.Fatal("http:// URL succeeded, want error")
		}
	})
}

func TestFetchWithClients_WANTimeoutStillAllowsFallback(t *testing.T) {
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer okSrv.Close()

	stallingWAN := func(context.Context) *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		}
	}

	var fallbackSawFreshCtx bool
	fallback := func(context.Context) *http.Client {
		base := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				deadline, ok := req.Context().Deadline()
				if req.Context().Err() == nil && ok && time.Until(deadline) > 0 {
					fallbackSawFreshCtx = true
				}
				return base.RoundTrip(req)
			}),
		}
	}

	body, err := fetchWithClients(context.Background(), okSrv.URL+"/ok", 40*time.Millisecond, stallingWAN, fallback)
	if err != nil {
		t.Fatalf("fetchWithClients() after WAN timeout error = %v, want fallback success", err)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("body = %q, want %q", body, `{"ok":true}`)
	}
	if !fallbackSawFreshCtx {
		t.Fatal("fallback did not receive a fresh non-expired context with a future deadline")
	}
}

func TestCheckService_PerSourceBudgetDoesNotStarveSecondSource(t *testing.T) {
	if sourceBudget != 45*time.Second {
		t.Fatalf("default sourceBudget = %s, want 45s", sourceBudget)
	}
	prev := sourceBudget
	sourceBudget = 40 * time.Millisecond
	t.Cleanup(func() { sourceBudget = prev })

	spec := anthropicSpec(t)
	var ripeHadFreshCtx bool
	fetch := func(ctx context.Context, url string) ([]byte, error) {
		if strings.Contains(url, "rdap.arin.net") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		deadline, ok := ctx.Deadline()
		if ctx.Err() == nil && ok && time.Until(deadline) > 0 {
			ripeHadFreshCtx = true
		}
		return []byte(`{"status":"ok","data":{"prefixes":[{"prefix":"203.0.113.0/24"}]}}`), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v, want RIPEstat to succeed after ARIN budget timeout", err)
	}
	if !ripeHadFreshCtx {
		t.Fatal("RIPEstat did not receive a fresh per-source context")
	}
	if res.CheckedSources != 1 {
		t.Fatalf("CheckedSources = %d, want 1", res.CheckedSources)
	}
	want := []string{"203.0.113.0/24"}
	if !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestFallbackClients_SSRFTargetsAndRedirectsBlocked(t *testing.T) {
	t.Run("SOCKS and tunnel dial guard rejects localhost and private literals", func(t *testing.T) {
		blocked := []string{
			"127.0.0.1:443",
			"10.0.0.1:443",
			"192.168.1.1:443",
			"[::1]:443",
			"[fe80::1%eth0]:443",
			"localhost:443",
			"LOCALHOST.:443",
			"sub.localhost:443",
			"sub.localhost.:443",
		}
		for _, addr := range blocked {
			if err := refusePrivateHost(addr); err == nil {
				t.Errorf("refusePrivateHost(%q) = nil, want error", addr)
			}
		}
		allowed := []string{
			"rdap.arin.net:443",
			"stat.ripe.net:443",
			"1.1.1.1:443",
		}
		for _, addr := range allowed {
			if err := refusePrivateHost(addr); err != nil {
				t.Errorf("refusePrivateHost(%q) = %v, want nil", addr, err)
			}
		}
	})

	t.Run("SOCKS and tunnel HTTP clients reject http/127.0.0.1/localhost without dialing", func(t *testing.T) {
		dialed := false
		guardedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := refusePrivateHost(addr); err != nil {
				return nil, err
			}
			dialed = true
			return nil, errors.New("unexpected dial")
		}
		client := newFallbackHTTPClient(SourceTimeout, guardedDial)

		for _, rawURL := range []string{
			"http://127.0.0.1/registry",
			"http://localhost/registry",
			"https://127.0.0.1/registry",
			"https://localhost/registry",
			"https://api.localhost/registry",
		} {
			dialed = false
			_, err := fetchWithClients(context.Background(), rawURL, SourceTimeout, func(context.Context) *http.Client {
				return client
			})
			if err == nil {
				t.Errorf("fetchWithClients(%q) succeeded, want error", rawURL)
			}
			if dialed {
				t.Errorf("fetchWithClients(%q) dialed despite SSRF guard", rawURL)
			}
		}
	})

	t.Run("fallback client refuses redirects to private IPs, localhost, and non-HTTP schemes", func(t *testing.T) {
		targets := []string{
			"https://127.0.0.1/secret",
			"https://localhost/secret",
			"https://foo.localhost/secret",
			"file:///etc/passwd",
			"gopher://127.0.0.1:70/",
			"http://rdap.arin.net/registry/entity/AP-2440",
		}
		for _, location := range targets {
			t.Run(location, func(t *testing.T) {
				var dialCount int
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Location", location)
					w.WriteHeader(http.StatusFound)
				}))
				defer srv.Close()

				client := newFallbackHTTPClient(SourceTimeout, func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialCount++
					if dialCount > 1 {
						return nil, fmt.Errorf("unexpected redirect dial to %s", addr)
					}
					return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				})
				client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

				_, err := getBody(context.Background(), client, "https://rdap.arin.net/registry/entity/AP-2440")
				if err == nil {
					t.Fatalf("redirect to %q succeeded, want error", location)
				}
				if dialCount != 1 {
					t.Fatalf("dialCount = %d, want 1 (redirect must not be followed)", dialCount)
				}
			})
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func ripeStatPayload(prefixes ...string) []byte {
	var b strings.Builder
	b.WriteString(`{"status":"ok","data":{"prefixes":[`)
	for i, p := range prefixes {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"prefix":%q}`, p)
	}
	b.WriteString(`]}}`)
	return []byte(b.String())
}

func TestCheckService_EachRIPEStatASNQueried(t *testing.T) {
	spec := vpnconfig.VPNOnlyServiceSpec{
		ID:    "svc",
		Name:  "Svc",
		CIDRs: []string{"198.51.100.0/24"},
		Drift: vpnconfig.VPNOnlyDriftSources{RIPEStatASNs: []string{"AS64500", "AS64501"}},
	}
	var urls []string
	fetch := func(_ context.Context, url string) ([]byte, error) {
		urls = append(urls, url)
		switch {
		case strings.Contains(url, "AS64500"):
			return ripeStatPayload("198.51.100.0/24", "203.0.113.0/24"), nil
		case strings.Contains(url, "AS64501"):
			return ripeStatPayload("192.0.2.0/24"), nil
		}
		return nil, fmt.Errorf("unexpected URL %s", url)
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if len(urls) != 2 || !strings.Contains(urls[0], "AS64500") || !strings.Contains(urls[1], "AS64501") {
		t.Fatalf("fetched %v, want one RIPEstat request per ASN in order", urls)
	}
	if res.ConfiguredSources != 2 || res.CheckedSources != 2 {
		t.Fatalf("sources = %d configured / %d checked, want 2 / 2", res.ConfiguredSources, res.CheckedSources)
	}
	if want := []string{"192.0.2.0/24", "203.0.113.0/24"}; !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestCheckService_ListURLSource(t *testing.T) {
	const listURL = "https://lists.example/ips-v4"
	spec := vpnconfig.VPNOnlyServiceSpec{
		ID:    "svc",
		Name:  "Svc",
		CIDRs: []string{"198.51.100.0/24"},
		Drift: vpnconfig.VPNOnlyDriftSources{ListURLs: []string{listURL}},
	}
	var urls []string
	fetch := func(_ context.Context, url string) ([]byte, error) {
		urls = append(urls, url)
		return []byte("# c\n\n198.51.100.0/24\n2001:db8::/32\n203.0.113.0/24\n"), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if !reflect.DeepEqual(urls, []string{listURL}) {
		t.Fatalf("fetched %v, want [%s]", urls, listURL)
	}
	if res.ConfiguredSources != 1 || res.CheckedSources != 1 {
		t.Fatalf("sources = %d configured / %d checked, want 1 / 1", res.ConfiguredSources, res.CheckedSources)
	}
	if want := []string{"203.0.113.0/24"}; !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v", res.Uncovered, want)
	}
}

func TestParseCIDRList_RejectsGarbage(t *testing.T) {
	if _, err := parseCIDRList([]byte("198.51.100.0/24\nnot-a-cidr\n")); err == nil {
		t.Fatal("parseCIDRList accepted a line that is not a CIDR")
	}
	got, err := parseCIDRList([]byte("  # header\r\n198.51.100.5/24\r\n\r\n2001:db8::/32\n"))
	if err != nil {
		t.Fatalf("parseCIDRList() error = %v", err)
	}
	if len(got) != 1 || got[0].String() != "198.51.100.5/24" {
		t.Fatalf("parseCIDRList() = %v, want [198.51.100.5/24]", got)
	}
	if _, err := parseCIDRList([]byte("# only a comment\n")); err == nil {
		t.Fatal("parseCIDRList accepted a list without one IPv4 CIDR")
	}
}

func TestCheckService_IgnoreCountsAsCovered(t *testing.T) {
	spec := vpnconfig.VPNOnlyServiceSpec{
		ID:    "svc",
		Name:  "Svc",
		CIDRs: []string{"198.51.100.0/24"},
		Drift: vpnconfig.VPNOnlyDriftSources{
			RIPEStatASNs: []string{"AS64500"},
			Ignore:       []string{"8.8.8.0/24"},
		},
	}
	fetch := func(context.Context, string) ([]byte, error) {
		return ripeStatPayload("8.8.8.0/24", "8.8.4.0/24", "198.51.100.0/24"), nil
	}

	res, err := CheckService(context.Background(), spec, fetch)
	if err != nil {
		t.Fatalf("CheckService() error = %v", err)
	}
	if want := []string{"8.8.4.0/24"}; !reflect.DeepEqual(res.Uncovered, want) {
		t.Fatalf("Uncovered = %v, want %v (8.8.8.0/24 is ignored)", res.Uncovered, want)
	}
}

func TestCheckService_NoSourcesSentinel(t *testing.T) {
	spec := vpnconfig.VPNOnlyServiceSpec{ID: "svc", Name: "Svc", CIDRs: []string{"198.51.100.0/24"}}
	fetch := func(context.Context, string) ([]byte, error) {
		t.Fatal("fetch called for a service without drift sources")
		return nil, nil
	}
	_, err := CheckService(context.Background(), spec, fetch)
	if !errors.Is(err, ErrNoDriftSources) {
		t.Fatalf("CheckService() error = %v, want ErrNoDriftSources", err)
	}
}

func TestGetBody_AcceptIncludesTextPlain(t *testing.T) {
	var gotAccept string
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotAccept = req.Header.Get("Accept")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("198.51.100.0/24\n")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	body, err := getBody(context.Background(), client, "https://www.cloudflare.com/ips-v4")
	if err != nil {
		t.Fatalf("getBody() error = %v", err)
	}
	if string(body) != "198.51.100.0/24\n" {
		t.Fatalf("body = %q", body)
	}
	if !strings.Contains(gotAccept, "text/plain") {
		t.Fatalf("Accept header = %q, want it to include text/plain", gotAccept)
	}
}
