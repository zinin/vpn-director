package webapi

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

func TestPlatformCache_TTLSingleflightAndForce(t *testing.T) {
	var curMu sync.Mutex
	cur := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	now := func() time.Time {
		curMu.Lock()
		defer curMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		curMu.Lock()
		cur = cur.Add(d)
		curMu.Unlock()
	}

	c := newPlatformCache(20 * time.Second)
	c.now = now

	var calls atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	fetchOK := func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		return vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels:  []vpnconfig.PlatformTunnel{{ID: "wgc1", Connected: true}},
		}, nil
	}

	// 5 concurrent callers coalesce into 1 fetch.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := c.Get(false, fetchOK)
			if err != nil {
				t.Errorf("concurrent Get: %v", err)
			}
			if len(info.Tunnels) != 1 || info.Tunnels[0].ID != "wgc1" {
				t.Errorf("unexpected tunnels: %+v", info.Tunnels)
			}
		}()
	}
	<-started
	time.Sleep(15 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced fetch, got %d", got)
	}

	// Forced call within platformMinFetchInterval returns last result without fetching.
	advance(2 * time.Second)
	info, err := c.Get(true, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{Platform: "unexpected"}, nil
	})
	if err != nil {
		t.Fatalf("throttled force Get: %v", err)
	}
	if len(info.Tunnels) != 1 || info.Tunnels[0].ID != "wgc1" {
		t.Fatalf("throttled force Get tunnels = %+v, want wgc1", info.Tunnels)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected no new fetch within min interval (calls=1), got %d", got)
	}

	// Non-forced call within TTL still hits cache without calling fetch.
	advance(8 * time.Second)
	if _, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{}, nil
	}); err != nil {
		t.Fatalf("cached Get: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected cache hit (calls=1), got %d", got)
	}

	// Force refresh after platformMinFetchInterval bypasses TTL and updates cache.
	info, err = c.Get(true, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Connected: false}},
		}, nil
	})
	if err != nil {
		t.Fatalf("force Get: %v", err)
	}
	if len(info.Tunnels) != 1 || info.Tunnels[0].ID != "ovpnc1" {
		t.Fatalf("force Get tunnels = %+v", info.Tunnels)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected calls=2 after force, got %d", got)
	}

	// Another forced call within platformMinFetchInterval returns ovpnc1 without fetching.
	advance(3 * time.Second)
	info, err = c.Get(true, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{}, nil
	})
	if err != nil || len(info.Tunnels) != 1 || info.Tunnels[0].ID != "ovpnc1" {
		t.Fatalf("second throttled force Get: info=%+v err=%v", info, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected calls=2 within min interval, got %d", got)
	}

	// After TTL expires, a failed fetch's error is remembered for platformMinFetchInterval.
	advance(21 * time.Second)
	wantErr := errors.New("platform failed")
	if _, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{}, wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("expected error %v, got %v", wantErr, err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected calls=3 after expired error, got %d", got)
	}

	// Within platformMinFetchInterval, both non-forced and forced calls receive the remembered error without fetching.
	advance(2 * time.Second)
	for _, force := range []bool{false, true} {
		if _, err := c.Get(force, func() (vpnconfig.PlatformInfo, error) {
			calls.Add(1)
			return vpnconfig.PlatformInfo{Platform: "merlin"}, nil
		}); !errors.Is(err, wantErr) {
			t.Fatalf("within min interval (force=%v): expected %v, got %v", force, wantErr, err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected calls=3 while error remembered, got %d", got)
	}

	// After platformMinFetchInterval elapses, the next call fetches again.
	advance(platformMinFetchInterval - 2*time.Second)
	if _, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{Platform: "merlin"}, nil
	}); err != nil {
		t.Fatalf("retry after min interval: %v", err)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("expected calls=4 after retry, got %d", got)
	}
}

func TestPlatformCache_PanicInFetchDoesNotDeadlockWaiters(t *testing.T) {
	var curMu sync.Mutex
	cur := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	c := newPlatformCache(20 * time.Second)
	c.now = func() time.Time {
		curMu.Lock()
		defer curMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		curMu.Lock()
		cur = cur.Add(d)
		curMu.Unlock()
	}

	started := make(chan struct{})
	release := make(chan struct{})

	leaderDone := make(chan any, 1)
	go func() {
		defer func() {
			leaderDone <- recover()
		}()
		_, _ = c.Get(false, func() (vpnconfig.PlatformInfo, error) {
			close(started)
			<-release
			panic("boom")
		})
	}()

	<-started
	waiterDone := make(chan error, 1)
	go func() {
		_, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
			return vpnconfig.PlatformInfo{}, nil
		})
		waiterDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	close(release)

	select {
	case r := <-leaderDone:
		if r != "boom" {
			t.Fatalf("expected panic 'boom', got %v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("leader hung")
	}

	select {
	case err := <-waiterDone:
		if err == nil {
			t.Fatalf("expected non-nil error for waiter after leader panic")
		}
	case <-time.After(time.Second):
		t.Fatal("waiter deadlocked after panic in fetch")
	}

	// Within platformMinFetchInterval, the recorded panic error is returned without fetching.
	if _, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		t.Fatal("unexpected fetch within min interval after panic")
		return vpnconfig.PlatformInfo{}, nil
	}); err == nil {
		t.Fatalf("expected remembered panic error within min interval")
	}

	// Subsequent call after platformMinFetchInterval recovers cleanly.
	advance(platformMinFetchInterval)
	info, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		return vpnconfig.PlatformInfo{Platform: "merlin"}, nil
	})
	if err != nil || info.Platform != "merlin" {
		t.Fatalf("post-panic Get: info=%+v err=%v", info, err)
	}
}

func TestPlatformCache_ForceJoinsInflightFetch(t *testing.T) {
	c := newPlatformCache(20 * time.Second)
	started := make(chan struct{})
	release := make(chan struct{})

	var calls atomic.Int32
	fetch := func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		close(started)
		<-release
		return vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels:  []vpnconfig.PlatformTunnel{{ID: "wgc1", Connected: true}},
		}, nil
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		info, err := c.Get(false, fetch)
		if err != nil || len(info.Tunnels) != 1 || !info.Tunnels[0].Connected {
			t.Errorf("leader Get: info=%+v err=%v", info, err)
		}
	}()

	<-started

	// Concurrent forced callers join the in-flight fetch instead of starting another.
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := c.Get(true, func() (vpnconfig.PlatformInfo, error) {
				calls.Add(1)
				return vpnconfig.PlatformInfo{Platform: "unexpected"}, nil
			})
			if err != nil || len(info.Tunnels) != 1 || info.Tunnels[0].ID != "wgc1" {
				t.Errorf("forced joiner Get: info=%+v err=%v", info, err)
			}
		}()
	}

	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 fetch shared with forced callers, got %d", got)
	}
}
