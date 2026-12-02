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

	// Second call within TTL hits cache without calling fetch.
	advance(10 * time.Second)
	if _, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{}, nil
	}); err != nil {
		t.Fatalf("cached Get: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected cache hit (calls=1), got %d", got)
	}

	// Force refresh bypasses TTL and updates cache.
	info, err := c.Get(true, func() (vpnconfig.PlatformInfo, error) {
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

	// After TTL expires, errors are NOT cached and the next call retries.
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

	// Next call must invoke fetch again (error was not cached).
	if _, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		calls.Add(1)
		return vpnconfig.PlatformInfo{Platform: "merlin"}, nil
	}); err != nil {
		t.Fatalf("retry after error: %v", err)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("expected calls=4 after retry, got %d", got)
	}
}

func TestPlatformCache_PanicInFetchDoesNotDeadlockWaiters(t *testing.T) {
	c := newPlatformCache(20 * time.Second)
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

	// Subsequent call recovers cleanly.
	info, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		return vpnconfig.PlatformInfo{Platform: "merlin"}, nil
	})
	if err != nil || info.Platform != "merlin" {
		t.Fatalf("post-panic Get: info=%+v err=%v", info, err)
	}
}

func TestPlatformCache_StaleFetchDoesNotOverwriteNewerForceFetch(t *testing.T) {
	c := newPlatformCache(20 * time.Second)
	slowStarted := make(chan struct{})
	slowRelease := make(chan struct{})
	slowDone := make(chan struct{})

	go func() {
		defer close(slowDone)
		_, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
			close(slowStarted)
			<-slowRelease
			return vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "wgc1", Connected: false}},
			}, nil
		})
		if err != nil {
			t.Errorf("slow Get: %v", err)
		}
	}()

	<-slowStarted

	// Forced fetch completes first with newer data.
	fresh, err := c.Get(true, func() (vpnconfig.PlatformInfo, error) {
		return vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels:  []vpnconfig.PlatformTunnel{{ID: "wgc1", Connected: true}},
		}, nil
	})
	if err != nil {
		t.Fatalf("forced Get: %v", err)
	}
	if len(fresh.Tunnels) != 1 || !fresh.Tunnels[0].Connected {
		t.Fatalf("forced Get returned %+v", fresh.Tunnels)
	}

	// Let the older non-forced fetch finish afterwards.
	close(slowRelease)
	<-slowDone

	// The cache must still hold the forced fetch's newer data without re-fetching.
	cached, err := c.Get(false, func() (vpnconfig.PlatformInfo, error) {
		t.Fatal("unexpected fetch on warm cache")
		return vpnconfig.PlatformInfo{}, nil
	})
	if err != nil {
		t.Fatalf("cached Get: %v", err)
	}
	if len(cached.Tunnels) != 1 || !cached.Tunnels[0].Connected {
		t.Fatalf("stale fetch overwrote newer forced data: got %+v", cached.Tunnels)
	}
}
