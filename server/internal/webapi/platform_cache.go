package webapi

import (
	"errors"
	"sync"
	"time"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

const (
	defaultPlatformCacheTTL  = 20 * time.Second
	platformMinFetchInterval = 5 * time.Second
)

// errPlatformPending is returned by a bounded platformCache.Get call when the
// wait budget expires while a fetch is still running and no previous successful
// PlatformInfo is cached yet.
var errPlatformPending = errors.New("platform information is still being fetched")

type platformInflight struct {
	done chan struct{}
	info vpnconfig.PlatformInfo
	err  error
}

// platformCache caches `vpn-director.sh platform` responses for a short TTL
// with singleflight deduplication and a minimum fetch interval, guaranteeing
// at most one fetch runs at a time and at most one fetch starts per
// platformMinFetchInterval — even across concurrent `?refresh=1` calls or
// repeated failures.
type platformCache struct {
	ttl time.Duration
	now func() time.Time

	mu        sync.Mutex
	cached    vpnconfig.PlatformInfo
	expiresAt time.Time
	valid     bool
	inflight  *platformInflight
	lastStart time.Time
	lastInfo  vpnconfig.PlatformInfo
	lastErr   error
	hasLast   bool
}

func newPlatformCache(ttl time.Duration) *platformCache {
	if ttl <= 0 {
		ttl = defaultPlatformCacheTTL
	}
	return &platformCache{
		ttl: ttl,
		now: time.Now,
	}
}

// Get returns cached PlatformInfo when valid and !force. Any call (forced or
// not) arriving while a fetch is in flight joins that fetch. Otherwise, if the
// last fetch started less than platformMinFetchInterval ago, Get returns the
// last completed fetch's result (data or error) without fetching, even past the
// TTL. A started fetch runs in its own goroutine (recovering panics); when
// wait > 0 and the fetch does not finish within wait, Get returns the last
// successful cached PlatformInfo (even past TTL) or errPlatformPending while
// the fetch continues in the background. When wait <= 0, Get waits until the
// fetch completes.
func (c *platformCache) Get(force bool, fetch func() (vpnconfig.PlatformInfo, error), wait time.Duration) (vpnconfig.PlatformInfo, error) {
	c.mu.Lock()
	now := c.now()
	if !force && c.valid && now.Before(c.expiresAt) {
		info := clonePlatformInfo(c.cached)
		c.mu.Unlock()
		return info, nil
	}
	var call *platformInflight
	if c.inflight != nil {
		call = c.inflight
		c.mu.Unlock()
	} else if c.hasLast && !c.lastStart.IsZero() && now.Sub(c.lastStart) < platformMinFetchInterval {
		info := clonePlatformInfo(c.lastInfo)
		err := c.lastErr
		c.mu.Unlock()
		return info, err
	} else {
		call = &platformInflight{done: make(chan struct{})}
		c.inflight = call
		c.lastStart = now
		c.mu.Unlock()

		go func() {
			var (
				info vpnconfig.PlatformInfo
				err  error
			)
			completed := false
			func() {
				defer func() {
					if !completed {
						_ = recover()
						info = vpnconfig.PlatformInfo{}
						err = errors.New("platform fetch panicked")
					}
				}()
				info, err = fetch()
				completed = true
			}()

			c.mu.Lock()
			call.info = info
			call.err = err
			c.lastInfo = clonePlatformInfo(info)
			c.lastErr = err
			c.hasLast = true
			if err == nil {
				c.cached = clonePlatformInfo(info)
				c.expiresAt = c.now().Add(c.ttl)
				c.valid = true
			}
			if c.inflight == call {
				c.inflight = nil
			}
			close(call.done)
			c.mu.Unlock()
		}()
	}

	if wait <= 0 {
		<-call.done
		return clonePlatformInfo(call.info), call.err
	}

	select {
	case <-call.done:
		return clonePlatformInfo(call.info), call.err
	default:
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-call.done:
		return clonePlatformInfo(call.info), call.err
	case <-timer.C:
		c.mu.Lock()
		if c.valid {
			info := clonePlatformInfo(c.cached)
			c.mu.Unlock()
			return info, nil
		}
		c.mu.Unlock()
		return vpnconfig.PlatformInfo{}, errPlatformPending
	}
}

func clonePlatformInfo(in vpnconfig.PlatformInfo) vpnconfig.PlatformInfo {
	out := in
	if in.LANIfaces != nil {
		out.LANIfaces = append([]string(nil), in.LANIfaces...)
	}
	if in.Tunnels != nil {
		out.Tunnels = append([]vpnconfig.PlatformTunnel(nil), in.Tunnels...)
	}
	return out
}
