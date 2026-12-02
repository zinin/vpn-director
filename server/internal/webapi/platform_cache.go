package webapi

import (
	"errors"
	"sync"
	"time"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

const defaultPlatformCacheTTL = 20 * time.Second

type platformInflight struct {
	gen  uint64
	done chan struct{}
	info vpnconfig.PlatformInfo
	err  error
}

// platformCache caches `vpn-director.sh platform` responses for a short TTL
// with singleflight deduplication, preventing periodic /api/self polling from
// multiple LAN PCs from repeatedly spawning shell commands on the router.
type platformCache struct {
	ttl time.Duration
	now func() time.Time

	mu        sync.Mutex
	cached    vpnconfig.PlatformInfo
	cachedGen uint64
	nextGen   uint64
	expiresAt time.Time
	valid     bool
	inflight  *platformInflight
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

// Get returns cached PlatformInfo when valid and !force; otherwise runs fetch
// (coalescing concurrent callers onto one execution). Errors are never cached.
func (c *platformCache) Get(force bool, fetch func() (vpnconfig.PlatformInfo, error)) (vpnconfig.PlatformInfo, error) {
	c.mu.Lock()
	if !force && c.valid && c.now().Before(c.expiresAt) {
		info := clonePlatformInfo(c.cached)
		c.mu.Unlock()
		return info, nil
	}
	if !force && c.inflight != nil {
		call := c.inflight
		c.mu.Unlock()
		<-call.done
		return clonePlatformInfo(call.info), call.err
	}

	c.nextGen++
	call := &platformInflight{
		gen:  c.nextGen,
		done: make(chan struct{}),
	}
	c.inflight = call
	c.mu.Unlock()

	completed := false
	defer func() {
		if completed {
			return
		}
		c.mu.Lock()
		call.err = errors.New("platform fetch panicked")
		if c.inflight == call {
			c.inflight = nil
		}
		close(call.done)
		c.mu.Unlock()
	}()

	info, err := fetch()

	c.mu.Lock()
	call.info = info
	call.err = err
	if err == nil && call.gen > c.cachedGen {
		c.cached = clonePlatformInfo(info)
		c.cachedGen = call.gen
		c.expiresAt = c.now().Add(c.ttl)
		c.valid = true
	}
	if c.inflight == call {
		c.inflight = nil
	}
	completed = true
	close(call.done)
	c.mu.Unlock()

	return clonePlatformInfo(info), err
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
