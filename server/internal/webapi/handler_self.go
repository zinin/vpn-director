package webapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zinin/vpn-director/server/internal/platform"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

const (
	selfServiceName    = "vpn-director"
	selfCSRFHeader     = "X-VPN-Director-Self"
	selfCSRFHeaderVal  = "1"
	selfMutationLimit  = 10
	selfMutationWindow = time.Minute
	selfPlatformWait   = 2 * time.Second
)

// errSelfNoChange signals an idempotent /api/self mutation whose state is
// already in vpn-director.json: the config write is skipped while the apply
// still runs so repeating an action after a failed apply reconciles the router.
var errSelfNoChange = errors.New("self state unchanged")

type selfRouteInfo struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Connected   bool   `json:"connected"`
	Description string `json:"description"`
}

type selfStatusResponse struct {
	Service         string          `json:"service"`
	IP              string          `json:"ip"`
	Active          bool            `json:"active"`
	Paused          bool            `json:"paused"`
	Stopped         bool            `json:"stopped"`
	Route           string          `json:"route"`
	EffectiveRoute  string          `json:"effective_route"`
	Failover        bool            `json:"failover"`
	Routes          []selfRouteInfo `json:"routes"`
	TunnelsDegraded bool            `json:"tunnels_degraded"`
}

type selfRouteRequest struct {
	Route string `json:"route"`
}

// selfError carries structured JSON error responses for /api/self/* so errors
// raised inside locked UpdateVPNConfig callbacks preserve their error code and
// service marker.
type selfError struct {
	status  int
	code    string
	message string
	ip      string
	service bool
}

func (e *selfError) Error() string { return e.message }

func writeSelfError(w http.ResponseWriter, status int, code, message, ip string, includeService bool) {
	body := map[string]string{
		"error":   code,
		"message": message,
	}
	if includeService {
		body["service"] = selfServiceName
	}
	if ip != "" {
		body["ip"] = ip
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeSelfResult(w http.ResponseWriter, err error) {
	if err == nil {
		jsonOK(w, map[string]bool{"ok": true})
		return
	}
	var se *selfError
	if errors.As(err, &se) {
		writeSelfError(w, se.status, se.code, se.message, se.ip, se.service)
		return
	}
	writeSaveApplyResult(w, err)
}

// selfMutationLimiter enforces a per-IP sliding-window limit on mutating
// /api/self/* requests so a buggy client cannot starve OpMutex.
type selfMutationLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	now     func() time.Time
	buckets map[string][]time.Time
}

func newSelfMutationLimiter(max int, window time.Duration) *selfMutationLimiter {
	return &selfMutationLimiter{
		max:     max,
		window:  window,
		now:     time.Now,
		buckets: make(map[string][]time.Time),
	}
}

func (l *selfMutationLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-l.window)
	prev := l.buckets[ip]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= l.max {
		l.buckets[ip] = kept
		return false
	}
	l.buckets[ip] = append(kept, now)
	return true
}

// extractCallerIPv4 parses the peer IP strictly from r.RemoteAddr, unmapping
// IPv4-mapped IPv6 addresses from dual-stack listeners and ignoring all proxy
// or forwarding headers.
func extractCallerIPv4(r *http.Request, allowLoopback bool) (string, *selfError) {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", &selfError{
			status:  http.StatusForbidden,
			code:    "forbidden",
			message: "LAN IPv4 address required",
		}
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return "", &selfError{
			status:  http.StatusForbidden,
			code:    "ipv4_required",
			message: "self-control requires an IPv4 connection",
			service: true,
		}
	}
	ip := addr.String()
	if vpnconfig.TDCarries(ip) || (allowLoopback && ip == "127.0.0.1") {
		return ip, nil
	}
	return "", &selfError{
		status:  http.StatusForbidden,
		code:    "forbidden",
		message: "LAN IPv4 address required",
	}
}

// checkSelfCSRF blocks cross-origin browser requests to passwordless /api/self/*
// mutations by requiring a custom header, rejecting Origin / cross-site
// Sec-Fetch-Site headers, and enforcing application/json on JSON bodies.
func checkSelfCSRF(w http.ResponseWriter, r *http.Request, requireJSON bool) bool {
	if r.Header.Get(selfCSRFHeader) != selfCSRFHeaderVal {
		writeSelfError(w, http.StatusForbidden, "csrf_required", "X-VPN-Director-Self header required", "", true)
		return false
	}
	if r.Header.Get("Origin") != "" {
		writeSelfError(w, http.StatusForbidden, "csrf_required", "cross-origin requests are not allowed", "", true)
		return false
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "none" {
		writeSelfError(w, http.StatusForbidden, "csrf_required", "cross-site browser requests are not allowed", "", true)
		return false
	}
	if requireJSON {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			writeSelfError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json", "", true)
			return false
		}
	}
	return true
}

func isGloballyStopped(deps *Deps) bool {
	if deps.StoppedMarker == "" {
		return false
	}
	_, err := os.Stat(deps.StoppedMarker)
	return err == nil
}

type resolvedSelfClient struct {
	route                string
	effectiveRoute       string
	paused               bool
	failover             bool
	committedFailover    bool
	onlyOnFailoverTunnel bool
	stored               []string
}

// resolveSelfClient checks whether callerIP is opted in via self_control_clients,
// explicitly configured as a single-host client on at least one non-"main"
// route, and not covered by a network entry, returning its resolved route,
// pause, and failover state.
func resolveSelfClient(cfg *vpnconfig.VPNDirectorConfig, callerIP string) (resolvedSelfClient, *selfError) {
	if cfg == nil || !vpnconfig.HasSelfControl(cfg, callerIP) {
		return resolvedSelfClient{}, notAllowedErr(callerIP)
	}

	var nonMainRoutes []string
	var stored []string
	seenStored := make(map[string]bool)
	seenRoute := make(map[string]bool)
	paused := false

	for _, c := range vpnconfig.CollectClients(cfg) {
		if !sameAddr(c.IP, callerIP) {
			continue
		}
		if !seenStored[c.IP] {
			seenStored[c.IP] = true
			stored = append(stored, c.IP)
		}
		if c.Route == "main" {
			continue
		}
		if !seenRoute[c.Route] {
			seenRoute[c.Route] = true
			nonMainRoutes = append(nonMainRoutes, c.Route)
		}
		if c.Paused {
			paused = true
		}
	}

	if len(nonMainRoutes) == 0 {
		return resolvedSelfClient{}, notAllowedErr(callerIP)
	}

	if route, entry, covered := vpnconfig.CoveringEntry(cfg, callerIP); covered {
		return resolvedSelfClient{}, coveredNotAllowedErr(callerIP, route, entry)
	}

	res := resolvedSelfClient{
		route:          nonMainRoutes[0],
		effectiveRoute: nonMainRoutes[0],
		paused:         paused,
		stored:         stored,
	}

	if fo := cfg.Xray.Failover; fo != nil && fo.Tunnel != "" && containsAddr(fo.Clients, callerIP) && seenRoute[fo.Tunnel] {
		res.route = "xray"
		res.effectiveRoute = fo.Tunnel
		res.failover = true
		res.committedFailover = fo.Committed || !seenRoute["xray"]
		allRoutes := vpnconfig.ClientRoutes(cfg, callerIP)
		res.onlyOnFailoverTunnel = len(allRoutes) == 1 && allRoutes[0] == fo.Tunnel
	}

	return res, nil
}

func buildSelfRoutes(cfg *vpnconfig.VPNDirectorConfig, client resolvedSelfClient, info vpnconfig.PlatformInfo, degraded bool) []selfRouteInfo {
	routes := []selfRouteInfo{{
		ID:        "xray",
		Type:      "xray",
		Connected: true,
	}}
	seen := map[string]bool{"xray": true}

	// Always include tunnels reported by platform (preserving real Connected status
	// for interface tunnels such as awg1 even when firmware RCI is silent).
	for _, t := range info.Tunnels {
		if t.ID == "" || t.ID == "main" || seen[t.ID] {
			continue
		}
		seen[t.ID] = true
		routes = append(routes, selfRouteInfo{
			ID:          t.ID,
			Type:        t.Type,
			Connected:   t.Connected,
			Description: t.Description,
		})
	}

	// When platform failed or firmware tunnels are absent (e.g. KeeneticOS silent
	// RCI), fall back to configured tunnels as Connected: true to avoid false
	// "traffic blocked" alerts and missing menu entries.
	if degraded && cfg != nil {
		names := make([]string, 0, len(cfg.TunnelDirector.Tunnels))
		for name := range cfg.TunnelDirector.Tunnels {
			if name == "" || name == "main" || seen[name] {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			seen[name] = true
			routes = append(routes, selfRouteInfo{
				ID:        name,
				Type:      "configured",
				Connected: true,
			})
		}
	}

	for _, own := range []string{client.route, client.effectiveRoute} {
		if own == "" || own == "main" || seen[own] {
			continue
		}
		seen[own] = true
		routes = append(routes, selfRouteInfo{
			ID:        own,
			Type:      "unlisted",
			Connected: false,
		})
	}

	return routes
}

func selfPlatformCache(deps *Deps) *platformCache {
	if deps.platformCache == nil {
		deps.platformCache = newPlatformCache(defaultPlatformCacheTTL)
	}
	return deps.platformCache
}

func selfLimiter(deps *Deps) *selfMutationLimiter {
	if deps.selfLimiter == nil {
		deps.selfLimiter = newSelfMutationLimiter(selfMutationLimit, selfMutationWindow)
	}
	return deps.selfLimiter
}

func notAllowedErr(callerIP string) *selfError {
	return &selfError{
		status:  http.StatusForbidden,
		code:    "not_allowed",
		message: "self-control is not enabled for this IP",
		ip:      callerIP,
		service: true,
	}
}

func coveredNotAllowedErr(callerIP, route, entry string) *selfError {
	return &selfError{
		status:  http.StatusForbidden,
		code:    "not_allowed",
		message: fmt.Sprintf("self-control is not available: %s on %s covers this IP", entry, route),
		ip:      callerIP,
		service: true,
	}
}

func stoppedErr() *selfError {
	return &selfError{
		status:  http.StatusConflict,
		code:    "vpn_stopped",
		message: "VPN Director is stopped on the router",
		service: true,
	}
}

func handleSelfStatus(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callerIP, callerErr := extractCallerIPv4(r, deps.DevMode)
		if callerErr != nil {
			writeSelfError(w, callerErr.status, callerErr.code, callerErr.message, callerErr.ip, callerErr.service)
			return
		}

		cfg, err := deps.Config.LoadVPNConfig()
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "failed to load configuration")
			return
		}

		client, se := resolveSelfClient(cfg, callerIP)
		if se != nil {
			writeSelfError(w, se.status, se.code, se.message, se.ip, se.service)
			return
		}

		forceRefresh := r.URL.Query().Get("refresh") == "1"
		extendWriteDeadline(w, statusDeadline)
		info, platErr := selfPlatformCache(deps).Get(forceRefresh, deps.VPN.Platform, selfPlatformWait)
		if platErr != nil {
			info = vpnconfig.PlatformInfo{}
		}
		degraded := platErr != nil || (info.Platform != platform.Merlin && !info.HasFirmwareTunnels())

		stopped := isGloballyStopped(deps)
		jsonOK(w, selfStatusResponse{
			Service:         selfServiceName,
			IP:              callerIP,
			Active:          !client.paused && !stopped,
			Paused:          client.paused,
			Stopped:         stopped,
			Route:           client.route,
			EffectiveRoute:  client.effectiveRoute,
			Failover:        client.failover,
			Routes:          buildSelfRoutes(cfg, client, info, degraded),
			TunnelsDegraded: degraded,
		})
	}
}

func precheckSelfMutation(w http.ResponseWriter, r *http.Request, deps *Deps, requireJSON bool) (string, bool) {
	callerIP, callerErr := extractCallerIPv4(r, deps.DevMode)
	if callerErr != nil {
		writeSelfError(w, callerErr.status, callerErr.code, callerErr.message, callerErr.ip, callerErr.service)
		return "", false
	}
	if !checkSelfCSRF(w, r, requireJSON) {
		return "", false
	}
	cfg, err := deps.Config.LoadVPNConfig()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "failed to load configuration")
		return "", false
	}
	if _, se := resolveSelfClient(cfg, callerIP); se != nil {
		writeSelfError(w, se.status, se.code, se.message, se.ip, se.service)
		return "", false
	}
	if !selfLimiter(deps).allow(callerIP) {
		writeSelfError(w, http.StatusTooManyRequests, "rate_limited", "too many requests, try again shortly", "", true)
		return "", false
	}
	if isGloballyStopped(deps) {
		se := stoppedErr()
		writeSelfError(w, se.status, se.code, se.message, se.ip, se.service)
		return "", false
	}
	return callerIP, true
}

// updateAndApplySelf is updateAndApply for /api/self mutations: it runs
// ApplyUnlessStopped so a concurrent stop from SSH or Telegram is not undone.
// An errSelfNoChange from mutate skips the config write while still running
// the apply so repeating an action after a failed apply reconciles the router.
// If the script skipped the apply because a stop took the lock first, the
// saved config change stays on disk and the caller gets 409 vpn_stopped.
func updateAndApplySelf(deps *Deps, mutate func(cfg *vpnconfig.VPNDirectorConfig) error) error {
	if err := deps.Config.UpdateVPNConfig(mutate); err != nil && !errors.Is(err, errSelfNoChange) {
		return err
	}
	if err := deps.VPN.ApplyUnlessStopped(); err != nil {
		return &errSavedNotApplied{cause: err}
	}
	if isGloballyStopped(deps) {
		return stoppedErr()
	}
	return nil
}

func handleSelfPause(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callerIP, ok := precheckSelfMutation(w, r, deps, false)
		if !ok {
			return
		}

		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		defer unlock()

		err := updateAndApplySelf(deps, func(cfg *vpnconfig.VPNDirectorConfig) error {
			if isGloballyStopped(deps) {
				return stoppedErr()
			}
			client, se := resolveSelfClient(cfg, callerIP)
			if se != nil {
				return se
			}
			// Idempotent when every stored spelling is already paused.
			pausedSet := make(map[string]bool, len(cfg.PausedClients))
			for _, p := range cfg.PausedClients {
				pausedSet[p] = true
			}
			allPaused := true
			for _, s := range client.stored {
				if !pausedSet[s] {
					allPaused = false
					break
				}
			}
			if allPaused {
				return errSelfNoChange
			}
			cfg.PausedClients = append(removeAddr(cfg.PausedClients, callerIP), client.stored...)
			return nil
		})
		writeSelfResult(w, err)
	}
}

func handleSelfResume(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callerIP, ok := precheckSelfMutation(w, r, deps, false)
		if !ok {
			return
		}

		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		defer unlock()

		err := updateAndApplySelf(deps, func(cfg *vpnconfig.VPNDirectorConfig) error {
			if isGloballyStopped(deps) {
				return stoppedErr()
			}
			if _, se := resolveSelfClient(cfg, callerIP); se != nil {
				return se
			}
			if !containsAddr(cfg.PausedClients, callerIP) {
				return errSelfNoChange
			}
			cfg.PausedClients = removeAddr(cfg.PausedClients, callerIP)
			return nil
		})
		writeSelfResult(w, err)
	}
}

func handleSelfRoute(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callerIP, ok := precheckSelfMutation(w, r, deps, true)
		if !ok {
			return
		}

		var req selfRouteRequest
		if err := decodeJSON(r, &req); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Route = strings.TrimSpace(req.Route)
		if req.Route == "" || req.Route == "main" {
			jsonError(w, http.StatusBadRequest, "invalid route: must be xray or a VPN tunnel")
			return
		}
		if !checkClientRouteOpts(w, deps, callerIP, req.Route, deps.DevMode && callerIP == "127.0.0.1") {
			return
		}

		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		unlocked := false
		release := func() {
			if !unlocked {
				unlocked = true
				unlock()
			}
		}
		defer release()

		skipApply := false
		err := deps.Config.UpdateVPNConfig(func(cfg *vpnconfig.VPNDirectorConfig) error {
			if isGloballyStopped(deps) {
				return stoppedErr()
			}
			client, se := resolveSelfClient(cfg, callerIP)
			if se != nil {
				return se
			}
			if client.committedFailover {
				if req.Route == "xray" {
					return errSelfNoChange
				}
				if req.Route == client.effectiveRoute && client.onlyOnFailoverTunnel {
					vpnconfig.DetachFailoverClient(cfg, callerIP)
					skipApply = true
					return nil
				}
			}
			switch vpnconfig.MoveClient(cfg, callerIP, req.Route) {
			case vpnconfig.ClientNotFound:
				return notAllowedErr(callerIP)
			case vpnconfig.ClientAlreadyThere:
				return errSelfNoChange
			}
			return nil
		})
		if err != nil && !errors.Is(err, errSelfNoChange) {
			writeSelfResult(w, err)
			return
		}
		if !skipApply {
			if err := deps.VPN.ApplyUnlessStopped(); err != nil {
				writeSelfResult(w, &errSavedNotApplied{cause: err})
				return
			}
			if isGloballyStopped(deps) {
				writeSelfResult(w, stoppedErr())
				return
			}
		}
		release()
		// Refresh cached tunnel connectivity after a route change so the next
		// GET /api/self reflects live tunnel state immediately.
		extendWriteDeadline(w, statusDeadline)
		_, _ = selfPlatformCache(deps).Get(true, deps.VPN.Platform, 0)
		writeSelfResult(w, nil)
	}
}
