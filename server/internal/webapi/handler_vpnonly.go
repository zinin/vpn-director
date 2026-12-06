package webapi

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/zinin/vpn-director/server/internal/platform"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

// vpnOnlyServiceItem is one catalog entry returned by GET /api/vpn-only,
// combining static catalog metadata, vpn-director.json state, and live kernel
// enforcement status.
type vpnOnlyServiceItem struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	ASN           string   `json:"asn"`
	CIDRs         []string `json:"cidrs"`
	Configured    bool     `json:"configured"`
	Active        bool     `json:"active"`
	Mode          string   `json:"mode"`
	Tunnel        string   `json:"tunnel"`
	RuntimeMode     string   `json:"runtime_mode"`
	RuntimeTunnel   string   `json:"runtime_tunnel"`
	ConfirmedTunnel string   `json:"confirmed_tunnel"`
	RouteState      string   `json:"route_state"`
	RouteIface    string   `json:"route_iface"`
	RouteError    string   `json:"route_error"`
}

// vpnOnlyResponse is the JSON payload returned by GET /api/vpn-only.
type vpnOnlyResponse struct {
	RuntimeKnown      bool                 `json:"runtime_known"`
	RuntimeError      string               `json:"runtime_error"`
	Stopped           bool                 `json:"stopped"`
	IPv6Enabled       bool                 `json:"ipv6_enabled"`
	Layer1OK          bool                 `json:"layer1_ok"`
	Layer2Active      bool                 `json:"layer2_active"`
	Layer2Routes      int                  `json:"layer2_routes"`
	LastError         string               `json:"last_error"`
	ConfiguredTunnels []string             `json:"configured_tunnels,omitempty"`
	Services          []vpnOnlyServiceItem `json:"services"`
}

func configuredVPNOnlyTunnels(cfg *vpnconfig.VPNDirectorConfig) []string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for name := range cfg.TunnelDirector.Tunnels {
		if vpnconfig.ValidateVPNOnlyTunnel(name) == nil {
			seen[name] = struct{}{}
		}
	}
	if cfg.VPNOnly != nil {
		for _, name := range cfg.VPNOnly.Routes {
			if vpnconfig.ValidateVPNOnlyTunnel(name) == nil {
				seen[name] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// setVPNOnlyRequest is the expected JSON body for POST /api/vpn-only.
type setVPNOnlyRequest struct {
	Service string `json:"service"`
	Mode    string `json:"mode"`             // "off" | "block" | "tunnel"
	Tunnel  string `json:"tunnel,omitempty"` // required when mode == "tunnel"
	Enabled *bool  `json:"enabled"`          // legacy fallback when mode == ""
}

// handleGetVPNOnly returns a handler that reports the configured VPN-only
// services alongside live kernel enforcement state from `status vpn-only --json`.
// If querying live kernel state fails, it answers 200 with runtime_known: false
// and active: false for every service rather than fabricating active status from
// config alone.
func handleGetVPNOnly(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		extendWriteDeadline(w, statusDeadline)

		cfg, err := deps.Config.LoadVPNConfig()
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "failed to load configuration")
			return
		}

		catalog := vpnconfig.KnownVPNOnlyServices()
		resp := vpnOnlyResponse{
			ConfiguredTunnels: configuredVPNOnlyTunnels(cfg),
			Services:          make([]vpnOnlyServiceItem, 0, len(catalog)),
		}

		status, statusErr := deps.VPN.VPNOnlyStatus()
		if statusErr != nil {
			msg := lastErrorLine(statusErr)
			if msg == "" {
				msg = "failed to query runtime status"
			}
			resp.RuntimeKnown = false
			resp.RuntimeError = msg
		} else {
			resp.RuntimeKnown = true
			resp.Stopped = status.Stopped
			resp.IPv6Enabled = status.IPv6Enabled
			resp.Layer1OK = status.Layer1OK
			resp.Layer2Active = status.Layer2Active
			resp.Layer2Routes = status.Layer2Routes
			resp.LastError = status.LastError
		}

		for _, spec := range catalog {
			view := vpnconfig.ReconcileVPNOnlyService(cfg, spec, status, resp.RuntimeKnown)
			resp.Services = append(resp.Services, vpnOnlyServiceItem{
				ID:            spec.ID,
				Name:          spec.Name,
				Description:   spec.Description,
				ASN:           spec.ASN,
				CIDRs:         spec.CIDRs,
				Configured:    view.Configured,
				Active:        view.Active,
				Mode:          view.Mode,
				Tunnel:        view.Tunnel,
				RuntimeMode:     view.RuntimeMode,
				RuntimeTunnel:   view.RuntimeTunnel,
				ConfirmedTunnel: view.ConfirmedTunnel,
				RouteState:      view.RouteState,
				RouteIface:    view.RouteIface,
				RouteError:    view.RouteError,
			})
		}

		jsonOK(w, resp)
	}
}

// checkVPNOnlyTunnel validates that tunnel is syntactically valid (excluding
// "xray" and "main") and exists either in cfg.TunnelDirector.Tunnels, in
// cfg.VPNOnly.Routes, or on the live platform. It writes the HTTP error and
// returns false if validation fails.
func checkVPNOnlyTunnel(w http.ResponseWriter, deps *Deps, tunnel string) bool {
	if err := vpnconfig.ValidateVPNOnlyTunnel(tunnel); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return false
	}

	cfg, err := deps.Config.LoadVPNConfig()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "failed to load configuration")
		return false
	}
	if _, configured := cfg.TunnelDirector.Tunnels[tunnel]; configured {
		return true
	}
	if cfg.VPNOnly != nil {
		for _, configuredTunnel := range cfg.VPNOnly.Routes {
			if configuredTunnel == tunnel {
				return true
			}
		}
	}

	extendWriteDeadline(w, statusDeadline)
	info, err := deps.VPN.Platform()
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, "platform info unavailable")
		return false
	}
	if info.HasTunnel(tunnel) {
		return true
	}
	if info.Platform != platform.Merlin && !info.HasFirmwareTunnels() {
		jsonError(w, http.StatusServiceUnavailable, "platform info unavailable")
		return false
	}
	jsonError(w, http.StatusBadRequest, fmt.Sprintf("unknown vpn-only tunnel: %q", tunnel))
	return false
}

// handleSetVPNOnly returns a handler that sets the VPN-only policy mode
// ("off", "block", or "tunnel") or legacy boolean toggle for one cataloged
// service in vpn-director.json and applies only the VPN-only rules
// (`apply vpn-only`) without disturbing Xray, Tunnel Director, or the stopped
// marker.
func handleSetVPNOnly(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req setVPNOnlyRequest
		if err := decodeJSON(r, &req); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		serviceID := strings.TrimSpace(req.Service)
		if serviceID == "" {
			jsonError(w, http.StatusBadRequest, "service is required")
			return
		}
		if !vpnconfig.IsKnownVPNOnlyService(serviceID) {
			jsonError(w, http.StatusBadRequest, fmt.Sprintf("unknown vpn-only service: %q", serviceID))
			return
		}

		useLegacy := false
		if req.Mode == "" {
			if req.Enabled == nil {
				jsonError(w, http.StatusBadRequest, "mode or enabled field is required")
				return
			}
			useLegacy = true
		} else {
			switch req.Mode {
			case vpnconfig.VPNOnlyModeOff, vpnconfig.VPNOnlyModeBlock, vpnconfig.VPNOnlyModeTunnel:
			default:
				jsonError(w, http.StatusBadRequest, fmt.Sprintf("invalid vpn-only mode: %q", req.Mode))
				return
			}
			if req.Enabled != nil {
				if *req.Enabled && req.Mode == vpnconfig.VPNOnlyModeOff {
					jsonError(w, http.StatusBadRequest, "enabled=true conflicts with mode=off")
					return
				}
				if !*req.Enabled && req.Mode != vpnconfig.VPNOnlyModeOff {
					jsonError(w, http.StatusBadRequest, fmt.Sprintf("enabled=false conflicts with mode=%s", req.Mode))
					return
				}
			}
			if req.Mode == vpnconfig.VPNOnlyModeTunnel && !checkVPNOnlyTunnel(w, deps, req.Tunnel) {
				return
			}
		}

		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		defer unlock()

		writeSaveApplyResult(w, updateAndApplyWith(deps, deps.VPN.ApplyVPNOnly, func(cfg *vpnconfig.VPNDirectorConfig) error {
			var err error
			if useLegacy {
				err = vpnconfig.SetVPNOnlyService(cfg, serviceID, *req.Enabled)
			} else {
				tunnel := ""
				if req.Mode == vpnconfig.VPNOnlyModeTunnel {
					tunnel = req.Tunnel
				}
				err = vpnconfig.SetVPNOnlyPolicy(cfg, serviceID, req.Mode, tunnel)
			}
			if err != nil {
				if errors.Is(err, vpnconfig.ErrUnknownVPNOnlyService) ||
					errors.Is(err, vpnconfig.ErrInvalidVPNOnlyMode) ||
					errors.Is(err, vpnconfig.ErrInvalidVPNOnlyTunnel) {
					return &httpError{status: http.StatusBadRequest, msg: err.Error()}
				}
				return err
			}
			return nil
		}))
	}
}

// handleReapplyVPNOnly returns a handler that runs `apply vpn-only` without
// rewriting vpn-director.json.
func handleReapplyVPNOnly(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		defer unlock()

		if err := deps.VPN.ApplyVPNOnly(); err != nil {
			jsonError(w, http.StatusInternalServerError, "failed to apply vpn-only configuration: "+lastErrorLine(err))
			return
		}
		jsonOK(w, map[string]bool{"ok": true})
	}
}

type restoreVPNOnlyRequest struct {
	Service string `json:"service"`
	Tunnel  string `json:"tunnel,omitempty"`
}

func findRuntimeVPNOnlyRoute(routes map[string]vpnconfig.VPNOnlyRouteRuntimeStatus, serviceID string) (vpnconfig.VPNOnlyRouteRuntimeStatus, bool) {
	if rt, ok := routes[serviceID]; ok {
		return rt, true
	}
	for k, rt := range routes {
		if strings.EqualFold(k, serviceID) {
			return rt, true
		}
	}
	return vpnconfig.VPNOnlyRouteRuntimeStatus{}, false
}

// handleRestoreVPNOnly restores a service's live kernel forced tunnel back into
// vpn-director.json (Case 3 recovery when a legacy daemon stripped vpn_only.routes).
// It validates the target against a fresh VPNOnlyStatus() query on the server rather
// than requiring the tunnel to appear in Platform() inventory or TunnelDirector.Tunnels.
func handleRestoreVPNOnly(deps *Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req restoreVPNOnlyRequest
		if err := decodeJSON(r, &req); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		serviceID := strings.TrimSpace(req.Service)
		if serviceID == "" {
			jsonError(w, http.StatusBadRequest, "service is required")
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(serviceID)
		if !known {
			jsonError(w, http.StatusBadRequest, fmt.Sprintf("unknown vpn-only service: %q", serviceID))
			return
		}
		reqTunnel := strings.TrimSpace(req.Tunnel)
		if reqTunnel != "" {
			if err := vpnconfig.ValidateVPNOnlyTunnel(reqTunnel); err != nil {
				jsonError(w, http.StatusBadRequest, err.Error())
				return
			}
		}

		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		defer unlock()

		status, statusErr := deps.VPN.VPNOnlyStatus()
		if statusErr != nil {
			msg := lastErrorLine(statusErr)
			if msg == "" {
				msg = "runtime status unavailable"
			} else {
				msg = "runtime status unavailable: " + msg
			}
			jsonError(w, http.StatusServiceUnavailable, msg)
			return
		}

		rt, found := findRuntimeVPNOnlyRoute(status.Routes, spec.ID)
		confirmed := rt.RestorableTunnel()
		if !found || confirmed == "" {
			jsonError(w, http.StatusConflict, "no confirmed active forced tunnel to restore")
			return
		}
		if reqTunnel != "" && confirmed != reqTunnel {
			jsonError(w, http.StatusConflict, fmt.Sprintf("confirmed forced tunnel changed to %q; refresh and try again", confirmed))
			return
		}

		writeSaveApplyResult(w, updateAndApplyWith(deps, deps.VPN.ApplyVPNOnly, func(cfg *vpnconfig.VPNDirectorConfig) error {
			if err := vpnconfig.SetVPNOnlyPolicy(cfg, spec.ID, vpnconfig.VPNOnlyModeTunnel, confirmed); err != nil {
				if errors.Is(err, vpnconfig.ErrUnknownVPNOnlyService) ||
					errors.Is(err, vpnconfig.ErrInvalidVPNOnlyMode) ||
					errors.Is(err, vpnconfig.ErrInvalidVPNOnlyTunnel) {
					return &httpError{status: http.StatusBadRequest, msg: err.Error()}
				}
				return err
			}
			return nil
		}))
	}
}
