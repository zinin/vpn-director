package webapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

// vpnOnlyServiceItem is one catalog entry returned by GET /api/vpn-only,
// combining static catalog metadata, vpn-director.json state, and live kernel
// enforcement status.
type vpnOnlyServiceItem struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	ASN         string   `json:"asn"`
	CIDRs       []string `json:"cidrs"`
	Configured  bool     `json:"configured"`
	Active      bool     `json:"active"`
}

// vpnOnlyResponse is the JSON payload returned by GET /api/vpn-only.
type vpnOnlyResponse struct {
	RuntimeKnown bool                 `json:"runtime_known"`
	RuntimeError string               `json:"runtime_error"`
	IPv6Enabled  bool                 `json:"ipv6_enabled"`
	Layer1OK     bool                 `json:"layer1_ok"`
	Layer2Active bool                 `json:"layer2_active"`
	Layer2Routes int                  `json:"layer2_routes"`
	LastError    string               `json:"last_error"`
	Services     []vpnOnlyServiceItem `json:"services"`
}

// setVPNOnlyRequest is the expected JSON body for POST /api/vpn-only.
type setVPNOnlyRequest struct {
	Service string `json:"service"`
	Enabled *bool  `json:"enabled"`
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
			Services: make([]vpnOnlyServiceItem, 0, len(catalog)),
		}

		status, statusErr := deps.VPN.VPNOnlyStatus()
		var runtimeServices map[string]bool
		if statusErr != nil {
			msg := lastErrorLine(statusErr)
			if msg == "" {
				msg = "failed to query runtime status"
			}
			resp.RuntimeKnown = false
			resp.RuntimeError = msg
		} else {
			resp.RuntimeKnown = true
			resp.IPv6Enabled = status.IPv6Enabled
			resp.Layer1OK = status.Layer1OK
			resp.Layer2Active = status.Layer2Active
			resp.Layer2Routes = status.Layer2Routes
			resp.LastError = status.LastError

			if status.Active && status.Layer1OK {
				runtimeServices = make(map[string]bool, len(status.Services))
				for _, id := range status.Services {
					runtimeServices[strings.ToLower(strings.TrimSpace(id))] = true
				}
			}
		}

		for _, spec := range catalog {
			resp.Services = append(resp.Services, vpnOnlyServiceItem{
				ID:          spec.ID,
				Name:        spec.Name,
				Description: spec.Description,
				ASN:         spec.ASN,
				CIDRs:       spec.CIDRs,
				Configured:  vpnconfig.VPNOnlyEnabled(cfg, spec.ID),
				Active:      runtimeServices[spec.ID],
			})
		}

		jsonOK(w, resp)
	}
}

// handleSetVPNOnly returns a handler that enables or disables one cataloged
// VPN-only service in vpn-director.json and applies only the VPN-only rules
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
		if req.Enabled == nil {
			jsonError(w, http.StatusBadRequest, "enabled field is required")
			return
		}

		unlock, ok := lockLongOp(w, r, deps, applyDeadline)
		if !ok {
			return
		}
		defer unlock()

		writeSaveApplyResult(w, updateAndApplyWith(deps, deps.VPN.ApplyVPNOnly, func(cfg *vpnconfig.VPNDirectorConfig) error {
			if err := vpnconfig.SetVPNOnlyService(cfg, serviceID, *req.Enabled); err != nil {
				if errors.Is(err, vpnconfig.ErrUnknownVPNOnlyService) {
					return &httpError{status: http.StatusBadRequest, msg: err.Error()}
				}
				return err
			}
			return nil
		}))
	}
}
