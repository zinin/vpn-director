// internal/handler/status.go
package handler

import (
	"fmt"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/telegram"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

// StatusHandler handles status-related commands
type StatusHandler struct {
	deps *Deps
}

// NewStatusHandler creates a new StatusHandler
func NewStatusHandler(deps *Deps) *StatusHandler {
	return &StatusHandler{deps: deps}
}

// HandleStatus handles /status command
func (h *StatusHandler) HandleStatus(msg *tgbotapi.Message) {
	output, err := h.deps.VPN.Status()
	if err != nil {
		h.deps.Sender.Send(msg.Chat.ID, telegram.EscapeMarkdownV2(fmt.Sprintf("Error: %v", err)))
	} else {
		h.deps.Sender.SendCodeBlock(msg.Chat.ID, "📊 *VPN Director Status*:", output)
	}
	h.deps.Sender.SendPlain(msg.Chat.ID, automationStatus(h.deps.Monitor, h.deps.Watch))
}

// HandleRestart handles /restart command
func (h *StatusHandler) HandleRestart(msg *tgbotapi.Message) {
	h.deps.Sender.Send(msg.Chat.ID, "Restarting VPN Director\\.\\.\\.")
	if err := h.deps.VPN.Restart(); err != nil {
		h.deps.Sender.Send(msg.Chat.ID, telegram.EscapeMarkdownV2(fmt.Sprintf("Error: %v", err)))
		return
	}
	h.deps.Sender.Send(msg.Chat.ID, "✅ VPN Director restarted")
}

// HandleStop handles /stop command
func (h *StatusHandler) HandleStop(msg *tgbotapi.Message) {
	if err := h.deps.VPN.Stop(); err != nil {
		h.deps.Sender.Send(msg.Chat.ID, telegram.EscapeMarkdownV2(fmt.Sprintf("Error: %v", err)))
		return
	}
	reply := "⏹ VPN Director stopped"
	if notice := h.vpnOnlyStopNotice(); notice != "" {
		reply += "\n" + telegram.EscapeMarkdownV2(notice)
	}
	h.deps.Sender.Send(msg.Chat.ID, reply)
}

func (h *StatusHandler) vpnOnlyStopNotice() string {
	cfgHasVPNOnly := false
	if h.deps.Config != nil {
		if cfg, err := h.deps.Config.LoadVPNConfig(); err == nil && cfg != nil && cfg.VPNOnly != nil {
			for _, spec := range vpnconfig.KnownVPNOnlyServices() {
				if mode, _ := vpnconfig.VPNOnlyPolicy(cfg, spec.ID); mode != vpnconfig.VPNOnlyModeOff {
					cfgHasVPNOnly = true
					break
				}
			}
		}
	}

	if h.deps.VPN == nil {
		if cfgHasVPNOnly {
			return "VPN-only protection status could not be verified; check /vpnonly."
		}
		return ""
	}

	st, err := h.deps.VPN.VPNOnlyStatus()
	if err != nil {
		return "VPN-only protection status could not be verified; check /vpnonly."
	}

	if len(st.Routes) > 0 {
		allConfirmed := st.Layer1OK
		for _, rt := range st.Routes {
			if rt.State == "" || rt.State == "degraded" {
				allConfirmed = false
				break
			}
		}
		if allConfirmed {
			return "VPN-only protection remains active (forced-tunnel routing is stopped; direct WAN access remains blocked); use /vpnonly to change."
		}
		return "VPN-only protection is degraded (not fully confirmed); check /vpnonly."
	}

	if st.Layer1OK {
		return "VPN-only direct block remains active; use /vpnonly to disable."
	}
	if st.Active || st.Layer2Active || st.Layer2Routes > 0 {
		return "VPN-only protection is degraded (Layer 1 filter inactive); check /vpnonly."
	}
	if cfgHasVPNOnly {
		return "VPN-only protection is not active in the kernel; use /vpnonly to reapply."
	}
	return ""
}
