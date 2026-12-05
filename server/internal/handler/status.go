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
	if active, hasForced := h.vpnOnlyStopState(); active {
		if hasForced {
			reply += "\n" + telegram.EscapeMarkdownV2("VPN-only protection remains active (forced-tunnel services stay blocked until VPN Director starts); use /vpnonly to change.")
		} else {
			reply += "\n" + telegram.EscapeMarkdownV2("VPN-only direct block remains active; use /vpnonly to disable.")
		}
	}
	h.deps.Sender.Send(msg.Chat.ID, reply)
}

func (h *StatusHandler) vpnOnlyStopState() (active, hasForced bool) {
	if h.deps.Config != nil {
		if cfg, err := h.deps.Config.LoadVPNConfig(); err == nil && cfg != nil && cfg.VPNOnly != nil {
			for _, spec := range vpnconfig.KnownVPNOnlyServices() {
				mode, _ := vpnconfig.VPNOnlyPolicy(cfg, spec.ID)
				if mode != vpnconfig.VPNOnlyModeOff {
					active = true
				}
				if mode == vpnconfig.VPNOnlyModeTunnel {
					hasForced = true
				}
			}
		}
	}
	if hasForced {
		return true, true
	}
	if h.deps.VPN != nil {
		if st, err := h.deps.VPN.VPNOnlyStatus(); err == nil {
			if len(st.Routes) > 0 {
				return true, true
			}
			if st.Active || st.Layer1OK || st.Layer2Active || st.Layer2Routes > 0 {
				active = true
			}
		}
	}
	return active, false
}
