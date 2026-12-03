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
	if h.vpnOnlyRemainsActive() {
		reply += "\n" + telegram.EscapeMarkdownV2("VPN-only direct block remains active; use /vpnonly to disable.")
	}
	h.deps.Sender.Send(msg.Chat.ID, reply)
}

func (h *StatusHandler) vpnOnlyRemainsActive() bool {
	if h.deps.Config != nil {
		if cfg, err := h.deps.Config.LoadVPNConfig(); err == nil && cfg != nil && cfg.VPNOnly != nil && len(cfg.VPNOnly.Services) > 0 {
			for _, spec := range vpnconfig.KnownVPNOnlyServices() {
				if vpnconfig.VPNOnlyEnabled(cfg, spec.ID) {
					return true
				}
			}
		}
	}
	if h.deps.VPN != nil {
		if st, err := h.deps.VPN.VPNOnlyStatus(); err == nil && (st.Active || st.Layer1OK || st.Layer2Active || st.Layer2Routes > 0) {
			return true
		}
	}
	return false
}
