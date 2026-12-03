package handler

import (
	"errors"
	"fmt"
	"strings"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/telegram"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

// VPNOnlyHandler handles /vpnonly and its vpnonly:set:<id>:<on|off> callbacks.
type VPNOnlyHandler struct {
	deps *Deps
}

// NewVPNOnlyHandler creates a new VPNOnlyHandler.
func NewVPNOnlyHandler(deps *Deps) *VPNOnlyHandler {
	return &VPNOnlyHandler{deps: deps}
}

// HandleVPNOnly handles /vpnonly (status + inline buttons) and /vpnonly <service> on|off.
func (h *VPNOnlyHandler) HandleVPNOnly(msg *tgbotapi.Message) {
	if msg == nil || msg.Chat == nil {
		return
	}
	chatID := msg.Chat.ID
	args := strings.Fields(msg.CommandArguments())

	switch len(args) {
	case 0:
		cfg, err := h.deps.Config.LoadVPNConfig()
		if err != nil {
			h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)))
			return
		}
		text, kb := h.buildView(cfg, false, "")
		h.deps.Sender.SendWithKeyboard(chatID, text, kb)

	case 2:
		spec, known := vpnconfig.FindVPNOnlyService(args[0])
		enabled, validAction := parseVPNOnlyAction(args[1])
		if !known {
			h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(fmt.Sprintf("Unknown service %q.\n%s", args[0], vpnOnlyUsage())))
			return
		}
		if !validAction {
			h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(vpnOnlyUsage()))
			return
		}

		cfg, saveErr, applyErr := h.setService(spec.ID, enabled)
		if saveErr != nil {
			h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(configUpdateError(saveErr)))
			return
		}
		if applyErr != nil {
			notice := fmt.Sprintf("Config saved, but apply failed: %v", applyErr)
			text, kb := h.buildView(cfg, false, notice)
			h.deps.Sender.SendWithKeyboard(chatID, text, kb)
			return
		}

		text, kb := h.buildView(cfg, enabled, "")
		h.deps.Sender.SendWithKeyboard(chatID, text, kb)

	default:
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(vpnOnlyUsage()))
	}
}

// HandleCallback handles vpnonly:set:<id>:<on|off> inline button presses.
func (h *VPNOnlyHandler) HandleCallback(cb *tgbotapi.CallbackQuery) {
	if cb == nil || cb.Message == nil || cb.Message.Chat == nil {
		return
	}
	if !strings.HasPrefix(cb.Data, "vpnonly:set:") {
		return
	}
	rest := strings.TrimPrefix(cb.Data, "vpnonly:set:")
	id, action, ok := strings.Cut(rest, ":")
	if !ok || id == "" || strings.Contains(action, ":") {
		return
	}
	spec, known := vpnconfig.FindVPNOnlyService(id)
	enabled, validAction := parseVPNOnlyAction(action)
	if !known || !validAction {
		return
	}

	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID

	cfg, saveErr, applyErr := h.setService(spec.ID, enabled)
	if saveErr != nil {
		h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(configUpdateError(saveErr)), noButtons())
		return
	}
	if applyErr != nil {
		notice := fmt.Sprintf("Config saved, but apply failed: %v", applyErr)
		text, kb := h.buildView(cfg, false, notice)
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)
		return
	}

	text, kb := h.buildView(cfg, enabled, "")
	h.deps.Sender.EditMessage(chatID, msgID, text, kb)
}

func (h *VPNOnlyHandler) setService(serviceID string, enabled bool) (*vpnconfig.VPNDirectorConfig, error, error) {
	var savedCfg *vpnconfig.VPNDirectorConfig
	err := h.deps.Config.UpdateVPNConfig(func(cfg *vpnconfig.VPNDirectorConfig) error {
		if err := vpnconfig.SetVPNOnlyService(cfg, serviceID, enabled); err != nil {
			return err
		}
		savedCfg = cfg
		return nil
	})
	if err != nil {
		return nil, err, nil
	}
	if h.deps.VPN == nil {
		return savedCfg, nil, errors.New("vpn director unavailable")
	}
	if err := h.deps.VPN.ApplyVPNOnly(); err != nil {
		return savedCfg, nil, err
	}
	return savedCfg, nil, nil
}

func (h *VPNOnlyHandler) buildView(cfg *vpnconfig.VPNDirectorConfig, reconnectHint bool, notice string) (string, tgbotapi.InlineKeyboardMarkup) {
	var status vpnconfig.VPNOnlyRuntimeStatus
	var statusErr error
	if h.deps.VPN == nil {
		statusErr = errors.New("vpn director unavailable")
	} else {
		status, statusErr = h.deps.VPN.VPNOnlyStatus()
	}
	runtimeKnown := statusErr == nil

	runtimeServices := make(map[string]bool)
	if runtimeKnown && status.Active && status.Layer1OK {
		for _, id := range status.Services {
			runtimeServices[strings.ToLower(strings.TrimSpace(id))] = true
		}
	}

	var sb strings.Builder
	sb.WriteString("*" + telegram.EscapeMarkdownV2("VPN-Only Services (Block Direct WAN)") + "*")

	if notice != "" {
		sb.WriteString("\n\n" + telegram.EscapeMarkdownV2("⚠️ "+notice))
	}

	catalog := vpnconfig.KnownVPNOnlyServices()
	kb := telegram.NewKeyboard()
	anyConfigured := false

	if len(catalog) > 0 {
		sb.WriteString("\n")
	}
	for _, spec := range catalog {
		configured := vpnconfig.VPNOnlyEnabled(cfg, spec.ID)
		if configured {
			anyConfigured = true
		}
		active := runtimeKnown && status.Active && status.Layer1OK && runtimeServices[spec.ID]

		var badge string
		switch {
		case !runtimeKnown:
			if configured {
				badge = "⚠️ Status unknown (configured: on)"
			} else {
				badge = "⚠️ Status unknown (configured: off)"
			}
		case configured && active:
			badge = "✅ Active"
		case configured && !active:
			badge = "⚠️ Degraded"
		case !configured && active:
			badge = "⚠️ Active (not in config)"
		default:
			badge = "⬜ Off"
		}

		heading := spec.Name
		if spec.ASN != "" {
			heading += " (" + spec.ASN + ")"
		}
		sb.WriteString("\n" + telegram.EscapeMarkdownV2(fmt.Sprintf("%s: %s", heading, badge)))

		if runtimeKnown && configured && !active {
			kb.Button("🔄 Re-apply "+spec.Name, fmt.Sprintf("vpnonly:set:%s:on", spec.ID))
			kb.Button("Disable "+spec.Name, fmt.Sprintf("vpnonly:set:%s:off", spec.ID))
			kb.Row()
		} else if configured || active {
			kb.Button("Disable "+spec.Name, fmt.Sprintf("vpnonly:set:%s:off", spec.ID)).Row()
		} else {
			kb.Button("Enable "+spec.Name, fmt.Sprintf("vpnonly:set:%s:on", spec.ID)).Row()
		}
	}

	if !runtimeKnown {
		sb.WriteString("\n\n" + telegram.EscapeMarkdownV2(fmt.Sprintf("⚠️ Runtime status unavailable: %v", statusErr)))
	} else {
		filterState := "off"
		if status.Layer1OK {
			filterState = "ok"
		} else if anyConfigured || status.Active || status.Layer2Active || status.Layer2Routes > 0 || status.LastError != "" {
			filterState = "error"
		}
		sb.WriteString("\n" + telegram.EscapeMarkdownV2(fmt.Sprintf(
			"Filter: %s · Main routes: %d · Prefixes: %d (IPv4 only)",
			filterState, status.Layer2Routes, len(status.Prefixes),
		)))
		if status.LastError != "" {
			sb.WriteString("\n" + telegram.EscapeMarkdownV2("⚠️ Enforcement error: "+status.LastError))
		}
		if status.IPv6Enabled {
			sb.WriteString("\n" + telegram.EscapeMarkdownV2("⚠️ IPv6 is enabled on this router and is not blocked."))
		}
	}

	if reconnectHint {
		sb.WriteString("\n" + telegram.EscapeMarkdownV2("ℹ️ Existing direct connections may persist until apps reconnect."))
	}

	return sb.String(), kb.Build()
}

func parseVPNOnlyAction(action string) (enabled bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "on":
		return true, true
	case "off":
		return false, true
	default:
		return false, false
	}
}

func vpnOnlyUsage() string {
	catalog := vpnconfig.KnownVPNOnlyServices()
	ids := make([]string, 0, len(catalog))
	for _, s := range catalog {
		ids = append(ids, s.ID)
	}
	return fmt.Sprintf("Usage: /vpnonly [<service> on|off]\nAvailable services: %s", strings.Join(ids, ", "))
}
