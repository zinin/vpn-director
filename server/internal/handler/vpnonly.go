package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/platform"
	"github.com/zinin/vpn-director/server/internal/telegram"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

const (
	telegramCallbackLimit   = 64
	vpnOnlyRestoreTokenSize = 16
)

func vpnOnlyRestoreToken(tunnel string) string {
	sum := sha256.Sum256([]byte(tunnel))
	return hex.EncodeToString(sum[:vpnOnlyRestoreTokenSize/2])
}

func isValidRestoreToken(token string) bool {
	if len(token) != vpnOnlyRestoreTokenSize {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// VPNOnlyHandler handles /vpnonly and its vpnonly:* inline callbacks.
type VPNOnlyHandler struct {
	deps *Deps
}

// NewVPNOnlyHandler creates a new VPNOnlyHandler.
func NewVPNOnlyHandler(deps *Deps) *VPNOnlyHandler {
	return &VPNOnlyHandler{deps: deps}
}

type vpnOnlyTunnelChoice struct {
	id    string
	label string
}

// HandleVPNOnly handles /vpnonly and /vpnonly <service> off|on|block|<tunnel>.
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
		if !known {
			h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(fmt.Sprintf("Unknown service %q.\n%s", args[0], vpnOnlyUsage())))
			return
		}

		action := args[1]
		switch strings.ToLower(action) {
		case "off":
			h.applyPolicyAndSend(chatID, spec.ID, vpnconfig.VPNOnlyModeOff, "", false, "")
		case "on", "block":
			h.applyPolicyAndSend(chatID, spec.ID, vpnconfig.VPNOnlyModeBlock, "", true, "")
		default:
			h.handleTunnelCommand(chatID, spec, action)
		}

	default:
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(vpnOnlyUsage()))
	}
}

func (h *VPNOnlyHandler) handleTunnelCommand(chatID int64, spec vpnconfig.VPNOnlyServiceSpec, tunnel string) {
	if isForbiddenForcedTunnel(tunnel) {
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(
			fmt.Sprintf("Invalid forced tunnel %q: cannot use xray or main.\n%s", tunnel, vpnOnlyUsage()),
		))
		return
	}
	if err := vpnconfig.ValidateVPNOnlyTunnel(tunnel); err != nil {
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(
			fmt.Sprintf("Invalid forced tunnel %q: %v.\n%s", tunnel, err, vpnOnlyUsage()),
		))
		return
	}

	cfg, err := h.deps.Config.LoadVPNConfig()
	if err != nil {
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)))
		return
	}
	configured := isVPNOnlyTunnelConfigured(cfg, tunnel)

	info, perr := h.platformInfo()
	var notice string
	if perr != nil {
		if !configured {
			h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(
				fmt.Sprintf("Platform info unavailable; cannot verify tunnel %q.", tunnel),
			))
			return
		}
	} else if pt, found := findPlatformTunnel(info, tunnel); found {
		if !pt.Connected {
			notice = fmt.Sprintf("%s is currently down; traffic will be blocked until it comes up.", tunnel)
		}
	} else if configured {
		notice = fmt.Sprintf("%s is not on the router's tunnel list; traffic will be blocked until it is available.", tunnel)
	} else if info.Platform != platform.Merlin && !info.HasFirmwareTunnels() {
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(
			fmt.Sprintf("Platform info unavailable; cannot verify tunnel %q.", tunnel),
		))
		return
	} else {
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(
			fmt.Sprintf("Unknown tunnel %q.\n%s", tunnel, vpnOnlyUsage()),
		))
		return
	}

	h.applyPolicyAndSend(chatID, spec.ID, vpnconfig.VPNOnlyModeTunnel, tunnel, true, notice)
}

func (h *VPNOnlyHandler) applyPolicyAndSend(chatID int64, serviceID, mode, tunnel string, reconnectHint bool, notice string) {
	cfg, saveErr, applyErr := h.setPolicy(serviceID, mode, tunnel)
	if saveErr != nil {
		h.deps.Sender.Send(chatID, telegram.EscapeMarkdownV2(configUpdateError(saveErr)))
		return
	}
	if applyErr != nil {
		errNotice := fmt.Sprintf("Config saved, but apply failed: %v", applyErr)
		text, kb := h.buildView(cfg, false, errNotice)
		h.deps.Sender.SendWithKeyboard(chatID, text, kb)
		return
	}

	text, kb := h.buildView(cfg, reconnectHint, notice)
	h.deps.Sender.SendWithKeyboard(chatID, text, kb)
}

// HandleCallback handles vpnonly:* inline button presses.
func (h *VPNOnlyHandler) HandleCallback(cb *tgbotapi.CallbackQuery) {
	if cb == nil || cb.Message == nil || cb.Message.Chat == nil {
		return
	}
	if !strings.HasPrefix(cb.Data, "vpnonly:") {
		return
	}
	action := strings.TrimPrefix(cb.Data, "vpnonly:")
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID

	switch {
	case action == "back":
		cfg, err := h.deps.Config.LoadVPNConfig()
		if err != nil {
			h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
			return
		}
		text, kb := h.buildView(cfg, false, "")
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)

	case strings.HasPrefix(action, "cfg:"):
		id := strings.TrimPrefix(action, "cfg:")
		if id == "" || strings.Contains(id, ":") {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		cfg, err := h.deps.Config.LoadVPNConfig()
		if err != nil {
			h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
			return
		}
		text, kb := h.buildServiceMenu(cfg, spec, "")
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)

	case strings.HasPrefix(action, "off:"):
		id := strings.TrimPrefix(action, "off:")
		if id == "" || strings.Contains(id, ":") {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		h.applyPolicyAndEdit(chatID, msgID, spec.ID, vpnconfig.VPNOnlyModeOff, "", false)

	case strings.HasPrefix(action, "block:"):
		id := strings.TrimPrefix(action, "block:")
		if id == "" || strings.Contains(id, ":") {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		h.applyPolicyAndEdit(chatID, msgID, spec.ID, vpnconfig.VPNOnlyModeBlock, "", true)

	case strings.HasPrefix(action, "reapply:"):
		id := strings.TrimPrefix(action, "reapply:")
		if id == "" || strings.Contains(id, ":") {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		h.handleReapply(chatID, msgID, spec)

	case strings.HasPrefix(action, "restore:"):
		rest := strings.TrimPrefix(action, "restore:")
		id, expectedToken, ok := strings.Cut(rest, ":")
		if !ok || id == "" || !isValidRestoreToken(expectedToken) {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		h.handleRestoreTunnel(chatID, msgID, spec, expectedToken)

	case strings.HasPrefix(action, "tun:"):
		rest := strings.TrimPrefix(action, "tun:")
		id, tunnel, ok := strings.Cut(rest, ":")
		if !ok || id == "" || isForbiddenForcedTunnel(tunnel) || vpnconfig.ValidateVPNOnlyTunnel(tunnel) != nil {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		h.handleTunnelSelect(chatID, msgID, spec, tunnel, false)

	case strings.HasPrefix(action, "tunyes:"):
		rest := strings.TrimPrefix(action, "tunyes:")
		id, tunnel, ok := strings.Cut(rest, ":")
		if !ok || id == "" || isForbiddenForcedTunnel(tunnel) || vpnconfig.ValidateVPNOnlyTunnel(tunnel) != nil {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		if !known {
			return
		}
		h.handleTunnelSelect(chatID, msgID, spec, tunnel, true)

	case strings.HasPrefix(action, "set:"):
		rest := strings.TrimPrefix(action, "set:")
		id, val, ok := strings.Cut(rest, ":")
		if !ok || id == "" || strings.Contains(val, ":") {
			return
		}
		spec, known := vpnconfig.FindVPNOnlyService(id)
		enabled, validAction := parseVPNOnlyLegacyAction(val)
		if !known || !validAction {
			return
		}
		h.handleLegacySet(chatID, msgID, spec.ID, enabled)
	}
}

func (h *VPNOnlyHandler) handleTunnelSelect(chatID int64, msgID int, spec vpnconfig.VPNOnlyServiceSpec, tunnel string, confirmed bool) {
	cfg, err := h.deps.Config.LoadVPNConfig()
	if err != nil {
		h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
		return
	}

	configured := isVPNOnlyTunnelConfigured(cfg, tunnel)
	info, perr := h.platformInfo()

	if !confirmed {
		if perr != nil {
			if !configured {
				text, kb := buildServiceMenuWithPlatform(cfg, spec, "Platform info unavailable; try again.", info, perr)
				h.deps.Sender.EditMessage(chatID, msgID, text, kb)
				return
			}
		} else if pt, found := findPlatformTunnel(info, tunnel); found {
			if !pt.Connected {
				h.sendTunnelConfirm(chatID, msgID, cfg, spec, tunnel,
					fmt.Sprintf("⚠️ %s is currently down: until it comes up, traffic to %s will be blocked (fail-closed, never via WAN or other VPNs). Force via %s anyway?", tunnel, spec.Name, tunnel),
					info, perr,
				)
				return
			}
		} else if configured {
			h.sendTunnelConfirm(chatID, msgID, cfg, spec, tunnel,
				fmt.Sprintf("⚠️ %s is not on the router's tunnel list: until it is available, traffic to %s will be blocked (fail-closed, never via WAN or other VPNs). Force via %s anyway?", tunnel, spec.Name, tunnel),
				info, perr,
			)
			return
		} else if !info.HasFirmwareTunnels() {
			text, kb := buildServiceMenuWithPlatform(cfg, spec, "Platform info unavailable; try again.", info, perr)
			h.deps.Sender.EditMessage(chatID, msgID, text, kb)
			return
		} else {
			text, kb := buildServiceMenuWithPlatform(cfg, spec, fmt.Sprintf("Tunnel %s is no longer available.", tunnel), info, perr)
			h.deps.Sender.EditMessage(chatID, msgID, text, kb)
			return
		}
	} else if !configured {
		if perr != nil || (!info.HasTunnel(tunnel) && !info.HasFirmwareTunnels()) {
			text, kb := buildServiceMenuWithPlatform(cfg, spec, "Platform info unavailable; try again.", info, perr)
			h.deps.Sender.EditMessage(chatID, msgID, text, kb)
			return
		}
		if !info.HasTunnel(tunnel) {
			text, kb := buildServiceMenuWithPlatform(cfg, spec, fmt.Sprintf("Tunnel %s is no longer available.", tunnel), info, perr)
			h.deps.Sender.EditMessage(chatID, msgID, text, kb)
			return
		}
	}

	h.applyPolicyAndEdit(chatID, msgID, spec.ID, vpnconfig.VPNOnlyModeTunnel, tunnel, true)
}

func (h *VPNOnlyHandler) sendTunnelConfirm(chatID int64, msgID int, cfg *vpnconfig.VPNDirectorConfig, spec vpnconfig.VPNOnlyServiceSpec, tunnel, question string, info vpnconfig.PlatformInfo, perr error) {
	yesData := fmt.Sprintf("vpnonly:tunyes:%s:%s", spec.ID, tunnel)
	if len(yesData) > telegramCallbackLimit {
		text, kb := buildServiceMenuWithPlatform(cfg, spec, fmt.Sprintf("Tunnel %s exceeds Telegram button limit; use /vpnonly %s %s.", tunnel, spec.ID, tunnel), info, perr)
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)
		return
	}

	kb := telegram.NewKeyboard()
	kb.Button("Force anyway", yesData)
	kb.Button("Cancel", fmt.Sprintf("vpnonly:cfg:%s", spec.ID))
	kb.Row()
	h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(question), kb.Build())
}

func (h *VPNOnlyHandler) applyPolicyAndEdit(chatID int64, msgID int, serviceID, mode, tunnel string, reconnectHint bool) {
	cfg, saveErr, applyErr := h.setPolicy(serviceID, mode, tunnel)
	h.editAfterUpdate(chatID, msgID, cfg, saveErr, applyErr, reconnectHint)
}

func (h *VPNOnlyHandler) handleLegacySet(chatID int64, msgID int, serviceID string, enabled bool) {
	cfg, saveErr, applyErr := h.setService(serviceID, enabled)
	h.editAfterUpdate(chatID, msgID, cfg, saveErr, applyErr, enabled)
}

func (h *VPNOnlyHandler) editAfterUpdate(chatID int64, msgID int, cfg *vpnconfig.VPNDirectorConfig, saveErr, applyErr error, reconnectHint bool) {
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
	text, kb := h.buildView(cfg, reconnectHint, "")
	h.deps.Sender.EditMessage(chatID, msgID, text, kb)
}

func (h *VPNOnlyHandler) handleReapply(chatID int64, msgID int, spec vpnconfig.VPNOnlyServiceSpec) {
	cfg, err := h.deps.Config.LoadVPNConfig()
	if err != nil {
		h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
		return
	}
	mode, _ := vpnconfig.VPNOnlyPolicy(cfg, spec.ID)
	if err := h.applyOnly(); err != nil {
		text, kb := h.buildView(cfg, false, fmt.Sprintf("Apply failed: %v", err))
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)
		return
	}
	text, kb := h.buildView(cfg, mode != vpnconfig.VPNOnlyModeOff, "")
	h.deps.Sender.EditMessage(chatID, msgID, text, kb)
}

func (h *VPNOnlyHandler) handleRestoreTunnel(chatID int64, msgID int, spec vpnconfig.VPNOnlyServiceSpec, expectedToken string) {
	var status vpnconfig.VPNOnlyRuntimeStatus
	var statusErr error
	if h.deps.VPN == nil {
		statusErr = errors.New("vpn director unavailable")
	} else {
		status, statusErr = h.deps.VPN.VPNOnlyStatus()
	}
	if statusErr != nil {
		cfg, err := h.deps.Config.LoadVPNConfig()
		if err != nil {
			h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
			return
		}
		text, kb := h.buildView(cfg, false, fmt.Sprintf("Runtime status unavailable: %v", statusErr))
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)
		return
	}

	rt, ok := findRuntimeRoute(status.Routes, spec.ID)
	confirmed := rt.RestorableTunnel()
	if !ok || confirmed == "" {
		cfg, err := h.deps.Config.LoadVPNConfig()
		if err != nil {
			h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
			return
		}
		text, kb := h.buildView(cfg, false, "No valid active forced tunnel to restore.")
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)
		return
	}
	if vpnOnlyRestoreToken(confirmed) != expectedToken {
		cfg, err := h.deps.Config.LoadVPNConfig()
		if err != nil {
			h.deps.Sender.EditMessage(chatID, msgID, telegram.EscapeMarkdownV2(fmt.Sprintf("Config load error: %v", err)), noButtons())
			return
		}
		text, kb := h.buildView(cfg, false, fmt.Sprintf("Active forced tunnel changed to %s; please choose again.", confirmed))
		h.deps.Sender.EditMessage(chatID, msgID, text, kb)
		return
	}

	h.applyPolicyAndEdit(chatID, msgID, spec.ID, vpnconfig.VPNOnlyModeTunnel, confirmed, true)
}

func (h *VPNOnlyHandler) setPolicy(serviceID, mode, tunnel string) (*vpnconfig.VPNDirectorConfig, error, error) {
	var savedCfg *vpnconfig.VPNDirectorConfig
	err := h.deps.Config.UpdateVPNConfig(func(cfg *vpnconfig.VPNDirectorConfig) error {
		if err := vpnconfig.SetVPNOnlyPolicy(cfg, serviceID, mode, tunnel); err != nil {
			return err
		}
		savedCfg = cfg
		return nil
	})
	if err != nil {
		return nil, err, nil
	}
	return savedCfg, nil, h.applyOnly()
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
	return savedCfg, nil, h.applyOnly()
}

func (h *VPNOnlyHandler) applyOnly() error {
	if h.deps.VPN == nil {
		return errors.New("vpn director unavailable")
	}
	return h.deps.VPN.ApplyVPNOnly()
}

func (h *VPNOnlyHandler) platformInfo() (vpnconfig.PlatformInfo, error) {
	if h.deps.VPN == nil {
		return vpnconfig.PlatformInfo{}, errors.New("vpn director unavailable")
	}
	return h.deps.VPN.Platform()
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

	var sb strings.Builder
	sb.WriteString("*" + telegram.EscapeMarkdownV2("VPN-Only Services") + "*")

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
		view := vpnconfig.ReconcileVPNOnlyService(cfg, spec, status, runtimeKnown)
		if view.Configured {
			anyConfigured = true
		}

		badge, detail, showReapply, showDisable := formatVPNOnlyServiceStatus(view, runtimeKnown)

		heading := formatServiceHeading(spec)
		sb.WriteString("\n" + telegram.EscapeMarkdownV2(fmt.Sprintf("%s: %s", heading, badge)))
		if detail != "" {
			sb.WriteString("\n" + telegram.EscapeMarkdownV2("  "+detail))
		}

		kb.Button("⚙️ "+spec.Name, fmt.Sprintf("vpnonly:cfg:%s", spec.ID))
		if runtimeKnown && view.Mode == vpnconfig.VPNOnlyModeBlock && view.RuntimeMode == vpnconfig.VPNOnlyModeTunnel {
			kb.Row()
			if view.ConfirmedTunnel != "" && vpnconfig.ValidateVPNOnlyTunnel(view.ConfirmedTunnel) == nil {
				restoreData := fmt.Sprintf("vpnonly:restore:%s:%s", spec.ID, vpnOnlyRestoreToken(view.ConfirmedTunnel))
				if len(restoreData) <= telegramCallbackLimit {
					kb.Button("🔁 Restore via "+view.ConfirmedTunnel, restoreData)
				}
			}
			kb.Button("🛡 Switch to block", fmt.Sprintf("vpnonly:block:%s", spec.ID))
			kb.Row()
		} else {
			if showReapply {
				kb.Button("🔄 Re-apply "+spec.Name, fmt.Sprintf("vpnonly:reapply:%s", spec.ID))
			}
			if showDisable {
				kb.Button("Disable "+spec.Name, fmt.Sprintf("vpnonly:off:%s", spec.ID))
			}
			kb.Row()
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

func formatVPNOnlyTunnelTarget(tunnel string) string {
	if vpnconfig.ValidateVPNOnlyTunnel(tunnel) != nil {
		if tunnel == "" {
			return "(invalid)"
		}
		return tunnel + " (invalid)"
	}
	return tunnel
}

func formatVPNOnlyServiceStatus(view vpnconfig.VPNOnlyServiceView, runtimeKnown bool) (badge, detail string, showReapply, showDisable bool) {
	if !runtimeKnown {
		switch view.Mode {
		case vpnconfig.VPNOnlyModeTunnel:
			return fmt.Sprintf("⚠️ Status unknown (configured: via %s)", formatVPNOnlyTunnelTarget(view.Tunnel)), "", false, false
		case vpnconfig.VPNOnlyModeBlock:
			return "⚠️ Status unknown (configured: any VPN)", "", false, false
		default:
			return "⚠️ Status unknown (configured: off)", "", false, false
		}
	}

	switch view.Mode {
	case vpnconfig.VPNOnlyModeOff:
		if view.Active || (view.RuntimeMode != "" && view.RuntimeMode != vpnconfig.VPNOnlyModeOff) {
			return "⚠️ Active (not in config)", "", false, true
		}
		return "⬜ Off", "", false, false

	case vpnconfig.VPNOnlyModeBlock:
		if view.Active && view.RouteState != "degraded" {
			return "✅ Active (any VPN)", "", false, false
		}
		if view.RuntimeMode == vpnconfig.VPNOnlyModeTunnel {
			return "⚠️ Degraded", view.RouteError, false, false
		}
		return "⚠️ Degraded", view.RouteError, true, false

	case vpnconfig.VPNOnlyModeTunnel:
		if vpnconfig.ValidateVPNOnlyTunnel(view.Tunnel) != nil {
			return "⚠️ Degraded", view.RouteError, false, false
		}
		if !view.Active || view.RouteState == "degraded" || view.RouteState == "" {
			return "⚠️ Degraded", view.RouteError, true, false
		}
		switch view.RouteState {
		case "stopped":
			return "⏸ Stopped — WAN blocked", "", false, false
		case "tunnel_down":
			return fmt.Sprintf("⚠️ Tunnel down (%s) — blocked", view.Tunnel), view.RouteError, false, false
		case "active":
			return fmt.Sprintf("✅ Active (via %s)", view.Tunnel), "", false, false
		default:
			return "⚠️ Degraded", view.RouteError, true, false
		}

	default:
		return "⬜ Off", "", false, false
	}
}

func (h *VPNOnlyHandler) buildServiceMenu(cfg *vpnconfig.VPNDirectorConfig, spec vpnconfig.VPNOnlyServiceSpec, notice string) (string, tgbotapi.InlineKeyboardMarkup) {
	info, perr := h.platformInfo()
	return buildServiceMenuWithPlatform(cfg, spec, notice, info, perr)
}

func buildServiceMenuWithPlatform(cfg *vpnconfig.VPNDirectorConfig, spec vpnconfig.VPNOnlyServiceSpec, notice string, info vpnconfig.PlatformInfo, perr error) (string, tgbotapi.InlineKeyboardMarkup) {
	mode, currentTunnel := vpnconfig.VPNOnlyPolicy(cfg, spec.ID)

	var sb strings.Builder
	sb.WriteString("*" + telegram.EscapeMarkdownV2(formatServiceHeading(spec)) + "*")

	var currentDesc string
	switch mode {
	case vpnconfig.VPNOnlyModeOff:
		currentDesc = "Off"
	case vpnconfig.VPNOnlyModeBlock:
		currentDesc = "Block direct WAN (any VPN)"
	case vpnconfig.VPNOnlyModeTunnel:
		currentDesc = "Force via " + formatVPNOnlyTunnelTarget(currentTunnel)
	}
	sb.WriteString("\n" + telegram.EscapeMarkdownV2("Current policy: "+currentDesc))

	if notice != "" {
		sb.WriteString("\n\n" + telegram.EscapeMarkdownV2("⚠️ "+notice))
	}

	choices, answered := vpnOnlyTunnelChoicesFromPlatform(cfg, info, perr)
	if !answered {
		sb.WriteString("\n\n" + telegram.EscapeMarkdownV2("⚠️ Platform info unavailable; showing configured tunnels only."))
	}

	kb := telegram.NewKeyboard()

	offLabel := "⬜ Off"
	if mode == vpnconfig.VPNOnlyModeOff {
		offLabel = "✓ " + offLabel
	}
	kb.Button(offLabel, fmt.Sprintf("vpnonly:off:%s", spec.ID)).Row()

	blockLabel := "🛡 Block direct WAN (any VPN)"
	if mode == vpnconfig.VPNOnlyModeBlock {
		blockLabel = "✓ " + blockLabel
	}
	kb.Button(blockLabel, fmt.Sprintf("vpnonly:block:%s", spec.ID)).Row()

	var omittedLong []string
	for _, c := range choices {
		yesData := fmt.Sprintf("vpnonly:tunyes:%s:%s", spec.ID, c.id)
		if len(yesData) > telegramCallbackLimit {
			omittedLong = append(omittedLong, c.id)
			continue
		}
		tunLabel := "🔀 " + c.label
		if mode == vpnconfig.VPNOnlyModeTunnel && currentTunnel == c.id {
			tunLabel = "✓ " + tunLabel
		}
		kb.Button(tunLabel, fmt.Sprintf("vpnonly:tun:%s:%s", spec.ID, c.id)).Row()
	}

	if len(omittedLong) > 0 {
		sb.WriteString("\n" + telegram.EscapeMarkdownV2(
			fmt.Sprintf("ℹ️ Some tunnels exceed Telegram button limits (use /vpnonly %s <tunnel>): %s", spec.ID, strings.Join(omittedLong, ", ")),
		))
	}

	kb.Button("« Back", "vpnonly:back").Row()

	return sb.String(), kb.Build()
}

func vpnOnlyTunnelChoicesFromPlatform(cfg *vpnconfig.VPNDirectorConfig, info vpnconfig.PlatformInfo, perr error) (choices []vpnOnlyTunnelChoice, answered bool) {
	listed := map[string]bool{}
	answered = perr == nil
	if answered {
		for _, t := range info.Tunnels {
			if isForbiddenForcedTunnel(t.ID) || vpnconfig.ValidateVPNOnlyTunnel(t.ID) != nil || listed[t.ID] {
				continue
			}
			label := t.ID
			if t.Description != "" {
				label += " " + t.Description
			}
			if !t.Connected {
				label += " (down)"
			}
			choices = append(choices, vpnOnlyTunnelChoice{id: t.ID, label: label})
			listed[t.ID] = true
		}
	}

	configuredSet := map[string]bool{}
	if cfg != nil {
		for name := range cfg.TunnelDirector.Tunnels {
			if !listed[name] && !isForbiddenForcedTunnel(name) && vpnconfig.ValidateVPNOnlyTunnel(name) == nil {
				configuredSet[name] = true
			}
		}
		if cfg.VPNOnly != nil {
			for _, name := range cfg.VPNOnly.Routes {
				if !listed[name] && !isForbiddenForcedTunnel(name) && vpnconfig.ValidateVPNOnlyTunnel(name) == nil {
					configuredSet[name] = true
				}
			}
		}
	}

	names := make([]string, 0, len(configuredSet))
	for name := range configuredSet {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		label := name
		if answered {
			label += " (unknown)"
		}
		choices = append(choices, vpnOnlyTunnelChoice{id: name, label: label})
	}
	return choices, answered
}

func formatServiceHeading(spec vpnconfig.VPNOnlyServiceSpec) string {
	if spec.ASN != "" {
		return spec.Name + " (" + spec.ASN + ")"
	}
	return spec.Name
}

func isForbiddenForcedTunnel(tunnel string) bool {
	return strings.EqualFold(tunnel, "xray") || strings.EqualFold(tunnel, "main")
}

func isVPNOnlyTunnelConfigured(cfg *vpnconfig.VPNDirectorConfig, tunnel string) bool {
	if cfg == nil {
		return false
	}
	if _, ok := cfg.TunnelDirector.Tunnels[tunnel]; ok {
		return true
	}
	if cfg.VPNOnly != nil {
		for _, configured := range cfg.VPNOnly.Routes {
			if configured == tunnel {
				return true
			}
		}
	}
	return false
}

func findPlatformTunnel(info vpnconfig.PlatformInfo, id string) (vpnconfig.PlatformTunnel, bool) {
	for _, t := range info.Tunnels {
		if t.ID == id {
			return t, true
		}
	}
	return vpnconfig.PlatformTunnel{}, false
}

func asciiLower(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func findRuntimeRoute(routes map[string]vpnconfig.VPNOnlyRouteRuntimeStatus, canonicalID string) (vpnconfig.VPNOnlyRouteRuntimeStatus, bool) {
	if len(routes) == 0 {
		return vpnconfig.VPNOnlyRouteRuntimeStatus{}, false
	}
	key := asciiLower(canonicalID)
	if rt, ok := routes[key]; ok {
		return rt, true
	}
	bestKey := ""
	var bestVal vpnconfig.VPNOnlyRouteRuntimeStatus
	found := false
	for k, v := range routes {
		if asciiLower(k) != key {
			continue
		}
		if !found || k < bestKey {
			bestKey = k
			bestVal = v
			found = true
		}
	}
	return bestVal, found
}

func parseVPNOnlyLegacyAction(action string) (enabled bool, ok bool) {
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
	return fmt.Sprintf("Usage: /vpnonly [<service> off|on|block|<tunnel>]\nAvailable services: %s", strings.Join(ids, ", "))
}
