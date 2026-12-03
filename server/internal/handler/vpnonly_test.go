package handler

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

type vpnOnlyTestSender struct {
	sentChatID   int64
	sentTexts    []string
	kbChatID     int64
	kbTexts      []string
	kbMarkups    []tgbotapi.InlineKeyboardMarkup
	editChatID   int64
	editMsgID    int
	editTexts    []string
	editMarkups  []tgbotapi.InlineKeyboardMarkup
	plainTexts   []string
}

func (m *vpnOnlyTestSender) Send(chatID int64, text string) error {
	m.sentChatID = chatID
	m.sentTexts = append(m.sentTexts, text)
	return nil
}

func (m *vpnOnlyTestSender) SendPlain(chatID int64, text string) error {
	m.plainTexts = append(m.plainTexts, text)
	return nil
}

func (m *vpnOnlyTestSender) SendLongPlain(chatID int64, text string) error { return nil }

func (m *vpnOnlyTestSender) SendWithKeyboard(chatID int64, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	m.kbChatID = chatID
	m.kbTexts = append(m.kbTexts, text)
	m.kbMarkups = append(m.kbMarkups, kb)
	return nil
}

func (m *vpnOnlyTestSender) SendCodeBlock(chatID int64, header, content string) error { return nil }

func (m *vpnOnlyTestSender) EditMessage(chatID int64, msgID int, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	m.editChatID = chatID
	m.editMsgID = msgID
	m.editTexts = append(m.editTexts, text)
	m.editMarkups = append(m.editMarkups, kb)
	return nil
}

func (m *vpnOnlyTestSender) AckCallback(callbackID string) error { return nil }

type vpnOnlyTestConfig struct {
	vpnConfig   *vpnconfig.VPNDirectorConfig
	loadErr     error
	saveErr     error
	updateCalls int
	savedConfig *vpnconfig.VPNDirectorConfig
}

func (m *vpnOnlyTestConfig) LoadVPNConfig() (*vpnconfig.VPNDirectorConfig, error) {
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	return m.vpnConfig, nil
}

func (m *vpnOnlyTestConfig) UpdateVPNConfig(fn func(*vpnconfig.VPNDirectorConfig) error) error {
	m.updateCalls++
	if m.loadErr != nil {
		return fmt.Errorf("%w: %w", service.ErrConfigLoad, m.loadErr)
	}
	if err := fn(m.vpnConfig); err != nil {
		return err
	}
	if m.saveErr != nil {
		return m.saveErr
	}
	m.savedConfig = m.vpnConfig
	return nil
}

func (m *vpnOnlyTestConfig) LoadServers() ([]vpnconfig.Server, error)             { return nil, nil }
func (m *vpnOnlyTestConfig) LoadSubscriptions() ([]vpnconfig.Subscription, error) { return nil, nil }
func (m *vpnOnlyTestConfig) SaveSubscription(vpnconfig.Subscription) error        { return nil }
func (m *vpnOnlyTestConfig) DeleteSubscription(string) error                      { return nil }
func (m *vpnOnlyTestConfig) DataDir() (string, error)                             { return "/data", nil }
func (m *vpnOnlyTestConfig) ScriptsDir() string                                   { return "/scripts" }

type vpnOnlyTestDirector struct {
	applyCalls        int
	applyErr          error
	applyVPNOnlyCalls int
	applyVPNOnlyErr   error
	statusFn          func() (vpnconfig.VPNOnlyRuntimeStatus, error)
	status            vpnconfig.VPNOnlyRuntimeStatus
	statusErr         error
	statusCalls       int
}

func (m *vpnOnlyTestDirector) Status() (string, error) { return "", nil }
func (m *vpnOnlyTestDirector) Apply() error {
	m.applyCalls++
	return m.applyErr
}
func (m *vpnOnlyTestDirector) ApplyUnlessStopped() error { return nil }
func (m *vpnOnlyTestDirector) ApplyVPNOnly() error {
	m.applyVPNOnlyCalls++
	return m.applyVPNOnlyErr
}
func (m *vpnOnlyTestDirector) VPNOnlyStatus() (vpnconfig.VPNOnlyRuntimeStatus, error) {
	m.statusCalls++
	if m.statusFn != nil {
		return m.statusFn()
	}
	return m.status, m.statusErr
}
func (m *vpnOnlyTestDirector) Restart() error     { return nil }
func (m *vpnOnlyTestDirector) RestartXray() error { return nil }
func (m *vpnOnlyTestDirector) Stop() error        { return nil }
func (m *vpnOnlyTestDirector) Update() error      { return nil }
func (m *vpnOnlyTestDirector) Platform() (vpnconfig.PlatformInfo, error) {
	return vpnconfig.PlatformInfo{}, nil
}

func vpnOnlyCommandMsg(chatID int64, text string) *tgbotapi.Message {
	cmdLen := len(text)
	if idx := strings.IndexByte(text, ' '); idx > 0 {
		cmdLen = idx
	}
	return &tgbotapi.Message{
		Chat: &tgbotapi.Chat{ID: chatID},
		Text: text,
		Entities: []tgbotapi.MessageEntity{
			{Type: "bot_command", Offset: 0, Length: cmdLen},
		},
	}
}

func collectCallbackData(kb tgbotapi.InlineKeyboardMarkup) []string {
	var data []string
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if btn.CallbackData != nil {
				data = append(data, *btn.CallbackData)
			}
		}
	}
	return data
}

func hasCallback(kb tgbotapi.InlineKeyboardMarkup, want string) bool {
	for _, d := range collectCallbackData(kb) {
		if d == want {
			return true
		}
	}
	return false
}

// assertValidMarkdownV2 checks that every Telegram MarkdownV2 reserved
// character (other than balanced bold '*' markers) is preceded by a backslash.
func assertValidMarkdownV2(t *testing.T, text string) {
	t.Helper()
	const mustEscape = "_[]()~`>#+-=|{}.!"
	stars := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\\' {
			if i+1 >= len(text) {
				t.Errorf("dangling backslash at end of MarkdownV2 text: %q", text)
				return
			}
			i++
			continue
		}
		if c == '*' {
			stars++
			continue
		}
		if strings.IndexByte(mustEscape, c) >= 0 {
			t.Errorf("unescaped MarkdownV2 char %q at offset %d in:\n%s", c, i, text)
		}
	}
	if stars%2 != 0 {
		t.Errorf("unbalanced '*' markers (%d) in MarkdownV2 text:\n%s", stars, text)
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_Active(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     []string{"anthropic"},
			Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
			Layer1OK:     true,
			Layer2Active: true,
			Layer2Routes: 3,
			IPv6Enabled:  false,
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(100, "/vpnonly"))

	if sender.kbChatID != 100 || len(sender.kbTexts) != 1 {
		t.Fatalf("expected 1 keyboard message to chat 100, got chat=%d count=%d", sender.kbChatID, len(sender.kbTexts))
	}
	text := sender.kbTexts[0]
	assertValidMarkdownV2(t, text)
	if !strings.Contains(text, `Anthropic \(AS399358\)`) {
		t.Errorf("expected Anthropic (AS399358) in text, got:\n%s", text)
	}
	if !strings.Contains(text, "✅ Active") {
		t.Errorf("expected ✅ Active in text, got:\n%s", text)
	}
	if !strings.Contains(text, "Prefixes: 3") {
		t.Errorf("expected active prefix count in text, got:\n%s", text)
	}
	if strings.Contains(text, "IPv6") {
		t.Errorf("did not expect IPv6 warning when ipv6_enabled=false, got:\n%s", text)
	}
	if strings.Contains(text, "reconnect") {
		t.Errorf("did not expect reconnect hint on read-only /vpnonly, got:\n%s", text)
	}
	if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:off") {
		t.Errorf("expected vpnonly:set:anthropic:off button, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_Off(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{Active: false},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(101, "/vpnonly"))

	if len(sender.kbTexts) != 1 {
		t.Fatalf("expected 1 keyboard message, got %d", len(sender.kbTexts))
	}
	text := sender.kbTexts[0]
	assertValidMarkdownV2(t, text)
	if !strings.Contains(text, `Anthropic \(AS399358\)`) {
		t.Errorf("expected Anthropic (AS399358), got:\n%s", text)
	}
	if !strings.Contains(text, "⬜ Off") {
		t.Errorf("expected ⬜ Off, got:\n%s", text)
	}
	if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:on") {
		t.Errorf("expected vpnonly:set:anthropic:on button, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_Degraded(t *testing.T) {
	tests := []struct {
		name   string
		status vpnconfig.VPNOnlyRuntimeStatus
		want   string
	}{
		{
			name: "inactive kernel with last error",
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:    false,
				Layer1OK:  false,
				LastError: "iptables [filter] failed",
			},
			want: `iptables \[filter\] failed`,
		},
		{
			name: "active flag set but layer1 broken",
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:       true,
				Services:     []string{"anthropic"},
				Layer1OK:     false,
				Layer2Active: true,
				Layer2Routes: 3,
			},
		},
		{
			name: "layer1 ok but service missing from active list",
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Services: []string{},
				Layer1OK: true,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{
				vpnConfig: &vpnconfig.VPNDirectorConfig{
					VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
				},
			}
			vpn := &vpnOnlyTestDirector{status: tc.status}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleVPNOnly(vpnOnlyCommandMsg(102, "/vpnonly"))

			if len(sender.kbTexts) != 1 {
				t.Fatalf("expected 1 keyboard message, got %d", len(sender.kbTexts))
			}
			text := sender.kbTexts[0]
			assertValidMarkdownV2(t, text)
			if !strings.Contains(text, "⚠️ Degraded") {
				t.Errorf("expected ⚠️ Degraded, got:\n%s", text)
			}
			if strings.Contains(text, "✅ Active") {
				t.Errorf("must never show ✅ Active when degraded, got:\n%s", text)
			}
			if tc.want != "" && !strings.Contains(text, tc.want) {
				t.Errorf("expected %q in text, got:\n%s", tc.want, text)
			}
			if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:on") {
				t.Errorf("expected re-apply (:on) button when degraded, got %v", collectCallbackData(sender.kbMarkups[0]))
			}
			if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:off") {
				t.Errorf("expected disable (:off) button when degraded, got %v", collectCallbackData(sender.kbMarkups[0]))
			}
		})
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_ActiveNotInConfig(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     []string{"anthropic"},
			Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
			Layer1OK:     true,
			Layer2Active: true,
			Layer2Routes: 3,
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(103, "/vpnonly"))

	if len(sender.kbTexts) != 1 {
		t.Fatalf("expected 1 keyboard message, got %d", len(sender.kbTexts))
	}
	text := sender.kbTexts[0]
	if !strings.Contains(text, `⚠️ Active \(not in config\)`) {
		t.Errorf("expected ⚠️ Active (not in config), got:\n%s", text)
	}
	if strings.Contains(text, "✅ Active") {
		t.Errorf("must not show green ✅ Active when absent from config, got:\n%s", text)
	}
	if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:off") {
		t.Errorf("expected disable button to disarm orphaned block, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_StatusUnknownWhenRuntimeQueryFails(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		wantBtn    string
	}{
		{"configured on", true, "vpnonly:set:anthropic:off"},
		{"configured off", false, "vpnonly:set:anthropic:on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			vpnCfg := &vpnconfig.VPNDirectorConfig{}
			if tc.configured {
				vpnCfg.VPNOnly = &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}}
			}
			cfg := &vpnOnlyTestConfig{vpnConfig: vpnCfg}
			vpn := &vpnOnlyTestDirector{statusErr: errors.New("status script [exit 1]")}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleVPNOnly(vpnOnlyCommandMsg(104, "/vpnonly"))

			if len(sender.kbTexts) != 1 {
				t.Fatalf("expected 1 keyboard message, got %d", len(sender.kbTexts))
			}
			text := sender.kbTexts[0]
			assertValidMarkdownV2(t, text)
			if !strings.Contains(text, "Status unknown") {
				t.Errorf("expected Status unknown, got:\n%s", text)
			}
			if strings.Contains(text, "Active") {
				t.Errorf("must never claim Active when VPNOnlyStatus() fails, got:\n%s", text)
			}
			if !strings.Contains(text, `status script \[exit 1\]`) {
				t.Errorf("expected escaped status error in text, got:\n%s", text)
			}
			if !hasCallback(sender.kbMarkups[0], tc.wantBtn) {
				t.Errorf("expected button %q, got %v", tc.wantBtn, collectCallbackData(sender.kbMarkups[0]))
			}
		})
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_IPv6Warning(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     []string{"anthropic"},
			Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
			Layer1OK:     true,
			Layer2Active: true,
			Layer2Routes: 3,
			IPv6Enabled:  true,
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(105, "/vpnonly"))

	if len(sender.kbTexts) != 1 {
		t.Fatalf("expected 1 keyboard message, got %d", len(sender.kbTexts))
	}
	if !strings.Contains(sender.kbTexts[0], "IPv6 is enabled on this router and is not blocked") {
		t.Errorf("expected IPv6 warning, got:\n%s", sender.kbTexts[0])
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_ConfigLoadError(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{loadErr: errors.New("read failed")}
	vpn := &vpnOnlyTestDirector{}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(106, "/vpnonly"))

	if len(sender.kbTexts) != 0 {
		t.Fatalf("expected no keyboard message on load error, got %d", len(sender.kbTexts))
	}
	if len(sender.sentTexts) != 1 || !strings.Contains(sender.sentTexts[0], "Config load error: read failed") {
		t.Errorf("expected config load error, got %v", sender.sentTexts)
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_DirectShortcutOn(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{},
	}
	vpn := &vpnOnlyTestDirector{
		statusFn: func() (vpnconfig.VPNOnlyRuntimeStatus, error) {
			return vpnconfig.VPNOnlyRuntimeStatus{
				Active:       true,
				Services:     []string{"anthropic"},
				Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
				Layer1OK:     true,
				Layer2Active: true,
				Layer2Routes: 3,
			}, nil
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(200, "/vpnonly ANTHROPIC ON"))

	if !vpnconfig.VPNOnlyEnabled(cfg.savedConfig, "anthropic") {
		t.Fatalf("expected anthropic enabled in saved config, got %+v", cfg.savedConfig)
	}
	if vpn.applyVPNOnlyCalls != 1 {
		t.Errorf("expected ApplyVPNOnly called 1 time, got %d", vpn.applyVPNOnlyCalls)
	}
	if vpn.applyCalls != 0 {
		t.Errorf("must NOT call full Apply(), got %d calls", vpn.applyCalls)
	}
	if len(sender.kbTexts) != 1 {
		t.Fatalf("expected 1 refreshed message with keyboard, got %d", len(sender.kbTexts))
	}
	text := sender.kbTexts[0]
	assertValidMarkdownV2(t, text)
	if !strings.Contains(text, "✅ Active") {
		t.Errorf("expected ✅ Active in refreshed reply, got:\n%s", text)
	}
	if !strings.Contains(text, "Existing direct connections may persist until apps reconnect") {
		t.Errorf("expected reconnect hint on enable, got:\n%s", text)
	}
	if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:off") {
		t.Errorf("expected disable button after enabling, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_DirectShortcutOff(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{Active: false},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(201, "/vpnonly anthropic off"))

	if cfg.savedConfig == nil || cfg.savedConfig.VPNOnly == nil {
		t.Fatalf("expected explicit non-nil VPNOnly struct on disable, got %+v", cfg.savedConfig)
	}
	if len(cfg.savedConfig.VPNOnly.Services) != 0 {
		t.Fatalf("expected empty services slice, got %v", cfg.savedConfig.VPNOnly.Services)
	}
	if vpn.applyVPNOnlyCalls != 1 {
		t.Errorf("expected ApplyVPNOnly called 1 time, got %d", vpn.applyVPNOnlyCalls)
	}
	if vpn.applyCalls != 0 {
		t.Errorf("must NOT call full Apply(), got %d calls", vpn.applyCalls)
	}
	if len(sender.kbTexts) != 1 {
		t.Fatalf("expected 1 refreshed message with keyboard, got %d", len(sender.kbTexts))
	}
	text := sender.kbTexts[0]
	if !strings.Contains(text, "⬜ Off") {
		t.Errorf("expected ⬜ Off in refreshed reply, got:\n%s", text)
	}
	if strings.Contains(text, "reconnect") {
		t.Errorf("did not expect reconnect hint on disable, got:\n%s", text)
	}
	if !hasCallback(sender.kbMarkups[0], "vpnonly:set:anthropic:on") {
		t.Errorf("expected enable button after disabling, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_InvalidUsage(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		wantText string
	}{
		{"missing action", "/vpnonly anthropic", "Usage:"},
		{"invalid action", "/vpnonly anthropic toggle", "Usage:"},
		{"unknown service", "/vpnonly openai on", "Unknown service"},
		{"too many args", "/vpnonly anthropic on extra", "Usage:"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
			vpn := &vpnOnlyTestDirector{}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleVPNOnly(vpnOnlyCommandMsg(202, tc.cmd))

			if cfg.updateCalls != 0 {
				t.Errorf("expected no config updates, got %d", cfg.updateCalls)
			}
			if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
				t.Errorf("expected no apply calls, got applyVPNOnly=%d apply=%d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
			}
			if len(sender.sentTexts) != 1 {
				t.Fatalf("expected 1 usage reply, got %d", len(sender.sentTexts))
			}
			if !strings.Contains(sender.sentTexts[0], tc.wantText) || !strings.Contains(sender.sentTexts[0], "/vpnonly") {
				t.Errorf("expected usage message containing %q and /vpnonly, got:\n%s", tc.wantText, sender.sentTexts[0])
			}
		})
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_ShortcutErrors(t *testing.T) {
	t.Run("save error skips apply", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{
			vpnConfig: &vpnconfig.VPNDirectorConfig{},
			saveErr:   errors.New("disk full"),
		}
		vpn := &vpnOnlyTestDirector{}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(203, "/vpnonly anthropic on"))

		if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
			t.Fatalf("expected no apply after save error, got applyVPNOnly=%d apply=%d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		if len(sender.sentTexts) != 1 || !strings.Contains(sender.sentTexts[0], "Save error: disk full") {
			t.Errorf("expected Save error message, got %v", sender.sentTexts)
		}
	})

	t.Run("apply error reports saved-but-apply-failed", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			applyVPNOnlyErr: errors.New("ipset failed"),
			status:          vpnconfig.VPNOnlyRuntimeStatus{Active: false, Layer1OK: false},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(204, "/vpnonly anthropic on"))

		if !vpnconfig.VPNOnlyEnabled(cfg.savedConfig, "anthropic") {
			t.Fatal("expected config to remain saved even when apply failed")
		}
		if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
			t.Fatalf("expected ApplyVPNOnly=1 Apply=0, got %d / %d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		if len(sender.kbTexts) != 1 {
			t.Fatalf("expected 1 refreshed error message with keyboard, got %d", len(sender.kbTexts))
		}
		text := sender.kbTexts[0]
		if !strings.Contains(text, "Config saved, but apply failed: ipset failed") {
			t.Errorf("expected saved-but-apply-failed message, got:\n%s", text)
		}
		if strings.Contains(text, "reconnect") {
			t.Errorf("must not show reconnect hint when apply failed, got:\n%s", text)
		}
	})
}

func TestVPNOnlyHandler_HandleCallback_EnableAndDoubleTapIdempotent(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     []string{"anthropic"},
			Prefixes:     []string{"153.61.0.0/16", "160.79.104.0/21", "216.73.216.0/22"},
			Layer1OK:     true,
			Layer2Active: true,
			Layer2Routes: 3,
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	cb := &tgbotapi.CallbackQuery{
		ID:      "cb1",
		Data:    "vpnonly:set:anthropic:on",
		Message: &tgbotapi.Message{MessageID: 42, Chat: &tgbotapi.Chat{ID: 300}},
	}
	h.HandleCallback(cb)
	h.HandleCallback(cb) // idempotent double-tap

	if cfg.savedConfig == nil || cfg.savedConfig.VPNOnly == nil {
		t.Fatal("expected saved VPNOnly config")
	}
	if len(cfg.savedConfig.VPNOnly.Services) != 1 || cfg.savedConfig.VPNOnly.Services[0] != "anthropic" {
		t.Fatalf("expected single anthropic entry after double-tap, got %v", cfg.savedConfig.VPNOnly.Services)
	}
	if vpn.applyVPNOnlyCalls != 2 {
		t.Errorf("expected ApplyVPNOnly called 2 times, got %d", vpn.applyVPNOnlyCalls)
	}
	if vpn.applyCalls != 0 {
		t.Errorf("must NOT call full Apply(), got %d", vpn.applyCalls)
	}
	if len(sender.editTexts) != 2 || sender.editChatID != 300 || sender.editMsgID != 42 {
		t.Fatalf("expected 2 edits to chat=300 msg=42, got count=%d chat=%d msg=%d", len(sender.editTexts), sender.editChatID, sender.editMsgID)
	}
	for i, text := range sender.editTexts {
		if !strings.Contains(text, "✅ Active") {
			t.Errorf("edit %d: expected ✅ Active, got:\n%s", i, text)
		}
		if !strings.Contains(text, "Existing direct connections may persist until apps reconnect") {
			t.Errorf("edit %d: expected reconnect hint, got:\n%s", i, text)
		}
		if !hasCallback(sender.editMarkups[i], "vpnonly:set:anthropic:off") {
			t.Errorf("edit %d: expected disable button, got %v", i, collectCallbackData(sender.editMarkups[i]))
		}
	}
}

func TestVPNOnlyHandler_HandleCallback_Disable(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
		},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{Active: false},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleCallback(&tgbotapi.CallbackQuery{
		ID:      "cb2",
		Data:    "vpnonly:set:anthropic:off",
		Message: &tgbotapi.Message{MessageID: 43, Chat: &tgbotapi.Chat{ID: 301}},
	})

	if cfg.savedConfig == nil || cfg.savedConfig.VPNOnly == nil || len(cfg.savedConfig.VPNOnly.Services) != 0 {
		t.Fatalf("expected explicit empty VPNOnly services, got %+v", cfg.savedConfig)
	}
	if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
		t.Errorf("expected ApplyVPNOnly=1 Apply=0, got %d / %d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
	if len(sender.editTexts) != 1 {
		t.Fatalf("expected 1 edit, got %d", len(sender.editTexts))
	}
	text := sender.editTexts[0]
	if !strings.Contains(text, "⬜ Off") {
		t.Errorf("expected ⬜ Off, got:\n%s", text)
	}
	if strings.Contains(text, "reconnect") {
		t.Errorf("did not expect reconnect hint on disable, got:\n%s", text)
	}
	if !hasCallback(sender.editMarkups[0], "vpnonly:set:anthropic:on") {
		t.Errorf("expected enable button, got %v", collectCallbackData(sender.editMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleCallback_ApplyError(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
	vpn := &vpnOnlyTestDirector{
		applyVPNOnlyErr: errors.New("iptables swap failed"),
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:    false,
			Layer1OK:  false,
			LastError: "iptables swap failed",
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleCallback(&tgbotapi.CallbackQuery{
		ID:      "cb3",
		Data:    "vpnonly:set:anthropic:on",
		Message: &tgbotapi.Message{MessageID: 44, Chat: &tgbotapi.Chat{ID: 302}},
	})

	if !vpnconfig.VPNOnlyEnabled(cfg.savedConfig, "anthropic") {
		t.Fatal("expected config saved before apply failure")
	}
	if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
		t.Errorf("expected ApplyVPNOnly=1 Apply=0, got %d / %d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
	if len(sender.editTexts) != 1 {
		t.Fatalf("expected 1 edited message, got %d", len(sender.editTexts))
	}
	text := sender.editTexts[0]
	assertValidMarkdownV2(t, text)
	if !strings.Contains(text, "Config saved, but apply failed: iptables swap failed") {
		t.Errorf("expected saved-but-apply-failed error, got:\n%s", text)
	}
	if !strings.Contains(text, "⚠️ Degraded") {
		t.Errorf("expected ⚠️ Degraded status after failed apply, got:\n%s", text)
	}
	if strings.Contains(text, "✅ Active") {
		t.Errorf("must not show ✅ Active after failed apply, got:\n%s", text)
	}
	if strings.Contains(text, "reconnect") {
		t.Errorf("must not show reconnect hint after failed apply, got:\n%s", text)
	}
	if !hasCallback(sender.editMarkups[0], "vpnonly:set:anthropic:on") || !hasCallback(sender.editMarkups[0], "vpnonly:set:anthropic:off") {
		t.Errorf("expected re-apply and disable buttons after degraded apply, got %v", collectCallbackData(sender.editMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleCallback_SaveError(t *testing.T) {
	t.Run("save failure", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{
			vpnConfig: &vpnconfig.VPNDirectorConfig{},
			saveErr:   errors.New("permission denied"),
		}
		vpn := &vpnOnlyTestDirector{}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "cb4",
			Data:    "vpnonly:set:anthropic:on",
			Message: &tgbotapi.Message{MessageID: 45, Chat: &tgbotapi.Chat{ID: 303}},
		})

		if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
			t.Fatalf("expected no apply after save error, got %d / %d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "Save error: permission denied") {
			t.Errorf("expected edited Save error text, got %v", sender.editTexts)
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
	})

	t.Run("config load failure inside update", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{
			loadErr: errors.New("broken json"),
		}
		vpn := &vpnOnlyTestDirector{}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "cb5",
			Data:    "vpnonly:set:anthropic:on",
			Message: &tgbotapi.Message{MessageID: 46, Chat: &tgbotapi.Chat{ID: 304}},
		})

		if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
			t.Fatalf("expected no apply after load error, got %d / %d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "Config load error:") {
			t.Errorf("expected edited Config load error text, got %v", sender.editTexts)
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
	})
}

func TestVPNOnlyHandler_HandleCallback_IgnoresInvalid(t *testing.T) {
	cases := []*tgbotapi.CallbackQuery{
		{ID: "nilmsg", Data: "vpnonly:set:anthropic:on"},
		{ID: "badprefix", Data: "other:set:anthropic:on", Message: &tgbotapi.Message{MessageID: 1, Chat: &tgbotapi.Chat{ID: 1}}},
		{ID: "missingaction", Data: "vpnonly:set:anthropic", Message: &tgbotapi.Message{MessageID: 1, Chat: &tgbotapi.Chat{ID: 1}}},
		{ID: "unknownsvc", Data: "vpnonly:set:openai:on", Message: &tgbotapi.Message{MessageID: 1, Chat: &tgbotapi.Chat{ID: 1}}},
		{ID: "badaction", Data: "vpnonly:set:anthropic:toggle", Message: &tgbotapi.Message{MessageID: 1, Chat: &tgbotapi.Chat{ID: 1}}},
		{ID: "extrapart", Data: "vpnonly:set:anthropic:on:extra", Message: &tgbotapi.Message{MessageID: 1, Chat: &tgbotapi.Chat{ID: 1}}},
	}

	for _, cb := range cases {
		t.Run(cb.ID, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
			vpn := &vpnOnlyTestDirector{}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleCallback(cb)

			if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
				t.Errorf("expected no side effects for %q, got updates=%d applyVPNOnly=%d apply=%d",
					cb.Data, cfg.updateCalls, vpn.applyVPNOnlyCalls, vpn.applyCalls)
			}
			if len(sender.sentTexts) != 0 || len(sender.kbTexts) != 0 || len(sender.editTexts) != 0 {
				t.Errorf("expected no messages for %q", cb.Data)
			}
		})
	}
}
