package handler

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

type vpnOnlyTestSender struct {
	sentChatID  int64
	sentTexts   []string
	kbChatID    int64
	kbTexts     []string
	kbMarkups   []tgbotapi.InlineKeyboardMarkup
	editChatID  int64
	editMsgID   int
	editTexts   []string
	editMarkups []tgbotapi.InlineKeyboardMarkup
	plainTexts  []string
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
	platform          vpnconfig.PlatformInfo
	platformErr       error
	platformCalls     int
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
	m.platformCalls++
	return m.platform, m.platformErr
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
	if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected vpnonly:cfg:anthropic button, got %v", collectCallbackData(sender.kbMarkups[0]))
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
	if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected vpnonly:cfg:anthropic button, got %v", collectCallbackData(sender.kbMarkups[0]))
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
			if !hasCallback(sender.kbMarkups[0], "vpnonly:reapply:anthropic") {
				t.Errorf("expected re-apply button when degraded, got %v", collectCallbackData(sender.kbMarkups[0]))
			}
			if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
				t.Errorf("expected configure button when degraded, got %v", collectCallbackData(sender.kbMarkups[0]))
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
	if !hasCallback(sender.kbMarkups[0], "vpnonly:off:anthropic") {
		t.Errorf("expected disable button to disarm orphaned block, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
	if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected configure button, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_StatusUnknownWhenRuntimeQueryFails(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
	}{
		{"configured on", true},
		{"configured off", false},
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
			if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
				t.Errorf("expected vpnonly:cfg:anthropic button, got %v", collectCallbackData(sender.kbMarkups[0]))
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
	if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected configure button after enabling, got %v", collectCallbackData(sender.kbMarkups[0]))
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
	if !hasCallback(sender.kbMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected configure button after disabling, got %v", collectCallbackData(sender.kbMarkups[0]))
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_InvalidUsage(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		wantText string
	}{
		{"missing action", "/vpnonly anthropic", "Usage:"},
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
		if !hasCallback(sender.editMarkups[i], "vpnonly:cfg:anthropic") {
			t.Errorf("edit %d: expected configure button, got %v", i, collectCallbackData(sender.editMarkups[i]))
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
	if !hasCallback(sender.editMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected configure button, got %v", collectCallbackData(sender.editMarkups[0]))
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
	if !hasCallback(sender.editMarkups[0], "vpnonly:reapply:anthropic") || !hasCallback(sender.editMarkups[0], "vpnonly:cfg:anthropic") {
		t.Errorf("expected re-apply and configure buttons after degraded apply, got %v", collectCallbackData(sender.editMarkups[0]))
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

func collectButtonLabels(kb tgbotapi.InlineKeyboardMarkup) []string {
	var labels []string
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			labels = append(labels, btn.Text)
		}
	}
	return labels
}

func assertCallbackLengthsWithinLimit(t *testing.T, kb tgbotapi.InlineKeyboardMarkup) {
	t.Helper()
	for _, d := range collectCallbackData(kb) {
		if len(d) > 64 {
			t.Errorf("callback_data %q exceeds Telegram 64-byte limit (len=%d)", d, len(d))
		}
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_TunnelStatesAndMismatches(t *testing.T) {
	cases := []struct {
		name           string
		cfg            *vpnconfig.VPNDirectorConfig
		status         vpnconfig.VPNOnlyRuntimeStatus
		wantContains   []string
		wantNotContain []string
		wantButtons    []string
		wantNoButtons  []string
	}{
		{
			name: "block active",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
			},
			wantContains:   []string{`✅ Active \(any VPN\)`},
			wantNotContain: []string{"Degraded", "Stopped"},
			wantButtons:    []string{"vpnonly:cfg:anthropic"},
			wantNoButtons:  []string{"vpnonly:reapply:anthropic"},
		},
		{
			name: "tunnel active",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantContains:   []string{`✅ Active \(via ovpnc1\)`},
			wantNotContain: []string{"Degraded", "Stopped", "Tunnel down"},
			wantButtons:    []string{"vpnonly:cfg:anthropic"},
			wantNoButtons:  []string{"vpnonly:reapply:anthropic"},
		},
		{
			name: "tunnel stopped",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Stopped:  true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "stopped", BypassOK: true},
				},
			},
			wantContains:   []string{`⏸ Stopped — WAN blocked`},
			wantNotContain: []string{"✅ Active", "Degraded"},
			wantButtons:    []string{"vpnonly:cfg:anthropic"},
			wantNoButtons:  []string{"vpnonly:reapply:anthropic"},
		},
		{
			name: "tunnel down",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "tunnel_down", RulesOK: true, RouteOK: false, BypassOK: true},
				},
			},
			wantContains:   []string{`⚠️ Tunnel down \(ovpnc1\) — blocked`},
			wantNotContain: []string{"✅ Active", "Degraded"},
			wantButtons:    []string{"vpnonly:cfg:anthropic"},
			wantNoButtons:  []string{"vpnonly:reapply:anthropic"},
		},
		{
			name: "tunnel degraded",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "degraded", RulesOK: false, RouteOK: true, BypassOK: true, Error: "svcroute rule missing"},
				},
			},
			wantContains:   []string{"⚠️ Degraded", "svcroute rule missing"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:reapply:anthropic"},
		},
		{
			name: "mismatch config tunnel ovpnc2 vs kernel tunnel ovpnc1",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc2"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantContains:   []string{"⚠️ Degraded", "ovpnc2", "ovpnc1"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:reapply:anthropic"},
		},
		{
			name: "mismatch config tunnel ovpnc1 vs kernel block",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": "ovpnc1"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
			},
			wantContains:   []string{"⚠️ Degraded", "ovpnc1", "block"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:reapply:anthropic"},
		},
		{
			name: "mismatch config block vs kernel tunnel ovpnc1",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantContains:   []string{"⚠️ Degraded", "block", "ovpnc1"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc1"), "vpnonly:block:anthropic"},
			wantNoButtons:  []string{"vpnonly:reapply:anthropic"},
		},
		{
			name: "mismatch config block vs kernel invalid tunnel hides restore button",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "xray", State: "degraded", Error: "invalid tunnel"},
				},
			},
			wantContains:   []string{"⚠️ Degraded", "block", "xray"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:block:anthropic"},
			wantNoButtons:  []string{"vpnonly:restore:anthropic", "vpnonly:reapply:anthropic"},
		},
		{
			name: "mismatch config block vs failed switch A to B offers Restore only for kernel-confirmed A",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr("ovpnc1"), State: "degraded", RulesOK: false},
				},
			},
			wantContains:   []string{"⚠️ Degraded", "ovpnc1"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc1"), "vpnonly:block:anthropic"},
			wantNoButtons:  []string{"vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc2"), "vpnonly:reapply:anthropic"},
		},
		{
			name: "mismatch config block vs unconfirmed tunnel hides restore button",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr(""), State: "degraded", RulesOK: false},
				},
			},
			wantContains:   []string{"⚠️ Degraded", "ovpnc2"},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:block:anthropic"},
			wantNoButtons:  []string{"vpnonly:restore:anthropic", "vpnonly:reapply:anthropic"},
		},
		{
			name: "off config vs kernel tunnel ovpnc1 shows active not in config",
			cfg: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{},
					Routes:   map[string]string{},
				},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
			wantContains:   []string{`⚠️ Active \(not in config\)`},
			wantNotContain: []string{"✅ Active"},
			wantButtons:    []string{"vpnonly:cfg:anthropic", "vpnonly:off:anthropic"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: tc.cfg}
			vpn := &vpnOnlyTestDirector{status: tc.status}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleVPNOnly(vpnOnlyCommandMsg(500, "/vpnonly"))

			if len(sender.kbTexts) != 1 {
				t.Fatalf("expected 1 keyboard message, got %d", len(sender.kbTexts))
			}
			text := sender.kbTexts[0]
			kb := sender.kbMarkups[0]
			assertValidMarkdownV2(t, text)
			assertCallbackLengthsWithinLimit(t, kb)

			for _, want := range tc.wantContains {
				if !strings.Contains(text, want) {
					t.Errorf("expected %q in text, got:\n%s", want, text)
				}
			}
			for _, forbid := range tc.wantNotContain {
				if strings.Contains(text, forbid) {
					t.Errorf("did not expect %q in text, got:\n%s", forbid, text)
				}
			}
			for _, btn := range tc.wantButtons {
				if !hasCallback(kb, btn) {
					t.Errorf("expected button %q, got %v", btn, collectCallbackData(kb))
				}
			}
			for _, btn := range tc.wantNoButtons {
				if hasCallback(kb, btn) {
					t.Errorf("did not expect button %q, got %v", btn, collectCallbackData(kb))
				}
			}
		})
	}
}

func TestVPNOnlyHandler_HandleVPNOnly_TunnelCommands(t *testing.T) {
	t.Run("valid platform tunnel ovpnc1", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(510, "/vpnonly anthropic ovpnc1"))

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc1" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, ovpnc1)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
			t.Fatalf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		if len(sender.kbTexts) != 1 {
			t.Fatalf("expected 1 keyboard reply, got %d", len(sender.kbTexts))
		}
		assertValidMarkdownV2(t, sender.kbTexts[0])
		if !strings.Contains(sender.kbTexts[0], `✅ Active \(via ovpnc1\)`) {
			t.Errorf("expected Active via ovpnc1, got:\n%s", sender.kbTexts[0])
		}
		if !strings.Contains(sender.kbTexts[0], "reconnect") {
			t.Errorf("expected reconnect hint, got:\n%s", sender.kbTexts[0])
		}
	})

	t.Run("dotted interface tunnel wg0.5", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "keenetic",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "wg0.5", Iface: "wg0.5", Type: "interface", Connected: true}},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "wg0.5", Iface: "wg0.5", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(511, "/vpnonly anthropic wg0.5"))

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "wg0.5" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, wg0.5)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
	})

	t.Run("block command clears existing route", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &vpnOnlyTestDirector{
			status: vpnconfig.VPNOnlyRuntimeStatus{Active: true, Layer1OK: true, Services: []string{"anthropic"}},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(512, "/vpnonly anthropic block"))

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeBlock || tun != "" {
			t.Fatalf("saved policy = (%q, %q), want (block, \"\")", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		if len(sender.kbTexts) != 1 || !strings.Contains(sender.kbTexts[0], `✅ Active \(any VPN\)`) {
			t.Errorf("expected Active (any VPN), got %v", sender.kbTexts)
		}
	})

	t.Run("off command clears tunnel and service", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &vpnOnlyTestDirector{status: vpnconfig.VPNOnlyRuntimeStatus{Active: false}}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(513, "/vpnonly anthropic off"))

		mode, _ := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeOff {
			t.Fatalf("saved mode = %q, want off", mode)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
	})

	t.Run("down tunnel saves applies and informs user", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc2", Iface: "tun12", Type: "openvpn", Connected: false}},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", Iface: "tun12", State: "tunnel_down", RulesOK: true, RouteOK: false, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(514, "/vpnonly anthropic ovpnc2"))

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc2" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, ovpnc2)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		if len(sender.kbTexts) != 1 {
			t.Fatalf("expected 1 keyboard reply, got %d", len(sender.kbTexts))
		}
		assertValidMarkdownV2(t, sender.kbTexts[0])
		if !strings.Contains(sender.kbTexts[0], "ovpnc2") || !strings.Contains(strings.ToLower(sender.kbTexts[0]), "down") {
			t.Errorf("expected down-tunnel notice in reply, got:\n%s", sender.kbTexts[0])
		}
	})

	t.Run("configured tunnel allowed when platform unavailable", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{"OpenVPN0": {}},
			},
		}}
		vpn := &vpnOnlyTestDirector{
			platformErr: errors.New("rci down"),
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "OpenVPN0", Iface: "tun0", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleVPNOnly(vpnOnlyCommandMsg(515, "/vpnonly anthropic OpenVPN0"))

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "OpenVPN0" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, OpenVPN0)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
	})

	rejectCases := []struct {
		name           string
		cmd            string
		cfg            *vpnconfig.VPNDirectorConfig
		platform       vpnconfig.PlatformInfo
		platErr        error
		wantContains   string
		wantNotContain string
	}{
		{
			name:         "xray rejected",
			cmd:          "/vpnonly anthropic xray",
			cfg:          &vpnconfig.VPNDirectorConfig{},
			wantContains: "cannot use xray or main",
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Type: "openvpn", Connected: true}},
			},
		},
		{
			name:         "main rejected even when present in TunnelDirector.Tunnels",
			cmd:          "/vpnonly anthropic main",
			wantContains: "cannot use xray or main",
			cfg: &vpnconfig.VPNDirectorConfig{
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: map[string]vpnconfig.TunnelConfig{"main": {Clients: []string{"192.168.1.2"}}},
				},
			},
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "main"}, {ID: "ovpnc1", Type: "openvpn", Connected: true}},
			},
		},
		{
			name:           "control char tunnel syntax rejected without blaming xray or main",
			cmd:            "/vpnonly anthropic bad\x01tun",
			cfg:            &vpnconfig.VPNDirectorConfig{},
			wantContains:   `invalid vpn\-only tunnel`,
			wantNotContain: "xray or main",
		},
		{
			name:         "unknown tunnel ovpnc9 rejected when platform answered",
			cmd:          "/vpnonly anthropic ovpnc9",
			cfg:          &vpnconfig.VPNDirectorConfig{},
			wantContains: "Unknown tunnel",
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Type: "openvpn", Connected: true}},
			},
		},
		{
			name:         "unknown tunnel ovpnc9 rejected as Unknown tunnel on merlin with zero firmware tunnels",
			cmd:          "/vpnonly anthropic ovpnc9",
			cfg:          &vpnconfig.VPNDirectorConfig{},
			wantContains: "Unknown tunnel",
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  nil,
			},
		},
		{
			name:         "unlisted tunnel rejected as Platform info unavailable on keenetic with zero firmware tunnels",
			cmd:          "/vpnonly anthropic OpenVPN0",
			cfg:          &vpnconfig.VPNDirectorConfig{},
			wantContains: "Platform info unavailable",
			platform: vpnconfig.PlatformInfo{
				Platform: "keenetic",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "awg1", Type: "interface", Connected: true}},
			},
		},
		{
			name:         "unlisted tunnel rejected when platform unavailable",
			cmd:          "/vpnonly anthropic ovpnc9",
			cfg:          &vpnconfig.VPNDirectorConfig{},
			platErr:      errors.New("platform unavailable"),
			wantContains: "Platform info unavailable",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: tc.cfg}
			vpn := &vpnOnlyTestDirector{platform: tc.platform, platformErr: tc.platErr}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleVPNOnly(vpnOnlyCommandMsg(516, tc.cmd))

			if cfg.updateCalls != 0 || cfg.savedConfig != nil {
				t.Errorf("must not update config, got updates=%d", cfg.updateCalls)
			}
			if vpn.applyVPNOnlyCalls != 0 || vpn.applyCalls != 0 {
				t.Errorf("must not apply, got applyVPNOnly=%d apply=%d", vpn.applyVPNOnlyCalls, vpn.applyCalls)
			}
			if len(sender.sentTexts) != 1 {
				t.Fatalf("expected 1 rejection message, got %d", len(sender.sentTexts))
			}
			assertValidMarkdownV2(t, sender.sentTexts[0])
			if tc.wantContains != "" && !strings.Contains(sender.sentTexts[0], tc.wantContains) {
				t.Errorf("expected %q in rejection text, got:\n%s", tc.wantContains, sender.sentTexts[0])
			}
			if tc.wantNotContain != "" && strings.Contains(sender.sentTexts[0], tc.wantNotContain) {
				t.Errorf("did not expect %q in rejection text, got:\n%s", tc.wantNotContain, sender.sentTexts[0])
			}
		})
	}
}

func TestVPNOnlyHandler_HandleCallback_SubmenuAndTunnelSelection(t *testing.T) {
	t.Run("cfg submenu lists Off, Block, platform tunnels, configured unlisted, excludes xray/main", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{
					"awg9": {},
					"main": {Clients: []string{"192.168.1.10"}},
				},
			},
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels: []vpnconfig.PlatformTunnel{
					{ID: "xray", Type: "xray", Connected: true},
					{ID: "main", Type: "main", Connected: true},
					{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true, Description: "NL"},
					{ID: "ovpnc2", Iface: "tun12", Type: "openvpn", Connected: false, Description: "DE"},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "cfg1",
			Data:    "vpnonly:cfg:anthropic",
			Message: &tgbotapi.Message{MessageID: 10, Chat: &tgbotapi.Chat{ID: 600}},
		})

		if len(sender.editTexts) != 1 {
			t.Fatalf("expected 1 edit, got %d", len(sender.editTexts))
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		kb := sender.editMarkups[0]
		assertCallbackLengthsWithinLimit(t, kb)

		for _, want := range []string{
			"vpnonly:off:anthropic",
			"vpnonly:block:anthropic",
			"vpnonly:tun:anthropic:ovpnc1",
			"vpnonly:tun:anthropic:ovpnc2",
			"vpnonly:tun:anthropic:awg9",
			"vpnonly:back",
		} {
			if !hasCallback(kb, want) {
				t.Errorf("expected callback %q, got %v", want, collectCallbackData(kb))
			}
		}
		for _, forbid := range []string{
			"vpnonly:tun:anthropic:xray",
			"vpnonly:tun:anthropic:main",
		} {
			if hasCallback(kb, forbid) {
				t.Errorf("must exclude %q, got %v", forbid, collectCallbackData(kb))
			}
		}

		labels := strings.Join(collectButtonLabels(kb), "\n")
		if !strings.Contains(labels, "Off") || !strings.Contains(labels, "Block direct WAN") {
			t.Errorf("expected Off and Block direct WAN labels, got:\n%s", labels)
		}
		if !strings.Contains(labels, "ovpnc1 NL") {
			t.Errorf("expected ovpnc1 NL label, got:\n%s", labels)
		}
		if !strings.Contains(labels, "ovpnc2 DE (down)") {
			t.Errorf("expected ovpnc2 DE (down) label, got:\n%s", labels)
		}
		if !strings.Contains(labels, "awg9 (unknown)") {
			t.Errorf("expected awg9 (unknown) label, got:\n%s", labels)
		}
	})

	t.Run("cfg submenu skips tunnel exceeding 64-byte callback limit", func(t *testing.T) {
		longTunnel := strings.Repeat("a", 45) // len("vpnonly:tunyes:anthropic:"+45) == 70 > 64
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels: []vpnconfig.PlatformTunnel{
					{ID: longTunnel, Iface: "tun99", Type: "interface", Connected: true},
					{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "cfglong",
			Data:    "vpnonly:cfg:anthropic",
			Message: &tgbotapi.Message{MessageID: 11, Chat: &tgbotapi.Chat{ID: 601}},
		})

		if len(sender.editMarkups) != 1 {
			t.Fatalf("expected 1 edit markup, got %d", len(sender.editMarkups))
		}
		kb := sender.editMarkups[0]
		assertCallbackLengthsWithinLimit(t, kb)
		if hasCallback(kb, "vpnonly:tun:anthropic:"+longTunnel) {
			t.Errorf("must omit button exceeding 64-byte limit")
		}
		if !hasCallback(kb, "vpnonly:tun:anthropic:ovpnc1") {
			t.Errorf("expected ovpnc1 button alongside omitted long tunnel")
		}
	})

	t.Run("cfg submenu when platform errors shows configured tunnels without unknown suffix", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{"OpenVPN0": {}},
			},
		}}
		vpn := &vpnOnlyTestDirector{platformErr: errors.New("rci timeout")}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "cfgerr",
			Data:    "vpnonly:cfg:anthropic",
			Message: &tgbotapi.Message{MessageID: 12, Chat: &tgbotapi.Chat{ID: 601}},
		})

		if len(sender.editTexts) != 1 || len(sender.editMarkups) != 1 {
			t.Fatalf("expected 1 edit, got texts=%d markups=%d", len(sender.editTexts), len(sender.editMarkups))
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		if !strings.Contains(sender.editTexts[0], "Platform info unavailable") {
			t.Errorf("expected platform unavailable notice, got:\n%s", sender.editTexts[0])
		}
		kb := sender.editMarkups[0]
		assertCallbackLengthsWithinLimit(t, kb)
		if !hasCallback(kb, "vpnonly:tun:anthropic:OpenVPN0") {
			t.Errorf("expected OpenVPN0 button, got %v", collectCallbackData(kb))
		}
		labels := strings.Join(collectButtonLabels(kb), "\n")
		if strings.Contains(labels, "(unknown)") {
			t.Errorf("must not label configured tunnel as (unknown) when platform failed, got:\n%s", labels)
		}
	})

	t.Run("tapping connected tunnel saves and applies directly", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tun1",
			Data:    "vpnonly:tun:anthropic:ovpnc1",
			Message: &tgbotapi.Message{MessageID: 12, Chat: &tgbotapi.Chat{ID: 602}},
		})

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc1" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, ovpnc1)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], `✅ Active \(via ovpnc1\)`) {
			t.Errorf("expected Active via ovpnc1, got %v", sender.editTexts)
		}
	})

	t.Run("tapping down tunnel asks confirmation then tunyes applies", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc2", Iface: "tun12", Type: "openvpn", Connected: false}},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc2", Iface: "tun12", State: "tunnel_down", RulesOK: true, RouteOK: false, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		// First tap: confirmation prompt, no save/apply.
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tun2",
			Data:    "vpnonly:tun:anthropic:ovpnc2",
			Message: &tgbotapi.Message{MessageID: 13, Chat: &tgbotapi.Chat{ID: 603}},
		})

		if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 {
			t.Fatalf("must not save or apply before confirmation")
		}
		if len(sender.editTexts) != 1 {
			t.Fatalf("expected 1 confirmation edit, got %d", len(sender.editTexts))
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		kb := sender.editMarkups[0]
		assertCallbackLengthsWithinLimit(t, kb)
		if !hasCallback(kb, "vpnonly:tunyes:anthropic:ovpnc2") || !hasCallback(kb, "vpnonly:cfg:anthropic") {
			t.Errorf("expected confirm/cancel callbacks, got %v", collectCallbackData(kb))
		}

		// Confirm tap: saves & applies.
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tun2yes",
			Data:    "vpnonly:tunyes:anthropic:ovpnc2",
			Message: &tgbotapi.Message{MessageID: 13, Chat: &tgbotapi.Chat{ID: 603}},
		})

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc2" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, ovpnc2)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		if len(sender.editTexts) != 2 || !strings.Contains(sender.editTexts[1], `Tunnel down \(ovpnc2\)`) {
			t.Errorf("expected Tunnel down status after confirm, got %v", sender.editTexts)
		}
	})

	t.Run("tapping unknown configured tunnel asks confirmation then tunyes applies", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{"awg9": {}},
			},
		}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
			},
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "awg9", State: "degraded", Error: "unknown tunnel"},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tununk",
			Data:    "vpnonly:tun:anthropic:awg9",
			Message: &tgbotapi.Message{MessageID: 14, Chat: &tgbotapi.Chat{ID: 604}},
		})

		if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 {
			t.Fatalf("must not save or apply unknown tunnel before confirmation")
		}
		if !hasCallback(sender.editMarkups[0], "vpnonly:tunyes:anthropic:awg9") || !hasCallback(sender.editMarkups[0], "vpnonly:cfg:anthropic") {
			t.Errorf("expected confirm/cancel for unknown tunnel, got %v", collectCallbackData(sender.editMarkups[0]))
		}

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tununkyes",
			Data:    "vpnonly:tunyes:anthropic:awg9",
			Message: &tgbotapi.Message{MessageID: 14, Chat: &tgbotapi.Chat{ID: 604}},
		})

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "awg9" {
			t.Fatalf("saved policy = (%q, %q), want (tunnel, awg9)", mode, tun)
		}
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
	})

	t.Run("block, off, back, and reapply callbacks", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		}}
		vpn := &vpnOnlyTestDirector{
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		// Re-apply keeps forced tunnel ovpnc1 (never downgrades!).
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "reapply",
			Data:    "vpnonly:reapply:anthropic",
			Message: &tgbotapi.Message{MessageID: 15, Chat: &tgbotapi.Chat{ID: 605}},
		})
		if vpn.applyVPNOnlyCalls != 1 {
			t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
		}
		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.vpnConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc1" {
			t.Fatalf("reapply downgraded policy to (%q, %q)", mode, tun)
		}

		// Block clears tunnel route.
		vpn.status.Routes = nil
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "block",
			Data:    "vpnonly:block:anthropic",
			Message: &tgbotapi.Message{MessageID: 15, Chat: &tgbotapi.Chat{ID: 605}},
		})
		mode, tun = vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeBlock || tun != "" {
			t.Fatalf("block policy = (%q, %q), want (block, \"\")", mode, tun)
		}

		// Off disables service.
		vpn.status = vpnconfig.VPNOnlyRuntimeStatus{Active: false}
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "off",
			Data:    "vpnonly:off:anthropic",
			Message: &tgbotapi.Message{MessageID: 15, Chat: &tgbotapi.Chat{ID: 605}},
		})
		mode, _ = vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeOff {
			t.Fatalf("off mode = %q, want off", mode)
		}

		// Back returns main view without saving or applying.
		prevApply := vpn.applyVPNOnlyCalls
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "back",
			Data:    "vpnonly:back",
			Message: &tgbotapi.Message{MessageID: 15, Chat: &tgbotapi.Chat{ID: 605}},
		})
		if vpn.applyVPNOnlyCalls != prevApply {
			t.Errorf("back must not trigger apply")
		}
		if len(sender.editTexts) != 4 || !strings.Contains(sender.editTexts[3], "⬜ Off") {
			t.Errorf("expected main view on back, got %v", sender.editTexts)
		}
	})

	t.Run("invalid tunnel callbacks ignored without side effects", func(t *testing.T) {
		for _, data := range []string{
			"vpnonly:tun:anthropic:xray",
			"vpnonly:tun:anthropic:main",
			"vpnonly:tunyes:anthropic:xray",
			"vpnonly:tunyes:anthropic:main",
			"vpnonly:tun:unknown:ovpnc1",
			"vpnonly:cfg:unknown",
			"vpnonly:off:unknown",
			"vpnonly:block:unknown",
			"vpnonly:reapply:unknown",
		} {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
			vpn := &vpnOnlyTestDirector{}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleCallback(&tgbotapi.CallbackQuery{
				ID:      "inv",
				Data:    data,
				Message: &tgbotapi.Message{MessageID: 1, Chat: &tgbotapi.Chat{ID: 1}},
			})
			if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 || len(sender.editTexts) != 0 {
				t.Errorf("expected no side effects for %q", data)
			}
		}
	})

	t.Run("tunyes rejects unknown unconfigured tunnel when platform answered", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tunyes-unknown",
			Data:    "vpnonly:tunyes:anthropic:ovpnc9",
			Message: &tgbotapi.Message{MessageID: 16, Chat: &tgbotapi.Chat{ID: 606}},
		})

		if cfg.updateCalls != 0 || cfg.savedConfig != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Fatalf("must not save or apply unknown unconfigured tunnel")
		}
		if len(sender.editTexts) != 1 || len(sender.editMarkups) != 1 {
			t.Fatalf("expected 1 menu edit, got texts=%d markups=%d", len(sender.editTexts), len(sender.editMarkups))
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		if !strings.Contains(sender.editTexts[0], "no longer available") {
			t.Errorf("expected no longer available notice, got:\n%s", sender.editTexts[0])
		}
		assertCallbackLengthsWithinLimit(t, sender.editMarkups[0])
	})

	t.Run("sendTunnelConfirm falls back to menu when tunyes exceeds 64-byte limit", func(t *testing.T) {
		// 40-char tunnel: len("vpnonly:tun:anthropic:"+40) == 62 <= 64,
		// while len("vpnonly:tunyes:anthropic:"+40) == 65 > 64.
		borderlineTunnel := strings.Repeat("t", 40)
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels: []vpnconfig.PlatformTunnel{
					{ID: borderlineTunnel, Iface: "tun99", Type: "interface", Connected: false},
					{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "tun-overflow",
			Data:    "vpnonly:tun:anthropic:" + borderlineTunnel,
			Message: &tgbotapi.Message{MessageID: 17, Chat: &tgbotapi.Chat{ID: 607}},
		})

		if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 {
			t.Fatalf("must not save or apply on callback limit fallback")
		}
		if len(sender.editTexts) != 1 || len(sender.editMarkups) != 1 {
			t.Fatalf("expected 1 fallback edit, got texts=%d markups=%d", len(sender.editTexts), len(sender.editMarkups))
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		if !strings.Contains(sender.editTexts[0], "exceeds Telegram button limit") {
			t.Errorf("expected Telegram button limit fallback notice, got:\n%s", sender.editTexts[0])
		}
		assertCallbackLengthsWithinLimit(t, sender.editMarkups[0])
		if !hasCallback(sender.editMarkups[0], "vpnonly:back") {
			t.Errorf("expected menu with Back button, got %v", collectCallbackData(sender.editMarkups[0]))
		}
	})
}

func TestVPNOnlyHandler_HandleCallback_LegacySetOnPreservesForcedTunnel(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   map[string]string{"anthropic": "ovpnc1"},
			},
		},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:   true,
			Layer1OK: true,
			Services: []string{"anthropic"},
			Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
				"anthropic": {Tunnel: "ovpnc1", Iface: "tun11", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
			},
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleCallback(&tgbotapi.CallbackQuery{
		ID:      "legacy-on",
		Data:    "vpnonly:set:anthropic:on",
		Message: &tgbotapi.Message{MessageID: 99, Chat: &tgbotapi.Chat{ID: 700}},
	})

	mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
	if mode != vpnconfig.VPNOnlyModeTunnel || tun != "ovpnc1" {
		t.Fatalf("legacy vpnonly:set:anthropic:on downgraded policy to (%q, %q); must preserve (tunnel, ovpnc1)", mode, tun)
	}
	if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
		t.Errorf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
	}
	if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], `✅ Active \(via ovpnc1\)`) {
		t.Errorf("expected Active via ovpnc1 after legacy :on, got %v", sender.editTexts)
	}
}

func TestVPNOnlyHandler_InvalidConfiguredTunnel_NoReapplyAndInvalidLabels(t *testing.T) {
	cases := []struct {
		name               string
		tunnel             string
		wantUnknownLabel   string
		wantMenuPolicyDesc string
	}{
		{"empty", "", `configured: via \(invalid\)`, `Force via \(invalid\)`},
		{"xray", "xray", `configured: via xray \(invalid\)`, `Force via xray \(invalid\)`},
		{"XRAY", "XRAY", `configured: via XRAY \(invalid\)`, `Force via XRAY \(invalid\)`},
		{"main", "main", `configured: via main \(invalid\)`, `Force via main \(invalid\)`},
		{"MAIN", "MAIN", `configured: via MAIN \(invalid\)`, `Force via MAIN \(invalid\)`},
		{"dot", ".", `configured: via \. \(invalid\)`, `Force via \. \(invalid\)`},
		{"dotdot", "..", `configured: via \.\. \(invalid\)`, `Force via \.\. \(invalid\)`},
		{"colon", "wg:0", `configured: via wg:0 \(invalid\)`, `Force via wg:0 \(invalid\)`},
		{"slash", "ovpn/1", `configured: via ovpn/1 \(invalid\)`, `Force via ovpn/1 \(invalid\)`},
		{"equals", "a=b", `configured: via a\=b \(invalid\)`, `Force via a\=b \(invalid\)`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgModel := &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   map[string]string{"anthropic": tc.tunnel},
				},
			}

			// 1. Runtime known + degraded -> no Re-apply button.
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: cfgModel}
			vpn := &vpnOnlyTestDirector{
				status: vpnconfig.VPNOnlyRuntimeStatus{
					Active:   true,
					Layer1OK: true,
					Services: []string{"anthropic"},
					Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
						"anthropic": {Tunnel: tc.tunnel, State: "degraded", Error: "invalid forced tunnel"},
					},
				},
			}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})
			h.HandleVPNOnly(vpnOnlyCommandMsg(710, "/vpnonly"))
			if len(sender.kbTexts) != 1 {
				t.Fatalf("expected 1 view, got %d", len(sender.kbTexts))
			}
			assertValidMarkdownV2(t, sender.kbTexts[0])
			if !strings.Contains(sender.kbTexts[0], "⚠️ Degraded") {
				t.Errorf("expected Degraded badge, got:\n%s", sender.kbTexts[0])
			}
			if hasCallback(sender.kbMarkups[0], "vpnonly:reapply:anthropic") {
				t.Errorf("must NOT offer Re-apply for invalid tunnel %q; buttons=%v", tc.tunnel, collectCallbackData(sender.kbMarkups[0]))
			}

			// 2. Runtime unknown -> formats invalid label matching SettingsTab.vue and no Re-apply.
			senderUnk := &vpnOnlyTestSender{}
			vpnUnk := &vpnOnlyTestDirector{statusErr: errors.New("status down")}
			hUnk := NewVPNOnlyHandler(&Deps{Sender: senderUnk, Config: cfg, VPN: vpnUnk})
			hUnk.HandleVPNOnly(vpnOnlyCommandMsg(711, "/vpnonly"))
			if len(senderUnk.kbTexts) != 1 {
				t.Fatalf("expected 1 unknown view, got %d", len(senderUnk.kbTexts))
			}
			assertValidMarkdownV2(t, senderUnk.kbTexts[0])
			if !strings.Contains(senderUnk.kbTexts[0], tc.wantUnknownLabel) {
				t.Errorf("expected %q in runtime-unknown text, got:\n%s", tc.wantUnknownLabel, senderUnk.kbTexts[0])
			}
			if hasCallback(senderUnk.kbMarkups[0], "vpnonly:reapply:anthropic") {
				t.Errorf("must NOT offer Re-apply when runtime unknown for %q", tc.tunnel)
			}

			// 3. Service menu (vpnonly:cfg:anthropic) -> formats current policy with (invalid).
			senderMenu := &vpnOnlyTestSender{}
			vpnMenu := &vpnOnlyTestDirector{
				platform: vpnconfig.PlatformInfo{
					Platform: "merlin",
					Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
				},
			}
			hMenu := NewVPNOnlyHandler(&Deps{Sender: senderMenu, Config: cfg, VPN: vpnMenu})
			hMenu.HandleCallback(&tgbotapi.CallbackQuery{
				ID:      "cfg-invalid",
				Data:    "vpnonly:cfg:anthropic",
				Message: &tgbotapi.Message{MessageID: 20, Chat: &tgbotapi.Chat{ID: 712}},
			})
			if len(senderMenu.editTexts) != 1 {
				t.Fatalf("expected 1 menu edit, got %d", len(senderMenu.editTexts))
			}
			assertValidMarkdownV2(t, senderMenu.editTexts[0])
			if !strings.Contains(senderMenu.editTexts[0], tc.wantMenuPolicyDesc) {
				t.Errorf("expected %q in service menu, got:\n%s", tc.wantMenuPolicyDesc, senderMenu.editTexts[0])
			}
		})
	}
}

func TestVPNOnlyHandler_HandleTunnelSelect_PlatformCalledOnceOnFailureAndFallback(t *testing.T) {
	t.Run("platform error on unconfigured tunnel calls Platform once", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{platformErr: errors.New("platform failed")}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "sel-perr",
			Data:    "vpnonly:tun:anthropic:ovpnc1",
			Message: &tgbotapi.Message{MessageID: 21, Chat: &tgbotapi.Chat{ID: 720}},
		})

		if vpn.platformCalls != 1 {
			t.Errorf("Platform() calls = %d, want 1", vpn.platformCalls)
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "Platform info unavailable") {
			t.Errorf("expected platform unavailable menu notice, got %v", sender.editTexts)
		}
	})

	t.Run("unknown unconfigured tunnel calls Platform once", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "sel-unk",
			Data:    "vpnonly:tun:anthropic:ovpnc9",
			Message: &tgbotapi.Message{MessageID: 22, Chat: &tgbotapi.Chat{ID: 721}},
		})

		if vpn.platformCalls != 1 {
			t.Errorf("Platform() calls = %d, want 1", vpn.platformCalls)
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "no longer available") {
			t.Errorf("expected no longer available notice, got %v", sender.editTexts)
		}
	})

	t.Run("confirmed unknown tunnel calls Platform once", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true}},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "sel-yes-unk",
			Data:    "vpnonly:tunyes:anthropic:ovpnc9",
			Message: &tgbotapi.Message{MessageID: 23, Chat: &tgbotapi.Chat{ID: 722}},
		})

		if vpn.platformCalls != 1 {
			t.Errorf("Platform() calls = %d, want 1", vpn.platformCalls)
		}
	})

	t.Run("sendTunnelConfirm callback-length fallback calls Platform once", func(t *testing.T) {
		borderlineTunnel := strings.Repeat("t", 40)
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
		vpn := &vpnOnlyTestDirector{
			platform: vpnconfig.PlatformInfo{
				Platform: "merlin",
				Tunnels: []vpnconfig.PlatformTunnel{
					{ID: borderlineTunnel, Iface: "tun99", Type: "interface", Connected: false},
					{ID: "ovpnc1", Iface: "tun11", Type: "openvpn", Connected: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "sel-overflow",
			Data:    "vpnonly:tun:anthropic:" + borderlineTunnel,
			Message: &tgbotapi.Message{MessageID: 24, Chat: &tgbotapi.Chat{ID: 723}},
		})

		if vpn.platformCalls != 1 {
			t.Errorf("Platform() calls = %d, want 1", vpn.platformCalls)
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "exceeds Telegram button limit") {
			t.Errorf("expected callback limit fallback notice, got %v", sender.editTexts)
		}
	})
}

// A configured tunnel's button pressed while Platform() fails: whether the tunnel is up, or on the
// router's list at all, cannot be checked, and a (down) or (unknown) tunnel - which it may be - is
// forced only after the question. "Force anyway" then forces it, the platform still silent.
func TestVPNOnlyHandler_HandleTunnelSelect_PlatformErrorAsksBeforeForcingConfiguredTunnel(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{
		TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{"OpenVPN0": {}},
		},
	}}
	vpn := &vpnOnlyTestDirector{platformErr: errors.New("rci timeout")}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleCallback(&tgbotapi.CallbackQuery{
		ID:      "sel-perr-cfg",
		Data:    "vpnonly:tun:anthropic:OpenVPN0",
		Message: &tgbotapi.Message{MessageID: 31, Chat: &tgbotapi.Chat{ID: 730}},
	})

	if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 {
		t.Fatalf("forced without asking: updateCalls=%d applyVPNOnlyCalls=%d", cfg.updateCalls, vpn.applyVPNOnlyCalls)
	}
	if len(sender.editTexts) != 1 || len(sender.editMarkups) != 1 {
		t.Fatalf("expected 1 edit, got texts=%d markups=%d", len(sender.editTexts), len(sender.editMarkups))
	}
	assertValidMarkdownV2(t, sender.editTexts[0])
	kb := sender.editMarkups[0]
	if !hasCallback(kb, "vpnonly:tunyes:anthropic:OpenVPN0") || !hasCallback(kb, "vpnonly:cfg:anthropic") {
		t.Fatalf("expected Force anyway and Cancel, got %v", collectCallbackData(kb))
	}

	h.HandleCallback(&tgbotapi.CallbackQuery{
		ID:      "sel-perr-cfg-yes",
		Data:    "vpnonly:tunyes:anthropic:OpenVPN0",
		Message: &tgbotapi.Message{MessageID: 31, Chat: &tgbotapi.Chat{ID: 730}},
	})

	mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
	if mode != vpnconfig.VPNOnlyModeTunnel || tun != "OpenVPN0" {
		t.Fatalf("saved policy = (%q, %q), want (tunnel, OpenVPN0)", mode, tun)
	}
	if vpn.applyVPNOnlyCalls != 1 {
		t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
	}
}

// On Merlin a platform answer without a firmware tunnel is an answer: rt_tables was read and holds
// no eligible tunnel (an unreadable one is an error). A stale tunnel button then names a tunnel
// that is gone, as handleTunnelCommand and the Web UI say. KeeneticOS lists no firmware tunnel
// while RCI is silent, so there the same answer is still no answer.
func TestVPNOnlyHandler_HandleTunnelSelect_EmptyFirmwareListByPlatform(t *testing.T) {
	cases := []struct {
		name        string
		data        string
		platform    vpnconfig.PlatformInfo
		wantContain string
		wantAbsent  string
	}{
		{
			name:        "merlin tun",
			data:        "vpnonly:tun:anthropic:ovpnc9",
			platform:    vpnconfig.PlatformInfo{Platform: "merlin", Tunnels: nil},
			wantContain: "Tunnel ovpnc9 is no longer available",
			wantAbsent:  "Platform info unavailable",
		},
		{
			name:        "merlin tunyes",
			data:        "vpnonly:tunyes:anthropic:ovpnc9",
			platform:    vpnconfig.PlatformInfo{Platform: "merlin", Tunnels: nil},
			wantContain: "Tunnel ovpnc9 is no longer available",
			wantAbsent:  "Platform info unavailable",
		},
		{
			name: "keenetic tun",
			data: "vpnonly:tun:anthropic:OpenVPN0",
			platform: vpnconfig.PlatformInfo{
				Platform: "keenetic",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "awg1", Iface: "awg1", Type: "interface", Connected: true}},
			},
			wantContain: "Platform info unavailable; try again",
			wantAbsent:  "no longer available",
		},
		{
			name: "keenetic tunyes",
			data: "vpnonly:tunyes:anthropic:OpenVPN0",
			platform: vpnconfig.PlatformInfo{
				Platform: "keenetic",
				Tunnels:  []vpnconfig.PlatformTunnel{{ID: "awg1", Iface: "awg1", Type: "interface", Connected: true}},
			},
			wantContain: "Platform info unavailable; try again",
			wantAbsent:  "no longer available",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
			vpn := &vpnOnlyTestDirector{platform: tc.platform}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleCallback(&tgbotapi.CallbackQuery{
				ID:      "stale-" + tc.name,
				Data:    tc.data,
				Message: &tgbotapi.Message{MessageID: 30, Chat: &tgbotapi.Chat{ID: 730}},
			})

			if cfg.updateCalls != 0 || cfg.savedConfig != nil || vpn.applyVPNOnlyCalls != 0 {
				t.Fatalf("must not save or apply for %q", tc.data)
			}
			if len(sender.editTexts) != 1 {
				t.Fatalf("expected 1 menu edit, got %d", len(sender.editTexts))
			}
			assertValidMarkdownV2(t, sender.editTexts[0])
			if !strings.Contains(sender.editTexts[0], tc.wantContain) {
				t.Errorf("expected %q, got:\n%s", tc.wantContain, sender.editTexts[0])
			}
			if strings.Contains(sender.editTexts[0], tc.wantAbsent) {
				t.Errorf("did not expect %q, got:\n%s", tc.wantAbsent, sender.editTexts[0])
			}
		})
	}
}

func TestVPNOnlyHandler_HandleCallback_LegacySetOnPreservesCase3NilRoutes(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{
				Services: []string{"anthropic"},
				Routes:   nil,
			},
		},
	}
	vpn := &vpnOnlyTestDirector{
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:   true,
			Layer1OK: true,
			Services: []string{"anthropic"},
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleCallback(&tgbotapi.CallbackQuery{
		ID:      "legacy-on-case3",
		Data:    "vpnonly:set:anthropic:on",
		Message: &tgbotapi.Message{MessageID: 100, Chat: &tgbotapi.Chat{ID: 730}},
	})

	if cfg.savedConfig == nil || cfg.savedConfig.VPNOnly == nil {
		t.Fatal("expected saved VPNOnly config")
	}
	if cfg.savedConfig.VPNOnly.Routes != nil {
		t.Fatalf("legacy vpnonly:set:anthropic:on must keep Routes == nil for Case 3 config, got %#v", cfg.savedConfig.VPNOnly.Routes)
	}
}

func TestVPNOnlyHandler_HandleCallback_RestoreTunnel(t *testing.T) {
	t.Run("Case 3 block vs live tunnel shows Restore + Switch to block and restore persists tunnel", func(t *testing.T) {
		longTunnel := "very_long_wireguard_tunnel_interface_name_over_50_chars"
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{
					Services: []string{"anthropic"},
					Routes:   nil, // Case 3: older daemon stripped routes
				},
			},
		}
		vpn := &vpnOnlyTestDirector{
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"Anthropic": {Tunnel: longTunnel, Iface: "wg0", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		// 1. /vpnonly view offers Restore via <tunnel> + Switch to block (never Re-apply), within 64-byte limit.
		h.HandleVPNOnly(vpnOnlyCommandMsg(740, "/vpnonly"))
		if len(sender.kbMarkups) != 1 {
			t.Fatalf("expected 1 view keyboard, got %d", len(sender.kbMarkups))
		}
		kb := sender.kbMarkups[0]
		assertCallbackLengthsWithinLimit(t, kb)
		wantRestoreCB := "vpnonly:restore:anthropic:" + vpnOnlyRestoreToken(longTunnel)
		if !hasCallback(kb, wantRestoreCB) || !hasCallback(kb, "vpnonly:block:anthropic") {
			t.Fatalf("expected restore (%q) + block recovery buttons, got %v", wantRestoreCB, collectCallbackData(kb))
		}
		if hasCallback(kb, "vpnonly:reapply:anthropic") {
			t.Fatalf("must not offer generic Re-apply on block-vs-tunnel mismatch")
		}
		labels := collectButtonLabels(kb)
		foundRestoreLabel := false
		foundBlockLabel := false
		for _, lbl := range labels {
			if lbl == "🔁 Restore via "+longTunnel {
				foundRestoreLabel = true
			}
			if lbl == "🛡 Switch to block" {
				foundBlockLabel = true
			}
		}
		if !foundRestoreLabel || !foundBlockLabel {
			t.Errorf("expected Restore + Switch to block labels, got %v", labels)
		}

		// 2. Tapping the tunnel-bound restore callback persists live tunnel into config and applies.
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "restore-1",
			Data:    wantRestoreCB,
			Message: &tgbotapi.Message{MessageID: 101, Chat: &tgbotapi.Chat{ID: 740}},
		})

		mode, tun := vpnconfig.VPNOnlyPolicy(cfg.savedConfig, "anthropic")
		if mode != vpnconfig.VPNOnlyModeTunnel || tun != longTunnel {
			t.Fatalf("restored policy = (%q, %q), want (tunnel, %q)", mode, tun, longTunnel)
		}
		if vpn.applyVPNOnlyCalls != 1 || vpn.applyCalls != 0 {
			t.Fatalf("calls = (applyVPNOnly=%d, apply=%d), want (1, 0)", vpn.applyVPNOnlyCalls, vpn.applyCalls)
		}
		if len(sender.editTexts) != 1 {
			t.Fatalf("expected 1 edit, got %d", len(sender.editTexts))
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		if !strings.Contains(sender.editTexts[0], "✅ Active") || !strings.Contains(sender.editTexts[0], "reconnect") {
			t.Errorf("expected Active view with reconnect hint after restore, got:\n%s", sender.editTexts[0])
		}
	})

	t.Run("restore falls back with notice when runtime has no valid forced tunnel", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			routes map[string]vpnconfig.VPNOnlyRouteRuntimeStatus
		}{
			{"no routes", nil},
			{"invalid runtime tunnel", map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
				"anthropic": {Tunnel: "xray", State: "degraded"},
			}},
			{"unconfirmed runtime tunnel with rules_ok=false", map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
				"anthropic": {Tunnel: "ovpnc2", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr(""), State: "degraded", RulesOK: false},
			}},
			{"explicitly empty confirmed_tunnel even with rules_ok=true", map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
				"anthropic": {Tunnel: "ovpnc1", ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr(""), State: "degraded", RulesOK: true},
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sender := &vpnOnlyTestSender{}
				cfg := &vpnOnlyTestConfig{
					vpnConfig: &vpnconfig.VPNDirectorConfig{
						VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
					},
				}
				vpn := &vpnOnlyTestDirector{
					status: vpnconfig.VPNOnlyRuntimeStatus{
						Active:   true,
						Layer1OK: true,
						Services: []string{"anthropic"},
						Routes:   tc.routes,
					},
				}
				h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

				h.HandleCallback(&tgbotapi.CallbackQuery{
					ID:      "restore-none",
					Data:    "vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc1"),
					Message: &tgbotapi.Message{MessageID: 102, Chat: &tgbotapi.Chat{ID: 741}},
				})

				if cfg.updateCalls != 0 || cfg.savedConfig != nil || vpn.applyVPNOnlyCalls != 0 {
					t.Fatalf("must not mutate config or apply when no valid tunnel to restore")
				}
				if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], `No valid active forced tunnel to restore\.`) {
					t.Errorf("expected no-valid-tunnel notice, got %v", sender.editTexts)
				}
				assertValidMarkdownV2(t, sender.editTexts[0])
			})
		}
	})

	t.Run("restore handles runtime status error without mutating config", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			},
		}
		vpn := &vpnOnlyTestDirector{statusErr: errors.New("status command failed")}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "restore-err",
			Data:    "vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc1"),
			Message: &tgbotapi.Message{MessageID: 103, Chat: &tgbotapi.Chat{ID: 742}},
		})

		if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 {
			t.Fatalf("must not mutate config or apply on status error")
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "status command failed") {
			t.Errorf("expected status error notice, got %v", sender.editTexts)
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
	})

	t.Run("restore rejects stale button when runtime tunnel changed since button was rendered", func(t *testing.T) {
		sender := &vpnOnlyTestSender{}
		cfg := &vpnOnlyTestConfig{
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				VPNOnly: &vpnconfig.VPNOnlyConfig{Services: []string{"anthropic"}},
			},
		}
		vpn := &vpnOnlyTestDirector{
			status: vpnconfig.VPNOnlyRuntimeStatus{
				Active:   true,
				Layer1OK: true,
				Services: []string{"anthropic"},
				Routes: map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{
					"anthropic": {Tunnel: "wgc1", Iface: "wgc1", State: "active", RulesOK: true, RouteOK: true, BypassOK: true},
				},
			},
		}
		h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

		// Button was rendered when runtime tunnel was ovpnc1, but kernel now runs wgc1.
		h.HandleCallback(&tgbotapi.CallbackQuery{
			ID:      "restore-stale",
			Data:    "vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc1"),
			Message: &tgbotapi.Message{MessageID: 105, Chat: &tgbotapi.Chat{ID: 744}},
		})

		if cfg.updateCalls != 0 || cfg.savedConfig != nil || vpn.applyVPNOnlyCalls != 0 {
			t.Fatalf("must not save or apply wgc1 when stale ovpnc1 restore button was tapped")
		}
		if len(sender.editTexts) != 1 || !strings.Contains(sender.editTexts[0], "wgc1") {
			t.Fatalf("expected changed-tunnel notice naming wgc1, got %v", sender.editTexts)
		}
		assertValidMarkdownV2(t, sender.editTexts[0])
		if len(sender.editMarkups) != 1 || !hasCallback(sender.editMarkups[0], "vpnonly:restore:anthropic:"+vpnOnlyRestoreToken("wgc1")) {
			t.Errorf("expected refreshed keyboard offering Restore via wgc1, got %v", sender.editMarkups)
		}
	})

	t.Run("invalid restore callbacks ignored", func(t *testing.T) {
		for _, data := range []string{
			"vpnonly:restore:",
			"vpnonly:restore:anthropic",
			"vpnonly:restore:unknown:" + vpnOnlyRestoreToken("ovpnc1"),
			"vpnonly:restore:anthropic:not-a-hex-token",
			"vpnonly:restore:anthropic:" + vpnOnlyRestoreToken("ovpnc1") + ":extra",
		} {
			sender := &vpnOnlyTestSender{}
			cfg := &vpnOnlyTestConfig{vpnConfig: &vpnconfig.VPNDirectorConfig{}}
			vpn := &vpnOnlyTestDirector{}
			h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

			h.HandleCallback(&tgbotapi.CallbackQuery{
				ID:      "restore-bad",
				Data:    data,
				Message: &tgbotapi.Message{MessageID: 104, Chat: &tgbotapi.Chat{ID: 743}},
			})
			if cfg.updateCalls != 0 || vpn.applyVPNOnlyCalls != 0 || len(sender.editTexts) != 0 {
				t.Errorf("expected no side effects for %q", data)
			}
		}
	})
}

func TestVPNOnlyHandler_TunnelDirectorInterfacesAvailableWithoutPlatform(t *testing.T) {
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Interfaces: []string{"awg1"},
			},
		},
	}
	vpn := &vpnOnlyTestDirector{
		platformErr: errors.New("platform unavailable"),
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:   true,
			Layer1OK: true,
			Services: []string{"anthropic"},
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	// 1. Service menu includes awg1 from tunnel_director.interfaces even when Platform() fails.
	spec, _ := vpnconfig.FindVPNOnlyService("anthropic")
	_, kb := h.buildServiceMenu(cfg.vpnConfig, spec, "")
	if !hasCallback(kb, "vpnonly:tun:anthropic:awg1") {
		t.Fatalf("expected awg1 button in service menu when Platform() fails, got %v", collectCallbackData(kb))
	}

	// 2. CLI command /vpnonly anthropic awg1 succeeds without Platform().
	h.HandleVPNOnly(vpnOnlyCommandMsg(750, "/vpnonly anthropic awg1"))
	if cfg.savedConfig == nil || cfg.savedConfig.VPNOnly == nil || cfg.savedConfig.VPNOnly.Routes["anthropic"] != "awg1" {
		t.Fatalf("expected /vpnonly anthropic awg1 to save route, got saved=%#v sent=%v", cfg.savedConfig, sender.sentTexts)
	}
	if vpn.applyVPNOnlyCalls != 1 {
		t.Errorf("applyVPNOnlyCalls = %d, want 1", vpn.applyVPNOnlyCalls)
	}
}

func TestVPNOnlyHandler_OverviewFitsWithFiveServices(t *testing.T) {
	specs := vpnconfig.KnownVPNOnlyServices()
	if len(specs) != 5 {
		t.Fatalf("catalog holds %d services, want 5", len(specs))
	}
	tunnel := "ovpnc4"
	var services, prefixes []string
	routes := map[string]string{}
	runtimeRoutes := map[string]vpnconfig.VPNOnlyRouteRuntimeStatus{}
	for _, spec := range specs {
		services = append(services, spec.ID)
		prefixes = append(prefixes, spec.CIDRs...)
		routes[spec.ID] = tunnel
		runtimeRoutes[spec.ID] = vpnconfig.VPNOnlyRouteRuntimeStatus{
			Tunnel:          tunnel,
			ConfirmedTunnel: vpnconfig.ConfirmedTunnelPtr(tunnel),
			Iface:           "tun14",
			State:           "active",
			RulesOK:         true,
			RouteOK:         true,
			BypassOK:        true,
		}
	}
	sender := &vpnOnlyTestSender{}
	cfg := &vpnOnlyTestConfig{
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			VPNOnly: &vpnconfig.VPNOnlyConfig{Services: services, Routes: routes},
		},
	}
	vpn := &vpnOnlyTestDirector{
		platform: vpnconfig.PlatformInfo{
			Platform: "merlin",
			Tunnels: []vpnconfig.PlatformTunnel{
				{ID: "ovpnc2", Iface: "tun12", Type: "openvpn", Connected: true},
				{ID: "ovpnc3", Iface: "tun13", Type: "openvpn", Connected: true},
				{ID: "ovpnc4", Iface: "tun14", Type: "openvpn", Connected: true},
				{ID: "ovpnc5", Iface: "tun15", Type: "openvpn", Connected: true},
				{ID: "wgc1", Iface: "wgc1", Type: "wireguard", Connected: false},
			},
		},
		status: vpnconfig.VPNOnlyRuntimeStatus{
			Active:       true,
			Services:     services,
			Routes:       runtimeRoutes,
			Prefixes:     prefixes,
			Layer1OK:     true,
			Layer2Active: true,
			Layer2Routes: len(prefixes),
		},
	}
	h := NewVPNOnlyHandler(&Deps{Sender: sender, Config: cfg, VPN: vpn})

	h.HandleVPNOnly(vpnOnlyCommandMsg(900, "/vpnonly"))
	if len(sender.kbTexts) != 1 {
		t.Fatalf("expected one overview message, got %d", len(sender.kbTexts))
	}
	text := sender.kbTexts[0]
	assertValidMarkdownV2(t, text)
	if n := utf8.RuneCountInString(text); n >= 4096 {
		t.Errorf("overview is %d characters, want under 4096", n)
	}
	for _, spec := range specs {
		if !strings.Contains(text, spec.Name) {
			t.Errorf("overview misses %s:\n%s", spec.Name, text)
		}
	}
	markups := []tgbotapi.InlineKeyboardMarkup{sender.kbMarkups[0]}
	for _, spec := range specs {
		_, kb := h.buildServiceMenu(cfg.vpnConfig, spec, "")
		markups = append(markups, kb)
	}
	for _, kb := range markups {
		for _, data := range collectCallbackData(kb) {
			if len(data) > 64 {
				t.Errorf("callback_data %q is %d bytes, want at most 64", data, len(data))
			}
		}
	}
}
