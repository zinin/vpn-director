package wizard

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

// mockVPNDirector for testing
type mockVPNDirector struct {
	applyCalled              bool
	applyUnlessStoppedCalled bool
	restartXrayCalled        bool
	applyErr                 error
	restartXrayErr           error
	platform                 vpnconfig.PlatformInfo
	platformErr              error
}

func (m *mockVPNDirector) Status() (string, error) { return "", nil }
func (m *mockVPNDirector) Apply() error {
	m.applyCalled = true
	return m.applyErr
}
func (m *mockVPNDirector) ApplyUnlessStopped() error {
	m.applyUnlessStoppedCalled = true
	return m.applyErr
}
func (m *mockVPNDirector) ApplyVPNOnly() error { return nil }
func (m *mockVPNDirector) VPNOnlyStatus() (vpnconfig.VPNOnlyRuntimeStatus, error) {
	return vpnconfig.VPNOnlyRuntimeStatus{}, nil
}
func (m *mockVPNDirector) Restart() error { return nil }
func (m *mockVPNDirector) RestartXray() error {
	m.restartXrayCalled = true
	return m.restartXrayErr
}
func (m *mockVPNDirector) Stop() error   { return nil }
func (m *mockVPNDirector) Update() error { return nil }
func (m *mockVPNDirector) Platform() (vpnconfig.PlatformInfo, error) {
	return m.platform, m.platformErr
}

// mockXrayGenerator for testing
type mockXrayGenerator struct {
	generateCalled  bool
	generatedServer vpnconfig.Server
	generateErr     error
}

func (m *mockXrayGenerator) GenerateConfig(server vpnconfig.Server, _ ...service.InboundPorts) error {
	m.generateCalled = true
	m.generatedServer = server
	return m.generateErr
}

// trackingConfigStore extends mockConfigStore to track saves
type trackingConfigStore struct {
	servers          []vpnconfig.Server
	subs             []vpnconfig.Subscription
	vpnConfig        *vpnconfig.VPNDirectorConfig
	loadErr          error
	saveErr          error
	savedConfig      *vpnconfig.VPNDirectorConfig
	saveConfigCalled bool
}

func (m *trackingConfigStore) LoadServers() ([]vpnconfig.Server, error) {
	if m.subs != nil {
		return vpnconfig.AllServers(m.subs), m.loadErr
	}
	return m.servers, m.loadErr
}

func (m *trackingConfigStore) LoadVPNConfig() (*vpnconfig.VPNDirectorConfig, error) {
	return m.vpnConfig, m.loadErr
}

func (m *trackingConfigStore) LoadSubscriptions() ([]vpnconfig.Subscription, error) {
	return m.subs, m.loadErr
}
func (m *trackingConfigStore) SaveSubscription(vpnconfig.Subscription) error { return m.saveErr }
func (m *trackingConfigStore) DeleteSubscription(string) error               { return m.saveErr }

func (m *trackingConfigStore) UpdateVPNConfig(fn func(*vpnconfig.VPNDirectorConfig) error) error {
	if m.loadErr != nil {
		return fmt.Errorf("%w: %w", service.ErrConfigLoad, m.loadErr)
	}
	if m.vpnConfig == nil {
		return fmt.Errorf("%w: %w", service.ErrConfigLoad, os.ErrNotExist)
	}
	if err := fn(m.vpnConfig); err != nil {
		return err
	}
	m.saveConfigCalled = true
	m.savedConfig = m.vpnConfig
	return m.saveErr
}

func (m *trackingConfigStore) DataDir() (string, error) {
	return "/opt/vpn-director/data", m.loadErr
}

func (m *trackingConfigStore) ScriptsDir() string {
	return "/opt/vpn-director"
}

// trackingSender extends mockSender to track messages
type trackingSender struct {
	messages []string
	sendErr  error
}

func (m *trackingSender) Send(chatID int64, text string) error {
	m.messages = append(m.messages, text)
	return m.sendErr
}

func (m *trackingSender) SendPlain(chatID int64, text string) error {
	m.messages = append(m.messages, text)
	return m.sendErr
}

func (m *trackingSender) SendLongPlain(chatID int64, text string) error {
	m.messages = append(m.messages, text)
	return m.sendErr
}

func (m *trackingSender) SendWithKeyboard(chatID int64, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	m.messages = append(m.messages, text)
	return m.sendErr
}

func (m *trackingSender) SendCodeBlock(chatID int64, header, content string) error {
	m.messages = append(m.messages, header+"\n"+content)
	return m.sendErr
}

func (m *trackingSender) EditMessage(chatID int64, msgID int, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	m.messages = append(m.messages, text)
	return m.sendErr
}

func (m *trackingSender) AckCallback(callbackID string) error {
	return nil
}

// trackingManager tracks Clear calls
type trackingManager struct {
	clearedChatIDs []int64
}

func (m *trackingManager) Clear(chatID int64) {
	m.clearedChatIDs = append(m.clearedChatIDs, chatID)
}

func TestApplier_Apply_Success(t *testing.T) {
	t.Run("successfully applies configuration and clears state", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}, Address: "srv1.example.com", Port: 443, UUID: "uuid-1"},
				{Name: "Server2", IPs: []string{"5.6.7.8"}, Address: "srv2.example.com", Port: 443, UUID: "uuid-2"},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{platform: platformWith("wgc1")}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true, "by": true},
			Clients: []ClientRoute{
				{IP: "192.168.1.10", Route: "xray"},
				{IP: "192.168.1.20", Route: "wgc1"},
			},
		}

		err := applier.Apply(123, state)

		if err != nil {
			t.Errorf("expected no error, got: %v", err)
		}

		// Verify state was cleared
		if len(manager.clearedChatIDs) != 1 || manager.clearedChatIDs[0] != 123 {
			t.Errorf("expected state to be cleared for chatID 123, got: %v", manager.clearedChatIDs)
		}

		// Verify config was saved
		if !configStore.saveConfigCalled {
			t.Error("expected UpdateVPNConfig to save the config")
		}

		// Verify xray clients
		if len(configStore.savedConfig.Xray.Clients) != 1 {
			t.Errorf("expected 1 xray client, got %d", len(configStore.savedConfig.Xray.Clients))
		}
		if configStore.savedConfig.Xray.Clients[0] != "192.168.1.10" {
			t.Errorf("expected xray client '192.168.1.10', got '%s'", configStore.savedConfig.Xray.Clients[0])
		}

		// Verify tunnel config
		if len(configStore.savedConfig.TunnelDirector.Tunnels) != 1 {
			t.Errorf("expected 1 tunnel, got %d", len(configStore.savedConfig.TunnelDirector.Tunnels))
		}
		tunnel, ok := configStore.savedConfig.TunnelDirector.Tunnels["wgc1"]
		if !ok {
			t.Fatal("expected tunnel 'wgc1' to exist")
		}
		if len(tunnel.Clients) != 1 || tunnel.Clients[0] != "192.168.1.20" {
			t.Errorf("expected tunnel client '192.168.1.20', got %v", tunnel.Clients)
		}

		// Verify xray config was generated
		if !xrayGen.generateCalled {
			t.Error("expected GenerateConfig to be called")
		}
		if xrayGen.generatedServer.Name != "Server1" {
			t.Errorf("expected server 'Server1', got '%s'", xrayGen.generatedServer.Name)
		}

		// Verify VPN apply was called
		if !vpnDirector.applyCalled {
			t.Error("expected Apply to be called")
		}

		// Verify Xray restart was called
		if !vpnDirector.restartXrayCalled {
			t.Error("expected RestartXray to be called")
		}

		// Verify messages were sent
		if len(sender.messages) < 5 {
			t.Errorf("expected at least 5 messages, got %d", len(sender.messages))
		}
	})
}

// The old wizard stored tunnel clients as 192.168.50.20/32 and paused them
// under that spelling. The current one stores the address as entered, and
// lib/config.sh subtracts paused_clients literally, so without repointing the
// entry the client would resume on its own.
func TestApplier_Apply_KeepsAPausedClientPausedAcrossASpellingChange(t *testing.T) {
	manager := &trackingManager{}
	sender := &trackingSender{}
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{
			{Name: "Server1", IPs: []string{"1.2.3.4"}, Address: "srv1.example.com", Port: 443, UUID: "uuid-1"},
		},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			DataDir: "/opt/vpn-director/data",
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{
					"wgc1": {Clients: []string{"192.168.50.20/32"}},
				},
			},
			PausedClients: []string{"192.168.50.20/32"},
		},
	}
	applier := NewApplier(manager, sender, configStore, &mockVPNDirector{platform: platformWith("wgc1")}, &mockXrayGenerator{})

	state := &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients:     []ClientRoute{{IP: "192.168.50.20", Route: "wgc1"}},
	}

	if err := applier.Apply(123, state); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	saved := configStore.savedConfig
	if got := saved.TunnelDirector.Tunnels["wgc1"].Clients; len(got) != 1 || got[0] != "192.168.50.20" {
		t.Fatalf("tunnel clients = %v, want the address as entered", got)
	}
	if len(saved.PausedClients) != 1 || saved.PausedClients[0] != "192.168.50.20" {
		t.Errorf("paused_clients = %v, want it to follow the client spelling", saved.PausedClients)
	}
}

func TestApplier_Apply_DefaultExclusions(t *testing.T) {
	t.Run("uses default exclusion 'ru' when none selected", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{platform: platformWith("wgc1")}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{}, // Empty
			Clients: []ClientRoute{
				{IP: "192.168.1.10", Route: "wgc1"},
			},
		}

		_ = applier.Apply(123, state)

		// Verify default exclusion
		if len(configStore.savedConfig.Xray.ExcludeSets) != 1 {
			t.Errorf("expected 1 exclusion, got %d", len(configStore.savedConfig.Xray.ExcludeSets))
		}
		if configStore.savedConfig.Xray.ExcludeSets[0] != "ru" {
			t.Errorf("expected default exclusion 'ru', got '%s'", configStore.savedConfig.Xray.ExcludeSets[0])
		}

		tunnel := configStore.savedConfig.TunnelDirector.Tunnels["wgc1"]
		if len(tunnel.Exclude) != 1 || tunnel.Exclude[0] != "ru" {
			t.Errorf("expected tunnel exclusion 'ru', got %v", tunnel.Exclude)
		}
	})
}

func TestApplier_Apply_ClearsStateOnError(t *testing.T) {
	t.Run("clears state even on config load error", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			loadErr: errors.New("load error"),
		}
		vpnDirector := &mockVPNDirector{}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:     123,
			Step:       StepConfirm,
			Exclusions: make(map[string]bool),
		}

		err := applier.Apply(123, state)

		// Should return error
		if err == nil {
			t.Error("expected error, got nil")
		}

		// State should still be cleared
		if len(manager.clearedChatIDs) != 1 || manager.clearedChatIDs[0] != 123 {
			t.Errorf("expected state to be cleared on error, got: %v", manager.clearedChatIDs)
		}
	})

	t.Run("clears state even on VPN apply error", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{
			applyErr: errors.New("apply failed"),
		}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		err := applier.Apply(123, state)

		// Should return error
		if err == nil {
			t.Error("expected error, got nil")
		}

		// State should still be cleared
		if len(manager.clearedChatIDs) != 1 || manager.clearedChatIDs[0] != 123 {
			t.Errorf("expected state to be cleared on error, got: %v", manager.clearedChatIDs)
		}
	})
}

func TestApplier_Apply_ServerIPs(t *testing.T) {
	t.Run("collects unique server IPs sorted", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"5.6.7.8"}},
				{Name: "Server2", IPs: []string{"1.2.3.4"}},
				{Name: "Server3", IPs: []string{"5.6.7.8"}}, // Duplicate
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		_ = applier.Apply(123, state)

		// Verify unique and sorted server IPs
		if len(configStore.savedConfig.Xray.Servers) != 2 {
			t.Errorf("expected 2 unique server IPs, got %d", len(configStore.savedConfig.Xray.Servers))
		}
		if configStore.savedConfig.Xray.Servers[0] != "1.2.3.4" {
			t.Errorf("expected first server IP '1.2.3.4', got '%s'", configStore.savedConfig.Xray.Servers[0])
		}
		if configStore.savedConfig.Xray.Servers[1] != "5.6.7.8" {
			t.Errorf("expected second server IP '5.6.7.8', got '%s'", configStore.savedConfig.Xray.Servers[1])
		}
	})
}

func TestApplier_Apply_MultipleClientsToSameTunnel(t *testing.T) {
	t.Run("groups multiple clients into same tunnel", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{platform: platformWith("wgc1")}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients: []ClientRoute{
				{IP: "192.168.1.10", Route: "wgc1"},
				{IP: "192.168.1.20", Route: "wgc1"},
				{IP: "192.168.1.30/24", Route: "wgc1"}, // Already has subnet
			},
		}

		_ = applier.Apply(123, state)

		tunnel := configStore.savedConfig.TunnelDirector.Tunnels["wgc1"]
		if len(tunnel.Clients) != 3 {
			t.Fatalf("expected 3 clients in tunnel, got %d", len(tunnel.Clients))
		}

		// Addresses are stored exactly as entered — no /32 is appended, so the
		// bot and the Web UI persist the same spelling.
		expected := []string{"192.168.1.10", "192.168.1.20", "192.168.1.30/24"}
		for i, exp := range expected {
			if tunnel.Clients[i] != exp {
				t.Errorf("expected client[%d]='%s', got '%s'", i, exp, tunnel.Clients[i])
			}
		}
	})
}

func TestApplier_Apply_SkipsXrayGenForInvalidServerIndex(t *testing.T) {
	t.Run("skips Xray config generation for invalid server index", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 5, // Out of bounds
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		_ = applier.Apply(123, state)

		// Xray generation should be skipped
		if xrayGen.generateCalled {
			t.Error("expected GenerateConfig NOT to be called for invalid index")
		}

		// VPN apply should still be called
		if !vpnDirector.applyCalled {
			t.Error("expected Apply to be called even with invalid server index")
		}

		// Should have warning message about invalid server
		hasWarning := false
		for _, msg := range sender.messages {
			if msg == "Warning: Invalid server selection, Xray config not updated" {
				hasWarning = true
				break
			}
		}
		if !hasWarning {
			t.Error("expected warning message about invalid server selection")
		}
	})
}

func TestApplier_Apply_XrayGenerateError(t *testing.T) {
	t.Run("continues on Xray generation error", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{}
		xrayGen := &mockXrayGenerator{
			generateErr: errors.New("template error"),
		}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		err := applier.Apply(123, state)

		// Should succeed despite xray generation error
		if err != nil {
			t.Errorf("expected no error, got: %v", err)
		}

		// Xray generation was attempted
		if !xrayGen.generateCalled {
			t.Error("expected GenerateConfig to be called")
		}

		// VPN apply should still be called
		if !vpnDirector.applyCalled {
			t.Error("expected Apply to be called despite xray error")
		}

		// Should have error message about xray generation
		hasError := false
		for _, msg := range sender.messages {
			if msg == "Xray config generation error: template error" {
				hasError = true
				break
			}
		}
		if !hasError {
			t.Error("expected error message about xray generation failure")
		}
	})
}

func TestApplier_Apply_SaveConfigError(t *testing.T) {
	t.Run("returns error on save config failure", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
			saveErr: errors.New("disk full"),
		}
		vpnDirector := &mockVPNDirector{}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		err := applier.Apply(123, state)

		// Should return error
		if err == nil {
			t.Error("expected error, got nil")
		}

		// State should still be cleared
		if len(manager.clearedChatIDs) != 1 {
			t.Error("expected state to be cleared on save error")
		}

		// VPN apply should NOT be called
		if vpnDirector.applyCalled {
			t.Error("expected Apply NOT to be called on save error")
		}

		// Should have error message
		hasError := false
		for _, msg := range sender.messages {
			if msg == "Save error: disk full" {
				hasError = true
				break
			}
		}
		if !hasError {
			t.Error("expected error message about save failure")
		}
	})
}

func TestApplier_Apply_RestartXrayError(t *testing.T) {
	t.Run("returns error on Xray restart failure", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{
			restartXrayErr: errors.New("xray not running"),
		}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		err := applier.Apply(123, state)

		// Should return error
		if err == nil {
			t.Error("expected error, got nil")
		}

		// VPN apply was called
		if !vpnDirector.applyCalled {
			t.Error("expected Apply to be called before restart error")
		}

		// RestartXray was called
		if !vpnDirector.restartXrayCalled {
			t.Error("expected RestartXray to be called")
		}

		// State should still be cleared
		if len(manager.clearedChatIDs) != 1 {
			t.Error("expected state to be cleared on restart error")
		}
	})
}

func TestApplier_Apply_ExclusionsSorted(t *testing.T) {
	t.Run("exclusions are sorted for deterministic config", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{platform: platformWith("wgc1")}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ua": true, "by": true, "ru": true},
			Clients: []ClientRoute{
				{IP: "192.168.1.10", Route: "wgc1"},
			},
		}

		_ = applier.Apply(123, state)

		// Verify exclusions are sorted
		expected := []string{"by", "ru", "ua"}
		if len(configStore.savedConfig.Xray.ExcludeSets) != 3 {
			t.Fatalf("expected 3 exclusions, got %d", len(configStore.savedConfig.Xray.ExcludeSets))
		}
		for i, exp := range expected {
			if configStore.savedConfig.Xray.ExcludeSets[i] != exp {
				t.Errorf("expected exclusion[%d]='%s', got '%s'", i, exp, configStore.savedConfig.Xray.ExcludeSets[i])
			}
		}
	})
}

func TestApplier_Apply_FiltersEmptyServerIPs(t *testing.T) {
	t.Run("filters out empty server IPs", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
				{Name: "Server2", IPs: nil}, // No IPs
				{Name: "Server3", IPs: []string{"5.6.7.8"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients:     []ClientRoute{},
		}

		_ = applier.Apply(123, state)

		// Should have only 2 server IPs (empty filtered out)
		if len(configStore.savedConfig.Xray.Servers) != 2 {
			t.Errorf("expected 2 server IPs, got %d: %v", len(configStore.savedConfig.Xray.Servers), configStore.savedConfig.Xray.Servers)
		}
	})
}

func TestApplier_Apply_SkipsInvalidRoutes(t *testing.T) {
	t.Run("skips clients with invalid routes", func(t *testing.T) {
		manager := &trackingManager{}
		sender := &trackingSender{}
		configStore := &trackingConfigStore{
			servers: []vpnconfig.Server{
				{Name: "Server1", IPs: []string{"1.2.3.4"}},
			},
			vpnConfig: &vpnconfig.VPNDirectorConfig{
				DataDir: "/opt/vpn-director/data",
				Xray:    vpnconfig.XrayConfig{},
				TunnelDirector: vpnconfig.TunnelDirectorConfig{
					Tunnels: make(map[string]vpnconfig.TunnelConfig),
				},
			},
		}
		vpnDirector := &mockVPNDirector{platform: platformWith("wgc1")}
		xrayGen := &mockXrayGenerator{}

		applier := NewApplier(manager, sender, configStore, vpnDirector, xrayGen)

		state := &State{
			ChatID:      123,
			Step:        StepConfirm,
			ServerIndex: 0,
			Exclusions:  map[string]bool{"ru": true},
			Clients: []ClientRoute{
				{IP: "192.168.1.10", Route: "xray"},
				{IP: "192.168.1.20", Route: "not_a_tunnel"}, // neither the platform nor the config
				{IP: "192.168.1.30", Route: "wgc1"},
			},
		}

		_ = applier.Apply(123, state)

		// Should have 1 xray client
		if len(configStore.savedConfig.Xray.Clients) != 1 {
			t.Errorf("expected 1 xray client, got %d", len(configStore.savedConfig.Xray.Clients))
		}

		// Should have 1 tunnel (wgc1 only, not_a_tunnel skipped)
		if len(configStore.savedConfig.TunnelDirector.Tunnels) != 1 {
			t.Errorf("expected 1 tunnel, got %d", len(configStore.savedConfig.TunnelDirector.Tunnels))
		}
		if _, ok := configStore.savedConfig.TunnelDirector.Tunnels["wgc1"]; !ok {
			t.Error("expected tunnel 'wgc1' to exist")
		}
		if _, ok := configStore.savedConfig.TunnelDirector.Tunnels["not_a_tunnel"]; ok {
			t.Error("expected tunnel 'not_a_tunnel' NOT to exist")
		}
	})
}

func TestApplier_Apply_PreservesExistingTunnelGateway(t *testing.T) {
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{
			{Name: "Server1", IPs: []string{"1.2.3.4"}},
		},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			DataDir: "/opt/vpn-director/data",
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{
					"wgc1": {Clients: []string{"192.168.1.1"}, Exclude: []string{"ru"}, Gateway: "10.73.149.1"},
				},
			},
		},
	}
	applier := NewApplier(&trackingManager{}, &trackingSender{}, configStore, &mockVPNDirector{platform: platformWith("wgc1")}, &mockXrayGenerator{})

	if err := applier.Apply(123, &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients:     []ClientRoute{{IP: "192.168.1.10", Route: "wgc1"}},
	}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	got := configStore.savedConfig.TunnelDirector.Tunnels["wgc1"]
	if got.Gateway != "10.73.149.1" {
		t.Errorf("Gateway = %q, want 10.73.149.1 (configure must not drop it)", got.Gateway)
	}
	if len(got.Clients) != 1 || got.Clients[0] != "192.168.1.10" {
		t.Errorf("Clients = %v, want [192.168.1.10]", got.Clients)
	}
}

// A tunnel's exclude holds addresses and CIDRs beside the countries - a guest
// network, the modem, a server the tunnel must not carry inside itself - and
// the wizard asks for countries only. A save that rebuilt each tunnel from the
// countries dropped the rest, and the kill switch then refused what the user
// had sent direct. Each existing tunnel keeps one entry here: on a slice the
// tunnels shared, each one's append would overwrite the one before.
func TestApplier_Apply_KeepsTheAddressExclusionsOfAnExistingTunnel(t *testing.T) {
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{
			{Name: "Server1", IPs: []string{"1.2.3.4"}},
		},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			DataDir: "/opt/vpn-director/data",
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: map[string]vpnconfig.TunnelConfig{
					"wgc1":   {Clients: []string{"192.168.1.1"}, Exclude: []string{"de", "203.0.113.7", "203.0.113.7"}},
					"wgc2":   {Clients: []string{"192.168.1.2"}, Exclude: []string{"ru", "192.168.101.0/24"}},
					"ovpnc1": {Clients: []string{"192.168.1.3"}, Exclude: []string{"2001:db8::/32"}},
				},
			},
		},
	}
	applier := NewApplier(&trackingManager{}, &trackingSender{}, configStore,
		&mockVPNDirector{platform: platformWith("wgc1", "wgc2", "ovpnc1", "ovpnc2")}, &mockXrayGenerator{})

	if err := applier.Apply(123, &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true, "ua": true, "by": true},
		Clients: []ClientRoute{
			{IP: "192.168.1.10", Route: "wgc1"},
			{IP: "192.168.1.20", Route: "wgc2"},
			{IP: "192.168.1.30", Route: "ovpnc1"},
			{IP: "192.168.1.40", Route: "ovpnc2"},
		},
	}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	// The countries are the wizard's; an address follows them, once.
	want := map[string][]string{
		"wgc1":   {"by", "ru", "ua", "203.0.113.7"},
		"wgc2":   {"by", "ru", "ua", "192.168.101.0/24"},
		"ovpnc1": {"by", "ru", "ua", "2001:db8::/32"},
		"ovpnc2": {"by", "ru", "ua"},
	}
	tunnels := configStore.savedConfig.TunnelDirector.Tunnels
	for id, exclude := range want {
		if got := tunnels[id].Exclude; !slices.Equal(got, exclude) {
			t.Errorf("%s Exclude = %v, want %v", id, got, exclude)
		}
	}
	if got := configStore.savedConfig.Xray.ExcludeSets; !slices.Equal(got, []string{"by", "ru", "ua"}) {
		t.Errorf("Xray.ExcludeSets = %v, want [by ru ua]", got)
	}
}

// The wizard is the third path that writes config.json, and it owes the same
// record as the Web UI and /xray: without it a wizard run leaves the Status
// tab naming whichever server some other path chose last.
func TestApplier_Apply_RecordsTheSelectedServer(t *testing.T) {
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{
			{Name: "Server1", IPs: []string{"1.2.3.4"}, Address: "srv1.example.com", Port: 443, UUID: "uuid-1"},
			{Name: "Server2", IPs: []string{"5.6.7.8"}, Address: "srv2.example.com", Port: 8443, UUID: "uuid-2"},
		},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{Tunnels: make(map[string]vpnconfig.TunnelConfig)},
		},
	}
	applier := NewApplier(&trackingManager{}, &trackingSender{}, configStore, &mockVPNDirector{}, &mockXrayGenerator{})

	err := applier.Apply(123, &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 1,
		Exclusions:  map[string]bool{"ru": true},
		Clients:     []ClientRoute{{IP: "192.168.1.10", Route: "xray"}},
	})

	if err != nil {
		t.Fatalf("Apply error: %v", err)
	}
	active := configStore.vpnConfig.Xray.ActiveServer
	if active == nil {
		t.Fatal("the wizard applied a server without recording which one")
	}
	if active.Name != "Server2" || active.Address != "srv2.example.com" || active.Port != 8443 {
		t.Errorf("recorded %+v, want the server at index 1", *active)
	}
}

// Apply deliberately carries on after a generation failure - vpn-director.json
// is already saved - but the record must not follow it: config.json still
// describes the previous server.
func TestApplier_Apply_RecordsNothingWhenXrayGenerationFails(t *testing.T) {
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{
			{Name: "Server1", IPs: []string{"1.2.3.4"}, Address: "srv1.example.com", Port: 443, UUID: "uuid-1"},
		},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			TunnelDirector: vpnconfig.TunnelDirectorConfig{Tunnels: make(map[string]vpnconfig.TunnelConfig)},
		},
	}
	xrayGen := &mockXrayGenerator{generateErr: errors.New("reality requires a public key")}
	applier := NewApplier(&trackingManager{}, &trackingSender{}, configStore, &mockVPNDirector{}, xrayGen)

	_ = applier.Apply(123, &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients:     []ClientRoute{{IP: "192.168.1.10", Route: "xray"}},
	})

	if active := configStore.vpnConfig.Xray.ActiveServer; active != nil {
		t.Errorf("recorded %+v after the config failed to generate", *active)
	}
}

// A route that is neither xray nor already in the config can only be checked
// against the platform. A transient Platform() failure between picking the
// tunnel and applying - the NDM-rebuild window on Keenetic - used to drop the
// confirmed client from the save without a word and still report success.
// On Keenetic `vpn-director.sh platform` answers "tunnels": [] with exit 0
// while RCI does not reply (spec 13), so an RCI outage reaches the wizard as a
// successful, empty answer - the same document a router with no tunnels
// produces. A route outside xray and the config cannot be validated either
// way, and it must be refused like a Platform() error, not dropped from the
// save behind a "Done!".
func TestApplier_Apply_RefusesToSaveWhenThePlatformListsNoTunnels(t *testing.T) {
	manager := &trackingManager{}
	sender := &trackingSender{}
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{{Name: "Server1", IPs: []string{"1.2.3.4"}}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			DataDir: "/opt/vpn-director/data",
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: make(map[string]vpnconfig.TunnelConfig),
			},
		},
	}
	applier := NewApplier(manager, sender, configStore,
		&mockVPNDirector{platform: vpnconfig.PlatformInfo{}}, &mockXrayGenerator{})

	state := &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients: []ClientRoute{
			{IP: "192.168.1.30", Route: "OpenVPN0"}, // picked while the platform listed it
		},
	}

	err := applier.Apply(123, state)

	if err == nil {
		t.Fatal("Apply() error = nil, want a refusal to save a route an empty platform answer cannot validate")
	}
	if configStore.saveConfigCalled {
		t.Error("Apply() saved the configuration, want the client kept out of a silent drop")
	}
	if !strings.Contains(strings.Join(sender.messages, "\n"), "platform info unavailable") {
		t.Errorf("user was told %q, want the platform-unavailable message", sender.messages)
	}
}

// interfacesOnlyApply is a wizard save on a KeeneticOS whose RCI does not
// reply: the platform document lists awg1 of tunnel_director.interfaces, which
// it lists whatever the firmware says, and no firmware tunnel.
func interfacesOnlyApply(route string) (*trackingConfigStore, *trackingSender, error) {
	sender := &trackingSender{}
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{{Name: "Server1", IPs: []string{"1.2.3.4"}}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			DataDir: "/opt/vpn-director/data",
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: make(map[string]vpnconfig.TunnelConfig),
			},
		},
	}
	info := vpnconfig.PlatformInfo{Platform: "keenetic", Tunnels: []vpnconfig.PlatformTunnel{
		{ID: "awg1", Iface: "awg1", Type: "interface", Connected: true},
	}}
	applier := NewApplier(&trackingManager{}, sender, configStore,
		&mockVPNDirector{platform: info}, &mockXrayGenerator{})
	err := applier.Apply(123, &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients:     []ClientRoute{{IP: "192.168.1.30", Route: route}},
	})
	return configStore, sender, err
}

// An interface entry alone is no answer either: the document of an RCI outage
// lists the interfaces as it lists them while RCI answers, so a firmware tunnel
// outside the config cannot be validated by it - and must not be dropped from
// the save behind a "Done!".
func TestApplier_Apply_RefusesToSaveWhenThePlatformListsOnlyInterfaces(t *testing.T) {
	configStore, sender, err := interfacesOnlyApply("Wireguard0") // picked while RCI answered

	if err == nil {
		t.Fatal("Apply() error = nil, want a refusal to save a route a document of interfaces alone cannot validate")
	}
	if configStore.saveConfigCalled {
		t.Error("Apply() saved the configuration, want the client kept out of a silent drop")
	}
	if !slices.Contains(sender.messages, "platform info unavailable, try again") {
		t.Errorf("user was told %q, want the platform-unavailable message", sender.messages)
	}
}

// The same document does answer for awg1: a listed interface is a route.
func TestApplier_Apply_SavesARouteToAListedInterfaceWhenThePlatformListsOnlyInterfaces(t *testing.T) {
	configStore, _, err := interfacesOnlyApply("awg1")

	if err != nil {
		t.Fatalf("Apply() error = %v, want the client saved on awg1", err)
	}
	if !configStore.saveConfigCalled {
		t.Fatal("Apply() saved nothing, want the client on awg1")
	}
	if got := configStore.savedConfig.TunnelDirector.Tunnels["awg1"].Clients; !slices.Equal(got, []string{"192.168.1.30"}) {
		t.Errorf("awg1 clients = %v, want [192.168.1.30]", got)
	}
}

func TestApplier_Apply_RefusesToSaveWhenThePlatformCannotValidateARoute(t *testing.T) {
	manager := &trackingManager{}
	sender := &trackingSender{}
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{{Name: "Server1", IPs: []string{"1.2.3.4"}}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			DataDir: "/opt/vpn-director/data",
			TunnelDirector: vpnconfig.TunnelDirectorConfig{
				Tunnels: make(map[string]vpnconfig.TunnelConfig),
			},
		},
	}
	applier := NewApplier(manager, sender, configStore,
		&mockVPNDirector{platformErr: errors.New("RCI down")}, &mockXrayGenerator{})

	state := &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients: []ClientRoute{
			{IP: "192.168.1.30", Route: "OpenVPN0"}, // picked while the platform answered
		},
	}

	err := applier.Apply(123, state)

	if err == nil {
		t.Fatal("Apply() error = nil, want a refusal to save a config the platform cannot validate")
	}
	if configStore.saveConfigCalled {
		t.Error("Apply() saved the configuration, want the client kept out of a silent drop")
	}
	if !strings.Contains(strings.Join(sender.messages, "\n"), "platform info unavailable") {
		t.Errorf("user was told %q, want the platform-unavailable message", sender.messages)
	}
}

// The wizard's save is the user's whole assignment. An address it puts on a
// tunnel during a failover is where the user wants it - the restore used to take
// it off that tunnel and back to Xray - and one it drops is gone. Only what it
// keeps on Xray stays with the failover.
func TestApplier_Apply_DetachesFromTheFailoverWhatItDoesNotKeepOnXray(t *testing.T) {
	configStore := &trackingConfigStore{
		servers: []vpnconfig.Server{{Name: "Server1", IPs: []string{"1.2.3.4"}, Address: "srv1.example.com", Port: 443}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{
			Xray: vpnconfig.XrayConfig{
				Failover: &vpnconfig.XrayFailover{
					Tunnel:    "wgc1",
					Clients:   []string{"192.168.1.8", "192.168.1.9", "192.168.1.7"},
					Added:     []string{"192.168.1.8", "192.168.1.9", "192.168.1.7"},
					Committed: true,
				},
			},
			TunnelDirector: vpnconfig.TunnelDirectorConfig{Tunnels: map[string]vpnconfig.TunnelConfig{
				"wgc1": {Clients: []string{"192.168.1.8", "192.168.1.9", "192.168.1.7"}},
			}},
		},
	}
	applier := NewApplier(&trackingManager{}, &trackingSender{}, configStore, &mockVPNDirector{platform: platformWith("wgc1")}, &mockXrayGenerator{})
	state := &State{
		ChatID:      123,
		Step:        StepConfirm,
		ServerIndex: 0,
		Exclusions:  map[string]bool{"ru": true},
		Clients: []ClientRoute{
			{IP: "192.168.1.8", Route: "wgc1"},
			{IP: "192.168.1.9", Route: "xray"},
		},
	}
	if err := applier.Apply(123, state); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fo := configStore.savedConfig.Xray.Failover
	if fo == nil || strings.Join(fo.Clients, ",") != "192.168.1.9" || strings.Join(fo.Added, ",") != "192.168.1.9" {
		t.Fatalf("failover %+v, want only the address kept on Xray", fo)
	}
}

// pickedServer runs the server step on store and picks the server at idx of
// subscription 0a1b2c3d, as a user does in step 1.
func pickedServer(t *testing.T, store service.ConfigStore, idx int) *State {
	t.Helper()
	state := &State{ChatID: 123, Step: StepSelectServer, Exclusions: map[string]bool{}}
	NewServerStep(&StepDeps{Sender: &mockSender{}, Config: store}, nil).HandleCallback(&tgbotapi.CallbackQuery{
		Data:    fmt.Sprintf("server:0a1b2c3d:%d", idx),
		Message: &tgbotapi.Message{Chat: &tgbotapi.Chat{ID: 123}},
	}, state)
	return state
}

func wizardServers(names ...string) []vpnconfig.Server {
	var out []vpnconfig.Server
	for i, n := range names {
		out = append(out, vpnconfig.Server{
			Name: n, Address: strings.ToLower(n) + ".example", Port: 443,
			IPs: []string{fmt.Sprintf("203.0.113.%d", 10+i)},
		})
	}
	return out
}

// Steps 2 to 4 take the user minutes, and meanwhile a refresh - the subscription
// watch, another importer - can put other servers in front of the one picked in
// step 1. Its old index then names a server the user never chose.
func TestApplier_Apply_GeneratesThePickedServerAfterTheListMoved(t *testing.T) {
	store := &trackingConfigStore{
		subs: []vpnconfig.Subscription{{ID: "0a1b2c3d", Name: "Main", Servers: wizardServers("Oslo", "Paris")}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{},
		}},
	}
	state := pickedServer(t, store, 1)
	store.subs = []vpnconfig.Subscription{{ID: "0a1b2c3d", Name: "Main", Servers: wizardServers("Berlin", "Oslo", "Paris")}}
	xrayGen := &mockXrayGenerator{}

	_ = NewApplier(&trackingManager{}, &trackingSender{}, store, &mockVPNDirector{}, xrayGen).Apply(123, state)

	if !xrayGen.generateCalled || xrayGen.generatedServer.Name != "Paris" {
		t.Fatalf("generated %q (called %v), want Paris, the server picked in step 1", xrayGen.generatedServer.Name, xrayGen.generateCalled)
	}
}

// publishingStore publishes a list while the apply waits for the config lock:
// a refresh, or a wave of the subscription watch, got it first.
type publishingStore struct {
	*trackingConfigStore
	publish func(*trackingConfigStore)
}

func (p *publishingStore) UpdateVPNConfig(fn func(*vpnconfig.VPNDirectorConfig) error) error {
	if publish := p.publish; publish != nil {
		p.publish = nil
		publish(p.trackingConfigStore)
	}
	return p.trackingConfigStore.UpdateVPNConfig(fn)
}

// The apply reads the lists, asks the platform, and only then waits for the
// config lock. xray.servers is the union as it stands under the lock: the
// addresses of a list published meanwhile stay in TPROXY_BYPASS.
func TestApplier_Apply_KeepsAListPublishedWhileItWaitedForTheLock(t *testing.T) {
	store := &trackingConfigStore{
		subs: []vpnconfig.Subscription{{ID: "0a1b2c3d", Name: "Main", Servers: wizardServers("Oslo")}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{},
		}},
	}
	state := pickedServer(t, store, 0)
	published := &publishingStore{trackingConfigStore: store, publish: func(s *trackingConfigStore) {
		s.subs = append(s.subs, vpnconfig.Subscription{ID: "1b2c3d4e", Name: "Beta", Servers: []vpnconfig.Server{
			{Name: "Riga", Address: "riga.example", Port: 443, IPs: []string{"198.51.100.20"}},
		}})
	}}

	if err := NewApplier(&trackingManager{}, &trackingSender{}, published, &mockVPNDirector{}, &mockXrayGenerator{}).Apply(123, state); err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(store.savedConfig.Xray.Servers, ","); got != "198.51.100.20,203.0.113.10" {
		t.Fatalf("xray.servers %s, want 198.51.100.20,203.0.113.10", got)
	}
}

// A refresh that dropped the picked server leaves nothing to generate: the
// server at its old index is one the user never chose.
func TestApplier_Apply_SkipsAPickedServerTheListNoLongerHas(t *testing.T) {
	store := &trackingConfigStore{
		subs: []vpnconfig.Subscription{{ID: "0a1b2c3d", Name: "Main", Servers: wizardServers("Oslo", "Paris")}},
		vpnConfig: &vpnconfig.VPNDirectorConfig{TunnelDirector: vpnconfig.TunnelDirectorConfig{
			Tunnels: map[string]vpnconfig.TunnelConfig{},
		}},
	}
	state := pickedServer(t, store, 1)
	store.subs = []vpnconfig.Subscription{{ID: "0a1b2c3d", Name: "Main", Servers: wizardServers("Oslo", "Berlin")}}
	xrayGen := &mockXrayGenerator{}
	sender := &trackingSender{}
	vpn := &mockVPNDirector{}

	_ = NewApplier(&trackingManager{}, sender, store, vpn, xrayGen).Apply(123, state)

	if xrayGen.generateCalled {
		t.Fatalf("generated %q; Paris is gone from the list", xrayGen.generatedServer.Name)
	}
	if !vpn.applyCalled {
		t.Error("the rest of the configuration must still be applied")
	}
	warned := false
	for _, msg := range sender.messages {
		if strings.Contains(msg, "no longer in the server list") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("messages %v; the user must learn the server was not switched", sender.messages)
	}
}
