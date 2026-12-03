package notifications

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/watchdapi"
)

var _ interface {
	ObserveVPNOnlyDrift(string, string, []string) error
	ObserveVPNOnlyDriftPartial(string, string, []string) error
} = (*Store)(nil)

func observeVPNOnlyDrift(t *testing.T, s *Store, serviceID, serviceName string, uncovered []string) {
	t.Helper()
	if err := s.ObserveVPNOnlyDrift(serviceID, serviceName, uncovered); err != nil {
		t.Fatalf("ObserveVPNOnlyDrift: %v", err)
	}
}

func observeVPNOnlyDriftPartial(t *testing.T, s *Store, serviceID, serviceName string, uncovered []string) {
	t.Helper()
	if err := s.ObserveVPNOnlyDriftPartial(serviceID, serviceName, uncovered); err != nil {
		t.Fatalf("ObserveVPNOnlyDriftPartial: %v", err)
	}
}

func assertVPNOnlyMessages(t *testing.T, s *Store, want ...string) {
	t.Helper()
	messages := notificationsForChat(pendingNotifications(t, s), 100)
	if len(messages) != len(want) {
		t.Fatalf("vpn-only messages = %+v, want texts %q", messages, want)
	}
	for i, message := range messages {
		if message.Text != want[i] {
			t.Errorf("vpn-only message %d = %q, want %q", i, message.Text, want[i])
		}
	}
}

func newVPNOnlyDriftStore(t *testing.T) (*Store, string, func() time.Time) {
	t.Helper()
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})
	return s, path, now
}

func TestVPNOnlyDrift_FirstEmptyPublishesNothing(t *testing.T) {
	s, path, _ := newVPNOnlyDriftStore(t)
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", nil)
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{})
	assertVPNOnlyMessages(t, s)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "vpn_only_drift") {
		t.Fatalf("empty drift wrote vpn_only_drift to disk: %s", data)
	}
}

func TestVPNOnlyDrift_TransitionsDeduplicateAndClearAcrossReload(t *testing.T) {
	s, path, now := newVPNOnlyDriftStore(t)

	msg1 := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24. Update VPN Director when a new release adds them."
	msg2 := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24, 203.0.113.0/24. Update VPN Director when a new release adds them."
	cleared := "VPN-only (Anthropic): prefix list is up to date again."

	// First drift publishes exact message and persists to disk.
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24"})
	assertVPNOnlyMessages(t, s, msg1)

	// Observing the same uncovered set again publishes nothing.
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24"})
	assertVPNOnlyMessages(t, s, msg1)

	// Reloading the store from disk and observing the same set publishes nothing.
	s = newNotificationStore(t, path, now)
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24"})
	assertVPNOnlyMessages(t, s, msg1)

	// Changed uncovered set (unsorted input with duplicate) publishes sorted new event.
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"203.0.113.0/24", "198.51.100.0/24", "203.0.113.0/24"})
	assertVPNOnlyMessages(t, s, msg1, msg2)

	// Reload and observe same set in different order -> no duplicate event.
	s = newNotificationStore(t, path, now)
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24", "203.0.113.0/24"})
	assertVPNOnlyMessages(t, s, msg1, msg2)

	// Empty after drift publishes cleared message and deletes map entry.
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", nil)
	assertVPNOnlyMessages(t, s, msg1, msg2, cleared)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "vpn_only_drift") {
		t.Fatalf("cleared drift kept vpn_only_drift in file: %s", data)
	}

	// Reload and observe empty again -> publishes nothing.
	s = newNotificationStore(t, path, now)
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", nil)
	assertVPNOnlyMessages(t, s, msg1, msg2, cleared)
}

func TestVPNOnlyDrift_BackwardCompatibilityWithoutField(t *testing.T) {
	s, path, now := newVPNOnlyDriftStore(t)
	if err := s.ObserveSubscriptions(nil, watchdapi.Snapshot{State: watchdapi.StateOK}); err != nil {
		t.Fatalf("ObserveSubscriptions: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "vpn_only_drift") {
		t.Fatalf("pre-existing store unexpectedly contains vpn_only_drift: %s", data)
	}

	reloaded, err := NewStore(path, now)
	if err != nil {
		t.Fatalf("NewStore on legacy file without vpn_only_drift failed: %v", err)
	}
	observeVPNOnlyDrift(t, reloaded, "anthropic", "Anthropic", nil)
	assertVPNOnlyMessages(t, reloaded)

	want := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24. Update VPN Director when a new release adds them."
	observeVPNOnlyDrift(t, reloaded, "anthropic", "Anthropic", []string{"198.51.100.0/24"})
	assertVPNOnlyMessages(t, reloaded, want)
}

func TestVPNOnlyDrift_SubscriptionHealthLeavesStateAlone(t *testing.T) {
	s, _, _ := newVPNOnlyDriftStore(t)
	want := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24. Update VPN Director when a new release adds them."

	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24"})
	if err := s.ObserveSubscriptions(nil, watchdapi.Snapshot{State: watchdapi.StateOK}); err != nil {
		t.Fatalf("ObserveSubscriptions: %v", err)
	}
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24"})
	assertVPNOnlyMessages(t, s, want)
}

func TestVPNOnlyDrift_UnopenedStoreRefuses(t *testing.T) {
	s, _ := OpenStore(func() (string, error) { return "", errors.New("no data path") }, notificationTestTime)
	if err := s.ObserveVPNOnlyDrift("anthropic", "Anthropic", []string{"198.51.100.0/24"}); err == nil {
		t.Fatal("unopened store accepted VPN-only drift observation")
	}
}

func TestVPNOnlyDrift_CorruptEntriesFailRestoreCleanly(t *testing.T) {
	cases := []struct {
		name  string
		drift map[string]string
	}{
		{name: "empty key", drift: map[string]string{"": "198.51.100.0/24"}},
		{name: "empty value", drift: map[string]string{"anthropic": ""}},
		{name: "control char in key", drift: map[string]string{"anthropic\n": "198.51.100.0/24"}},
		{name: "null byte in value", drift: map[string]string{"anthropic": "198.51.100.0/24\x00"}},
		{name: "DEL in value", drift: map[string]string{"anthropic": "198.51.100.0/24\x7f"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, path, now := newVPNOnlyDriftStore(t)
			observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24"})

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			doc["vpn_only_drift"] = tc.drift
			mutated, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, mutated, 0600); err != nil {
				t.Fatal(err)
			}

			reloaded, err := NewStore(path, now)
			if !errors.Is(err, errCorrupt) {
				t.Fatalf("NewStore() error = %v, want errCorrupt", err)
			}
			if len(reloaded.vpnOnlyDrift) != 0 {
				t.Fatalf("corrupt restore retained vpnOnlyDrift = %v, want empty", reloaded.vpnOnlyDrift)
			}
		})
	}
}

func TestVPNOnlyDrift_PartialMergesWithoutShrinkingOrFlapping(t *testing.T) {
	s, path, now := newVPNOnlyDriftStore(t)

	msgAB := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 198.51.100.0/24, 203.0.113.0/24. Update VPN Director when a new release adds them."
	msgABC := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24. Update VPN Director when a new release adds them."

	// Full run discovers A (ARIN) and B (RIPEstat).
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24", "203.0.113.0/24"})
	assertVPNOnlyMessages(t, s, msgAB)

	// Partial outage (only RIPEstat returns B): merges with prior A -> still "A, B", no shrink, no alert.
	observeVPNOnlyDriftPartial(t, s, "anthropic", "Anthropic", []string{"203.0.113.0/24"})
	assertVPNOnlyMessages(t, s, msgAB)

	// Full recovery reporting A and B again -> still deduplicated, no flapping alert.
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24", "203.0.113.0/24"})
	assertVPNOnlyMessages(t, s, msgAB)

	// Partial outage with empty uncovered -> preserves prior drift, no clear.
	observeVPNOnlyDriftPartial(t, s, "anthropic", "Anthropic", nil)
	assertVPNOnlyMessages(t, s, msgAB)

	// Partial outage that finds genuinely new CIDR C -> merges to "C, A, B" (sorted) and alerts immediately.
	observeVPNOnlyDriftPartial(t, s, "anthropic", "Anthropic", []string{"192.0.2.0/24"})
	assertVPNOnlyMessages(t, s, msgAB, msgABC)

	// Reload from disk and observe full set (A, B, C) -> deduplicated, no repeat alert.
	s = newNotificationStore(t, path, now)
	observeVPNOnlyDrift(t, s, "anthropic", "Anthropic", []string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"})
	assertVPNOnlyMessages(t, s, msgAB, msgABC)

	// Partial run with no prior drift still alerts immediately on first uncovered prefix.
	s2, _, _ := newVPNOnlyDriftStore(t)
	wantC := "VPN-only (Anthropic): new IPv4 prefixes detected outside the built-in list: 192.0.2.0/24. Update VPN Director when a new release adds them."
	observeVPNOnlyDriftPartial(t, s2, "anthropic", "Anthropic", []string{"192.0.2.0/24"})
	assertVPNOnlyMessages(t, s2, wantC)
}
