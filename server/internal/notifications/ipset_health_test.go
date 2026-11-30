package notifications

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/ipsethealth"
	"github.com/zinin/vpn-director/server/internal/watchdapi"
)

var _ interface {
	ObserveIPSetHealth(ipsethealth.Report) error
} = (*Store)(nil)

func readPersistedIPSetHealth(t *testing.T, path string) (*bool, bool) {
	t.Helper()
	doc := notificationDocument(t, path)
	raw, ok := doc["ipset_health"]
	if !ok {
		return nil, false
	}
	var rec struct {
		Healthy *bool `json:"healthy"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Healthy == nil {
		t.Fatalf("invalid ipset_health record %s: %v", string(raw), err)
	}
	return rec.Healthy, true
}

func TestIPSetHealth_TransitionsAndAntiSpam(t *testing.T) {
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})

	// nil -> healthy (initialized): persists healthy=true, emits 0 events.
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     true,
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(healthy): %v", err)
	}
	if h, ok := readPersistedIPSetHealth(t, path); !ok || !*h {
		t.Fatalf("persisted ipset_health = (%v, %v), want (true, true)", h, ok)
	}
	if msgs := notificationsForChat(pendingNotifications(t, s), 100); len(msgs) != 0 {
		t.Fatalf("expected 0 messages on nil->healthy, got %+v", msgs)
	}

	// healthy -> unhealthy: persists healthy=false, emits 1 event.
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     false,
		Reasons:     []string{"ru: no accepted download for 8d (>7d)"},
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(unhealthy 8d): %v", err)
	}
	if h, ok := readPersistedIPSetHealth(t, path); !ok || *h {
		t.Fatalf("persisted ipset_health = (%v, %v), want (false, true)", h, ok)
	}
	assertSubscriptionHealthMessages(t, s, []string{
		"Country IP lists need attention: ru: no accepted download for 8d (>7d)",
	})

	// unhealthy -> unhealthy (day counter increments 8d -> 9d): 0 additional events (no spam).
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     false,
		Reasons:     []string{"ru: no accepted download for 9d (>7d)"},
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(unhealthy 9d): %v", err)
	}
	assertSubscriptionHealthMessages(t, s, []string{
		"Country IP lists need attention: ru: no accepted download for 8d (>7d)",
	})

	// unhealthy -> healthy: persists healthy=true, emits 1 recovery event.
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     true,
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(recovery): %v", err)
	}
	if h, ok := readPersistedIPSetHealth(t, path); !ok || !*h {
		t.Fatalf("persisted ipset_health = (%v, %v), want (true, true)", h, ok)
	}
	assertSubscriptionHealthMessages(t, s, []string{
		"Country IP lists need attention: ru: no accepted download for 8d (>7d)",
		"Country IP lists are healthy again",
	})
}

func TestIPSetHealth_UninitializedFreshInstallIsSilentUntilInitializedOrEstablished(t *testing.T) {
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})

	// Brand-new install: nil + Initialized=false + Healthy=false -> no-op, stays nil, 0 events.
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: false,
		Healthy:     false,
		Reasons:     []string{"ru: cache dump missing"},
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(uninitialized): %v", err)
	}
	if _, ok := readPersistedIPSetHealth(t, path); ok {
		t.Fatal("expected ipset_health to remain absent on uninitialized fresh install")
	}
	if msgs := notificationsForChat(pendingNotifications(t, s), 100); len(msgs) != 0 {
		t.Fatalf("expected 0 messages on fresh install, got %+v", msgs)
	}

	// First apply finishes -> Initialized=true + Healthy=true -> records healthy=true, 0 events.
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     true,
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(first apply): %v", err)
	}
	if h, ok := readPersistedIPSetHealth(t, path); !ok || !*h {
		t.Fatalf("persisted ipset_health = (%v, %v), want (true, true)", h, ok)
	}
	if msgs := notificationsForChat(pendingNotifications(t, s), 100); len(msgs) != 0 {
		t.Fatalf("expected 0 messages after first apply, got %+v", msgs)
	}

	// Directory later wiped (Initialized=false + Healthy=false while established as healthy=true) -> alerts!
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: false,
		Healthy:     false,
		Reasons:     []string{"ru: cache dump missing"},
	}); err != nil {
		t.Fatalf("ObserveIPSetHealth(wiped): %v", err)
	}
	if h, ok := readPersistedIPSetHealth(t, path); !ok || *h {
		t.Fatalf("persisted ipset_health = (%v, %v), want (false, true)", h, ok)
	}
	assertSubscriptionHealthMessages(t, s, []string{
		"Country IP lists need attention: ru: cache dump missing",
	})
}

func TestIPSetHealth_InitializedUnhealthyOnFirstObservationAlertsOnce(t *testing.T) {
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})

	report := ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     false,
		Reasons:     []string{"ru: cache dump unreadable or corrupt"},
	}
	if err := s.ObserveIPSetHealth(report); err != nil {
		t.Fatalf("ObserveIPSetHealth: %v", err)
	}
	assertSubscriptionHealthMessages(t, s, []string{
		"Country IP lists need attention: ru: cache dump unreadable or corrupt",
	})

	// Reopen from disk and observe same unhealthy state -> must NOT emit duplicate alert.
	reopened := newNotificationStore(t, path, now)
	if err := reopened.ObserveIPSetHealth(report); err != nil {
		t.Fatalf("reopened ObserveIPSetHealth: %v", err)
	}
	assertSubscriptionHealthMessages(t, reopened, []string{
		"Country IP lists need attention: ru: cache dump unreadable or corrupt",
	})
}

func TestIPSetHealth_EmptyCountriesResetsWithoutAlert(t *testing.T) {
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})

	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     false,
		Reasons:     []string{"ru: cache dump missing"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   nil,
		Initialized: true,
		Healthy:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := readPersistedIPSetHealth(t, path); ok {
		t.Fatal("expected ipset_health to be omitted after empty countries reset")
	}
	// Still only the original unhealthy alert, no recovery alert.
	assertSubscriptionHealthMessages(t, s, []string{
		"Country IP lists need attention: ru: cache dump missing",
	})
}

func TestIPSetHealth_LegacyFileCompatibilityAndSubscriptionIsolation(t *testing.T) {
	at := notificationTestTime()
	now := func() time.Time { return at }
	dir := t.TempDir()
	path := filepath.Join(dir, "watchd-notifications.json")

	// Write a v0.23.2-era v1 notification file with NO ipset_health key.
	legacy := `{"version":1,"epoch":"0123456789abcdef0123456789abcdef","sequence":0,"reserved_through":0,"recent":[],"recipients":{},"pending":{},"closed_progress":{},"health":{}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(path, now)
	if err != nil {
		t.Fatalf("NewStore on legacy file without ipset_health: %v", err)
	}
	assertNoNotificationTempFiles(t, path)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})

	// Record ipset_health=false, then run ObserveSubscriptions with no subs (which prunes savedState.Health).
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     false,
		Reasons:     []string{"ru: no accepted download for 8d (>7d)"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ObserveSubscriptions(nil, watchdapi.Snapshot{State: watchdapi.StateOK}); err != nil {
		t.Fatal(err)
	}

	if h, ok := readPersistedIPSetHealth(t, path); !ok || *h {
		t.Fatalf("ObserveSubscriptions clobbered ipset_health: (%v, %v)", h, ok)
	}

	// Reopen and verify ipset_health survived and does not re-emit.
	reopened := newNotificationStore(t, path, now)
	if err := reopened.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     false,
		Reasons:     []string{"ru: no accepted download for 9d (>7d)"},
	}); err != nil {
		t.Fatal(err)
	}
	assertSubscriptionHealthMessages(t, reopened, []string{
		"Country IP lists need attention: ru: no accepted download for 8d (>7d)",
	})
}

func TestIPSetHealth_UnopenedStoreReturnsUnavailable(t *testing.T) {
	s, err := OpenStore(func() (string, error) {
		return "", errors.New("unavailable")
	}, notificationTestTime)
	if err == nil {
		t.Fatal("expected OpenStore error")
	}
	if err := s.ObserveIPSetHealth(ipsethealth.Report{
		Countries:   []string{"ru"},
		Initialized: true,
		Healthy:     true,
	}); !errors.Is(err, errUnavailable) {
		t.Fatalf("ObserveIPSetHealth error = %v, want %v", err, errUnavailable)
	}
}
