package notifications

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/watchdapi"
)

var _ interface {
	ObserveCountryLists(bool, []string) error
} = (*Store)(nil)

func observeCountryLists(t *testing.T, s *Store, stale bool, reasons ...string) {
	t.Helper()
	if err := s.ObserveCountryLists(stale, reasons); err != nil {
		t.Fatalf("ObserveCountryLists: %v", err)
	}
}

func assertCountryListMessages(t *testing.T, s *Store, want ...string) {
	t.Helper()
	messages := notificationsForChat(pendingNotifications(t, s), 100)
	if len(messages) != len(want) {
		t.Fatalf("country-list messages = %+v, want texts %q", messages, want)
	}
	for i, message := range messages {
		if message.Text != want[i] {
			t.Errorf("country-list message %d = %q, want %q", i, message.Text, want[i])
		}
	}
}

func newCountryListStore(t *testing.T) (*Store, string, func() time.Time) {
	t.Helper()
	at := notificationTestTime()
	now := func() time.Time { return at }
	path := filepath.Join(t.TempDir(), "watchd-notifications.json")
	s := newNotificationStore(t, path, now)
	replaceNotificationRecipients(t, s, watchdapi.Recipient{ChatID: 100, FirstSeen: at})
	return s, path, now
}

func TestCountryLists_TransitionsOnceAcrossRestarts(t *testing.T) {
	s, path, now := newCountryListStore(t)
	out := "Country lists are out of date: ru: no list; by: no list"
	back := "Country lists are up to date again"

	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s)
	observeCountryLists(t, s, true, "ru: no list", "by: no list")
	assertCountryListMessages(t, s, out)
	observeCountryLists(t, s, true, "ru: no list")
	s = newNotificationStore(t, path, now)
	observeCountryLists(t, s, true, "ru: no list")
	assertCountryListMessages(t, s, out)
	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s, out, back)
	s = newNotificationStore(t, path, now)
	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s, out, back)
}

func TestCountryLists_StaleAsTheFirstStatePublishes(t *testing.T) {
	s, _, _ := newCountryListStore(t)
	observeCountryLists(t, s, true, "ru: no list")
	assertCountryListMessages(t, s, "Country lists are out of date: ru: no list")
}

func TestCountryLists_StoreFileWithoutTheFieldStartsUnknown(t *testing.T) {
	s, path, now := newCountryListStore(t)
	if err := s.ObserveSubscriptions(nil, watchdapi.Snapshot{State: watchdapi.StateOK}); err != nil {
		t.Fatalf("ObserveSubscriptions: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "country_lists") {
		t.Fatalf("a store that never observed the country lists saved them: %s", data)
	}
	s = newNotificationStore(t, path, now)
	observeCountryLists(t, s, false)
	assertCountryListMessages(t, s)
	observeCountryLists(t, s, true, "ru: no list")
	assertCountryListMessages(t, s, "Country lists are out of date: ru: no list")
}

func TestCountryLists_SubscriptionHealthLeavesTheStateAlone(t *testing.T) {
	s, _, _ := newCountryListStore(t)
	observeCountryLists(t, s, true, "ru: no list")
	if err := s.ObserveSubscriptions(nil, watchdapi.Snapshot{State: watchdapi.StateOK}); err != nil {
		t.Fatalf("ObserveSubscriptions: %v", err)
	}
	observeCountryLists(t, s, true, "ru: no list")
	assertCountryListMessages(t, s, "Country lists are out of date: ru: no list")
}

func TestCountryLists_UnopenedStoreRefuses(t *testing.T) {
	s, _ := OpenStore(func() (string, error) { return "", errors.New("no data path") }, notificationTestTime)
	if err := s.ObserveCountryLists(true, []string{"ru: no list"}); err == nil {
		t.Fatal("an unopened store took the country lists' state")
	}
}
