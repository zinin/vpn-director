package chatstore

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// askKey is a key of the country-list questions: "<country>:<fingerprint>".
func askKey(i int) string { return fmt.Sprintf("by:%064x", i) }

func TestMarkAskedRemembersAKey(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "chats.json"))
	_ = store.RecordInteraction("owner", 123)
	if store.IsAsked("owner", askKey(1)) {
		t.Fatal("IsAsked before MarkAsked")
	}
	if err := store.MarkAsked("owner", askKey(1)); err != nil {
		t.Fatalf("MarkAsked: %v", err)
	}
	if !store.IsAsked("owner", askKey(1)) {
		t.Error("IsAsked false after MarkAsked")
	}
	if store.IsAsked("owner", askKey(2)) {
		t.Error("IsAsked true for another key")
	}
}

func TestMarkAskedKeepsTwenty(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "chats.json"))
	_ = store.RecordInteraction("owner", 123)
	for i := 1; i <= 21; i++ {
		if err := store.MarkAsked("owner", askKey(i)); err != nil {
			t.Fatalf("MarkAsked(%d): %v", i, err)
		}
	}
	if store.IsAsked("owner", askKey(1)) {
		t.Error("the first of 21 keys is still remembered")
	}
	if !store.IsAsked("owner", askKey(2)) || !store.IsAsked("owner", askKey(21)) {
		t.Error("the last 20 keys are not all remembered")
	}
}

func TestMarkAskedSurvivesAReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chats.json")
	store := New(path)
	_ = store.RecordInteraction("owner", 123)
	_ = store.MarkAsked("owner", askKey(1))
	if !New(path).IsAsked("owner", askKey(1)) {
		t.Error("the key did not survive a reload")
	}
}

func TestMarkAskedUnknownUser(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "chats.json"))
	if err := store.MarkAsked("nobody", askKey(1)); err != nil {
		t.Errorf("MarkAsked(unknown user) = %v", err)
	}
	if store.IsAsked("nobody", askKey(1)) {
		t.Error("IsAsked true for an unknown user")
	}
}

func TestMarkAskedIgnoresCase(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "chats.json"))
	_ = store.RecordInteraction("owner", 123)
	_ = store.MarkAsked("Owner", askKey(1))
	if !store.IsAsked("owner", askKey(1)) {
		t.Error("MarkAsked and IsAsked do not normalize the username alike")
	}
}

func TestStore_RecordInteraction_NewUser(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)

	err := store.RecordInteraction("john_doe", 123456789)
	if err != nil {
		t.Fatalf("RecordInteraction failed: %v", err)
	}

	users, err := store.GetActiveUsers()
	if err != nil {
		t.Fatalf("GetActiveUsers failed: %v", err)
	}

	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}

	if users[0].Username != "john_doe" {
		t.Errorf("expected username john_doe, got %s", users[0].Username)
	}
	if users[0].ChatID != 123456789 {
		t.Errorf("expected chatID 123456789, got %d", users[0].ChatID)
	}
}

func TestStore_RecordInteraction_UpdatesLastSeen(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)

	_ = store.RecordInteraction("john_doe", 123)
	time.Sleep(10 * time.Millisecond)
	_ = store.RecordInteraction("john_doe", 123)

	users, _ := store.GetActiveUsers()
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}
}

func TestStore_SetInactive(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)
	_ = store.RecordInteraction("john_doe", 123)

	err := store.SetInactive("john_doe")
	if err != nil {
		t.Fatalf("SetInactive failed: %v", err)
	}

	users, _ := store.GetActiveUsers()
	if len(users) != 0 {
		t.Errorf("expected 0 active users after SetInactive, got %d", len(users))
	}
}

func TestStore_RecordInteraction_ReactivatesUser(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)
	_ = store.RecordInteraction("john_doe", 123)
	_ = store.SetInactive("john_doe")
	_ = store.RecordInteraction("john_doe", 123)

	users, _ := store.GetActiveUsers()
	if len(users) != 1 {
		t.Errorf("expected 1 active user after reactivation, got %d", len(users))
	}
}

func TestStore_MarkNotified(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)
	_ = store.RecordInteraction("john_doe", 123)

	if store.IsNotified("john_doe", "v1.0.0") {
		t.Error("expected IsNotified to return false before marking")
	}

	err := store.MarkNotified("john_doe", "v1.0.0")
	if err != nil {
		t.Fatalf("MarkNotified failed: %v", err)
	}

	if !store.IsNotified("john_doe", "v1.0.0") {
		t.Error("expected IsNotified to return true after marking")
	}

	if store.IsNotified("john_doe", "v1.1.0") {
		t.Error("expected IsNotified to return false for different version")
	}
}

func TestStore_Persistence(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store1 := New(path)
	_ = store1.RecordInteraction("john_doe", 123)
	_ = store1.MarkNotified("john_doe", "v1.0.0")

	// Create new store instance to test persistence
	store2 := New(path)
	users, _ := store2.GetActiveUsers()

	if len(users) != 1 {
		t.Fatalf("expected 1 user after reload, got %d", len(users))
	}

	if !store2.IsNotified("john_doe", "v1.0.0") {
		t.Error("expected notified version to persist")
	}
}

func TestStore_NonExistentFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "nonexistent", "chats.json")

	store := New(path)

	// Should not fail, just return empty
	users, err := store.GetActiveUsers()
	if err != nil {
		t.Fatalf("GetActiveUsers on non-existent file failed: %v", err)
	}
	if len(users) != 0 {
		t.Errorf("expected 0 users, got %d", len(users))
	}
}

func TestStore_ConcurrentAccess(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)

	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(n int) {
			_ = store.RecordInteraction("user", int64(n))
			_, _ = store.GetActiveUsers()
			done <- true
		}(i)
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestStore_UsernameNormalization(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "chats.json")

	store := New(path)
	_ = store.RecordInteraction("John_Doe", 123)

	// Should find with lowercase
	users, _ := store.GetActiveUsers()
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}
	if users[0].Username != "john_doe" {
		t.Errorf("expected normalized username john_doe, got %s", users[0].Username)
	}

	// Should work with different case
	if !store.IsNotified("JOHN_DOE", "v1.0.0") == false {
		// Just checking it doesn't panic
	}
	_ = store.MarkNotified("JOHN_DOE", "v1.0.0")
	if !store.IsNotified("john_doe", "v1.0.0") {
		t.Error("expected case-insensitive notified check")
	}
}

func TestRecipients_StoreFirstSeenSurvivesInteractionAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chats.json")
	data := `{"alice":{"chat_id":100,"first_seen":"2026-01-02T15:04:00Z","last_seen":"2026-01-03T15:04:00Z","active":true,"notified_versions":["v1.0.0"]}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	store := New(path)
	want := time.Date(2026, 1, 2, 15, 4, 0, 0, time.UTC)
	for _, current := range []*Store{store, New(path)} {
		users, err := current.GetActiveUsers()
		if err != nil || len(users) != 1 {
			t.Fatalf("GetActiveUsers = %+v, %v", users, err)
		}
		if !users[0].FirstSeen.Equal(want) {
			t.Fatalf("FirstSeen = %v, want %v", users[0].FirstSeen, want)
		}
	}
	if err := store.SetInactiveChat(100); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordInteraction("ALICE", 100); err != nil {
		t.Fatal(err)
	}
	users, err := New(path).GetActiveUsers()
	if err != nil || len(users) != 1 || !users[0].FirstSeen.Equal(want) {
		t.Fatalf("reactivated/reloaded users = %+v, %v; want original FirstSeen %v", users, err, want)
	}
	if !New(path).IsNotified("alice", "v1.0.0") {
		t.Fatal("chat deactivation lost update notification history")
	}
}

func TestRecipients_NewChatStartsItsOwnFirstSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chats.json")
	data := `{"alice":{"chat_id":100,"first_seen":"2026-01-02T15:04:00Z","last_seen":"2026-01-03T15:04:00Z","active":true,"notified_versions":["v1.0.0"]}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	store := New(path)
	original := time.Date(2026, 1, 2, 15, 4, 0, 0, time.UTC)
	if err := store.RecordInteraction("alice", 100); err != nil {
		t.Fatal(err)
	}
	if users, err := store.GetActiveUsers(); err != nil || len(users) != 1 || !users[0].FirstSeen.Equal(original) {
		t.Fatalf("repeat interaction in the same chat = %+v, %v; want FirstSeen %v", users, err, original)
	}

	before := time.Now()
	if err := store.RecordInteraction("ALICE", -500); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	var moved time.Time
	for _, current := range []*Store{store, New(path)} {
		users, err := current.GetActiveUsers()
		if err != nil || len(users) != 1 || users[0].ChatID != -500 {
			t.Fatalf("users after the move = %+v, %v; want alice in chat -500", users, err)
		}
		if moved = users[0].FirstSeen; moved.Before(before) || moved.After(after) {
			t.Fatalf("FirstSeen %v in the new chat, want its first interaction, between %v and %v", moved, before, after)
		}
	}
	if err := store.RecordInteraction("alice", -500); err != nil {
		t.Fatal(err)
	}
	if users, err := New(path).GetActiveUsers(); err != nil || len(users) != 1 || !users[0].FirstSeen.Equal(moved) {
		t.Fatalf("repeat interaction in the new chat = %+v, %v; want FirstSeen %v", users, err, moved)
	}
	if !New(path).IsNotified("alice", "v1.0.0") {
		t.Fatal("moving to a new chat lost update notification history")
	}
}

func TestRecipients_SetInactiveChatDeactivatesEveryAliasPersistently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chats.json")
	store := New(path)
	for _, record := range []UserChat{
		{Username: "alice", ChatID: 100},
		{Username: "alice_renamed", ChatID: 100},
		{Username: "bob", ChatID: 200},
	} {
		if err := store.RecordInteraction(record.Username, record.ChatID); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetInactiveChat(100); err != nil {
		t.Fatal(err)
	}
	if err := store.SetInactiveChat(100); err != nil {
		t.Fatalf("repeated deactivation: %v", err)
	}
	if err := store.SetInactiveChat(999); err != nil {
		t.Fatalf("unknown chat deactivation: %v", err)
	}
	for _, current := range []*Store{store, New(path)} {
		users, err := current.GetActiveUsers()
		if err != nil || len(users) != 1 || users[0].Username != "bob" || users[0].ChatID != 200 {
			t.Fatalf("active users = %+v, %v; want only bob/200", users, err)
		}
	}
}
