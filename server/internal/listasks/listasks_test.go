package listasks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/chatstore"
	"github.com/zinin/vpn-director/server/internal/countrylists"
	"github.com/zinin/vpn-director/server/internal/telegram"
)

// Made-up fingerprints of refused files.
var (
	fp1 = strings.Repeat("a", 64)
	fp2 = strings.Repeat("b", 64)
)

type fakeStore struct {
	users    []chatstore.UserChat
	asked    map[string]map[string]bool
	inactive []string
}

func (f *fakeStore) GetActiveUsers() ([]chatstore.UserChat, error) { return f.users, nil }
func (f *fakeStore) IsAsked(username, key string) bool             { return f.asked[username][key] }
func (f *fakeStore) MarkAsked(username, key string) error {
	if f.asked == nil {
		f.asked = map[string]map[string]bool{}
	}
	if f.asked[username] == nil {
		f.asked[username] = map[string]bool{}
	}
	f.asked[username][key] = true
	return nil
}
func (f *fakeStore) SetInactive(username string) error {
	f.inactive = append(f.inactive, username)
	return nil
}

type sentMessage struct {
	chatID int64
	text   string
	kb     tgbotapi.InlineKeyboardMarkup
}

// fakeSender records the messages sent; errs are returned one per call, in order.
type fakeSender struct {
	calls int
	sent  []sentMessage
	errs  []error
}

func (f *fakeSender) SendWithKeyboard(chatID int64, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	f.calls++
	var err error
	if len(f.errs) > 0 {
		err, f.errs = f.errs[0], f.errs[1:]
	}
	if err == nil {
		f.sent = append(f.sent, sentMessage{chatID, text, kb})
	}
	return err
}

type fakeAuth map[string]bool

func (a fakeAuth) IsAuthorized(username string) bool { return a[username] }

// pendingEntry is a pending entry as the shell writes it.
func pendingEntry(fingerprint, holding string) map[string]any {
	return map[string]any{
		"country": "by", "source": "Loyalsoldier", "fingerprint": fingerprint, "share": 79,
		"addresses": 1489000, "baseline": 1887613, "refused": "2026-12-03T03:00:41Z", "holding": holding,
	}
}

// writePending writes a verdict file whose pending holds the entries given under dir.
func writePending(t *testing.T, dir string, entries ...map[string]any) {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"version": 1, "checked": "2026-12-03T03:00:41Z", "countries": []string{"by"},
		"stale": false, "reasons": []string{}, "pending": entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "ipsets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(countrylists.Path(dir), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// pending is the entry writePending's pendingEntry parses to.
func pending(fingerprint, holding string) countrylists.Pending {
	return countrylists.Pending{
		Country: "by", Source: "Loyalsoldier", Fingerprint: fingerprint, Share: 79,
		Addresses: 1489000, Baseline: 1887613, Refused: time.Date(2026, 12, 3, 3, 0, 41, 0, time.UTC),
		Holding: holding,
	}
}

func dirOf(dir string) func() (string, error) { return func() (string, error) { return dir, nil } }

func TestCheckOnceAsksEachAuthorizedChatOnce(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}, {Username: "stranger", ChatID: 2}}}
	sender := &fakeSender{}
	c := New(dirOf(dir), store, sender, fakeAuth{"owner": true})

	c.CheckOnce(context.Background())
	if len(sender.sent) != 1 || sender.sent[0].chatID != 1 {
		t.Fatalf("sent = %+v; want one message to chat 1", sender.sent)
	}
	text, kb := Question(pending(fp1, "ipverse"))
	if sender.sent[0].text != text || len(kb.InlineKeyboard) != 1 ||
		*sender.sent[0].kb.InlineKeyboard[0][0].CallbackData != *kb.InlineKeyboard[0][0].CallbackData {
		t.Errorf("the message is not the question: %+v", sender.sent[0])
	}
	if !store.IsAsked("owner", Key(pending(fp1, "ipverse"))) {
		t.Error("the question was not recorded as asked")
	}
	c.CheckOnce(context.Background())
	if len(sender.sent) != 1 {
		t.Errorf("asked again: %d messages", len(sender.sent))
	}
}

func TestCheckOnceAsksAgainOnlyForAnotherFile(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}}}
	sender := &fakeSender{}
	c := New(dirOf(dir), store, sender, fakeAuth{"owner": true})
	c.CheckOnce(context.Background())
	writePending(t, dir, pendingEntry(fp2, "ipverse"))
	c.CheckOnce(context.Background())
	if len(sender.sent) != 2 {
		t.Errorf("sent %d messages; want one per file", len(sender.sent))
	}
}

func TestCheckOnceAfterARestart(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	path := filepath.Join(t.TempDir(), "chats.json")
	store := chatstore.New(path)
	_ = store.RecordInteraction("owner", 1)
	first := &fakeSender{}
	New(dirOf(dir), store, first, fakeAuth{"owner": true}).CheckOnce(context.Background())
	if len(first.sent) != 1 {
		t.Fatalf("first run sent %d messages", len(first.sent))
	}
	again := &fakeSender{}
	New(dirOf(dir), chatstore.New(path), again, fakeAuth{"owner": true}).CheckOnce(context.Background())
	if len(again.sent) != 0 {
		t.Errorf("asked again after a restart: %d messages", len(again.sent))
	}
}

func TestCheckOnceRetriesAFailedSend(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}}}
	sender := &fakeSender{errs: []error{errors.New("i/o timeout")}}
	c := New(dirOf(dir), store, sender, fakeAuth{"owner": true})
	c.CheckOnce(context.Background())
	if store.IsAsked("owner", Key(pending(fp1, "ipverse"))) {
		t.Fatal("a failed send was recorded as asked")
	}
	c.CheckOnce(context.Background())
	if len(sender.sent) != 1 || !store.IsAsked("owner", Key(pending(fp1, "ipverse"))) {
		t.Errorf("the next tick did not ask: sent %d", len(sender.sent))
	}
}

func TestCheckOnceGivesUpOnARefusal(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}}}
	sender := &fakeSender{errs: []error{&tgbotapi.Error{Code: 400, Message: "Bad Request: can't parse entities"}}}
	c := New(dirOf(dir), store, sender, fakeAuth{"owner": true})
	c.CheckOnce(context.Background())
	c.CheckOnce(context.Background())
	if sender.calls != 1 {
		t.Errorf("a question Telegram refused was tried %d times", sender.calls)
	}
	if !store.IsAsked("owner", Key(pending(fp1, "ipverse"))) {
		t.Error("a refused question was not recorded as asked")
	}
}

func TestCheckOnceMarksABlockedChatInactive(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}}}
	sender := &fakeSender{errs: []error{errors.New("Forbidden: bot was blocked by the user")}}
	New(dirOf(dir), store, sender, fakeAuth{"owner": true}).CheckOnce(context.Background())
	if len(store.inactive) != 1 || store.inactive[0] != "owner" {
		t.Errorf("inactive = %v; want the owner", store.inactive)
	}
}

func TestCheckOnceMarksAForbiddenChatInactive(t *testing.T) {
	dir := t.TempDir()
	writePending(t, dir, pendingEntry(fp1, "ipverse"))
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}}}
	sender := &fakeSender{errs: []error{&tgbotapi.Error{Code: 403, Message: "Forbidden: bot was kicked from the group chat"}}}
	New(dirOf(dir), store, sender, fakeAuth{"owner": true}).CheckOnce(context.Background())
	if len(store.inactive) != 1 || store.inactive[0] != "owner" {
		t.Errorf("inactive = %v; a chat Telegram forbids takes no question", store.inactive)
	}
}

func TestCheckOnceWithoutAVerdict(t *testing.T) {
	store := &fakeStore{users: []chatstore.UserChat{{Username: "owner", ChatID: 1}}}
	sender := &fakeSender{}
	New(dirOf(t.TempDir()), store, sender, fakeAuth{"owner": true}).CheckOnce(context.Background())
	broken := func() (string, error) { return "", errors.New("vpn-director.json unreadable") }
	New(broken, store, sender, fakeAuth{"owner": true}).CheckOnce(context.Background())
	if sender.calls != 0 {
		t.Errorf("sent %d messages without a verdict", sender.calls)
	}
}

func TestQuestionText(t *testing.T) {
	for _, tc := range []struct {
		holding, meanwhile string
	}{
		{"ipverse", "Until you decide, by uses ipverse's list."},
		{"Loyalsoldier", "Until you decide, by keeps its previous list from Loyalsoldier."},
	} {
		plain := "Country list by: Loyalsoldier's new list covers 79% of the addresses of the last one " +
			"(1,489,000 of 1,887,613), and the size check refused it. " + tc.meanwhile +
			" Accept it if the country really shrank; leave it, and the out-of-date alert follows in 7 days."
		text, kb := Question(pending(fp1, tc.holding))
		if text != telegram.EscapeMarkdownV2(plain) {
			t.Errorf("Question(holding %s) = %q\nwant the escaped %q", tc.holding, text, plain)
		}
		if len(kb.InlineKeyboard) != 1 || len(kb.InlineKeyboard[0]) != 1 {
			t.Fatalf("keyboard = %+v; want one button", kb)
		}
		button := kb.InlineKeyboard[0][0]
		if button.Text != "Accept by (79%)" || button.CallbackData == nil ||
			*button.CallbackData != CallbackData(pending(fp1, tc.holding)) {
			t.Errorf("button = %q %v", button.Text, button.CallbackData)
		}
	}
}

func TestCallbackData(t *testing.T) {
	data := CallbackData(pending(fp1, "ipverse"))
	if len(data) > 64 || data != "lists:accept:by:"+fp1[:16] {
		t.Errorf("CallbackData = %q (%d bytes)", data, len(data))
	}
	country, prefix, ok := ParseCallback(data)
	if !ok || country != "by" || prefix != fp1[:16] {
		t.Errorf("ParseCallback(%q) = %q, %q, %v", data, country, prefix, ok)
	}
	for _, bad := range []string{
		"lists:accept:BY:" + fp1[:16],
		"lists:accept:by:" + fp1[:15],
		"lists:accept:by:" + fp1[:17],
		"lists:accept:by:0123456789abcdeg",
		"lists:accept:by",
		"lists:accept:by:0123456789abcdef;rm",
		"lists:accept:by:0123456789abcdef:x",
		"servers:accept:by:" + fp1[:16],
	} {
		if _, _, ok := ParseCallback(bad); ok {
			t.Errorf("ParseCallback(%q) took it", bad)
		}
	}
}
