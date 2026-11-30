package handler

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/countrylists"
	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/telegram"
)

// Made-up fingerprints of refused files.
var (
	listsFP1 = strings.Repeat("a", 64)
	listsFP2 = strings.Repeat("b", 64)
)

type listsEdit struct {
	chatID int64
	msgID  int
	text   string
	kb     tgbotapi.InlineKeyboardMarkup
}

// listsSender records the replies, the edits and the acknowledged callbacks.
type listsSender struct {
	plain []string
	edits []listsEdit
	acks  []string
}

func (s *listsSender) Send(chatID int64, text string) error { return nil }
func (s *listsSender) SendPlain(chatID int64, text string) error {
	s.plain = append(s.plain, text)
	return nil
}
func (s *listsSender) SendLongPlain(chatID int64, text string) error { return nil }
func (s *listsSender) SendWithKeyboard(chatID int64, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	return nil
}
func (s *listsSender) SendCodeBlock(chatID int64, header, content string) error { return nil }
func (s *listsSender) EditMessage(chatID int64, msgID int, text string, kb tgbotapi.InlineKeyboardMarkup) error {
	s.edits = append(s.edits, listsEdit{chatID, msgID, text, kb})
	return nil
}
func (s *listsSender) AckCallback(callbackID string) error {
	s.acks = append(s.acks, callbackID)
	return nil
}

type fakeAccepter struct {
	calls  [][2]string
	result service.AcceptResult
	err    error
}

func (f *fakeAccepter) UpdateAccept(country, fingerprint string) (service.AcceptResult, error) {
	f.calls = append(f.calls, [2]string{country, fingerprint})
	return f.result, f.err
}

// listsDir is a data directory whose verdict lists one refused file of by.
func listsDir(t *testing.T, fingerprint string) string {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(map[string]any{
		"version": 1, "checked": "2026-12-03T03:00:41Z", "countries": []string{"by"},
		"stale": false, "reasons": []string{},
		"pending": []any{map[string]any{
			"country": "by", "source": "Loyalsoldier", "fingerprint": fingerprint, "share": 79,
			"addresses": 1489000, "baseline": 1887613, "refused": "2026-12-03T03:00:41Z",
			"holding": "ipverse",
		}},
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
	return dir
}

const questionText = "Country list by: Loyalsoldier's new list covers 79% of the addresses of the last one."

func press(data string) *tgbotapi.CallbackQuery {
	return &tgbotapi.CallbackQuery{
		ID:   "cb1",
		Data: data,
		Message: &tgbotapi.Message{
			MessageID: 42, Chat: &tgbotapi.Chat{ID: 7}, Text: questionText,
		},
	}
}

// newListsHandler runs the acceptance inline, as the tests read its replies right after.
func newListsHandler(dir string, sender *listsSender, accepter *fakeAccepter) *ListsHandler {
	h := NewListsHandler(sender, func() (string, error) { return dir, nil }, accepter)
	h.spawn = func(f func()) { f() }
	return h
}

// acceptedBy is the line the script logs once it has taken the file of by.
const acceptedBy = "2026-12-03T03:04:10 INFO  [vpn-director] - Accepted: by\n"

func TestListsAcceptRunsTheNamedFile(t *testing.T) {
	output := acceptedBy + "2026-12-03T03:05:00 INFO  [vpn-director] - Update complete\n"
	sender, accepter := &listsSender{}, &fakeAccepter{result: service.AcceptResult{ExitCode: 0, Output: output}}
	h := newListsHandler(listsDir(t, listsFP1), sender, accepter)

	h.HandleCallback(press("lists:accept:by:" + listsFP1[:16]))

	if !reflect.DeepEqual(accepter.calls, [][2]string{{"by", listsFP1}}) {
		t.Errorf("accepter calls = %v; want by with the whole fingerprint", accepter.calls)
	}
	wantPlain := []string{
		"Accepting by's list; the update takes a few minutes",
		"by: Loyalsoldier's list accepted (79% of the last one)",
	}
	if !reflect.DeepEqual(sender.plain, wantPlain) {
		t.Errorf("replies = %q", sender.plain)
	}
	if len(sender.acks) != 0 {
		t.Errorf("acks = %v; the bot acknowledges every callback before routing it", sender.acks)
	}
	if len(sender.edits) != 1 {
		t.Fatalf("edits = %+v; want the button taken off the pressed message", sender.edits)
	}
	edit := sender.edits[0]
	if edit.chatID != 7 || edit.msgID != 42 || edit.text != telegram.EscapeMarkdownV2(questionText) ||
		edit.kb.InlineKeyboard == nil || len(edit.kb.InlineKeyboard) != 0 {
		t.Errorf("edit = %+v; want the same text and an empty keyboard", edit)
	}
}

func TestListsAcceptExitOneAddsTheLastLine(t *testing.T) {
	output := acceptedBy + "2026-12-03T03:05:00 INFO  [vpn-director] - Update complete\n" +
		"2026-12-03T03:05:00 ERROR [vpn-director] - Country lists out of date: ru: unchanged at Loyalsoldier since 2026-11-01\n"
	sender, accepter := &listsSender{}, &fakeAccepter{result: service.AcceptResult{ExitCode: 1, Output: output}}
	newListsHandler(listsDir(t, listsFP1), sender, accepter).HandleCallback(press("lists:accept:by:" + listsFP1[:16]))
	want := "by: Loyalsoldier's list accepted (79% of the last one)\n" +
		"Country lists out of date: ru: unchanged at Loyalsoldier since 2026-11-01"
	if len(sender.plain) != 2 || sender.plain[1] != want {
		t.Errorf("replies = %q; want %q last", sender.plain, want)
	}
	if len(sender.edits) != 1 {
		t.Errorf("edits = %d; the list was taken", len(sender.edits))
	}
}

// TestListsAcceptWantsTheScriptsWord: an exit status of 0 or 1 alone does not say the file was
// taken - a --wait that runs out exits 1 before the update starts - so only the script's
// "Accepted: <country>" counts, and without it the button stays.
func TestListsAcceptWantsTheScriptsWord(t *testing.T) {
	for name, tc := range map[string]struct {
		result service.AcceptResult
		want   string
	}{
		"the wait for the lock ran out": {
			service.AcceptResult{ExitCode: 1, Output: "2026-12-03T03:07:00 ERROR [vpn-director] - " +
				"Timed out waiting for lock (lock: /var/lock/vpn-director.lock, waited 120s)\n"},
			"by: the update failed: Timed out waiting for lock (lock: /var/lock/vpn-director.lock, waited 120s)",
		},
		"a script without --accept": {
			service.AcceptResult{ExitCode: 1, Output: "Unknown option: --accept\n"},
			"by: the update failed: Unknown option: --accept",
		},
		"another country's word": {
			service.AcceptResult{ExitCode: 0, Output: "2026-12-03T03:04:10 INFO  [vpn-director] - Accepted: ru\n" +
				"2026-12-03T03:05:00 INFO  [vpn-director] - Update complete\n"},
			"by: the update failed: Update complete",
		},
	} {
		t.Run(name, func(t *testing.T) {
			sender := &listsSender{}
			newListsHandler(listsDir(t, listsFP1), sender, &fakeAccepter{result: tc.result}).
				HandleCallback(press("lists:accept:by:" + listsFP1[:16]))
			if len(sender.plain) != 2 || sender.plain[1] != tc.want {
				t.Errorf("replies = %q; want %q last", sender.plain, tc.want)
			}
			if len(sender.edits) != 0 {
				t.Errorf("the button was taken off a list the script did not take: %+v", sender.edits)
			}
		})
	}
}

// TestListsAcceptTheWordOutweighsTheStatus: a run that took the file and then ended in its apply,
// with whatever status, still took it; its last line says what went wrong after.
func TestListsAcceptTheWordOutweighsTheStatus(t *testing.T) {
	output := acceptedBy + "iptables: Resource temporarily unavailable.\n"
	sender := &listsSender{}
	newListsHandler(listsDir(t, listsFP1), sender, &fakeAccepter{result: service.AcceptResult{ExitCode: 4, Output: output}}).
		HandleCallback(press("lists:accept:by:" + listsFP1[:16]))
	want := "by: Loyalsoldier's list accepted (79% of the last one)\niptables: Resource temporarily unavailable."
	if len(sender.plain) != 2 || sender.plain[1] != want {
		t.Errorf("replies = %q; want %q last", sender.plain, want)
	}
	if len(sender.edits) != 1 {
		t.Errorf("edits = %d; the list was taken", len(sender.edits))
	}
}

func TestListsAcceptNotTaken(t *testing.T) {
	output := "2026-12-03T03:05:00 ERROR [vpn-director] - Not accepted: by: Loyalsoldier was not downloaded\n"
	sender, accepter := &listsSender{}, &fakeAccepter{result: service.AcceptResult{ExitCode: 3, Output: output}}
	newListsHandler(listsDir(t, listsFP1), sender, accepter).HandleCallback(press("lists:accept:by:" + listsFP1[:16]))
	if len(sender.plain) != 2 || sender.plain[1] != "by: not accepted: Loyalsoldier was not downloaded" {
		t.Errorf("replies = %q", sender.plain)
	}
	if len(sender.edits) != 0 {
		t.Errorf("the button was taken off a list not accepted: %+v", sender.edits)
	}
}

func TestListsAcceptFailed(t *testing.T) {
	for name, tc := range map[string]struct {
		accepter *fakeAccepter
		want     string
	}{
		"exit 2": {
			&fakeAccepter{result: service.AcceptResult{ExitCode: 2,
				Output: "2026-12-03T03:05:00 ERROR [vpn-director] - --accept by=x: not <country>=<fingerprint> of a required country\n"}},
			"by: the update failed: --accept by=x: not <country>=<fingerprint> of a required country",
		},
		"exit 124": {
			&fakeAccepter{result: service.AcceptResult{ExitCode: 124, Output: "timed out\n"}},
			"by: the update failed: timed out",
		},
		"an error": {
			&fakeAccepter{err: errors.New("context deadline exceeded")},
			"by: the update failed: context deadline exceeded",
		},
	} {
		t.Run(name, func(t *testing.T) {
			sender := &listsSender{}
			newListsHandler(listsDir(t, listsFP1), sender, tc.accepter).HandleCallback(press("lists:accept:by:" + listsFP1[:16]))
			if len(sender.plain) != 2 || sender.plain[1] != tc.want {
				t.Errorf("replies = %q; want %q last", sender.plain, tc.want)
			}
			if len(sender.edits) != 0 {
				t.Errorf("the button was taken off after a failure: %+v", sender.edits)
			}
		})
	}
}

func TestListsAcceptNoLongerWaiting(t *testing.T) {
	for name, dir := range map[string]string{
		"no verdict":      t.TempDir(),
		"another refusal": listsDir(t, listsFP2),
	} {
		t.Run(name, func(t *testing.T) {
			sender, accepter := &listsSender{}, &fakeAccepter{}
			newListsHandler(dir, sender, accepter).HandleCallback(press("lists:accept:by:" + listsFP1[:16]))
			if !reflect.DeepEqual(sender.plain, []string{"by: this list is no longer waiting for a decision"}) {
				t.Errorf("replies = %q", sender.plain)
			}
			if len(accepter.calls) != 0 {
				t.Errorf("the update ran: %v", accepter.calls)
			}
		})
	}
}

func TestListsAcceptOneAtATime(t *testing.T) {
	sender, accepter := &listsSender{}, &fakeAccepter{result: service.AcceptResult{ExitCode: 0}}
	h := NewListsHandler(sender, func() (string, error) { return listsDir(t, listsFP1), nil }, accepter)
	var held func()
	h.spawn = func(f func()) { held = f }
	data := "lists:accept:by:" + listsFP1[:16]

	h.HandleCallback(press(data))
	h.HandleCallback(press(data))
	if len(sender.plain) != 2 || sender.plain[1] != "An acceptance is already running" {
		t.Fatalf("replies = %q; want the second press told one runs", sender.plain)
	}
	held()
	if len(accepter.calls) != 1 {
		t.Fatalf("the update ran %d times", len(accepter.calls))
	}
	held = nil
	h.HandleCallback(press(data))
	if held == nil {
		t.Error("a press after the first acceptance ended did not run")
	}
}

func TestListsAcceptRefusesForgedData(t *testing.T) {
	sender, accepter := &listsSender{}, &fakeAccepter{}
	h := newListsHandler(listsDir(t, listsFP1), sender, accepter)
	for _, data := range []string{
		"lists:accept:by:zzzz",
		"lists:accept:by:0123456789abcdef;rm",
		"lists:accept:BY:" + listsFP1[:16],
	} {
		h.HandleCallback(press(data))
	}
	if len(sender.acks) != 0 {
		t.Errorf("acks = %v; the bot acknowledges every callback before routing it", sender.acks)
	}
	if len(sender.plain) != 0 || len(accepter.calls) != 0 {
		t.Errorf("forged data got replies %q, runs %v", sender.plain, accepter.calls)
	}
}
