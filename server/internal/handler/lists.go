package handler

import (
	"fmt"
	"strings"
	"sync"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/countrylists"
	"github.com/zinin/vpn-director/server/internal/listasks"
	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/telegram"
)

// ListsHandler handles the button of the bot's country-list question (listasks): it accepts the
// refused file the question named, by running `vpn-director.sh update --accept`, one at a time.
type ListsHandler struct {
	sender   telegram.MessageSender
	dataDir  func() (string, error)
	accepter service.ListAccepter
	// spawn runs the acceptance, which takes minutes, off the update loop; tests run it inline.
	spawn func(func())

	mu      sync.Mutex
	running bool
}

// NewListsHandler makes the handler; dataDir gives the data directory of the verdict file.
func NewListsHandler(sender telegram.MessageSender, dataDir func() (string, error), accepter service.ListAccepter) *ListsHandler {
	return &ListsHandler{
		sender:   sender,
		dataDir:  dataDir,
		accepter: accepter,
		spawn:    func(f func()) { go f() },
	}
}

// HandleCallback handles "lists:accept:<country>:<fingerprint prefix>", which the bot has already
// acknowledged, as it does every callback. The data comes from the chat and is checked like any
// input: only a fingerprint the verdict file lists as pending reaches the shell, as an argument of
// its own.
func (h *ListsHandler) HandleCallback(cb *tgbotapi.CallbackQuery) {
	if cb.Message == nil || cb.Message.Chat == nil {
		return
	}
	country, prefix, ok := listasks.ParseCallback(cb.Data)
	if !ok {
		return
	}
	chatID := cb.Message.Chat.ID
	entry, found := h.find(country, prefix)
	if !found {
		_ = h.sender.SendPlain(chatID, country+": this list is no longer waiting for a decision")
		return
	}

	h.mu.Lock()
	if h.running {
		h.mu.Unlock()
		_ = h.sender.SendPlain(chatID, "An acceptance is already running")
		return
	}
	h.running = true
	h.mu.Unlock()

	_ = h.sender.SendPlain(chatID, fmt.Sprintf("Accepting %s's list; the update takes a few minutes", country))
	messageID, text := cb.Message.MessageID, cb.Message.Text
	h.spawn(func() {
		defer func() {
			h.mu.Lock()
			h.running = false
			h.mu.Unlock()
		}()
		h.accept(chatID, messageID, text, entry)
	})
}

// find looks the refused file up in the verdict file: the entry of country whose fingerprint
// starts with prefix.
func (h *ListsHandler) find(country, prefix string) (countrylists.Pending, bool) {
	dir, err := h.dataDir()
	if err != nil {
		return countrylists.Pending{}, false
	}
	pending, _, err := countrylists.LoadPending(countrylists.Path(dir))
	if err != nil {
		return countrylists.Pending{}, false
	}
	for _, p := range pending {
		if p.Country == country && strings.HasPrefix(p.Fingerprint, prefix) {
			return p, true
		}
	}
	return countrylists.Pending{}, false
}

// accept runs the update and answers by what the script said. Its "Accepted: <country>" took the
// file - the button leaves the pressed message, and a status other than 0 adds the run's last line
// - while no exit status says so: a --wait that runs out exits 1 before the update starts. Without
// that line, 3 did not take it, and anything else failed.
func (h *ListsHandler) accept(chatID int64, messageID int, text string, p countrylists.Pending) {
	result, err := h.accepter.UpdateAccept(p.Country, p.Fingerprint)
	switch {
	case err != nil:
		_ = h.sender.SendPlain(chatID, fmt.Sprintf("%s: the update failed: %v", p.Country, err))
	case accepted(result.Output, p.Country):
		reply := fmt.Sprintf("%s: %s's list accepted (%d%% of the last one)", p.Country, p.Source, p.Share)
		if result.ExitCode != 0 {
			if line := logMessage(lastOutputLine(result.Output)); line != "" {
				reply += "\n" + line
			}
		}
		_ = h.sender.SendPlain(chatID, reply)
		// An empty keyboard, not a nil one: Telegram takes "inline_keyboard": [] off the message.
		none := tgbotapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgbotapi.InlineKeyboardButton{}}
		_ = h.sender.EditMessage(chatID, messageID, telegram.EscapeMarkdownV2(text), none)
	case result.ExitCode == 3:
		_ = h.sender.SendPlain(chatID, fmt.Sprintf("%s: not accepted: %s", p.Country, notAcceptedReason(result.Output, p.Country)))
	default:
		_ = h.sender.SendPlain(chatID, fmt.Sprintf("%s: the update failed: %s", p.Country, logMessage(lastOutputLine(result.Output))))
	}
}

// accepted reports whether the output holds the script's "Accepted: <country>", which it logs once
// the set holds the file.
func accepted(output, country string) bool {
	want := "Accepted: " + country
	for _, line := range strings.Split(output, "\n") {
		if logMessage(strings.TrimSpace(line)) == want {
			return true
		}
	}
	return false
}

// notAcceptedReason is what the script said after "Not accepted: <country>: ", its last such line;
// without one, the output's last line.
func notAcceptedReason(output, country string) string {
	marker := "Not accepted: " + country + ": "
	if i := strings.LastIndex(output, marker); i >= 0 {
		reason, _, _ := strings.Cut(output[i+len(marker):], "\n")
		return strings.TrimSpace(reason)
	}
	return logMessage(lastOutputLine(output))
}

// lastOutputLine is the output's last line that is not blank.
func lastOutputLine(output string) string {
	lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			return line
		}
	}
	return ""
}

// logMessage is a log line's message: what follows "<time> <LEVEL> [<tag>] - ", or the line.
func logMessage(line string) string {
	if i := strings.Index(line, "] - "); i >= 0 {
		return line[i+len("] - "):]
	}
	return line
}
