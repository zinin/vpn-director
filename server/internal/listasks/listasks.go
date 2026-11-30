// Package listasks asks in Telegram about the country lists the size check refused.
//
// The day `vpn-director.sh update` refuses the primary source's list of a required country, it
// lists the refused file in the verdict file's "pending" (countrylists.LoadPending). Every active,
// authorized chat gets one question per file, with a button that accepts that file: the lists
// handler (handler.ListsHandler) runs `update --accept <country>=<fingerprint>`. The questions
// asked are kept in chatstore, so a restart repeats none, and a file the source replaces brings a
// question of its own.
package listasks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strconv"
	"strings"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/zinin/vpn-director/server/internal/chatstore"
	"github.com/zinin/vpn-director/server/internal/countrylists"
	"github.com/zinin/vpn-director/server/internal/telegram"
)

// Interval is how often the checker reads the verdict file.
const Interval = time.Minute

const (
	// callbackPrefix starts the button's callback data; the router hands it to the lists handler.
	callbackPrefix = "lists:accept:"
	// prefixLen is how much of the fingerprint the callback data carries: the data holds 64
	// bytes at most, and the handler looks the whole fingerprint up in the verdict file.
	prefixLen = 16
)

// Store is the part of chatstore the checker uses.
type Store interface {
	GetActiveUsers() ([]chatstore.UserChat, error)
	IsAsked(username, key string) bool
	MarkAsked(username, key string) error
	SetInactive(username string) error
}

// Sender sends a message with a keyboard; the text is MarkdownV2.
type Sender interface {
	SendWithKeyboard(chatID int64, text string, kb tgbotapi.InlineKeyboardMarkup) error
}

// Authorizer says whether a user may be asked.
type Authorizer interface {
	IsAuthorized(username string) bool
}

// Checker asks every active, authorized chat about every refused file the verdict lists, once.
type Checker struct {
	dataDir func() (string, error)
	store   Store
	sender  Sender
	auth    Authorizer
	// noted is the last trouble logged reading the verdict: each is logged once, not every minute.
	noted string
}

// New makes a checker that reads the verdict file under the data directory dataDir gives.
func New(dataDir func() (string, error), store Store, sender Sender, auth Authorizer) *Checker {
	return &Checker{dataDir: dataDir, store: store, sender: sender, auth: auth}
}

// Run checks right away, then every interval, until ctx ends.
func (c *Checker) Run(ctx context.Context, interval time.Duration) {
	slog.Info("Country list questions started", "interval", interval)
	c.CheckOnce(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Info("Country list questions stopped")
			return
		case <-ticker.C:
			c.CheckOnce(ctx)
		}
	}
}

// CheckOnce reads the pending entries and asks whoever has not been asked about each.
func (c *Checker) CheckOnce(ctx context.Context) {
	dir, err := c.dataDir()
	if err != nil {
		c.note("Cannot find the data directory of the country lists", err)
		return
	}
	pending, skipped, err := countrylists.LoadPending(countrylists.Path(dir))
	if errors.Is(err, fs.ErrNotExist) {
		c.noted = ""
		return
	}
	if err != nil {
		c.note("Cannot read the refused country lists of the verdict file", err)
		return
	}
	if skipped > 0 {
		c.note("The verdict file lists refused country lists that cannot be read",
			fmt.Errorf("%d skipped", skipped))
	} else {
		c.noted = ""
	}
	if len(pending) == 0 {
		return
	}

	users, err := c.store.GetActiveUsers()
	if err != nil {
		slog.Warn("Failed to get active users for the country list questions", "error", err)
		return
	}
	for _, p := range pending {
		key := Key(p)
		text, kb := Question(p)
		for _, user := range users {
			if ctx.Err() != nil {
				return
			}
			if !c.auth.IsAuthorized(user.Username) || c.store.IsAsked(user.Username, key) {
				continue
			}
			c.ask(user, p, key, text, kb)
		}
	}
}

// ask sends one question and records it: a chat that is gone is marked inactive, a question
// Telegram refuses (400) counts as asked, as it would be refused every minute; any other failure
// is tried again on the next check.
func (c *Checker) ask(user chatstore.UserChat, p countrylists.Pending, key, text string, kb tgbotapi.InlineKeyboardMarkup) {
	err := c.sender.SendWithKeyboard(user.ChatID, text, kb)
	switch {
	case err == nil:
		if err := c.store.MarkAsked(user.Username, key); err != nil {
			slog.Warn("Failed to record a country list question", "username", user.Username, "error", err)
		}
		slog.Info("Asked about a country list the size check refused",
			"username", user.Username, "country", p.Country, "share", p.Share)
	case telegram.IsBlockedError(err) || telegram.IsForbidden(err):
		slog.Info("Telegram takes no message to the chat, marking it inactive",
			"username", user.Username, "error", err)
		_ = c.store.SetInactive(user.Username)
	case telegram.IsBadRequest(err):
		slog.Error("Telegram refused a country list question; it is not sent again",
			"username", user.Username, "country", p.Country, "error", err)
		_ = c.store.MarkAsked(user.Username, key)
	default:
		slog.Warn("Failed to send a country list question; the next check tries again",
			"username", user.Username, "country", p.Country, "error", err)
	}
}

// note logs a trouble reading the verdict once, until another or none replaces it.
func (c *Checker) note(msg string, err error) {
	if line := msg + ": " + err.Error(); line != c.noted {
		c.noted = line
		slog.Warn(msg, "error", err)
	}
}

// Key names the question about one refused file: "<country>:<fingerprint>".
func Key(p countrylists.Pending) string {
	return p.Country + ":" + p.Fingerprint
}

// CallbackData is the button's data: "lists:accept:<country>:<the fingerprint's first 16 hex>".
func CallbackData(p countrylists.Pending) string {
	fingerprint := p.Fingerprint
	if len(fingerprint) > prefixLen {
		fingerprint = fingerprint[:prefixLen]
	}
	return callbackPrefix + p.Country + ":" + fingerprint
}

// ParseCallback reads CallbackData back. The data comes from the chat and is checked like any
// input: the country two lowercase letters, the prefix 16 lowercase hex digits, nothing more.
func ParseCallback(data string) (country, prefix string, ok bool) {
	rest, found := strings.CutPrefix(data, callbackPrefix)
	if !found {
		return "", "", false
	}
	country, prefix, found = strings.Cut(rest, ":")
	if !found || !isCountry(country) || !isHex(prefix, prefixLen) {
		return "", "", false
	}
	return country, prefix, true
}

// Question is the message about one refused file, MarkdownV2-escaped, and its button.
func Question(p countrylists.Pending) (string, tgbotapi.InlineKeyboardMarkup) {
	meanwhile := fmt.Sprintf("Until you decide, %s uses %s's list.", p.Country, p.Holding)
	if p.Holding == p.Source {
		meanwhile = fmt.Sprintf("Until you decide, %s keeps its previous list from %s.", p.Country, p.Source)
	}
	plain := fmt.Sprintf("Country list %s: %s's new list covers %d%% of the addresses of the last one "+
		"(%s of %s), and the size check refused it. %s Accept it if the country really shrank; "+
		"leave it, and the out-of-date alert follows in 7 days.",
		p.Country, p.Source, p.Share, groupThousands(p.Addresses), groupThousands(p.Baseline), meanwhile)
	button := tgbotapi.NewInlineKeyboardButtonData(fmt.Sprintf("Accept %s (%d%%)", p.Country, p.Share), CallbackData(p))
	return telegram.EscapeMarkdownV2(plain), tgbotapi.NewInlineKeyboardMarkup(tgbotapi.NewInlineKeyboardRow(button))
}

// groupThousands writes n with a comma every three digits: 1489000 is "1,489,000".
func groupThousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// isCountry reports whether s is two lowercase letters.
func isCountry(s string) bool {
	return len(s) == 2 && s[0] >= 'a' && s[0] <= 'z' && s[1] >= 'a' && s[1] <= 'z'
}

// isHex reports whether s is n lowercase hex digits.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}
