// Package countrylists reads the verdict on the country lists that `vpn-director.sh update` writes
// once all countries have been tried, and judges it for watchd's notifications.
//
// The file is <data_dir>/ipsets/freshness.json:
//
//	{"version": 1, "checked": "2026-11-30T03:00:41Z", "countries": ["by", "ru"],
//	 "stale": true, "reasons": ["by: no list"]}
//
// The shell decides whether the lists are stale (lib/ipset.sh); watchd adds one rule of its own: a
// verdict more than a week old means the daily update is not running. The file only feeds a
// message and moves no route.
package countrylists

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// FileName is the verdict file under <data_dir>/ipsets/.
	FileName = "freshness.json"
	// MaxSize bounds the file: a verdict holds a few hundred bytes.
	MaxSize = 64 << 10
	// MaxReasons and MaxReasonRunes bound the reasons, which go into a Telegram message.
	MaxReasons     = 16
	MaxReasonRunes = 200
	// NotCheckedAfter is the age at which a verdict says the daily update is not running.
	NotCheckedAfter = 7 * 24 * time.Hour
	// BootGrace keeps the age rule quiet after a boot: the router may have been off for a week, and
	// the daily update writes a new verdict within a day.
	BootGrace = 24 * time.Hour
)

// Verdict is the file as the shell wrote it.
type Verdict struct {
	Checked   time.Time
	Countries []string
	Stale     bool
	Reasons   []string
}

// State is what watchd publishes. Known false is no evidence: the last known state stays.
type State struct {
	Known   bool
	Stale   bool
	Reasons []string
}

// Path is the verdict file under a data directory.
func Path(dataDir string) string {
	return filepath.Join(dataDir, "ipsets", FileName)
}

// verdictFile has a pointer per field so that a missing one can be told from a zero value.
type verdictFile struct {
	Version   *int      `json:"version"`
	Checked   *string   `json:"checked"`
	Countries *[]string `json:"countries"`
	Stale     *bool     `json:"stale"`
	Reasons   *[]string `json:"reasons"`
}

// Parse decodes a verdict file. Any departure from the contract is an error; a field the contract
// does not name is ignored.
func Parse(data []byte) (Verdict, error) {
	// encoding/json would turn bytes that are not UTF-8 into U+FFFD without a word.
	if !utf8.Valid(data) {
		return Verdict{}, errors.New("the verdict is not UTF-8")
	}
	var f verdictFile
	if err := json.Unmarshal(data, &f); err != nil {
		return Verdict{}, fmt.Errorf("the verdict is no JSON object of its fields: %w", err)
	}
	if f.Version == nil || f.Checked == nil || f.Countries == nil || f.Stale == nil || f.Reasons == nil {
		return Verdict{}, errors.New("the verdict lacks one of version, checked, countries, stale, reasons")
	}
	if *f.Version != 1 {
		return Verdict{}, fmt.Errorf("verdict version %d, want 1", *f.Version)
	}
	checked, err := time.Parse(time.RFC3339, *f.Checked)
	if err != nil {
		return Verdict{}, fmt.Errorf("verdict time %q: %w", *f.Checked, err)
	}
	for _, cc := range *f.Countries {
		if !isCountry(cc) {
			return Verdict{}, fmt.Errorf("country %q is no two lowercase letters", cc)
		}
	}
	if len(*f.Reasons) > MaxReasons {
		return Verdict{}, fmt.Errorf("%d reasons, at most %d", len(*f.Reasons), MaxReasons)
	}
	for _, reason := range *f.Reasons {
		if n := utf8.RuneCountInString(reason); n > MaxReasonRunes {
			return Verdict{}, fmt.Errorf("a reason of %d characters, at most %d", n, MaxReasonRunes)
		}
		for _, r := range reason {
			if unicode.IsControl(r) {
				return Verdict{}, errors.New("a reason holds a control character")
			}
		}
	}
	if *f.Stale != (len(*f.Reasons) > 0) {
		return Verdict{}, errors.New("stale and reasons disagree")
	}
	return Verdict{Checked: checked, Countries: *f.Countries, Stale: *f.Stale, Reasons: *f.Reasons}, nil
}

func isCountry(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'a' && cc[0] <= 'z' && cc[1] >= 'a' && cc[1] <= 'z'
}

// Load reads the verdict file at path: a regular file, no symlink, at most MaxSize bytes. A
// missing file is an error that errors.Is fs.ErrNotExist.
func Load(path string) (Verdict, error) {
	data, err := readVerdict(path)
	if err != nil {
		return Verdict{}, err
	}
	return Parse(data)
}

// readVerdict reads the verdict file at path for Load and LoadPending: a regular file, no
// symlink, at most MaxSize bytes.
func readVerdict(path string) ([]byte, error) {
	named, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !named.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is no regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// The file that was opened is the one Lstat saw: a symlink put there in between is refused.
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(named, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%s changed while it was opened", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%s holds more than %d bytes", path, MaxSize)
	}
	return data, nil
}

// Evaluate turns a verdict into the state watchd publishes at now. A verdict older than
// NotCheckedAfter means the daily update is not running, but that rule gives no evidence while VPN
// Director is stopped, before the router has been up for BootGrace, or while the clock reads
// earlier than the verdict.
func Evaluate(v Verdict, now time.Time, stopped bool, uptime time.Duration) State {
	if len(v.Countries) == 0 {
		return State{Known: true}
	}
	if v.Stale {
		return State{Known: true, Stale: true, Reasons: append([]string(nil), v.Reasons...)}
	}
	// A clock behind the verdict - a boot before NTP - cannot age it: no evidence, or a "not
	// checked" state would turn fresh now and stale again once the clock is right.
	if now.Before(v.Checked) {
		return State{}
	}
	if now.Sub(v.Checked) > NotCheckedAfter {
		if stopped || uptime < BootGrace {
			return State{}
		}
		return State{Known: true, Stale: true, Reasons: []string{NotCheckedReason(v.Checked)}}
	}
	return State{Known: true}
}

// NotCheckedReason is the reason of a verdict that the daily update has not renewed.
func NotCheckedReason(checked time.Time) string {
	return "country lists not checked since " + checked.UTC().Format("2006-01-02") + ": the daily update is not running"
}
