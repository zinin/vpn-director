package countrylists

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"
)

// The verdict file's "pending" lists the refused files that wait for the owner: the primary
// source's list of a country the size check refused, which the bot asks about with a button that
// accepts it (vpn-director.sh update --accept). It is the bot's alone: Parse, watchd's reader,
// ignores the field, so a malformed one never costs watchd its verdict.
//
//	"pending": [{"country": "by", "source": "Loyalsoldier", "fingerprint": "<64 hex>",
//	             "share": 79, "addresses": 1489000, "baseline": 1887613,
//	             "refused": "2026-12-03T03:00:41Z", "holding": "ipverse"}]

const (
	// MaxPending bounds the entries read from one verdict: the shell writes at most 16.
	MaxPending = 16
	// maxPendingShare is the largest share the size check refuses (IPSET_MIN_SHARE is 80).
	maxPendingShare = 79
	// maxPendingCount is the most addresses IPv4 holds: a count past it is no count.
	maxPendingCount = 1 << 32
	// maxPendingName bounds a source's name, in characters.
	maxPendingName = 64
)

// Pending is one refused file waiting for the owner.
type Pending struct {
	Country     string    // the country, two lowercase letters
	Source      string    // the source that gave the file (the primary one)
	Fingerprint string    // the refused list's SHA-256, 64 lowercase hex digits
	Share       int       // its share of the baseline, in percent: 0-79
	Addresses   uint64    // its address count
	Baseline    uint64    // the address count it was measured against
	Refused     time.Time // when the size check refused it
	Holding     string    // the source of the list the country's set holds meanwhile
}

// pendingFile reads the one field; the rest of the verdict is Parse's.
type pendingFile struct {
	Pending *[]json.RawMessage `json:"pending"`
}

// pendingEntry has a pointer per field so that a missing one can be told from a zero value, and
// takes the numbers raw: only digits make a count, not a string, a fraction or an exponent.
type pendingEntry struct {
	Country     *string          `json:"country"`
	Source      *string          `json:"source"`
	Fingerprint *string          `json:"fingerprint"`
	Share       *json.RawMessage `json:"share"`
	Addresses   *json.RawMessage `json:"addresses"`
	Baseline    *json.RawMessage `json:"baseline"`
	Refused     *string          `json:"refused"`
	Holding     *string          `json:"holding"`
}

// ParsePending reads the pending entries of a verdict file. An entry is taken only whole and
// within its bounds, at most MaxPending of them; skipped counts the others. A document that is no
// UTF-8 JSON object, or whose pending is no array, is an error; one without pending, or with
// null, holds none.
func ParsePending(data []byte) (pending []Pending, skipped int, err error) {
	if !utf8.Valid(data) {
		return nil, 0, errors.New("the verdict is not UTF-8")
	}
	var f pendingFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, 0, fmt.Errorf("the verdict's pending is no list of entries: %w", err)
	}
	if f.Pending == nil {
		return nil, 0, nil
	}
	for _, raw := range *f.Pending {
		if len(pending) == MaxPending {
			skipped++
			continue
		}
		entry, ok := parsePendingEntry(raw)
		if !ok {
			skipped++
			continue
		}
		pending = append(pending, entry)
	}
	return pending, skipped, nil
}

// LoadPending reads the pending entries of the verdict file at path, which Load's checks hold to:
// a regular file, no symlink, at most MaxSize bytes. A missing file is an error that errors.Is
// fs.ErrNotExist.
func LoadPending(path string) ([]Pending, int, error) {
	data, err := readVerdict(path)
	if err != nil {
		return nil, 0, err
	}
	return ParsePending(data)
}

func parsePendingEntry(raw json.RawMessage) (Pending, bool) {
	var e pendingEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		return Pending{}, false
	}
	if e.Country == nil || e.Source == nil || e.Fingerprint == nil || e.Share == nil ||
		e.Addresses == nil || e.Baseline == nil || e.Refused == nil || e.Holding == nil {
		return Pending{}, false
	}
	share, ok := wholeNumber(*e.Share, maxPendingShare)
	if !ok {
		return Pending{}, false
	}
	addresses, ok := wholeNumber(*e.Addresses, maxPendingCount)
	if !ok {
		return Pending{}, false
	}
	baseline, ok := wholeNumber(*e.Baseline, maxPendingCount)
	if !ok {
		return Pending{}, false
	}
	refused, err := time.Parse(time.RFC3339, *e.Refused)
	if err != nil {
		return Pending{}, false
	}
	if !isCountry(*e.Country) || !isFingerprint(*e.Fingerprint) || !isSourceName(*e.Source) ||
		!isSourceName(*e.Holding) {
		return Pending{}, false
	}
	return Pending{
		Country:     *e.Country,
		Source:      *e.Source,
		Fingerprint: *e.Fingerprint,
		Share:       int(share),
		Addresses:   addresses,
		Baseline:    baseline,
		Refused:     refused,
		Holding:     *e.Holding,
	}, true
}

// wholeNumber reads a JSON number of digits alone, at most max.
func wholeNumber(raw json.RawMessage, max uint64) (uint64, bool) {
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || n > max {
		return 0, false
	}
	return n, true
}

// isFingerprint reports whether s is a SHA-256 in 64 lowercase hex digits.
func isFingerprint(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isSourceName reports whether s names a source: 1-64 characters, none a control character.
func isSourceName(s string) bool {
	n := utf8.RuneCountInString(s)
	if n < 1 || n > maxPendingName {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
