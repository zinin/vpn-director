// Package ipsethealth evaluates the integrity and freshness of country ipset
// dumps and state.json written by router/opt/vpn-director/lib/ipset.sh.
package ipsethealth

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxDownloadAge is the maximum allowed age since the last accepted download
	// for any configured country (7 days).
	MaxDownloadAge = 7 * 24 * time.Hour

	// MaxUnchangedAge is the maximum allowed age since the last content change
	// across all configured countries (14 days).
	MaxUnchangedAge = 14 * 24 * time.Hour
)

// Report is the result of evaluating configured country ipsets at a point in time.
type Report struct {
	Countries   []string
	Initialized bool
	Healthy     bool
	Reasons     []string
}

type dumpCacheKey struct {
	path string
	set  string
}

type dumpCacheEntry struct {
	size    int64
	modTime time.Time
	valid   bool
}

// Evaluator evaluates country ipset health and caches dump content validation
// across ticks while a dump file's (size, modTime) is unchanged.
type Evaluator struct {
	mu         sync.Mutex
	dumpCache  map[dumpCacheKey]dumpCacheEntry
	onDumpRead func() // test hook incremented on actual dump file reads
}

// NewEvaluator constructs an Evaluator with an empty dump validation cache.
func NewEvaluator() *Evaluator {
	return &Evaluator{
		dumpCache: make(map[dumpCacheKey]dumpCacheEntry),
	}
}

// Evaluate is a stateless convenience wrapper around NewEvaluator().Evaluate.
func Evaluate(ipsetsDir string, countries []string, now time.Time) Report {
	return NewEvaluator().Evaluate(ipsetsDir, countries, now)
}

type stateFileDoc struct {
	Version   int                        `json:"version"`
	Countries map[string]json.RawMessage `json:"countries"`
}

type countryStateDoc struct {
	ActiveSource   string                     `json:"active_source"`
	LastAcceptedAt json.RawMessage            `json:"last_accepted_at"`
	Sources        map[string]json.RawMessage `json:"sources"`
}

type sourceStateDoc struct {
	LastChangedAt json.RawMessage `json:"last_changed_at"`
}

// Evaluate checks dump files and state.json under ipsetsDir for the given
// configured country codes against now.
func (e *Evaluator) Evaluate(ipsetsDir string, countries []string, now time.Time) Report {
	initialized := isDirInitialized(ipsetsDir)
	sorted := uniqueSorted(countries)
	if len(sorted) == 0 {
		return Report{
			Countries:   nil,
			Initialized: initialized,
			Healthy:     true,
		}
	}

	var reasons []string
	validDumps := make(map[string]time.Time, len(sorted))

	// 1. Dump existence & structural validation per country
	for _, cc := range sorted {
		dumpPath := filepath.Join(ipsetsDir, cc+".dump")
		info, err := os.Stat(dumpPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Distinguish broken symlink from absent path: Lstat tells them apart.
				if _, lerr := os.Lstat(dumpPath); lerr == nil {
					reasons = append(reasons, cc+": cache dump unreadable or corrupt")
				} else {
					reasons = append(reasons, cc+": cache dump missing")
				}
			} else {
				reasons = append(reasons, cc+": cache dump unreadable or corrupt")
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			reasons = append(reasons, cc+": cache dump unreadable or corrupt")
			continue
		}
		if e.validateDumpCached(dumpPath, cc, info.Size(), info.ModTime()) {
			validDumps[cc] = info.ModTime()
		} else {
			reasons = append(reasons, cc+": cache dump unreadable or corrupt")
		}
	}

	// 2. state.json validation (absent is allowed for upgrade grace)
	statePath := filepath.Join(ipsetsDir, "state.json")
	statePresent := false
	stateOK := false
	var stateDoc stateFileDoc

	if _, lerr := os.Lstat(statePath); lerr == nil {
		statePresent = true
		doc, ok := loadStateFile(statePath)
		if ok {
			stateOK = true
			stateDoc = doc
		} else {
			reasons = append(reasons, "state.json is unreadable or corrupt")
		}
	}

	// 3 & 4. Download recency (>7d per country) and content freshness (>14d across all countries)
	nowSec := now.Unix()
	maxDownloadSec := int64(MaxDownloadAge / time.Second)
	maxUnchangedSec := int64(MaxUnchangedAge / time.Second)

	if !statePresent || stateOK {
		var newestChange int64
		haveChange := false

		for _, cc := range sorted {
			var accepted int64
			var changed int64
			if stateOK {
				accepted, changed = extractCountryTimestamps(stateDoc.Countries[cc])
			}

			if accepted > 0 {
				if nowSec > accepted && (nowSec-accepted) > maxDownloadSec {
					days := (nowSec - accepted) / 86400
					reasons = append(reasons, fmt.Sprintf("%s: no accepted download for %dd (>7d)", cc, days))
				}
			} else if mt, ok := validDumps[cc]; ok {
				mtSec := mt.Unix()
				if nowSec > mtSec && (nowSec-mtSec) > maxDownloadSec {
					days := (nowSec - mtSec) / 86400
					reasons = append(reasons, fmt.Sprintf("%s: no accepted download for %dd (>7d)", cc, days))
				}
			}

			if changed > 0 {
				if !haveChange || changed > newestChange {
					newestChange = changed
					haveChange = true
				}
			}
		}

		if haveChange && nowSec > newestChange && (nowSec-newestChange) > maxUnchangedSec {
			days := (nowSec - newestChange) / 86400
			reasons = append(reasons, fmt.Sprintf("country IP lists unchanged for %dd (>14d)", days))
		}
	}

	return Report{
		Countries:   sorted,
		Initialized: initialized,
		Healthy:     len(reasons) == 0,
		Reasons:     reasons,
	}
}

func isDirInitialized(ipsetsDir string) bool {
	if ipsetsDir == "" {
		return false
	}
	entries, err := os.ReadDir(ipsetsDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		name := entry.Name()
		if name != "state.json" && !strings.HasSuffix(name, ".dump") {
			continue
		}
		info, err := os.Stat(filepath.Join(ipsetsDir, name))
		if err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func loadStateFile(path string) (stateFileDoc, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return stateFileDoc{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return stateFileDoc{}, false
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return stateFileDoc{}, false
	}
	verRaw, ok := top["version"]
	if !ok {
		return stateFileDoc{}, false
	}
	var ver int
	if err := json.Unmarshal(verRaw, &ver); err != nil || ver != 1 {
		return stateFileDoc{}, false
	}
	countriesRaw, ok := top["countries"]
	if !ok {
		return stateFileDoc{}, false
	}
	trimmed := bytes.TrimSpace(countriesRaw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return stateFileDoc{}, false
	}
	var countries map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &countries); err != nil || countries == nil {
		return stateFileDoc{}, false
	}
	return stateFileDoc{Version: ver, Countries: countries}, true
}

func extractCountryTimestamps(raw json.RawMessage) (accepted, changed int64) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return 0, 0
	}
	var c countryStateDoc
	if err := json.Unmarshal(trimmed, &c); err != nil {
		return 0, 0
	}
	accepted = parsePositiveInt(c.LastAcceptedAt)
	if c.ActiveSource != "" && c.Sources != nil {
		if srcRaw, ok := c.Sources[c.ActiveSource]; ok {
			srcTrimmed := bytes.TrimSpace(srcRaw)
			if len(srcTrimmed) > 0 && srcTrimmed[0] == '{' {
				var s sourceStateDoc
				if err := json.Unmarshal(srcTrimmed, &s); err == nil {
					changed = parsePositiveInt(s.LastChangedAt)
				}
			}
		}
	}
	return accepted, changed
}

func parsePositiveInt(raw json.RawMessage) int64 {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0
	}
	// Reject floats, strings, booleans, negative numbers, and leading zeros.
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func (e *Evaluator) validateDumpCached(path, setName string, size int64, modTime time.Time) bool {
	key := dumpCacheKey{path: path, set: setName}
	e.mu.Lock()
	if entry, ok := e.dumpCache[key]; ok && entry.size == size && entry.modTime.Equal(modTime) {
		e.mu.Unlock()
		return entry.valid
	}
	onRead := e.onDumpRead
	e.mu.Unlock()

	if onRead != nil {
		onRead()
	}
	valid := validateDumpFile(path, setName)

	e.mu.Lock()
	e.dumpCache[key] = dumpCacheEntry{size: size, modTime: modTime, valid: valid}
	e.mu.Unlock()
	return valid
}

func validateDumpFile(path, setName string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Support long lines safely while bounding memory.
	scanner.Buffer(make([]byte, 0, 4096), 64*1024)

	headerPrefix := "create " + setName + " "
	lineNum := 0
	adds := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if lineNum == 1 {
			if !strings.HasPrefix(line, headerPrefix) {
				return false
			}
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "add" || fields[1] != setName || !isStrictIPv4OrCIDR(fields[2]) {
			return false
		}
		adds++
	}
	if err := scanner.Err(); err != nil {
		return false
	}
	return lineNum >= 2 && adds >= 1
}

// isStrictIPv4OrCIDR validates a.b.c.d or a.b.c.d/p with octets 0..255 (no leading
// zeros) and prefix 1..32 (no leading zeros), matching _ipset_validate_dump in
// router/opt/vpn-director/lib/ipset.sh.
func isStrictIPv4OrCIDR(s string) bool {
	addr := s
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		addr = s[:idx]
		pstr := s[idx+1:]
		if len(pstr) == 0 || pstr[0] == '0' {
			return false
		}
		for i := 0; i < len(pstr); i++ {
			if pstr[i] < '0' || pstr[i] > '9' {
				return false
			}
		}
		p, err := strconv.Atoi(pstr)
		if err != nil || p < 1 || p > 32 {
			return false
		}
	}
	parts := strings.Split(addr, ".")
	if len(parts) != 4 {
		return false
	}
	for _, oct := range parts {
		if len(oct) == 0 || (len(oct) > 1 && oct[0] == '0') {
			return false
		}
		for i := 0; i < len(oct); i++ {
			if oct[i] < '0' || oct[i] > '9' {
				return false
			}
		}
		v, err := strconv.Atoi(oct)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}
