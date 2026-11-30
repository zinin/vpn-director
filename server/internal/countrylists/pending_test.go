package countrylists

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fingerprint is a made-up refused file's fingerprint.
const fingerprint = "61b32aaf7b68d55f43fb6f9876e9cb5432a7b5e7d3e67439e9630068fb47c0b8"

// goodEntry is a pending entry as ipset_verdict_write writes it.
func goodEntry() map[string]any {
	return map[string]any{
		"country":     "by",
		"source":      "Loyalsoldier",
		"fingerprint": fingerprint,
		"share":       75,
		"addresses":   768,
		"baseline":    1024,
		"refused":     "2026-01-31T00:00:00Z",
		"holding":     "ipverse",
	}
}

// verdictWithPending is a valid verdict file whose pending holds the entries given.
func verdictWithPending(t *testing.T, entries ...any) []byte {
	t.Helper()
	return verdictWith(t, func(f map[string]any) { f["pending"] = entries })
}

func TestParsePendingTakesAWholeEntry(t *testing.T) {
	pending, skipped, err := ParsePending(verdictWithPending(t, goodEntry()))
	if err != nil || skipped != 0 || len(pending) != 1 {
		t.Fatalf("ParsePending = %+v, %d, %v", pending, skipped, err)
	}
	want := Pending{
		Country: "by", Source: "Loyalsoldier", Fingerprint: fingerprint, Share: 75,
		Addresses: 768, Baseline: 1024, Refused: time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC),
		Holding: "ipverse",
	}
	if got := pending[0]; got != want {
		t.Errorf("entry = %+v, want %+v", got, want)
	}
}

func TestParsePendingSkipsABadEntry(t *testing.T) {
	cases := map[string]func(map[string]any){
		"country BY":          func(e map[string]any) { e["country"] = "BY" },
		"country b":           func(e map[string]any) { e["country"] = "b" },
		"no country":          func(e map[string]any) { delete(e, "country") },
		"fingerprint of 63":   func(e map[string]any) { e["fingerprint"] = fingerprint[:63] },
		"fingerprint upper":   func(e map[string]any) { e["fingerprint"] = strings.ToUpper(fingerprint) },
		"fingerprint with g":  func(e map[string]any) { e["fingerprint"] = "g" + fingerprint[1:] },
		"share 80":            func(e map[string]any) { e["share"] = 80 },
		"share -1":            func(e map[string]any) { e["share"] = -1 },
		"share 79.5":          func(e map[string]any) { e["share"] = 79.5 },
		"share as text":       func(e map[string]any) { e["share"] = "75" },
		"addresses past 2^32": func(e map[string]any) { e["addresses"] = 4294967297 },
		"baseline missing":    func(e map[string]any) { delete(e, "baseline") },
		"refused yesterday":   func(e map[string]any) { e["refused"] = "yesterday" },
		"source with a bell":  func(e map[string]any) { e["source"] = "Loyal\u0007soldier" },
		"source empty":        func(e map[string]any) { e["source"] = "" },
		"holding of 65":       func(e map[string]any) { e["holding"] = strings.Repeat("x", 65) },
		"an entry no object":  nil,
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			var bad any = "not an object"
			if change != nil {
				entry := goodEntry()
				change(entry)
				bad = entry
			}
			pending, skipped, err := ParsePending(verdictWithPending(t, bad, goodEntry()))
			if err != nil {
				t.Fatalf("ParsePending: %v", err)
			}
			if skipped != 1 || len(pending) != 1 || pending[0].Country != "by" || pending[0].Share != 75 {
				t.Errorf("ParsePending = %+v, skipped %d; want the good entry alone, 1 skipped", pending, skipped)
			}
		})
	}
}

func TestParsePendingWithoutTheField(t *testing.T) {
	for name, data := range map[string][]byte{
		"no pending":   []byte(validVerdict),
		"pending null": verdictWith(t, func(f map[string]any) { f["pending"] = nil }),
		"pending []":   verdictWithPending(t),
	} {
		t.Run(name, func(t *testing.T) {
			pending, skipped, err := ParsePending(data)
			if err != nil || skipped != 0 || len(pending) != 0 {
				t.Errorf("ParsePending = %+v, %d, %v; want nothing", pending, skipped, err)
			}
		})
	}
}

func TestParsePendingRefusesADocument(t *testing.T) {
	for name, data := range map[string][]byte{
		"not UTF-8":         []byte("{\"pending\": [\"\xff\"]}"),
		"not JSON":          []byte("not json"),
		"an array":          []byte("[]"),
		"pending an object": verdictWith(t, func(f map[string]any) { f["pending"] = map[string]any{} }),
		"pending a string":  verdictWith(t, func(f map[string]any) { f["pending"] = "by" }),
	} {
		t.Run(name, func(t *testing.T) {
			if pending, _, err := ParsePending(data); err == nil {
				t.Errorf("ParsePending accepted it: %+v", pending)
			}
		})
	}
}

func TestParsePendingKeepsSixteen(t *testing.T) {
	entries := make([]any, MaxPending+1)
	for i := range entries {
		entries[i] = goodEntry()
	}
	pending, skipped, err := ParsePending(verdictWithPending(t, entries...))
	if err != nil || len(pending) != MaxPending || skipped != 1 {
		t.Errorf("ParsePending = %d entries, %d skipped, %v; want %d and 1", len(pending), skipped, err, MaxPending)
	}
}

func TestParseIgnoresPending(t *testing.T) {
	data := verdictWith(t, func(f map[string]any) { f["pending"] = "malformed" })
	if _, err := Parse(data); err != nil {
		t.Fatalf("Parse refused a verdict over its pending: %v", err)
	}
}

func TestLoadPendingRefusesWhatLoadRefuses(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, FileName)
	data, err := json.Marshal(map[string]any{"version": 1, "pending": []any{goodEntry()}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valid, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if pending, _, err := LoadPending(valid); err != nil || len(pending) != 1 {
		t.Fatalf("LoadPending(valid) = %+v, %v", pending, err)
	}

	if _, _, err := LoadPending(filepath.Join(dir, "missing.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadPending(missing) = %v, want an error that is fs.ErrNotExist", err)
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPending(link); err == nil {
		t.Error("LoadPending followed a symlink")
	}

	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, append(data, []byte(strings.Repeat(" ", MaxSize))...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPending(big); err == nil {
		t.Error("LoadPending read a file over MaxSize")
	}
}
