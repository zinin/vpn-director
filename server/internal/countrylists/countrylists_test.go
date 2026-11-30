package countrylists

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// validVerdict is the spec's example of the file update writes.
const validVerdict = `{"version": 1, "checked": "2026-11-30T03:00:41Z", "countries": ["by", "ru"], "stale": true,
 "reasons": ["by: no list from Loyalsoldier since 2026-11-20, on ipverse; Loyalsoldier refused: 71% of its previous list"]}`

// verdictWith is a valid verdict file with change applied to its fields.
func verdictWith(t *testing.T, change func(map[string]any)) []byte {
	t.Helper()
	fields := map[string]any{
		"version":   1,
		"checked":   "2026-11-30T03:00:41Z",
		"countries": []any{"by", "ru"},
		"stale":     true,
		"reasons":   []any{"by: no list"},
	}
	change(fields)
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParse_TheContract(t *testing.T) {
	v, err := Parse([]byte(validVerdict))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if want := time.Date(2026, 11, 30, 3, 0, 41, 0, time.UTC); !v.Checked.Equal(want) {
		t.Errorf("Checked = %v, want %v", v.Checked, want)
	}
	if !reflect.DeepEqual(v.Countries, []string{"by", "ru"}) {
		t.Errorf("Countries = %q", v.Countries)
	}
	if !v.Stale || len(v.Reasons) != 1 || !strings.HasPrefix(v.Reasons[0], "by: no list from Loyalsoldier") {
		t.Errorf("Stale = %v, Reasons = %q", v.Stale, v.Reasons)
	}
}

func TestParse_Bounds(t *testing.T) {
	// 16 reasons of 200 runes each, multi-byte ones: the bound counts characters, not bytes.
	reasons := make([]any, MaxReasons)
	for i := range reasons {
		reasons[i] = strings.Repeat("ж", MaxReasonRunes)
	}
	data := verdictWith(t, func(f map[string]any) { f["reasons"] = reasons })
	if _, err := Parse(data); err != nil {
		t.Fatalf("Parse refused reasons at their bounds: %v", err)
	}
	fresh := verdictWith(t, func(f map[string]any) { f["stale"] = false; f["reasons"] = []any{} })
	if v, err := Parse(fresh); err != nil || v.Stale || len(v.Reasons) != 0 {
		t.Fatalf("Parse(fresh) = %+v, %v", v, err)
	}
	unknown := verdictWith(t, func(f map[string]any) { f["note"] = "a field a later shell may add" })
	if _, err := Parse(unknown); err != nil {
		t.Fatalf("Parse refused an unknown field: %v", err)
	}
}

func TestParse_Refuses(t *testing.T) {
	seventeen := make([]any, MaxReasons+1)
	for i := range seventeen {
		seventeen[i] = "ru: no list"
	}
	cases := map[string][]byte{
		"version 2":               verdictWith(t, func(f map[string]any) { f["version"] = 2 }),
		"no version":              verdictWith(t, func(f map[string]any) { delete(f, "version") }),
		"no checked":              verdictWith(t, func(f map[string]any) { delete(f, "checked") }),
		"checked yesterday":       verdictWith(t, func(f map[string]any) { f["checked"] = "yesterday" }),
		"no countries":            verdictWith(t, func(f map[string]any) { delete(f, "countries") }),
		"country RU":              verdictWith(t, func(f map[string]any) { f["countries"] = []any{"RU"} }),
		"country rus":             verdictWith(t, func(f map[string]any) { f["countries"] = []any{"rus"} }),
		"no stale":                verdictWith(t, func(f map[string]any) { delete(f, "stale") }),
		"no reasons":              verdictWith(t, func(f map[string]any) { delete(f, "reasons") }),
		"17 reasons":              verdictWith(t, func(f map[string]any) { f["reasons"] = seventeen }),
		"a reason of 201 runes":   verdictWith(t, func(f map[string]any) { f["reasons"] = []any{strings.Repeat("ж", MaxReasonRunes+1)} }),
		"a reason with a newline": verdictWith(t, func(f map[string]any) { f["reasons"] = []any{"ru: no list\nforged"} }),
		"stale without a reason":  verdictWith(t, func(f map[string]any) { f["reasons"] = []any{} }),
		"fresh with a reason":     verdictWith(t, func(f map[string]any) { f["stale"] = false }),
		"not JSON":                []byte("not json"),
		"an array":                []byte("[]"),
		"a reason not UTF-8":      []byte(`{"version":1,"checked":"2026-11-30T03:00:41Z","countries":["ru"],"stale":true,"reasons":["ru: ` + "\xff" + `"]}`),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if v, err := Parse(data); err == nil {
				t.Fatalf("Parse accepted it: %+v", v)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, FileName)
	if err := os.WriteFile(valid, []byte(validVerdict), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := Load(valid); err != nil || len(v.Countries) != 2 {
		t.Fatalf("Load(valid) = %+v, %v", v, err)
	}

	if _, err := Load(filepath.Join(dir, "missing.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load(missing) = %v, want an error that is fs.ErrNotExist", err)
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Error("Load followed a symlink")
	}

	if _, err := Load(dir); err == nil {
		t.Error("Load read a directory")
	}

	big := filepath.Join(dir, "big.json")
	padded := validVerdict + strings.Repeat(" ", MaxSize+1-len(validVerdict))
	if err := os.WriteFile(big, []byte(padded), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil {
		t.Errorf("Load read a file of %d bytes", len(padded))
	}
}

func TestPath(t *testing.T) {
	if got, want := Path("/opt/vpn-director/data"), "/opt/vpn-director/data/ipsets/freshness.json"; got != want {
		t.Errorf("Path = %q, want %q", got, want)
	}
}

func TestEvaluate(t *testing.T) {
	checked := time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)
	fresh := Verdict{Checked: checked, Countries: []string{"ru"}}
	stale := Verdict{Checked: checked, Countries: []string{"ru"}, Stale: true, Reasons: []string{"ru: no list"}}
	none := Verdict{Checked: checked}
	notChecked := []string{"country lists not checked since 2026-11-30: the daily update is not running"}
	day := 24 * time.Hour
	cases := []struct {
		name    string
		v       Verdict
		now     time.Time
		stopped bool
		uptime  time.Duration
		want    State
	}{
		{"no countries", none, checked.Add(30 * day), false, 48 * time.Hour, State{Known: true}},
		{"stale", stale, checked.Add(day), false, 48 * time.Hour, State{Known: true, Stale: true, Reasons: []string{"ru: no list"}}},
		{"not checked for 8 days", fresh, checked.Add(8 * day), false, 48 * time.Hour, State{Known: true, Stale: true, Reasons: notChecked}},
		{"not checked, stopped", fresh, checked.Add(8 * day), true, 48 * time.Hour, State{}},
		{"not checked, up for an hour", fresh, checked.Add(8 * day), false, time.Hour, State{}},
		{"checked 6 days ago", fresh, checked.Add(6 * day), false, 48 * time.Hour, State{Known: true}},
		// A clock behind the verdict - a boot before NTP - cannot age it: no evidence, so a "not
		// checked" state is not flipped to fresh and back a day later.
		{"a clock behind the verdict", fresh, checked.Add(-day), false, 48 * time.Hour, State{}},
		{"a stale verdict and a clock behind it", stale, checked.Add(-day), false, 48 * time.Hour, State{Known: true, Stale: true, Reasons: []string{"ru: no list"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Evaluate(c.v, c.now, c.stopped, c.uptime); !reflect.DeepEqual(got, c.want) {
				t.Errorf("Evaluate = %+v, want %+v", got, c.want)
			}
		})
	}
	if got := NotCheckedReason(checked); got != notChecked[0] {
		t.Errorf("NotCheckedReason = %q", got)
	}
}
