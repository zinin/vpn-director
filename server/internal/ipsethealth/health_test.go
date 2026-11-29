package ipsethealth

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestValidCountryCode_MatchesShellList(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "router", "opt", "vpn-director", "lib", "ipset.sh"))
	if err != nil {
		t.Fatalf("read lib/ipset.sh: %v", err)
	}
	re := regexp.MustCompile(`(?s)ALL_COUNTRY_CODES='([^']+)'`)
	m := re.FindSubmatch(raw)
	if m == nil {
		t.Fatal("ALL_COUNTRY_CODES not found in lib/ipset.sh")
	}
	shellCodes := strings.Fields(string(m[1]))
	sort.Strings(shellCodes)
	if len(shellCodes) != 249 {
		t.Fatalf("expected 249 shell country codes, got %d", len(shellCodes))
	}

	var goCodes []string
	for code := range countryCodes {
		goCodes = append(goCodes, code)
	}
	sort.Strings(goCodes)

	if !reflect.DeepEqual(goCodes, shellCodes) {
		t.Fatalf("Go country codes (%d) differ from shell ALL_COUNTRY_CODES (%d)", len(goCodes), len(shellCodes))
	}
	if !ValidCountryCode("ru") || ValidCountryCode("RU") || ValidCountryCode("zz") || ValidCountryCode("usa") {
		t.Fatal("ValidCountryCode sanity checks failed")
	}
}

func TestEvaluator_CachesDumpValidationByStat(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1795900800, 0)
	dumpPath := filepath.Join(dir, "ru.dump")
	validContent := "create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\n"
	if err := os.WriteFile(dumpPath, []byte(validContent), 0644); err != nil {
		t.Fatal(err)
	}
	mt := now.Add(-24 * time.Hour)
	if err := os.Chtimes(dumpPath, mt, mt); err != nil {
		t.Fatal(err)
	}

	eval := NewEvaluator()
	reads := 0
	eval.onDumpRead = func() { reads++ }

	r1 := eval.Evaluate(dir, []string{"ru"}, now)
	if !r1.Healthy || reads != 1 {
		t.Fatalf("first evaluate: healthy=%v reads=%d, want true and 1", r1.Healthy, reads)
	}

	r2 := eval.Evaluate(dir, []string{"ru"}, now)
	if !r2.Healthy || reads != 1 {
		t.Fatalf("second evaluate: healthy=%v reads=%d, want true and cached (1)", r2.Healthy, reads)
	}

	// Modify content + mtime -> cache invalidates and catches corruption
	if err := os.WriteFile(dumpPath, []byte("not a valid dump\n"), 0644); err != nil {
		t.Fatal(err)
	}
	mt2 := now.Add(-1 * time.Hour)
	if err := os.Chtimes(dumpPath, mt2, mt2); err != nil {
		t.Fatal(err)
	}

	r3 := eval.Evaluate(dir, []string{"ru"}, now)
	if r3.Healthy || reads != 2 {
		t.Fatalf("third evaluate after corrupt write: healthy=%v reasons=%v reads=%d", r3.Healthy, r3.Reasons, reads)
	}
	wantReasons := []string{"ru: cache dump unreadable or corrupt"}
	if !reflect.DeepEqual(r3.Reasons, wantReasons) {
		t.Fatalf("reasons = %v, want %v", r3.Reasons, wantReasons)
	}
}

func TestEvaluate_DirectoryAtDumpOrStatePath(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "ru.dump"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "state.json"), 0755); err != nil {
		t.Fatal(err)
	}

	r := Evaluate(dir, []string{"ru"}, time.Unix(1795900800, 0))
	if r.Healthy {
		t.Fatal("expected unhealthy when directories sit at dump and state.json paths")
	}
	want := []string{"ru: cache dump unreadable or corrupt", "state.json is unreadable or corrupt"}
	if !reflect.DeepEqual(r.Reasons, want) {
		t.Fatalf("reasons = %v, want %v", r.Reasons, want)
	}
}

func TestEvaluate_DumpValidationEdgeCases(t *testing.T) {
	now := time.Unix(1795900800, 0)
	mt := now.Add(-24 * time.Hour)

	cases := []struct {
		name    string
		content string
		healthy bool
	}{
		{
			name:    "valid_cidr_and_bare_ipv4",
			content: "create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/24\nadd ru 203.0.113.7\n",
			healthy: true,
		},
		{
			name:    "leading_zero_octet",
			content: "create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 01.2.3.4\n",
			healthy: false,
		},
		{
			name:    "prefix_zero",
			content: "create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/0\n",
			healthy: false,
		},
		{
			name:    "prefix_33",
			content: "create ru hash:net family inet hashsize 1024 maxelem 1024\nadd ru 192.0.2.0/33\n",
			healthy: false,
		},
		{
			name:    "wrong_set_name",
			content: "create us hash:net family inet hashsize 1024 maxelem 1024\nadd us 192.0.2.0/24\n",
			healthy: false,
		},
		{
			name:    "zero_adds",
			content: "create ru hash:net family inet hashsize 1024 maxelem 1024\n",
			healthy: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "ru.dump")
			if err := os.WriteFile(p, []byte(tc.content), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, mt, mt); err != nil {
				t.Fatal(err)
			}
			r := Evaluate(dir, []string{"ru"}, now)
			if r.Healthy != tc.healthy {
				t.Fatalf("Healthy = %v (reasons=%v), want %v", r.Healthy, r.Reasons, tc.healthy)
			}
		})
	}
}
