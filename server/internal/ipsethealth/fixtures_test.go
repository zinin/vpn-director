package ipsethealth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

type fixtureMeta struct {
	Now    int64                       `json:"now"`
	Config vpnconfig.VPNDirectorConfig `json:"config"`
	MTimes map[string]int64            `json:"mtimes"`
}

type fixtureWant struct {
	Countries   []string `json:"countries"`
	Initialized bool     `json:"initialized"`
	Healthy     bool     `json:"healthy"`
	Reasons     []string `json:"reasons"`
}

func TestEvaluate_SharedFixtures(t *testing.T) {
	fixturesRoot := filepath.Join("..", "..", "..", "testdata", "ipset_health")
	entries, err := os.ReadDir(fixturesRoot)
	if err != nil {
		t.Fatalf("read fixtures dir: %v", err)
	}
	var cases []string
	for _, entry := range entries {
		if entry.IsDir() {
			cases = append(cases, entry.Name())
		}
	}
	sort.Strings(cases)
	if len(cases) < 13 {
		t.Fatalf("expected at least 13 fixture cases, got %d", len(cases))
	}

	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			caseDir := filepath.Join(fixturesRoot, name)
			metaRaw, err := os.ReadFile(filepath.Join(caseDir, "meta.json"))
			if err != nil {
				t.Fatalf("read meta.json: %v", err)
			}
			var meta fixtureMeta
			if err := json.Unmarshal(metaRaw, &meta); err != nil {
				t.Fatalf("parse meta.json: %v", err)
			}

			wantRaw, err := os.ReadFile(filepath.Join(caseDir, "want.json"))
			if err != nil {
				t.Fatalf("read want.json: %v", err)
			}
			var want fixtureWant
			if err := json.Unmarshal(wantRaw, &want); err != nil {
				t.Fatalf("parse want.json: %v", err)
			}

			workDir := filepath.Join(t.TempDir(), "ipsets")
			srcIPsets := filepath.Join(caseDir, "ipsets")
			if srcEntries, err := os.ReadDir(srcIPsets); err == nil {
				if err := os.MkdirAll(workDir, 0755); err != nil {
					t.Fatal(err)
				}
				for _, f := range srcEntries {
					data, err := os.ReadFile(filepath.Join(srcIPsets, f.Name()))
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(workDir, f.Name()), data, 0644); err != nil {
						t.Fatal(err)
					}
				}
			}

			for fname, ts := range meta.MTimes {
				mt := time.Unix(ts, 0)
				if err := os.Chtimes(filepath.Join(workDir, fname), mt, mt); err != nil {
					t.Fatalf("chtimes %s: %v", fname, err)
				}
			}

			gotCountries := ConfiguredCountries(&meta.Config)
			if len(want.Countries) == 0 && len(gotCountries) == 0 {
				// both empty
			} else if !reflect.DeepEqual(gotCountries, want.Countries) {
				t.Fatalf("ConfiguredCountries = %v, want %v", gotCountries, want.Countries)
			}

			eval := NewEvaluator()
			report := eval.Evaluate(workDir, gotCountries, time.Unix(meta.Now, 0))
			if report.Initialized != want.Initialized {
				t.Errorf("Initialized = %v, want %v", report.Initialized, want.Initialized)
			}
			if report.Healthy != want.Healthy {
				t.Errorf("Healthy = %v, want %v (reasons=%v)", report.Healthy, want.Healthy, report.Reasons)
			}
			if len(want.Reasons) == 0 && len(report.Reasons) == 0 {
				// both empty
			} else if !reflect.DeepEqual(report.Reasons, want.Reasons) {
				t.Errorf("Reasons = %#v, want %#v", report.Reasons, want.Reasons)
			}
		})
	}
}
