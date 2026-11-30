package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zinin/vpn-director/server/internal/countrylists"
	"github.com/zinin/vpn-director/server/internal/watchdapi"
)

var verdictChecked = time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)

const (
	freshVerdict = `{"version":1,"checked":"2026-11-30T03:00:00Z","countries":["ru"],"stale":false,"reasons":[]}`
	staleVerdict = `{"version":1,"checked":"2026-11-30T03:00:00Z","countries":["ru"],"stale":true,"reasons":["ru: no list"]}`
)

// writeVerdict puts body where update writes the verdict under dataDir.
func writeVerdict(t *testing.T, dataDir, body string) {
	t.Helper()
	path := countrylists.Path(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// verdictReader is countryListsReader over dataDir, with the stopped marker in it, the uptime
// given and the clock at now.
func verdictReader(dataDir string, uptime time.Duration, now time.Time) func() countrylists.State {
	return countryListsReader(
		func() (string, error) { return dataDir, nil },
		filepath.Join(dataDir, "stopped"),
		func() (time.Duration, error) { return uptime, nil },
		func() time.Time { return now },
	)
}

func captureLogs(t *testing.T) *runtimeLog {
	t.Helper()
	var logs runtimeLog
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	return &logs
}

func TestCountryListsReader_MissingFileIsNoEvidence(t *testing.T) {
	logs := captureLogs(t)
	read := verdictReader(t.TempDir(), 48*time.Hour, verdictChecked.Add(time.Hour))
	if got := read(); !reflect.DeepEqual(got, countrylists.State{}) {
		t.Fatalf("state = %+v, want no evidence", got)
	}
	if logs.String() != "" {
		t.Fatalf("a missing verdict was logged: %s", logs.String())
	}
}

func TestCountryListsReader_UnknownDataDirIsNoEvidence(t *testing.T) {
	read := countryListsReader(
		func() (string, error) { return "", errors.New("no configuration") },
		filepath.Join(t.TempDir(), "stopped"),
		func() (time.Duration, error) { return 48 * time.Hour, nil },
		time.Now,
	)
	if got := read(); !reflect.DeepEqual(got, countrylists.State{}) {
		t.Fatalf("state = %+v, want no evidence", got)
	}
}

func TestCountryListsReader_ReadsTheVerdict(t *testing.T) {
	dir := t.TempDir()
	writeVerdict(t, dir, staleVerdict)
	got := verdictReader(dir, 48*time.Hour, verdictChecked.Add(time.Hour))()
	want := countrylists.State{Known: true, Stale: true, Reasons: []string{"ru: no list"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("state = %+v, want %+v", got, want)
	}
}

func TestCountryListsReader_AgeRuleWaitsWhileStopped(t *testing.T) {
	dir := t.TempDir()
	writeVerdict(t, dir, freshVerdict)
	marker := filepath.Join(dir, "stopped")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	read := verdictReader(dir, 48*time.Hour, verdictChecked.Add(8*24*time.Hour))
	if got := read(); !reflect.DeepEqual(got, countrylists.State{}) {
		t.Fatalf("stopped: state = %+v, want no evidence", got)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	want := countrylists.State{Known: true, Stale: true, Reasons: []string{countrylists.NotCheckedReason(verdictChecked)}}
	if got := read(); !reflect.DeepEqual(got, want) {
		t.Fatalf("running: state = %+v, want %+v", got, want)
	}
}

func TestCountryListsReader_AgeRuleWaitsForADayOfUptime(t *testing.T) {
	dir := t.TempDir()
	writeVerdict(t, dir, freshVerdict)
	read := verdictReader(dir, time.Hour, verdictChecked.Add(8*24*time.Hour))
	if got := read(); !reflect.DeepEqual(got, countrylists.State{}) {
		t.Fatalf("state = %+v, want no evidence", got)
	}
}

func TestCountryListsReader_WarnsOncePerInvalidFile(t *testing.T) {
	logs := captureLogs(t)
	dir := t.TempDir()
	writeVerdict(t, dir, "not json")
	read := verdictReader(dir, 48*time.Hour, verdictChecked.Add(time.Hour))
	for i := 0; i < 2; i++ {
		if got := read(); !reflect.DeepEqual(got, countrylists.State{}) {
			t.Fatalf("state = %+v, want no evidence", got)
		}
	}
	const warning = "Country lists verdict file is invalid; ignoring it"
	if n := strings.Count(logs.String(), warning); n != 1 {
		t.Fatalf("one invalid file warned %d times: %s", n, logs.String())
	}
	writeVerdict(t, dir, "still not json at all")
	read()
	if n := strings.Count(logs.String(), warning); n != 2 {
		t.Fatalf("a rewritten invalid file warned %d times in all, want 2: %s", n, logs.String())
	}
}

func TestReadUptime_ReadsProc(t *testing.T) {
	if _, err := os.Stat("/proc/uptime"); err != nil {
		t.Skip("no /proc/uptime here")
	}
	uptime, err := readUptime()
	if err != nil || uptime <= 0 {
		t.Fatalf("readUptime = %s, %v", uptime, err)
	}
}

func TestPublishCountryLists_PublishesKnownStatesOnly(t *testing.T) {
	previous := countryListsInterval
	countryListsInterval = time.Millisecond
	t.Cleanup(func() { countryListsInterval = previous })
	q := runtimeQueue(t, filepath.Join(t.TempDir(), "watchd-notifications.json"))
	if err := q.ReplaceRecipients([]watchdapi.Recipient{{ChatID: 100, FirstSeen: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	states := []countrylists.State{
		{},
		{Known: true, Stale: true, Reasons: []string{"ru: no list"}},
		{},
		{Known: true},
	}
	var calls atomic.Int64
	load := func() countrylists.State {
		n := int(calls.Add(1))
		if n <= len(states) {
			return states[n-1]
		}
		return countrylists.State{Known: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		publishCountryLists(ctx, load, q)
	}()
	t.Cleanup(func() {
		cancel()
		await(t, done)
	})
	messages := awaitHealthMessages(t, q, 2, 2*time.Second)
	if messages[0].Text != "Country lists are out of date: ru: no list" || messages[1].Text != "Country lists are up to date again" {
		t.Fatalf("country-list messages = %+v", messages)
	}
	for deadline := time.Now().Add(2 * time.Second); calls.Load() < 5; {
		if time.Now().After(deadline) {
			t.Fatalf("the verdict was read %d times in 2 s", calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if page, err := q.Pending(""); err != nil || len(page.Messages) != 2 {
		t.Fatalf("pending after more reads = %+v, %v", page.Messages, err)
	}
}
