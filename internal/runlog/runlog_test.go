package runlog

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAppendRead(t *testing.T) {
	path, err := Create(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := Read(path); err != nil || len(entries) != 0 {
		t.Fatalf("a new log: %v, %v", entries, err)
	}
	want := []Entry{
		{Path: "node_modules/esbuild", Name: "esbuild", Version: "0.25.0", Event: "postinstall", Action: Ran, TriedToExecute: []string{"/usr/bin/curl"},
			Start: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), DurationMs: 1200, ExitCode: 0},
		{Path: "", Event: "prepare", Action: DeferredRoot, Start: time.Date(2026, 12, 8, 10, 0, 1, 0, time.UTC)},
		{Path: "node_modules/x", Event: "install", Action: Refused, Reason: `npm says npm_package_name="y"`},
	}
	for _, e := range want {
		if err := Append(path, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Start.Equal(want[i].Start) {
			t.Errorf("entry %d start %v, want %v", i, got[i].Start, want[i].Start)
		}
		got[i].Start, want[i].Start = time.Time{}, time.Time{}
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("entry %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want owner-only", fi.Mode().Perm())
	}
}

func TestCreateRefusesAnExistingLog(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte("planted\n"), 0o600)
	if _, err := Create(dir); err == nil {
		t.Error("Create reused a log that was already there")
	}
}

// The shim only ever writes to the log guardpm prepared.
func TestAppendNeverCreatesTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := Append(path, Entry{Event: "install", Action: Ran}); err == nil {
		t.Error("Append created a log")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the log exists after a failed Append")
	}
}

// npm runs up to 10 scripts at once (M1 S7): concurrent appends from
// separate opens must never interleave or lose lines.
func TestConcurrentAppendsStayWhole(t *testing.T) {
	path, err := Create(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const writers, each = 20, 50
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				e := Entry{Path: fmt.Sprintf("node_modules/p%d", w), Event: "postinstall", Action: Ran,
					ExitCode: i, Reason: strings.Repeat("x", 400)}
				if err := Append(path, e); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != writers*each {
		t.Fatalf("got %d entries, want %d", len(got), writers*each)
	}
	seen := map[string]bool{}
	for _, e := range got {
		seen[fmt.Sprintf("%s/%d", e.Path, e.ExitCode)] = true
	}
	if len(seen) != writers*each {
		t.Errorf("%d distinct entries, want %d", len(seen), writers*each)
	}
}

func TestLongReasonsAreCut(t *testing.T) {
	path, _ := Create(t.TempDir())
	if err := Append(path, Entry{Event: "install", Action: Refused, Reason: strings.Repeat("r", 10000)}); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil || len(got) != 1 || len(got[0].Reason) > maxReason+len("…") {
		t.Errorf("got %d entries (%v), reason length %d", len(got), err, len(got[0].Reason))
	}
}

// A damaged log can't vouch for anything.
func TestReadRejectsDamagedLogs(t *testing.T) {
	good := `{"path":"node_modules/a","event":"install","action":"ran","start":"2026-12-08T10:00:00Z","durationMs":1,"exitCode":0}` + "\n"
	tests := map[string]string{
		"not JSON":            good + "garbage\n",
		"unknown field":       `{"path":"a","event":"install","action":"ran","start":"2026-12-08T10:00:00Z","durationMs":1,"exitCode":0,"trusted":true}` + "\n",
		"unknown action":      `{"path":"a","event":"install","action":"approved","start":"2026-12-08T10:00:00Z","durationMs":1,"exitCode":0}` + "\n",
		"no event":            `{"path":"a","event":"","action":"ran","start":"2026-12-08T10:00:00Z","durationMs":1,"exitCode":0}` + "\n",
		"two entries, 1 line": strings.TrimSuffix(good, "\n") + strings.TrimSuffix(good, "\n") + "\n",
		"cut-off last line":   good + `{"path":"node_modules/b","event":"ins`,
		"blank line":          good + "\n" + good,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			os.WriteFile(path, []byte(content), 0o600)
			if entries, err := Read(path); err == nil {
				t.Errorf("Read accepted it: %+v", entries)
			}
		})
	}
	if _, err := Read(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("Read accepted a missing log")
	}
}

func TestHasOptionalFailure(t *testing.T) {
	path, _ := Create(t.TempDir())
	Append(path, Entry{Path: "node_modules/a", Event: "install", Action: Ran})
	Append(path, Entry{Path: "node_modules/b", Event: "install", Action: OptionalFailed, ExitCode: 1})
	// Another shim may be half-way through a line: skipped, not fatal.
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"path":"node_modules/c","event":"ins`)
	f.Close()
	for pkg, want := range map[string]bool{"node_modules/a": false, "node_modules/b": true, "node_modules/c": false, "node_modules/b/node_modules/x": false} {
		if got, err := HasOptionalFailure(path, pkg); err != nil || got != want {
			t.Errorf("%s: %v (%v), want %v", pkg, got, err, want)
		}
	}
	if _, err := HasOptionalFailure(filepath.Join(t.TempDir(), "missing"), "node_modules/a"); err == nil {
		t.Error("a missing log isn't an error")
	}
}
