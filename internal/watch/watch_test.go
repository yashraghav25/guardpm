package watch

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRecorder(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mk := func(rel string, mode os.FileMode) string {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, nil, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	allowed, curl, data := mk("bin/sh", 0o755), mk("bin/curl", 0o755), mk("bin/data", 0o644)
	os.Symlink("curl", filepath.Join(dir, "bin/alias"))
	os.MkdirAll(filepath.Join(dir, "own"), 0o755)
	os.Symlink(filepath.Join(dir, "bin"), filepath.Join(dir, "own/out"))

	var got []Event
	r := &recorder{exec: []string{allowed}, write: []string{filepath.Join(dir, "own")}, seen: map[Event]bool{}, report: func(e Event) { got = append(got, e) }}
	r.tried(Exec, allowed)
	r.tried(Exec, filepath.Join(dir, "elsewhere/curl"))
	r.tried(Exec, data)
	r.tried(Exec, curl)
	r.tried(Exec, filepath.Join(dir, "bin/alias"))
	r.tried(Write, filepath.Join(dir, "own/new/file"))
	r.tried(Write, "/dev/null")
	r.tried(Write, filepath.Join(dir, "own/../other/missing/file"))
	r.tried(Write, filepath.Join(dir, "own/out/planted"))
	want := []Event{{Exec, curl}, {Write, filepath.Join(dir, "other/missing/file")}, {Write, filepath.Join(dir, "bin/planted")}}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	inTmp := &recorder{write: []string{"/tmp/app/node_modules/x", "/tmp"}}
	for p, want := range map[string]bool{
		"/tmp/app/node_modules/x/f": true, "/tmp/scratch": true, "/tmp/app/package.json": false, "/tmp/app/node_modules/y/f": false,
	} {
		if inTmp.mayWrite(p) != want {
			t.Errorf("mayWrite(%s) = %v", p, !want)
		}
	}
	for i := range 2 * maxEvents {
		r.add(Event{Left, string(rune('a' + i))})
	}
	if len(got) != maxEvents {
		t.Errorf("%d events, want at most %d", len(got), maxEvents)
	}
}
