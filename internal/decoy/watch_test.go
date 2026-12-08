package decoy

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// What each event means, without inotify (M22).
func TestTally(t *testing.T) {
	home := Home{Files: []File{{".aws/credentials", HardBlock}, {".npmrc", Warn}, {".config/gh/hosts.yml", HardBlock}}}
	alarms := 0
	tl := newTally(map[string]Home{"node_modules/a": home}, func() { alarms++ })

	tl.opened("node_modules/a", "", "", true)                 // ls ~
	tl.opened("node_modules/a", "", ".aws", true)             // ~/.aws seen from ~: its own watch reports it
	tl.opened("node_modules/a", ".aws", "", true)             // ls ~/.aws
	tl.opened("node_modules/a", "", ".npmrc", false)          // warning
	tl.opened("node_modules/a", "", "notes.txt", false)       // not a decoy
	tl.opened("node_modules/b", ".aws", "credentials", false) // not this owner's watch
	if alarms != 0 {
		t.Fatalf("alarm raised %d times before any credential was read", alarms)
	}
	tl.opened("node_modules/a", ".aws", "credentials", false)
	tl.opened("node_modules/a", ".aws", "credentials", false) // once is enough
	tl.opened("node_modules/a", ".config/gh", "hosts.yml", false)

	want := []Touch{
		{"node_modules/a", "", Listed},
		{"node_modules/a", ".aws", Listed},
		{"node_modules/a", ".npmrc", Warn},
		{"node_modules/a", ".aws/credentials", HardBlock},
		{"node_modules/a", ".config/gh/hosts.yml", HardBlock},
	}
	if !slices.Equal(tl.touches, want) {
		t.Errorf("touches\n got %v\nwant %v", tl.touches, want)
	}
	if alarms != 2 {
		t.Errorf("alarm raised %d times, want once per credential file", alarms)
	}
	if tl.err != nil {
		t.Error(tl.err)
	}
	tl.fail(errors.New("x"))
	if alarms != 3 || tl.err == nil {
		t.Error("a watcher failure must raise the alarm (fail closed)")
	}
	if got := (Touch{Rel: ""}).Path() + " " + (Touch{Rel: ".aws"}).Path(); got != "~ ~/.aws" {
		t.Errorf("paths %q", got)
	}
}

func TestDirsCoversEveryDecoyFolder(t *testing.T) {
	h, err := Plant(filepath.Join(t.TempDir(), "h"), true, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", ".aws", ".config", ".config/gcloud", ".config/gh", ".docker", ".ssh"}
	if got := dirs(h); !slices.Equal(got, want) {
		t.Errorf("dirs %v, want %v", got, want)
	}
}
