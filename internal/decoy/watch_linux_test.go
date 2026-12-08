//go:build linux

package decoy

import (
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func plantTwo(t *testing.T) map[string]Home {
	t.Helper()
	dir := t.TempDir()
	a, err := Plant(filepath.Join(dir, "a"), true, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Plant(filepath.Join(dir, "b"), true, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Home{"node_modules/a": a, "node_modules/b": b}
}

func readFile(t *testing.T, p string) {
	t.Helper()
	if _, err := os.ReadFile(p); err != nil {
		t.Fatal(err)
	}
}

// Reads are attributed to the home they're in, with their tier; checking
// that a file exists isn't a read (M2 P6); the alarm fires for credentials
// only, while the watcher is still running.
func TestWatchSeesReads(t *testing.T) {
	homes := plantTwo(t)
	var alarms atomic.Int32
	w, err := Watch(homes, func() { alarms.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	a, b := homes["node_modules/a"].Dir, homes["node_modules/b"].Dir
	readFile(t, filepath.Join(a, ".npmrc"))
	if _, err := os.ReadDir(filepath.Join(a, ".ssh")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a, ".git-credentials")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := alarms.Load(); n != 0 {
		t.Fatalf("alarm raised %d times with no credential read", n)
	}
	readFile(t, filepath.Join(b, ".aws", "credentials"))
	deadline := time.Now().Add(2 * time.Second)
	for alarms.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if alarms.Load() == 0 {
		t.Fatal("reading a credential didn't raise the alarm while the watcher ran")
	}
	touches, err := w.Stop()
	if err != nil {
		t.Fatal(err)
	}
	want := []Touch{
		{"node_modules/a", ".npmrc", Warn},
		{"node_modules/a", ".ssh", Listed},
		{"node_modules/b", ".aws/credentials", HardBlock},
	}
	if !slices.Equal(touches, want) {
		t.Errorf("touches\n got %v\nwant %v", touches, want)
	}
	// Stop again: same answer, nothing closed twice.
	if again, _ := w.Stop(); !slices.Equal(again, touches) {
		t.Error("a second Stop changed the answer")
	}
}

// The M22 review focus: a read just before Stop (npm exited right after a
// script read a decoy, before the watcher's loop woke up) still counts.
// Repeated, so the read lands at every point of the loop's cycle.
func TestStopCountsAReadTheLoopHasNotSeen(t *testing.T) {
	homes := plantTwo(t)
	cred := filepath.Join(homes["node_modules/a"].Dir, ".ssh", "id_rsa")
	for i := range 200 {
		w, err := Watch(homes, func() {})
		if err != nil {
			t.Fatal(err)
		}
		readFile(t, cred)
		touches, err := w.Stop()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(touches, Touch{"node_modules/a", ".ssh/id_rsa", HardBlock}) {
			t.Fatalf("round %d: a read right before Stop was lost: %v", i, touches)
		}
	}
}

// Fail closed: if a watched folder disappears, its reads can't be seen.
func TestWatchFailsClosedWhenAFolderGoes(t *testing.T) {
	homes := plantTwo(t)
	var alarms atomic.Int32
	w, err := Watch(homes, func() { alarms.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(homes["node_modules/a"].Dir, ".docker")); err != nil {
		t.Fatal(err)
	}
	_, err = w.Stop()
	if err == nil || !strings.Contains(err.Error(), "~/.docker of node_modules/a was removed") {
		t.Errorf("err = %v", err)
	}
	if alarms.Load() == 0 {
		t.Error("no alarm")
	}
}

// Fail closed: an overflowed queue means reads may be missing. (Built by
// hand: the kernel's queue holds 16384 events by default.)
func TestOverflowFailsClosed(t *testing.T) {
	alarms := 0
	w := &Watcher{tally: newTally(nil, func() { alarms++ }), dirs: map[int32]watchedDir{}}
	ev := make([]byte, unix.SizeofInotifyEvent)
	binary.NativeEndian.PutUint32(ev[0:4], uint32(0xffffffff)) // wd -1
	binary.NativeEndian.PutUint32(ev[4:8], unix.IN_Q_OVERFLOW)
	w.parse(ev)
	if w.err == nil || alarms != 1 {
		t.Errorf("err %v, alarms %d", w.err, alarms)
	}
}

// Names come NUL-padded, several events to a buffer.
func TestParseNamedEvents(t *testing.T) {
	w := &Watcher{tally: newTally(map[string]Home{"o": {Files: []File{{".aws/credentials", HardBlock}, {".npmrc", Warn}}}}, func() {}),
		dirs: map[int32]watchedDir{1: {"o", ""}, 2: {"o", ".aws"}}}
	event := func(wd int32, mask uint32, name string) []byte {
		n := 0
		if name != "" {
			n = (len(name) + 1 + 15) / 16 * 16
		}
		b := make([]byte, unix.SizeofInotifyEvent+n)
		binary.NativeEndian.PutUint32(b[0:4], uint32(wd))
		binary.NativeEndian.PutUint32(b[4:8], mask)
		binary.NativeEndian.PutUint32(b[12:16], uint32(n))
		copy(b[unix.SizeofInotifyEvent:], name)
		return b
	}
	var buf []byte
	buf = append(buf, event(1, unix.IN_OPEN, ".npmrc")...)
	buf = append(buf, event(2, unix.IN_OPEN, "credentials")...)
	buf = append(buf, event(9, unix.IN_OPEN, "credentials")...) // unknown watch
	w.parse(buf)
	want := []Touch{{"o", ".npmrc", Warn}, {"o", ".aws/credentials", HardBlock}}
	if !slices.Equal(w.touches, want) || w.err != nil {
		t.Errorf("touches %v, err %v", w.touches, w.err)
	}
	w.parse(event(1, unix.IN_OPEN, ".npmrc")[:20]) // truncated
	if w.err == nil {
		t.Error("a truncated event must fail closed")
	}
}

func TestWatchRefusesAMissingHome(t *testing.T) {
	_, err := Watch(map[string]Home{"o": {Dir: filepath.Join(t.TempDir(), "nope")}}, func() {})
	if err == nil {
		t.Error("watching a missing home succeeded")
	}
}
